use rusty_runtime::{
    CapabilityState, HostCapabilityEvidence, HostCapabilitySnapshot, HostExecutionContext,
    HostIdentity, HostInspector, NamespaceIdentity, TargetIdentity, TargetScope, TargetValidation,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub os_release: String,
    pub architecture: String,
    pub cgroups_v2: bool,
    pub network_namespace_support: bool,
    pub nftables_available: bool,
    pub interfaces: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct LinuxHost {
    proc_root: PathBuf,
    sys_root: PathBuf,
    run_root: PathBuf,
    systemctl_path: PathBuf,
}

impl Default for LinuxHost {
    fn default() -> Self {
        Self::new("/proc", "/sys")
    }
}

impl LinuxHost {
    pub fn new(proc_root: impl Into<PathBuf>, sys_root: impl Into<PathBuf>) -> Self {
        let proc_root = proc_root.into();
        let sys_root = sys_root.into();
        let run_root = proc_root
            .parent()
            .unwrap_or_else(|| std::path::Path::new("/"))
            .join("run");
        Self {
            proc_root,
            sys_root,
            run_root,
            systemctl_path: PathBuf::from("/usr/bin/systemctl"),
        }
    }

    /// Override the system manager executable for controlled tests and non-standard layouts.
    pub fn with_systemctl_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.systemctl_path = path.into();
        self
    }

    fn inspect_systemd_unit(
        &self,
        unit: &str,
    ) -> Result<(String, Option<String>, String, String), io::Error> {
        let output = crate::command::run(
            &self.systemctl_path,
            &[
                "--system",
                "--no-pager",
                "show",
                "--property=LoadState",
                "--property=InvocationID",
                "--property=Description",
                "--property=FragmentPath",
                "--property=DropInPaths",
                "--property=NeedDaemonReload",
                "--property=Transient",
                unit,
            ],
            std::time::Duration::from_secs(3),
            4096,
        )?;
        if !output.status.success() {
            return Err(io::Error::other(
                "systemctl could not inspect the requested unit",
            ));
        }
        let text = String::from_utf8(output.stdout).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "systemctl returned non-UTF-8 output",
            )
        })?;
        let mut properties = BTreeMap::new();
        for line in text.lines() {
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            if properties
                .insert(key.to_owned(), value.to_owned())
                .is_some()
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "systemctl returned duplicate unit properties",
                ));
            }
        }
        let required = |key: &str| {
            properties.get(key).cloned().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("systemctl omitted {key}"),
                )
            })
        };
        let load_state = required("LoadState")?;
        if load_state == "not-found" {
            return Ok((load_state, None, String::new(), String::new()));
        }
        let invocation_id = properties
            .get("InvocationID")
            .filter(|value| !value.is_empty())
            .cloned();
        let description = required("Description")?;
        let fragment_path = required("FragmentPath")?;
        let drop_in_paths = required("DropInPaths")?;
        let need_daemon_reload = match required("NeedDaemonReload")?.as_str() {
            "yes" => true,
            "no" => false,
            value => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("systemctl returned invalid NeedDaemonReload value {value}"),
                ));
            }
        };
        let transient = match required("Transient")?.as_str() {
            "yes" => true,
            "no" => false,
            value => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("systemctl returned invalid Transient value {value}"),
                ));
            }
        };
        let definition_fingerprint = crate::systemd::systemd_unit_definition_fingerprint(
            &load_state,
            &description,
            &fragment_path,
            &drop_in_paths,
            need_daemon_reload,
            transient,
        );
        Ok((
            load_state,
            invocation_id,
            description,
            definition_fingerprint,
        ))
    }

    fn inspect_cgroup_target(&self, path: &str) -> Result<std::fs::Metadata, io::Error> {
        let relative = Path::new(path).strip_prefix("/").map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "cgroup target path must be absolute",
            )
        })?;
        let root = self.sys_root.join("fs/cgroup");
        let root_metadata = std::fs::symlink_metadata(&root)?;
        if root_metadata.file_type().is_symlink() || !root_metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cgroup mount root is not a real directory",
            ));
        }

        let mut current = root;
        for component in relative.components() {
            let Component::Normal(segment) = component else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "cgroup target path contains a non-normal component",
                ));
            };
            current.push(segment);
            let metadata = std::fs::symlink_metadata(&current)?;
            if metadata.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "cgroup target path traverses a symbolic link",
                ));
            }
        }
        std::fs::metadata(current)
    }

    fn kernel_release(&self) -> Result<String, io::Error> {
        Ok(
            std::fs::read_to_string(self.proc_root.join("sys/kernel/osrelease"))?
                .trim()
                .to_owned(),
        )
    }

    /// Build normalized, read-only capability evidence. Missing or unreadable
    /// kernel interfaces are reported as Unknown rather than treated as absent.
    pub fn capability_snapshot(&self, identity: &HostIdentity) -> HostCapabilitySnapshot {
        let mut capabilities = BTreeMap::new();
        let mut cgroup_v2_available = false;
        let mut net_admin_state = CapabilityState::Unknown;
        let mut add = |id: &str, state: CapabilityState, source: &str, detail: Option<String>| {
            capabilities.insert(
                id.to_owned(),
                HostCapabilityEvidence {
                    state,
                    source: source.to_owned(),
                    detail,
                },
            );
        };

        let mountinfo = std::fs::read_to_string(self.proc_root.join("self/mountinfo"));
        match &mountinfo {
            Ok(content) => {
                add(
                    "host.linux.procfs.mountinfo.read",
                    CapabilityState::Available,
                    "/proc/self/mountinfo",
                    Some("mount metadata was readable".into()),
                );
                let cgroup_v2 = content.lines().any(|line| {
                    line.split_once(" - ")
                        .and_then(|(_, right)| right.split_whitespace().next())
                        == Some("cgroup2")
                });
                cgroup_v2_available = cgroup_v2;
                add(
                    "host.linux.cgroups.v2",
                    if cgroup_v2 {
                        CapabilityState::Available
                    } else {
                        CapabilityState::Unavailable
                    },
                    "/proc/self/mountinfo",
                    Some(if cgroup_v2 {
                        "a cgroup v2 filesystem is mounted".into()
                    } else {
                        "no cgroup v2 filesystem is mounted".into()
                    }),
                );
            }
            Err(error) => {
                add(
                    "host.linux.procfs.mountinfo.read",
                    CapabilityState::Unknown,
                    "/proc/self/mountinfo",
                    Some(error.to_string()),
                );
                add(
                    "host.linux.cgroups.v2",
                    CapabilityState::Unknown,
                    "/proc/self/mountinfo",
                    Some("cgroup mount state could not be inspected".into()),
                );
            }
        }

        add(
            "host.linux.namespace.net.create",
            CapabilityState::Unknown,
            "read-only capability inspection",
            Some(
                "namespace creation is not probed because a reliable probe would require a privileged or mutating operation"
                    .into(),
            ),
        );

        let systemd_run_path = Path::new("/usr/bin/systemd-run");
        match std::fs::metadata(systemd_run_path) {
            Ok(metadata) if metadata.is_file() && metadata.permissions().mode() & 0o111 != 0 => {
                add(
                    "host.linux.process_manager.systemd_run",
                    CapabilityState::Available,
                    "/usr/bin/systemd-run executable metadata",
                    Some("systemd-run is executable for transient process units".into()),
                );
            }
            Ok(_) => add(
                "host.linux.process_manager.systemd_run",
                CapabilityState::Unavailable,
                "/usr/bin/systemd-run executable metadata",
                Some("systemd-run is not an executable regular file".into()),
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => add(
                "host.linux.process_manager.systemd_run",
                CapabilityState::Unavailable,
                "/usr/bin/systemd-run executable metadata",
                Some("systemd-run is not installed".into()),
            ),
            Err(error) => add(
                "host.linux.process_manager.systemd_run",
                CapabilityState::Unknown,
                "/usr/bin/systemd-run executable metadata",
                Some(format!("could not inspect systemd-run: {error}")),
            ),
        }

        let systemd_runtime = self.run_root.join("systemd/system");
        match std::fs::metadata(&systemd_runtime) {
            Ok(metadata) if metadata.is_dir() => add(
                "host.linux.service_manager.systemd",
                CapabilityState::Available,
                "/run/systemd/system",
                Some("systemd runtime directory exists".into()),
            ),
            Ok(_) => add(
                "host.linux.service_manager.systemd",
                CapabilityState::Unavailable,
                "/run/systemd/system",
                Some("systemd runtime path is not a directory".into()),
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => add(
                "host.linux.service_manager.systemd",
                CapabilityState::Unavailable,
                "/run/systemd/system",
                Some("systemd runtime directory is absent".into()),
            ),
            Err(error) => add(
                "host.linux.service_manager.systemd",
                CapabilityState::Unknown,
                "/run/systemd/system",
                Some(error.to_string()),
            ),
        }

        let net_namespace = self.proc_root.join("self/ns/net");
        match std::fs::read_link(&net_namespace) {
            Ok(target) => add(
                "host.linux.namespace.net.current",
                CapabilityState::Available,
                "/proc/self/ns/net",
                Some(format!("current network namespace: {}", target.display())),
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => add(
                "host.linux.namespace.net.current",
                CapabilityState::Unavailable,
                "/proc/self/ns/net",
                Some("network namespace handle is absent".into()),
            ),
            Err(error) => add(
                "host.linux.namespace.net.current",
                CapabilityState::Unknown,
                "/proc/self/ns/net",
                Some(error.to_string()),
            ),
        }

        match std::fs::read_dir(self.sys_root.join("class/net")) {
            Ok(entries) => {
                let (count, failures) =
                    entries.fold((0_usize, 0_usize), |(count, failures), entry| {
                        if entry.is_ok() {
                            (count + 1, failures)
                        } else {
                            (count, failures + 1)
                        }
                    });
                add(
                    "host.linux.network.interfaces.read",
                    if failures == 0 {
                        CapabilityState::Available
                    } else {
                        CapabilityState::Degraded
                    },
                    "/sys/class/net",
                    Some(format!(
                        "enumerated {count} network interfaces; {failures} entries could not be read"
                    )),
                );
            }
            Err(error) => add(
                "host.linux.network.interfaces.read",
                CapabilityState::Unknown,
                "/sys/class/net",
                Some(error.to_string()),
            ),
        }

        if self.sys_root.join("module/nf_tables").exists() {
            add(
                "host.linux.nftables.kernel",
                CapabilityState::Available,
                "/sys/module/nf_tables",
                Some("nf_tables kernel module is present".into()),
            );
        } else {
            add(
                "host.linux.nftables.kernel",
                CapabilityState::Unknown,
                "/sys/module/nf_tables",
                Some(
                    "nf_tables may be built in or not loaded; absence from sysfs is inconclusive"
                        .into(),
                ),
            );
        }

        match std::fs::read_to_string(self.proc_root.join("self/status")) {
            Ok(status) => {
                let effective = status
                    .lines()
                    .find_map(|line| line.strip_prefix("CapEff:"))
                    .and_then(|value| u64::from_str_radix(value.trim(), 16).ok());
                net_admin_state = match effective {
                    Some(mask) if mask & (1_u64 << 12) != 0 => CapabilityState::Available,
                    Some(_) => CapabilityState::Unavailable,
                    None => CapabilityState::Unknown,
                };
                for (id, bit, label) in [
                    (
                        "host.linux.capability.net_admin.effective",
                        12_u32,
                        "CAP_NET_ADMIN",
                    ),
                    (
                        "host.linux.capability.sys_admin.effective",
                        21_u32,
                        "CAP_SYS_ADMIN",
                    ),
                ] {
                    match effective {
                        Some(mask) if mask & (1_u64 << bit) != 0 => add(
                            id,
                            CapabilityState::Available,
                            "/proc/self/status",
                            Some(format!("{label} is effective in the current process")),
                        ),
                        Some(_) => add(
                            id,
                            CapabilityState::Unavailable,
                            "/proc/self/status",
                            Some(format!("{label} is not effective in the current process")),
                        ),
                        None => add(
                            id,
                            CapabilityState::Unknown,
                            "/proc/self/status",
                            Some("CapEff could not be parsed".into()),
                        ),
                    }
                }
            }
            Err(error) => {
                for id in [
                    "host.linux.capability.net_admin.effective",
                    "host.linux.capability.sys_admin.effective",
                ] {
                    add(
                        id,
                        CapabilityState::Unknown,
                        "/proc/self/status",
                        Some(error.to_string()),
                    );
                }
            }
        }

        let ip_binary = ["/usr/sbin/ip", "/sbin/ip", "/usr/bin/ip"]
            .iter()
            .any(|path| {
                std::fs::metadata(path).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                })
            });
        add(
            "host.linux.network.netlink",
            if ip_binary {
                CapabilityState::Available
            } else {
                CapabilityState::Unavailable
            },
            "iproute2 executable metadata",
            Some(if ip_binary {
                "iproute2 is executable for typed network reconciliation".into()
            } else {
                "iproute2 is not installed or executable".into()
            }),
        );

        let net_admin = net_admin_state;
        let nft_binary = ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
            .iter()
            .any(|path| {
                std::fs::metadata(path).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                })
            });
        let nft_kernel = self.sys_root.join("module/nf_tables").exists()
            || self.proc_root.join("net/netfilter/nf_tables").exists();
        let nft_state = match (nft_binary, net_admin, nft_kernel) {
            (false, _, _) | (_, CapabilityState::Unavailable, _) => CapabilityState::Unavailable,
            (true, CapabilityState::Available, true) => CapabilityState::Available,
            _ => CapabilityState::Unknown,
        };
        add(
            "host.linux.firewall.nftables",
            nft_state,
            "nft executable, nf_tables kernel interface and effective CAP_NET_ADMIN",
            Some(format!(
                "nft executable={nft_binary}, nf_tables kernel interface={nft_kernel}, CAP_NET_ADMIN={net_admin:?}"
            )),
        );

        let cgroup_root = std::env::var_os("EYVAL_RUSTY_CGROUP_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/sys/fs/cgroup/eyval.slice"));
        let cgroup_delegated = std::fs::symlink_metadata(&cgroup_root).is_ok_and(|metadata| {
            metadata.is_dir()
                && !metadata.file_type().is_symlink()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.permissions().mode() & 0o200 != 0
                && cgroup_root.join("cgroup.controllers").is_file()
        });
        add(
            "host.linux.cgroups.v2.delegated",
            if cgroup_delegated && cgroup_v2_available {
                CapabilityState::Available
            } else {
                CapabilityState::Unavailable
            },
            cgroup_root.to_string_lossy().as_ref(),
            Some(if cgroup_delegated {
                "a writable cgroup-v2 subtree is delegated to the runtime user".into()
            } else {
                "no writable user-owned cgroup-v2 subtree is configured".into()
            }),
        );

        let filesystem_root = std::env::var_os("EYVAL_RUSTY_FILESYSTEM_ROOT")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| std::path::PathBuf::from("/var/lib/eyval/managed"));
        let filesystem_root_ready =
            std::fs::symlink_metadata(&filesystem_root).is_ok_and(|metadata| {
                metadata.is_dir()
                    && !metadata.file_type().is_symlink()
                    && metadata.uid() == unsafe { libc::geteuid() }
                    && metadata.permissions().mode() & 0o077 == 0
                    && metadata.permissions().mode() & 0o200 != 0
            });
        add(
            "host.linux.filesystem.scoped_root",
            if filesystem_root_ready {
                CapabilityState::Available
            } else {
                CapabilityState::Unavailable
            },
            filesystem_root.to_string_lossy().as_ref(),
            Some(if filesystem_root_ready {
                "a private runtime-owned scoped filesystem root is ready".into()
            } else {
                "scoped filesystem root must exist, be owned by the runtime user and have mode 0700 or stricter".into()
            }),
        );

        let socket_writable = |path: &Path| {
            use std::os::unix::{ffi::OsStrExt, fs::FileTypeExt};
            if !std::fs::symlink_metadata(path)
                .is_ok_and(|metadata| metadata.file_type().is_socket())
            {
                return false;
            }
            let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
                return false;
            };
            // SAFETY: path is a NUL-terminated CString.
            unsafe { libc::access(path.as_ptr(), libc::W_OK) == 0 }
        };
        let docker_socket = Path::new("/var/run/docker.sock");
        let containerd_socket = Path::new("/run/containerd/containerd.sock");
        let docker_ready = ["/usr/bin/docker", "/usr/local/bin/docker", "/bin/docker"]
            .iter()
            .any(|path| {
                std::fs::metadata(path).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                })
            })
            && socket_writable(docker_socket);
        let containerd_ready = ["/usr/bin/nerdctl", "/usr/local/bin/nerdctl", "/bin/nerdctl"]
            .iter()
            .any(|path| {
                std::fs::metadata(path).is_ok_and(|metadata| {
                    metadata.is_file() && metadata.permissions().mode() & 0o111 != 0
                })
            })
            && socket_writable(containerd_socket);
        add(
            "host.linux.container.docker",
            if docker_ready {
                CapabilityState::Available
            } else {
                CapabilityState::Unavailable
            },
            "Docker executable and local Docker socket metadata",
            Some(format!("Docker runtime available={docker_ready}")),
        );
        add(
            "host.linux.container.containerd",
            if containerd_ready {
                CapabilityState::Available
            } else {
                CapabilityState::Unavailable
            },
            "nerdctl executable and local containerd socket metadata",
            Some(format!("containerd runtime available={containerd_ready}")),
        );
        add(
            "host.linux.container.runtime",
            if docker_ready || containerd_ready {
                CapabilityState::Available
            } else {
                CapabilityState::Unavailable
            },
            "Docker/nerdctl executable and local runtime socket metadata",
            Some(format!(
                "Docker available={docker_ready}; containerd/nerdctl available={containerd_ready}"
            )),
        );

        let execution_context_fingerprint = self
            .inspect_execution_context()
            .ok()
            .map(|context| context.fingerprint());
        HostCapabilitySnapshot {
            schema_version: 1,
            platform: identity.platform.clone(),
            kernel_release: identity.kernel_release.clone(),
            observed_at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
            execution_context_fingerprint,
            capabilities,
        }
    }

    pub fn capabilities(&self) -> Result<HostCapabilities, io::Error> {
        let os_release = self.kernel_release()?;
        let interfaces = std::fs::read_dir(self.sys_root.join("class/net"))?
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        let mountinfo = std::fs::read_to_string(self.proc_root.join("self/mountinfo"))?;

        Ok(HostCapabilities {
            os_release,
            architecture: std::env::consts::ARCH.to_owned(),
            cgroups_v2: mountinfo.lines().any(|line| line.contains(" - cgroup2 ")),
            network_namespace_support: self.proc_root.join("self/ns/net").exists(),
            nftables_available: self.sys_root.join("module/nf_tables").exists(),
            interfaces,
        })
    }
}

impl HostInspector for LinuxHost {
    fn inspect(&self) -> Result<HostIdentity, io::Error> {
        Ok(HostIdentity {
            platform: "linux".into(),
            kernel_release: self.kernel_release()?,
        })
    }

    fn inspect_capabilities(&self, identity: &HostIdentity) -> HostCapabilitySnapshot {
        self.capability_snapshot(identity)
    }

    fn inspect_execution_context(&self) -> Result<HostExecutionContext, io::Error> {
        let kernel_release = self.kernel_release()?;
        let boot_id = std::fs::read_to_string(self.proc_root.join("sys/kernel/random/boot_id"))?
            .trim()
            .to_owned();
        if boot_id.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Linux boot ID is empty",
            ));
        }

        let namespaces = crate::namespaces::inspect_current(&self.proc_root)?
            .into_iter()
            .map(|namespace| NamespaceIdentity {
                kind: namespace.kind,
                inode: namespace.inode,
            })
            .collect::<Vec<_>>();
        let cgroup_membership = std::fs::read_to_string(self.proc_root.join("self/cgroup"))
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty());
        let context = HostExecutionContext {
            platform: "linux".into(),
            kernel_release,
            boot_id: Some(boot_id),
            namespaces,
            cgroup_membership,
            observed_at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        };
        context
            .validate()
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if !context.is_complete() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Linux execution context is missing boot, network, mount or PID namespace identity",
            ));
        }
        Ok(context)
    }

    fn revalidate_target(
        &self,
        target: &TargetIdentity,
        expected_host: &HostExecutionContext,
    ) -> TargetValidation {
        let unknown = |detail: String| TargetValidation::unknown(target, expected_host, detail);
        let mismatch = |detail: String| TargetValidation::mismatch(target, expected_host, detail);

        if let Err(error) = target.validate() {
            return unknown(format!("target descriptor is invalid: {error}"));
        }
        if !expected_host.is_complete() || expected_host.validate().is_err() {
            return unknown("captured host execution context is incomplete or invalid".into());
        }

        let current = match self.inspect_execution_context() {
            Ok(context) => context,
            Err(error) => {
                return unknown(format!("could not refresh host execution context: {error}"))
            }
        };
        if current.fingerprint() != expected_host.fingerprint() {
            return mismatch("host boot or namespace identity changed after planning".into());
        }

        match &target.scope {
            TargetScope::Host => TargetValidation::verified(
                target,
                &current,
                "host boot and namespace identities still match",
            ),
            TargetScope::NetworkInterface {
                name,
                ifindex,
                namespace_inode,
            } => {
                let current_net_inode = current
                    .namespaces
                    .iter()
                    .find(|namespace| namespace.kind == "net")
                    .map(|namespace| namespace.inode);
                if current_net_inode != Some(*namespace_inode) {
                    return mismatch(
                        "network namespace identity no longer matches the target".into(),
                    );
                }
                let ifindex_path = self.sys_root.join("class/net").join(name).join("ifindex");
                match std::fs::read_to_string(ifindex_path) {
                    Ok(value) => match value.trim().parse::<u32>() {
                        Ok(actual) if actual == *ifindex => TargetValidation::verified(
                            target,
                            &current,
                            "network interface name, ifindex and namespace identity match",
                        ),
                        Ok(actual) => mismatch(format!(
                            "network interface ifindex changed: expected {ifindex}, found {actual}"
                        )),
                        Err(_) => unknown("network interface ifindex could not be parsed".into()),
                    },
                    Err(error) if error.kind() == io::ErrorKind::NotFound => mismatch(
                        "network interface no longer exists in the target namespace".into(),
                    ),
                    Err(error) => unknown(format!(
                        "could not inspect network interface ifindex: {error}"
                    )),
                }
            }
            TargetScope::Process {
                pid,
                start_time_ticks,
                namespaces,
            } => {
                let actual_start =
                    match crate::namespaces::process_start_time_ticks(&self.proc_root, *pid) {
                        Ok(value) => value,
                        Err(error) if error.kind() == io::ErrorKind::NotFound => {
                            return mismatch("target process no longer exists".into())
                        }
                        Err(error) => {
                            return unknown(format!(
                                "could not inspect target process identity: {error}"
                            ))
                        }
                    };
                if actual_start != *start_time_ticks {
                    return mismatch(format!(
                        "PID was reused or process changed: expected start time {start_time_ticks}, found {actual_start}"
                    ));
                }
                let actual_namespaces =
                    match crate::namespaces::inspect_process(&self.proc_root, *pid) {
                        Ok(values) => values
                            .into_iter()
                            .map(|namespace| NamespaceIdentity {
                                kind: namespace.kind,
                                inode: namespace.inode,
                            })
                            .collect::<Vec<_>>(),
                        Err(error) => {
                            return unknown(format!(
                                "could not inspect target process namespaces: {error}"
                            ))
                        }
                    };
                if actual_namespaces.as_slice() != namespaces.as_slice() {
                    return mismatch("target process namespace identities changed".into());
                }
                TargetValidation::verified(
                    target,
                    &current,
                    "PID start time and process namespace identities match",
                )
            }
            TargetScope::Cgroup {
                path,
                device,
                inode,
            } => match self.inspect_cgroup_target(path) {
                Ok(metadata) if metadata.dev() == *device && metadata.ino() == *inode => {
                    TargetValidation::verified(
                        target,
                        &current,
                        "cgroup path, device and inode identities match",
                    )
                }
                Ok(metadata) => mismatch(format!(
                    "cgroup identity changed: expected device/inode {device}/{inode}, found {}/{}",
                    metadata.dev(),
                    metadata.ino()
                )),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    mismatch("target cgroup no longer exists".into())
                }
                Err(error) => unknown(format!("could not inspect target cgroup: {error}")),
            },
            TargetScope::FilesystemRoot {
                path,
                device,
                inode,
            } => match std::fs::symlink_metadata(path) {
                Ok(metadata)
                    if metadata.is_dir()
                        && !metadata.file_type().is_symlink()
                        && metadata.dev() == *device
                        && metadata.ino() == *inode =>
                {
                    TargetValidation::verified(
                        target,
                        &current,
                        "scoped filesystem root path, device and inode identities match",
                    )
                }
                Ok(_) => mismatch("scoped filesystem root identity changed".into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    mismatch("scoped filesystem root no longer exists".into())
                }
                Err(error) => unknown(format!("could not inspect scoped filesystem root: {error}")),
            },
            TargetScope::SystemdUnit {
                unit,
                invocation_id,
                definition_fingerprint,
            } => match self.inspect_systemd_unit(unit) {
                Ok((load_state, _, _, _)) if load_state == "not-found" => {
                    mismatch("systemd unit no longer exists".into())
                }
                Ok((load_state, _, _, _))
                    if !matches!(load_state.as_str(), "loaded" | "masked") =>
                {
                    unknown(format!(
                        "systemd unit has unsupported load state {load_state}"
                    ))
                }
                Ok((_, actual_invocation, _, _))
                    if invocation_id
                        .as_ref()
                        .is_some_and(|expected| actual_invocation.as_ref() != Some(expected)) =>
                {
                    mismatch("systemd unit invocation identity changed".into())
                }
                Ok((_, _, _, actual_definition))
                    if definition_fingerprint
                        .as_ref()
                        .is_some_and(|expected| expected != &actual_definition) =>
                {
                    mismatch("systemd unit definition identity changed".into())
                }
                Ok((_, _, _, _)) if definition_fingerprint.is_none() => {
                    unknown("systemd unit target has no captured definition fingerprint".into())
                }
                Ok(_) => TargetValidation::verified(
                    target,
                    &current,
                    "systemd manager confirms the target unit and definition identity",
                ),
                Err(error) => unknown(format!("could not inspect systemd unit identity: {error}")),
            },
            TargetScope::SystemdProcess {
                unit,
                config_fingerprint,
            } => match self.inspect_systemd_unit(unit) {
                Ok((load_state, _, _, _)) if load_state == "not-found" => {
                    TargetValidation::verified(
                        target,
                        &current,
                        "deterministic systemd process unit is absent and available for creation",
                    )
                }
                Ok((load_state, _, description, _))
                    if load_state == "loaded"
                        && description == format!("rusty-process:{config_fingerprint}") =>
                {
                    TargetValidation::verified(
                        target,
                        &current,
                        "systemd process unit is owned by the captured configuration",
                    )
                }
                Ok((load_state, _, _, _)) if load_state == "loaded" => {
                    mismatch("systemd process unit is owned by a different configuration".into())
                }
                Ok((load_state, _, _, _)) => mismatch(format!(
                    "systemd process unit cannot be safely adopted in load state {load_state}"
                )),
                Err(error) => unknown(format!(
                    "could not inspect systemd process unit identity: {error}"
                )),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn capability_snapshot_distinguishes_available_unavailable_and_unknown_evidence() {
        let root = std::env::temp_dir().join(format!(
            "rusty-host-capability-evidence-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proc_root = root.join("proc");
        let sys_root = root.join("sys");
        std::fs::create_dir_all(proc_root.join("self/ns")).unwrap();
        std::fs::create_dir_all(sys_root.join("class/net/lo")).unwrap();
        std::fs::create_dir_all(sys_root.join("module/nf_tables")).unwrap();
        std::fs::write(
            proc_root.join("self/mountinfo"),
            "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("self/status"),
            "Name:\ttest\nCapEff:\t0000000000001000\n",
        )
        .unwrap();
        std::os::unix::fs::symlink("net:[4026531993]", proc_root.join("self/ns/net")).unwrap();

        let host = LinuxHost::new(&proc_root, &sys_root);
        let identity = HostIdentity {
            platform: "linux".into(),
            kernel_release: "test".into(),
        };
        let snapshot = host.capability_snapshot(&identity);

        assert_eq!(
            snapshot.capabilities["host.linux.cgroups.v2"].state,
            CapabilityState::Available
        );
        assert_eq!(
            snapshot.capabilities["host.linux.capability.net_admin.effective"].state,
            CapabilityState::Available
        );
        assert_eq!(
            snapshot.capabilities["host.linux.capability.sys_admin.effective"].state,
            CapabilityState::Unavailable
        );
        assert_eq!(
            snapshot.capabilities["host.linux.nftables.kernel"].state,
            CapabilityState::Available
        );
        assert!(snapshot
            .capabilities
            .contains_key("host.linux.network.interfaces.read"));
        assert!(snapshot.observed_at_unix_ms > 0);

        std::fs::remove_dir_all(root).unwrap();
    }

    fn execution_fixture(label: &str) -> (std::path::PathBuf, LinuxHost) {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "rusty-target-revalidation-{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proc_root = root.join("proc");
        let sys_root = root.join("sys");
        std::fs::create_dir_all(proc_root.join("self/ns")).unwrap();
        std::fs::create_dir_all(proc_root.join("sys/kernel/random")).unwrap();
        std::fs::create_dir_all(sys_root.join("class/net/eth0")).unwrap();
        std::fs::write(proc_root.join("sys/kernel/osrelease"), "test-kernel\n").unwrap();
        std::fs::write(
            proc_root.join("sys/kernel/random/boot_id"),
            "01234567-89ab-cdef-0123-456789abcdef\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("self/cgroup"),
            "0::/system.slice/test.scope\n",
        )
        .unwrap();
        for (kind, inode) in [("mnt", 10), ("net", 11), ("pid", 12), ("user", 13)] {
            symlink(
                format!("{kind}:[{inode}]"),
                proc_root.join("self/ns").join(kind),
            )
            .unwrap();
        }
        std::fs::write(sys_root.join("class/net/eth0/ifindex"), "2\n").unwrap();
        let host = LinuxHost::new(&proc_root, &sys_root);
        (root, host)
    }

    #[test]
    fn revalidates_network_interface_identity_and_detects_ifindex_reuse() {
        let (root, host) = execution_fixture("interface");
        let context = host.inspect_execution_context().unwrap();
        let target = TargetIdentity::new(
            rusty_runtime::model::ResourceKind::Network,
            rusty_runtime::model::ResourceId("network:wan0".into()),
            "netdev:eth0",
            TargetScope::NetworkInterface {
                name: "eth0".into(),
                ifindex: 2,
                namespace_inode: 11,
            },
        );

        assert_eq!(
            host.revalidate_target(&target, &context).state,
            rusty_runtime::TargetValidationState::Verified
        );
        std::fs::write(root.join("sys/class/net/eth0/ifindex"), "3\n").unwrap();
        let result = host.revalidate_target(&target, &context);
        assert_eq!(result.state, rusty_runtime::TargetValidationState::Mismatch);
        assert!(result.detail.contains("ifindex changed"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn revalidation_fails_when_host_namespace_identity_changes() {
        let (root, host) = execution_fixture("host-context");
        let context = host.inspect_execution_context().unwrap();
        let target = TargetIdentity::new(
            rusty_runtime::model::ResourceKind::RuntimeConfig,
            rusty_runtime::model::ResourceId("runtime:logging".into()),
            "host",
            TargetScope::Host,
        );

        std::fs::remove_file(root.join("proc/self/ns/net")).unwrap();
        std::os::unix::fs::symlink("net:[99]", root.join("proc/self/ns/net")).unwrap();
        let result = host.revalidate_target(&target, &context);
        assert_eq!(result.state, rusty_runtime::TargetValidationState::Mismatch);
        assert!(result.detail.contains("identity changed"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn revalidates_process_start_time_and_namespace_set() {
        use std::os::unix::fs::symlink;

        let (root, host) = execution_fixture("process");
        let proc_root = root.join("proc");
        let process_ns = proc_root.join("123/ns");
        std::fs::create_dir_all(&process_ns).unwrap();
        for (kind, inode) in [("mnt", 20), ("net", 21), ("pid", 22), ("user", 23)] {
            symlink(format!("{kind}:[{inode}]"), process_ns.join(kind)).unwrap();
        }
        let mut fields = vec!["S"; 20];
        fields[19] = "42";
        std::fs::write(
            proc_root.join("123/stat"),
            format!("123 (worker (pool)) {}", fields.join(" ")),
        )
        .unwrap();

        let context = host.inspect_execution_context().unwrap();
        let target = TargetIdentity::new(
            rusty_runtime::model::ResourceKind::Process,
            rusty_runtime::model::ResourceId("process:worker".into()),
            "pid:123",
            TargetScope::Process {
                pid: 123,
                start_time_ticks: 42,
                namespaces: vec![
                    NamespaceIdentity {
                        kind: "mnt".into(),
                        inode: 20,
                    },
                    NamespaceIdentity {
                        kind: "net".into(),
                        inode: 21,
                    },
                    NamespaceIdentity {
                        kind: "pid".into(),
                        inode: 22,
                    },
                    NamespaceIdentity {
                        kind: "user".into(),
                        inode: 23,
                    },
                ],
            },
        );

        assert_eq!(
            host.revalidate_target(&target, &context).state,
            rusty_runtime::TargetValidationState::Verified
        );

        fields[19] = "43";
        std::fs::write(
            proc_root.join("123/stat"),
            format!("123 (worker (pool)) {}", fields.join(" ")),
        )
        .unwrap();
        let result = host.revalidate_target(&target, &context);
        assert_eq!(result.state, rusty_runtime::TargetValidationState::Mismatch);
        assert!(result.detail.contains("PID was reused"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn revalidates_cgroup_filesystem_identity() {
        use std::os::unix::fs::MetadataExt;

        let (root, host) = execution_fixture("cgroup");
        let cgroup = root.join("sys/fs/cgroup/system.slice/worker.scope");
        std::fs::create_dir_all(&cgroup).unwrap();
        let metadata = std::fs::metadata(&cgroup).unwrap();
        let context = host.inspect_execution_context().unwrap();
        let target = TargetIdentity::new(
            rusty_runtime::model::ResourceKind::Process,
            rusty_runtime::model::ResourceId("process:worker".into()),
            "cgroup:/system.slice/worker.scope",
            TargetScope::Cgroup {
                path: "/system.slice/worker.scope".into(),
                device: metadata.dev(),
                inode: metadata.ino(),
            },
        );

        assert_eq!(
            host.revalidate_target(&target, &context).state,
            rusty_runtime::TargetValidationState::Verified
        );

        let stale_target = TargetIdentity::new(
            target.resource_kind,
            target.resource_id.clone(),
            target.locator.clone(),
            TargetScope::Cgroup {
                path: "/system.slice/worker.scope".into(),
                device: metadata.dev(),
                inode: metadata.ino() + 1,
            },
        );
        let result = host.revalidate_target(&stale_target, &context);
        assert_eq!(result.state, rusty_runtime::TargetValidationState::Mismatch);
        assert!(result.detail.contains("cgroup identity changed"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn revalidates_systemd_unit_against_authoritative_manager_state() {
        use std::os::unix::fs::PermissionsExt;

        let (root, host) = execution_fixture("systemd-loaded");
        let systemctl = root.join("systemctl");
        std::fs::write(
            &systemctl,
            "#!/bin/sh\nprintf 'LoadState=loaded\\nInvocationID=01234567-89ab-cdef-0123-456789abcdef\\nDescription=test-unit\\nFragmentPath=/usr/lib/systemd/system/nginx.service\\nDropInPaths=\\nNeedDaemonReload=no\\nTransient=no\\n'\n",
        )
        .unwrap();
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let host = host.with_systemctl_path(&systemctl);
        let context = host.inspect_execution_context().unwrap();
        let definition_fingerprint = crate::systemd::systemd_unit_definition_fingerprint(
            "loaded",
            "test-unit",
            "/usr/lib/systemd/system/nginx.service",
            "",
            false,
            false,
        );
        let target = TargetIdentity::new(
            rusty_runtime::model::ResourceKind::Service,
            rusty_runtime::model::ResourceId("service:web".into()),
            "systemd:nginx.service",
            TargetScope::SystemdUnit {
                unit: "nginx.service".into(),
                invocation_id: None,
                definition_fingerprint: Some(definition_fingerprint.clone()),
            },
        );
        assert_eq!(
            host.revalidate_target(&target, &context).state,
            rusty_runtime::TargetValidationState::Verified
        );

        let stale = TargetIdentity::new(
            target.resource_kind,
            target.resource_id.clone(),
            target.locator.clone(),
            TargetScope::SystemdUnit {
                unit: "nginx.service".into(),
                invocation_id: Some("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".into()),
                definition_fingerprint: Some(definition_fingerprint.clone()),
            },
        );
        assert_eq!(
            host.revalidate_target(&stale, &context).state,
            rusty_runtime::TargetValidationState::Mismatch
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn revalidates_systemd_process_units_by_configuration_ownership() {
        use std::os::unix::fs::PermissionsExt;

        let (root, host) = execution_fixture("systemd-process");
        let systemctl = root.join("systemctl");
        let config_fingerprint = "b".repeat(64);
        std::fs::write(
            &systemctl,
            format!(
                "#!/bin/sh\nprintf 'LoadState=loaded\\nInvocationID=01234567-89ab-cdef-0123-456789abcdef\\nDescription=rusty-process:{config_fingerprint}\\nFragmentPath=\\nDropInPaths=\\nNeedDaemonReload=no\\nTransient=yes\\n'\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let host = host.with_systemctl_path(&systemctl);
        let context = host.inspect_execution_context().unwrap();
        let target = TargetIdentity::new(
            rusty_runtime::model::ResourceKind::Process,
            rusty_runtime::model::ResourceId("process:worker".into()),
            "systemd-process:rusty-process-0123456789abcdef01234567.service",
            TargetScope::SystemdProcess {
                unit: "rusty-process-0123456789abcdef01234567.service".into(),
                config_fingerprint: config_fingerprint.clone(),
            },
        );
        assert_eq!(
            host.revalidate_target(&target, &context).state,
            rusty_runtime::TargetValidationState::Verified
        );

        std::fs::write(&systemctl, "#!/bin/sh\nprintf 'LoadState=not-found\\n'\n").unwrap();
        assert_eq!(
            host.revalidate_target(&target, &context).state,
            rusty_runtime::TargetValidationState::Verified
        );

        std::fs::write(
            &systemctl,
            "#!/bin/sh\nprintf 'LoadState=loaded\\nInvocationID=01234567-89ab-cdef-0123-456789abcdef\\nDescription=unowned-service\\nFragmentPath=/usr/lib/systemd/system/unowned.service\\nDropInPaths=\\nNeedDaemonReload=no\\nTransient=no\\n'\n",
        )
        .unwrap();
        assert_eq!(
            host.revalidate_target(&target, &context).state,
            rusty_runtime::TargetValidationState::Mismatch
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn systemd_target_is_unknown_when_the_service_manager_cannot_be_inspected() {
        let (root, host) = execution_fixture("systemd");
        let host = host.with_systemctl_path(root.join("missing-systemctl"));
        let context = host.inspect_execution_context().unwrap();
        let target = TargetIdentity::new(
            rusty_runtime::model::ResourceKind::Service,
            rusty_runtime::model::ResourceId("service:web".into()),
            "systemd:nginx.service",
            TargetScope::SystemdUnit {
                unit: "nginx.service".into(),
                invocation_id: None,
                definition_fingerprint: Some("a".repeat(64)),
            },
        );

        let result = host.revalidate_target(&target, &context);
        assert_eq!(result.state, rusty_runtime::TargetValidationState::Unknown);
        assert!(result.detail.contains("systemd unit identity"));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reports_kernel_and_host_capabilities_from_proc_and_sys_fixtures() {
        let root = std::env::temp_dir().join(format!(
            "rusty-host-kernel-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let proc_root = root.join("proc");
        let sys_root = root.join("sys");
        fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();
        fs::create_dir_all(proc_root.join("self/ns")).unwrap();
        fs::create_dir_all(sys_root.join("class/net/lo")).unwrap();
        fs::create_dir_all(sys_root.join("module/nf_tables")).unwrap();
        fs::write(proc_root.join("sys/kernel/osrelease"), "test-kernel\n").unwrap();
        fs::write(
            proc_root.join("self/mountinfo"),
            "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
        )
        .unwrap();
        fs::write(proc_root.join("self/ns/net"), "").unwrap();
        fs::write(
            proc_root.join("self/status"),
            "Name:\ttest\nCapEff:\t0000000000001000\n",
        )
        .unwrap();

        let host = LinuxHost::new(&proc_root, &sys_root);
        let identity = host.inspect().unwrap();
        let capabilities = host.capabilities().unwrap();

        assert_eq!(identity.platform, "linux");
        assert_eq!(identity.kernel_release, "test-kernel");
        assert_eq!(capabilities.os_release, "test-kernel");
        assert!(capabilities.cgroups_v2);
        assert!(capabilities.network_namespace_support);
        assert!(capabilities.nftables_available);
        assert_eq!(capabilities.interfaces, vec!["lo"]);

        fs::remove_dir_all(root).unwrap();
    }
}
