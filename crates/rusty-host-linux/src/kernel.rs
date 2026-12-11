use rusty_runtime::{
    CapabilityState, HostCapabilityEvidence, HostCapabilitySnapshot, HostIdentity, HostInspector,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io,
    path::PathBuf,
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
        }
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

        HostCapabilitySnapshot {
            schema_version: 1,
            platform: identity.platform.clone(),
            kernel_release: identity.kernel_release.clone(),
            observed_at_unix_ms: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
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
