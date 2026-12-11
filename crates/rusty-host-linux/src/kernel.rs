use rusty_runtime::{HostIdentity, HostInspector};
use serde::{Deserialize, Serialize};
use std::{io, path::PathBuf};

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
}

impl Default for LinuxHost {
    fn default() -> Self {
        Self::new("/proc", "/sys")
    }
}

impl LinuxHost {
    pub fn new(proc_root: impl Into<PathBuf>, sys_root: impl Into<PathBuf>) -> Self {
        Self {
            proc_root: proc_root.into(),
            sys_root: sys_root.into(),
        }
    }

    fn kernel_release(&self) -> Result<String, io::Error> {
        Ok(
            std::fs::read_to_string(self.proc_root.join("sys/kernel/osrelease"))?
                .trim()
                .to_owned(),
        )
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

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
