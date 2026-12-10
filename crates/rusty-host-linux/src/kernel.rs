use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HostCapabilities {
    pub os_release: String,
    pub architecture: String,
    pub cgroups_v2: bool,
    pub network_namespace_support: bool,
    pub nftables_available: bool,
    pub interfaces: Vec<String>,
}
pub trait HostKernel: Send + Sync {
    fn capabilities(&self) -> Result<HostCapabilities, std::io::Error>;
}
#[derive(Clone, Debug)]
pub struct LinuxHost { proc_root: PathBuf, sys_root: PathBuf }
impl Default for LinuxHost { fn default() -> Self { Self::new("/proc", "/sys") } }
impl LinuxHost {
    pub fn new(proc_root: impl Into<PathBuf>, sys_root: impl Into<PathBuf>) -> Self {
        Self { proc_root: proc_root.into(), sys_root: sys_root.into() }
    }
}
impl HostKernel for LinuxHost {
    fn capabilities(&self) -> Result<HostCapabilities, std::io::Error> {
        let os_release = std::fs::read_to_string(self.proc_root.join("sys/kernel/osrelease"))?.trim().to_owned();
        let interfaces = std::fs::read_dir(self.sys_root.join("class/net"))?
            .filter_map(Result::ok).filter_map(|e| e.file_name().into_string().ok()).collect();
        Ok(HostCapabilities {
            os_release, architecture: std::env::consts::ARCH.to_owned(),
            cgroups_v2: self.proc_root.join("self/mountinfo").exists() && std::fs::read_to_string(self.proc_root.join("self/mountinfo"))?.lines().any(|l| l.contains(" - cgroup2 ")),
            network_namespace_support: self.proc_root.join("self/ns/net").exists(),
            nftables_available: self.sys_root.join("module/nf_tables").exists(),
            interfaces,
        })
    }
}
