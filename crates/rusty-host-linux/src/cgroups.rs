use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CgroupV2Snapshot { pub mounted: bool, pub controllers: Vec<String> }

pub fn inspect(proc_root: &Path) -> Result<CgroupV2Snapshot, io::Error> {
    let mounts = fs::read_to_string(proc_root.join("self/mountinfo"))?;
    let mounted = mounts.lines().any(|line| line.contains(" - cgroup2 "));
    let controllers_path = proc_root.join("self/cgroup");
    let controllers = if mounted && controllers_path.exists() {
        fs::read_to_string(controllers_path)?.lines().filter_map(|line| line.rsplit_once("::").map(|(_, p)| p.to_owned())).collect()
    } else { Vec::new() };
    Ok(CgroupV2Snapshot { mounted, controllers })
}
