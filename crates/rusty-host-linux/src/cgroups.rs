use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CgroupV2Snapshot {
    pub mounted: bool,
    pub process_path: Option<String>,
}

pub fn inspect(proc_root: &Path) -> Result<CgroupV2Snapshot, io::Error> {
    let mounts = fs::read_to_string(proc_root.join("self/mountinfo"))?;
    let mounted = mounts
        .lines()
        .any(|line| line.contains(" - cgroup2 "));
    let membership = fs::read_to_string(proc_root.join("self/cgroup"))?;
    let process_path = membership.lines().find_map(|line| {
        let (hierarchy, path) = line.split_once("::")?;
        (hierarchy == "0").then(|| path.to_owned())
    });

    Ok(CgroupV2Snapshot {
        mounted,
        process_path,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unified_cgroup_v2_membership() {
        let root = std::env::temp_dir().join(format!(
            "rusty-cgroup-inspection-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("self")).unwrap();
        fs::write(
            root.join("self/mountinfo"),
            "1 0 0:1 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n",
        )
        .unwrap();
        fs::write(root.join("self/cgroup"), "0::/user.slice/example.scope\n").unwrap();

        let snapshot = inspect(&root).unwrap();

        assert!(snapshot.mounted);
        assert_eq!(
            snapshot.process_path.as_deref(),
            Some("/user.slice/example.scope")
        );

        fs::remove_dir_all(root).unwrap();
    }
}
