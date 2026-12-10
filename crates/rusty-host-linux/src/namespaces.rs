use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NamespaceSnapshot { pub kind: String, pub inode: u64 }

pub fn inspect_process(proc_root: &Path, pid: u32) -> Result<Vec<NamespaceSnapshot>, io::Error> {
    let root = proc_root.join(pid.to_string()).join("ns");
    let mut result = Vec::new();
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let kind = entry.file_name().to_string_lossy().into_owned();
        let target = fs::read_link(entry.path())?.to_string_lossy().into_owned();
        let inode = target.trim_end_matches(')').rsplit_once('[').and_then(|(_, n)| n.parse().ok()).unwrap_or_default();
        result.push(NamespaceSnapshot { kind, inode });
    }
    Ok(result)
}
