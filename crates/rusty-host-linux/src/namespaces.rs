use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NamespaceSnapshot {
    pub kind: String,
    pub inode: u64,
}

pub fn inspect_process(proc_root: &Path, pid: u32) -> Result<Vec<NamespaceSnapshot>, io::Error> {
    let root = proc_root.join(pid.to_string()).join("ns");
    let mut result = Vec::new();

    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let kind = entry.file_name().to_string_lossy().into_owned();
        let target = fs::read_link(entry.path())?.to_string_lossy().into_owned();
        let inode = target
            .trim_end_matches(')')
            .rsplit_once('[')
            .and_then(|(_, value)| value.parse().ok())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unexpected namespace link target: {target}"),
                )
            })?;

        result.push(NamespaceSnapshot { kind, inode });
    }

    result.sort_by(|left, right| left.kind.cmp(&right.kind));
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn reads_process_namespace_inodes() {
        let root = std::env::temp_dir().join(format!(
            "rusty-namespace-inspection-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let namespace_dir = root.join("123").join("ns");
        fs::create_dir_all(&namespace_dir).unwrap();
        symlink("net:[4026531993]", namespace_dir.join("net")).unwrap();
        symlink("mnt:[4026531840]", namespace_dir.join("mnt")).unwrap();

        let namespaces = inspect_process(&root, 123).unwrap();

        assert_eq!(namespaces.len(), 2);
        assert_eq!(namespaces[0].kind, "mnt");
        assert_eq!(namespaces[0].inode, 4026531840);
        assert_eq!(namespaces[1].kind, "net");
        assert_eq!(namespaces[1].inode, 4026531993);

        fs::remove_dir_all(root).unwrap();
    }
}
