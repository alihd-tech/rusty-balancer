use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NamespaceSnapshot {
    pub kind: String,
    pub inode: u64,
}

fn inspect_namespace_dir(root: &Path) -> Result<Vec<NamespaceSnapshot>, io::Error> {
    let mut result = Vec::new();

    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let kind = entry.file_name().to_string_lossy().into_owned();
        let target = fs::read_link(entry.path())?.to_string_lossy().into_owned();
        let inode = target
            .trim_end_matches(']')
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

pub fn inspect_current(proc_root: &Path) -> Result<Vec<NamespaceSnapshot>, io::Error> {
    inspect_namespace_dir(&proc_root.join("self/ns"))
}

pub fn inspect_process(proc_root: &Path, pid: u32) -> Result<Vec<NamespaceSnapshot>, io::Error> {
    inspect_namespace_dir(&proc_root.join(pid.to_string()).join("ns"))
}

/// Read Linux /proc/<pid>/stat start-time ticks. The command name is enclosed
/// in parentheses and may contain spaces or parentheses, so parsing starts
/// after the final closing parenthesis rather than splitting the whole line.
pub fn process_start_time_ticks(proc_root: &Path, pid: u32) -> Result<u64, io::Error> {
    let stat = fs::read_to_string(proc_root.join(pid.to_string()).join("stat"))?;
    let close = stat.rfind(')').ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "process stat has no command terminator",
        )
    })?;
    let fields = stat[close + 1..].split_whitespace().collect::<Vec<_>>();
    fields
        .get(19)
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "process stat has no valid start-time tick field",
            )
        })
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

    #[test]
    fn reads_current_process_namespaces() {
        let root = std::env::temp_dir().join(format!(
            "rusty-current-namespaces-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let namespace_dir = root.join("self/ns");
        fs::create_dir_all(&namespace_dir).unwrap();
        symlink("net:[100]", namespace_dir.join("net")).unwrap();
        symlink("pid:[200]", namespace_dir.join("pid")).unwrap();

        let namespaces = inspect_current(&root).unwrap();

        assert_eq!(namespaces.len(), 2);
        assert_eq!(namespaces[0].kind, "net");
        assert_eq!(namespaces[1].kind, "pid");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn parses_process_start_time_after_a_command_name_with_spaces_and_parentheses() {
        let root = std::env::temp_dir().join(format!(
            "rusty-process-start-time-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let process_dir = root.join("123");
        fs::create_dir_all(&process_dir).unwrap();

        let mut fields = vec!["S"; 20];
        fields[19] = "987654";
        fs::write(
            process_dir.join("stat"),
            format!("123 (worker (pool) process) {}", fields.join(" ")),
        )
        .unwrap();

        assert_eq!(process_start_time_ticks(&root, 123).unwrap(), 987654);
        fs::remove_dir_all(root).unwrap();
    }
}
