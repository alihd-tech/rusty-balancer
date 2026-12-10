use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InterfaceSnapshot {
    pub name: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

pub fn inspect_interfaces(proc_root: &Path) -> Result<Vec<InterfaceSnapshot>, io::Error> {
    let content = fs::read_to_string(proc_root.join("net/dev"))?;

    Ok(content
        .lines()
        .skip(2)
        .filter_map(|line| {
            let (name, counters) = line.split_once(':')?;
            let values: Vec<u64> = counters
                .split_whitespace()
                .filter_map(|value| value.parse().ok())
                .collect();
            if values.len() < 9 {
                return None;
            }

            Some(InterfaceSnapshot {
                name: name.trim().to_owned(),
                rx_bytes: values[0],
                tx_bytes: values[8],
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_receive_and_transmit_byte_counters() {
        let root = std::env::temp_dir().join(format!(
            "rusty-network-inspection-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join("net")).unwrap();
        fs::write(
            root.join("net/dev"),
            "Inter-| Receive | Transmit\n face |bytes packets errs drop fifo frame compressed multicast|bytes packets errs drop fifo colls carrier compressed\n  lo: 100 1 0 0 0 0 0 0 200 2 0 0 0 0 0 0\n",
        )
        .unwrap();

        let interfaces = inspect_interfaces(&root).unwrap();

        assert_eq!(
            interfaces,
            vec![InterfaceSnapshot {
                name: "lo".into(),
                rx_bytes: 100,
                tx_bytes: 200,
            }]
        );

        fs::remove_dir_all(root).unwrap();
    }
}
