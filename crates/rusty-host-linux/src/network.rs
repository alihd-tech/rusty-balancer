use serde::{Deserialize, Serialize};
use std::{fs, io, path::Path};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InterfaceSnapshot { pub name: String, pub rx_bytes: u64, pub tx_bytes: u64 }

pub fn inspect_interfaces(proc_root: &Path) -> Result<Vec<InterfaceSnapshot>, io::Error> {
    let content = fs::read_to_string(proc_root.join("net/dev"))?;
    Ok(content.lines().skip(2).filter_map(|line| {
        let (name, counters) = line.split_once(':')?;
        let values: Vec<u64> = counters.split_whitespace().filter_map(|v| v.parse().ok()).collect();
        if values.len() < 9 { return None; }
        Some(InterfaceSnapshot { name: name.trim().to_owned(), rx_bytes: values[0], tx_bytes: values[8] })
    }).collect())
}
