use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OperationPhase {
    Planned,
    Applying,
    Committed,
    RollingBack,
    RolledBack,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuntimeOperation {
    pub id: String,
    pub revision: u64,
    pub phase: OperationPhase,
    pub started_unix_ms: u128,
    pub detail: Option<String>,
}

impl RuntimeOperation {
    pub fn new(id: impl Into<String>, revision: u64) -> Self {
        let started_unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();

        Self {
            id: id.into(),
            revision,
            phase: OperationPhase::Planned,
            started_unix_ms,
            detail: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct OperationJournal {
    pub operations: Vec<RuntimeOperation>,
}

impl OperationJournal {
    pub fn record(&mut self, operation: RuntimeOperation) {
        self.operations.push(operation);
        if self.operations.len() > 1024 {
            self.operations.drain(..self.operations.len() - 1024);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journal_retains_only_the_most_recent_operations() {
        let mut journal = OperationJournal::default();
        for revision in 0..1025 {
            journal.record(RuntimeOperation::new(format!("op-{revision}"), revision));
        }

        assert_eq!(journal.operations.len(), 1024);
        assert_eq!(journal.operations[0].revision, 1);
        assert_eq!(journal.operations[1023].revision, 1024);
    }
}
