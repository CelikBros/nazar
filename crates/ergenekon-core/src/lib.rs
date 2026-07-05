use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanTarget {
    pub path: PathBuf,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanState {
    Queued,
    Scanning,
    Completed,
    Cancelled,
    Failed,
}

#[cfg(test)]
mod tests {
    use super::ScanState;

    #[test]
    fn initial_scan_state_is_explicit() {
        assert_ne!(ScanState::Queued, ScanState::Completed);
    }
}
