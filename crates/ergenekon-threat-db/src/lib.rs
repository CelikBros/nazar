use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseSummary {
    pub version: Option<String>,
    pub signature_count: u64,
}

impl DatabaseSummary {
    pub fn unavailable() -> Self {
        Self {
            version: None,
            signature_count: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::DatabaseSummary;

    #[test]
    fn unavailable_database_never_claims_signatures() {
        let summary = DatabaseSummary::unavailable();
        assert_eq!(summary.version, None);
        assert_eq!(summary.signature_count, 0);
    }
}
