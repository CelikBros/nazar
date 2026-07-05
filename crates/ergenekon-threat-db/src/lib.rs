use ergenekon_core::{ThreatLookup, ThreatMatch};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

const SHA256_HEX_BYTES: usize = 64;
const MAX_IDENTIFIER_BYTES: usize = 160;
const MAX_THREAT_NAME_BYTES: usize = 240;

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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ExactHashRecord {
    pub sha256: String,
    pub signature_id: String,
    pub threat_name: String,
}

#[derive(Debug, Clone)]
pub struct ExactHashDatabase {
    version: String,
    records: HashMap<[u8; 32], ThreatMatch>,
}

impl ExactHashDatabase {
    pub fn from_records(
        version: impl Into<String>,
        records: impl IntoIterator<Item = ExactHashRecord>,
    ) -> Result<Self, DatabaseError> {
        let version = version.into();
        validate_identifier(&version).map_err(|_| DatabaseError::InvalidVersion)?;
        let mut database = Self {
            version,
            records: HashMap::new(),
        };

        for record in records {
            database.insert(record)?;
        }
        Ok(database)
    }

    pub fn empty_for_development() -> Self {
        Self {
            version: "development-empty".to_owned(),
            records: HashMap::new(),
        }
    }

    pub fn summary(&self) -> DatabaseSummary {
        DatabaseSummary {
            version: Some(self.version.clone()),
            signature_count: self.records.len() as u64,
        }
    }

    fn insert(&mut self, record: ExactHashRecord) -> Result<(), DatabaseError> {
        let digest = decode_sha256(&record.sha256)?;
        validate_identifier(&record.signature_id).map_err(|_| DatabaseError::InvalidSignatureId)?;
        validate_threat_name(&record.threat_name)?;
        let threat = ThreatMatch {
            signature_id: record.signature_id,
            threat_name: record.threat_name,
        };

        if self.records.insert(digest, threat).is_some() {
            return Err(DatabaseError::DuplicateHash);
        }
        Ok(())
    }
}

impl ThreatLookup for ExactHashDatabase {
    fn lookup_sha256(&self, digest: &[u8; 32]) -> Option<ThreatMatch> {
        self.records.get(digest).cloned()
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DatabaseError {
    #[error("duplicate SHA-256 record / yinelenen SHA-256 kaydı")]
    DuplicateHash,
    #[error("invalid SHA-256 value / geçersiz SHA-256 değeri")]
    InvalidHash,
    #[error("invalid signature identifier / geçersiz imza kimliği")]
    InvalidSignatureId,
    #[error("invalid threat name / geçersiz tehdit adı")]
    InvalidThreatName,
    #[error("invalid database version / geçersiz veritabanı sürümü")]
    InvalidVersion,
}

fn decode_sha256(value: &str) -> Result<[u8; 32], DatabaseError> {
    if value.len() != SHA256_HEX_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(DatabaseError::InvalidHash);
    }

    let mut digest = [0_u8; 32];
    hex::decode_to_slice(value, &mut digest).map_err(|_| DatabaseError::InvalidHash)?;
    Ok(digest)
}

fn validate_identifier(value: &str) -> Result<(), ()> {
    let valid = !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
    valid.then_some(()).ok_or(())
}

fn validate_threat_name(value: &str) -> Result<(), DatabaseError> {
    let valid = !value.is_empty()
        && value.len() <= MAX_THREAT_NAME_BYTES
        && !value.chars().any(char::is_control);
    valid.then_some(()).ok_or(DatabaseError::InvalidThreatName)
}

#[cfg(test)]
mod tests {
    use super::{DatabaseError, DatabaseSummary, ExactHashDatabase, ExactHashRecord};
    use ergenekon_core::ThreatLookup;

    const HASH: &str = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";

    fn record(hash: &str) -> ExactHashRecord {
        ExactHashRecord {
            sha256: hash.to_owned(),
            signature_id: "test.synthetic.1".to_owned(),
            threat_name: "Synthetic.Test.Detection".to_owned(),
        }
    }

    #[test]
    fn unavailable_database_never_claims_signatures() {
        let summary = DatabaseSummary::unavailable();
        assert_eq!(summary.version, None);
        assert_eq!(summary.signature_count, 0);
    }

    #[test]
    fn exact_hash_record_can_be_looked_up() {
        let database = ExactHashDatabase::from_records("test-1", [record(HASH)])
            .expect("record should be valid");
        let mut digest = [0_u8; 32];
        hex::decode_to_slice(HASH, &mut digest).expect("fixture hash should decode");

        let matched = database
            .lookup_sha256(&digest)
            .expect("hash should be present");
        assert_eq!(matched.signature_id, "test.synthetic.1");
        assert_eq!(database.summary().signature_count, 1);
    }

    #[test]
    fn malformed_hash_is_rejected() {
        assert_eq!(
            ExactHashDatabase::from_records("test-1", [record("not-a-hash")])
                .expect_err("invalid hash must fail"),
            DatabaseError::InvalidHash
        );
    }

    #[test]
    fn duplicate_hash_is_rejected() {
        assert_eq!(
            ExactHashDatabase::from_records("test-1", [record(HASH), record(HASH)])
                .expect_err("duplicate hash must fail"),
            DatabaseError::DuplicateHash
        );
    }
}
