use ed25519_dalek::{Signature, VerifyingKey};
use ergenekon_core::{ThreatLookup, ThreatMatch};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use thiserror::Error;

const SHA256_HEX_BYTES: usize = 64;
const MAX_IDENTIFIER_BYTES: usize = 160;
const MAX_THREAT_NAME_BYTES: usize = 240;
const MAX_SOURCE_ID_BYTES: usize = 120;
const MAX_SOURCE_RECORD_ID_BYTES: usize = 512;
const MAX_PACKAGE_BYTES: usize = 256 * 1024 * 1024;
const MAX_PACKAGE_RECORDS: usize = 5_000_000;
const SIGNATURE_HEX_BYTES: usize = 128;
const DATABASE_FORMAT_VERSION: u16 = 1;
const SIGNING_DOMAIN: &[u8] = b"ergenekon-threat-database-v1\0";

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
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct ExactHashRecord {
    pub sha256: String,
    pub signature_id: String,
    pub threat_name: String,
    pub source: SourceReference,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct SourceReference {
    pub source_id: String,
    pub source_record_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct DatabasePayload {
    pub format_version: u16,
    pub release_sequence: u64,
    pub version: String,
    pub created_at_unix: u64,
    pub records: Vec<ExactHashRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[serde(rename_all = "camelCase")]
pub struct SignedDatabasePackage {
    pub payload: DatabasePayload,
    pub signature: String,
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
        validate_source(&record.source)?;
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

#[derive(Debug, Clone)]
pub struct VerifiedDatabase {
    pub database: ExactHashDatabase,
    pub release_sequence: u64,
    pub created_at_unix: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct PackageVerifier {
    verifying_key: VerifyingKey,
    minimum_release_sequence: u64,
}

impl PackageVerifier {
    pub fn new(public_key: [u8; 32], minimum_release_sequence: u64) -> Result<Self, PackageError> {
        let verifying_key =
            VerifyingKey::from_bytes(&public_key).map_err(|_| PackageError::InvalidPublicKey)?;
        if verifying_key.is_weak() {
            return Err(PackageError::InvalidPublicKey);
        }
        Ok(Self {
            verifying_key,
            minimum_release_sequence,
        })
    }

    pub fn verify_json(&self, bytes: &[u8]) -> Result<VerifiedDatabase, PackageError> {
        if bytes.len() > MAX_PACKAGE_BYTES {
            return Err(PackageError::PackageTooLarge);
        }

        let package: SignedDatabasePackage =
            serde_json::from_slice(bytes).map_err(|_| PackageError::InvalidPackageEncoding)?;
        validate_payload(&package.payload)?;
        if package.payload.release_sequence < self.minimum_release_sequence {
            return Err(PackageError::RollbackDetected);
        }

        let signature = decode_signature(&package.signature)?;
        let signing_bytes = canonical_signing_bytes(&package.payload)?;
        self.verifying_key
            .verify_strict(&signing_bytes, &signature)
            .map_err(|_| PackageError::InvalidSignature)?;

        let DatabasePayload {
            release_sequence,
            version,
            created_at_unix,
            records,
            ..
        } = package.payload;
        let database = ExactHashDatabase::from_records(version, records)?;
        Ok(VerifiedDatabase {
            database,
            release_sequence,
            created_at_unix,
        })
    }
}

pub fn canonical_signing_bytes(payload: &DatabasePayload) -> Result<Vec<u8>, PackageError> {
    validate_payload(payload)?;
    let estimated_size = payload
        .records
        .len()
        .saturating_mul(256)
        .min(MAX_PACKAGE_BYTES);
    let mut bytes = Vec::with_capacity(estimated_size);
    bytes.extend_from_slice(SIGNING_DOMAIN);
    bytes.extend_from_slice(&payload.format_version.to_be_bytes());
    bytes.extend_from_slice(&payload.release_sequence.to_be_bytes());
    bytes.extend_from_slice(&payload.created_at_unix.to_be_bytes());
    append_string(&mut bytes, &payload.version)?;
    append_u64(&mut bytes, payload.records.len() as u64)?;

    for record in &payload.records {
        append_string(&mut bytes, &record.sha256)?;
        append_string(&mut bytes, &record.signature_id)?;
        append_string(&mut bytes, &record.threat_name)?;
        append_string(&mut bytes, &record.source.source_id)?;
        append_string(&mut bytes, &record.source.source_record_id)?;
    }
    Ok(bytes)
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum DatabaseError {
    #[error("duplicate SHA-256 record / yinelenen SHA-256 kaydı")]
    DuplicateHash,
    #[error("invalid SHA-256 value / geçersiz SHA-256 değeri")]
    InvalidHash,
    #[error("invalid signature identifier / geçersiz imza kimliği")]
    InvalidSignatureId,
    #[error("invalid source reference / geçersiz kaynak referansı")]
    InvalidSourceReference,
    #[error("invalid threat name / geçersiz tehdit adı")]
    InvalidThreatName,
    #[error("invalid database version / geçersiz veritabanı sürümü")]
    InvalidVersion,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PackageError {
    #[error(transparent)]
    Database(#[from] DatabaseError),
    #[error("canonical field is too long / kanonik alan çok uzun")]
    FieldTooLong,
    #[error("invalid database format version / geçersiz veritabanı format sürümü")]
    InvalidFormatVersion,
    #[error("invalid package encoding / geçersiz paket kodlaması")]
    InvalidPackageEncoding,
    #[error("invalid package manifest / geçersiz paket manifesti")]
    InvalidManifest,
    #[error("invalid Ed25519 public key / geçersiz Ed25519 açık anahtarı")]
    InvalidPublicKey,
    #[error("invalid package signature / geçersiz paket imzası")]
    InvalidSignature,
    #[error("package contains too many records / paket çok fazla kayıt içeriyor")]
    RecordLimitExceeded,
    #[error("database rollback detected / veritabanı geri alma girişimi algılandı")]
    RollbackDetected,
    #[error("records are not in canonical order / kayıtlar kanonik sırada değil")]
    RecordsNotCanonical,
    #[error("package exceeds size limit / paket boyut sınırını aşıyor")]
    PackageTooLarge,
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

fn validate_source(source: &SourceReference) -> Result<(), DatabaseError> {
    let valid_source = !source.source_id.is_empty()
        && source.source_id.len() <= MAX_SOURCE_ID_BYTES
        && source
            .source_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
    let valid_record = !source.source_record_id.is_empty()
        && source.source_record_id.len() <= MAX_SOURCE_RECORD_ID_BYTES
        && !source.source_record_id.chars().any(char::is_control);

    (valid_source && valid_record)
        .then_some(())
        .ok_or(DatabaseError::InvalidSourceReference)
}

fn validate_payload(payload: &DatabasePayload) -> Result<(), PackageError> {
    if payload.format_version != DATABASE_FORMAT_VERSION {
        return Err(PackageError::InvalidFormatVersion);
    }
    if payload.release_sequence == 0 || payload.created_at_unix == 0 {
        return Err(PackageError::InvalidManifest);
    }
    validate_identifier(&payload.version).map_err(|_| DatabaseError::InvalidVersion)?;
    if payload.records.len() > MAX_PACKAGE_RECORDS {
        return Err(PackageError::RecordLimitExceeded);
    }

    let mut previous_hash: Option<&str> = None;
    for record in &payload.records {
        decode_sha256(&record.sha256)?;
        validate_identifier(&record.signature_id).map_err(|_| DatabaseError::InvalidSignatureId)?;
        validate_threat_name(&record.threat_name)?;
        validate_source(&record.source)?;
        if previous_hash.is_some_and(|previous| previous >= record.sha256.as_str()) {
            return Err(PackageError::RecordsNotCanonical);
        }
        previous_hash = Some(&record.sha256);
    }
    Ok(())
}

fn decode_signature(value: &str) -> Result<Signature, PackageError> {
    if value.len() != SIGNATURE_HEX_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PackageError::InvalidSignature);
    }

    let mut bytes = [0_u8; 64];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| PackageError::InvalidSignature)?;
    Ok(Signature::from_bytes(&bytes))
}

fn append_string(output: &mut Vec<u8>, value: &str) -> Result<(), PackageError> {
    let length = u32::try_from(value.len()).map_err(|_| PackageError::FieldTooLong)?;
    append_bounded(output, &length.to_be_bytes())?;
    append_bounded(output, value.as_bytes())
}

fn append_u64(output: &mut Vec<u8>, value: u64) -> Result<(), PackageError> {
    append_bounded(output, &value.to_be_bytes())
}

fn append_bounded(output: &mut Vec<u8>, value: &[u8]) -> Result<(), PackageError> {
    if output.len().saturating_add(value.len()) > MAX_PACKAGE_BYTES {
        return Err(PackageError::PackageTooLarge);
    }
    output.extend_from_slice(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        DatabaseError, DatabasePayload, DatabaseSummary, ExactHashDatabase, ExactHashRecord,
        PackageError, PackageVerifier, SignedDatabasePackage, SourceReference,
        canonical_signing_bytes,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use ergenekon_core::ThreatLookup;

    const HASH: &str = "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb";

    fn record(hash: &str) -> ExactHashRecord {
        ExactHashRecord {
            sha256: hash.to_owned(),
            signature_id: "test.synthetic.1".to_owned(),
            threat_name: "Synthetic.Test.Detection".to_owned(),
            source: SourceReference {
                source_id: "test-fixture".to_owned(),
                source_record_id: hash.to_owned(),
            },
        }
    }

    fn payload(records: Vec<ExactHashRecord>) -> DatabasePayload {
        DatabasePayload {
            format_version: 1,
            release_sequence: 7,
            version: "test-7".to_owned(),
            created_at_unix: 1_783_296_000,
            records,
        }
    }

    fn signed_json(payload: DatabasePayload, signing_key: &SigningKey) -> Vec<u8> {
        let signature = signing_key
            .sign(&canonical_signing_bytes(&payload).expect("payload should be canonicalizable"));
        serde_json::to_vec(&SignedDatabasePackage {
            payload,
            signature: hex::encode(signature.to_bytes()),
        })
        .expect("package should serialize")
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

    #[test]
    fn valid_signed_package_is_verified_and_loaded() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let bytes = signed_json(payload(vec![record(HASH)]), &signing_key);
        let verifier = PackageVerifier::new(signing_key.verifying_key().to_bytes(), 7)
            .expect("public key should be valid");

        let verified = verifier
            .verify_json(&bytes)
            .expect("signed package should verify");

        assert_eq!(verified.release_sequence, 7);
        assert_eq!(verified.database.summary().signature_count, 1);
    }

    #[test]
    fn payload_tampering_invalidates_the_signature() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let bytes = signed_json(payload(vec![record(HASH)]), &signing_key);
        let mut package: SignedDatabasePackage =
            serde_json::from_slice(&bytes).expect("package should decode");
        package.payload.version = "tampered-7".to_owned();
        let tampered = serde_json::to_vec(&package).expect("package should serialize");
        let verifier = PackageVerifier::new(signing_key.verifying_key().to_bytes(), 7)
            .expect("public key should be valid");

        assert_eq!(
            verifier
                .verify_json(&tampered)
                .expect_err("tampering must fail"),
            PackageError::InvalidSignature
        );
    }

    #[test]
    fn older_release_sequence_is_rejected() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let bytes = signed_json(payload(vec![record(HASH)]), &signing_key);
        let verifier = PackageVerifier::new(signing_key.verifying_key().to_bytes(), 8)
            .expect("public key should be valid");

        assert_eq!(
            verifier
                .verify_json(&bytes)
                .expect_err("rollback must fail"),
            PackageError::RollbackDetected
        );
    }

    #[test]
    fn noncanonical_record_order_is_rejected_before_signing() {
        let second_hash = "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d";
        assert_eq!(
            canonical_signing_bytes(&payload(vec![record(HASH), record(second_hash)]))
                .expect_err("unsorted records must fail"),
            PackageError::RecordsNotCanonical
        );
    }
}
