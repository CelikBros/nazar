//! Server-side threat-data compilation primitives.
//! Sunucu tarafı tehdit verisi derleme temelleri.
//!
//! This crate deliberately contains no network client and no private-key signing API.
//! Bu crate bilinçli olarak ağ istemcisi veya özel anahtar imzalama API'si içermez.

pub mod acquisition;
pub mod clamav;
pub mod compiler;
pub mod indicator;
pub mod io;
pub mod package;
pub mod registry;

pub use acquisition::{
    ACQUISITION_SCHEMA_VERSION, AcquisitionArtifact, AcquisitionCheckpoint,
    AcquisitionEnvelopePayload, AcquisitionError, AcquisitionObjectReference, AcquisitionSignature,
    AcquisitionSignatureAlgorithm, AuthorizedAcquisition, CollectorDefinition,
    CollectorKeyDefinition, CollectorKeyRegistryCheckpoint, CollectorKeyRegistryPayload,
    CollectorKeyState, CollectorState, CollectorStreamDefinition, CollectorStreamState,
    SignedAcquisitionEnvelope, SignedCollectorKeyRegistry, VerifiedAcquisition, VerifiedArtifact,
    VerifiedCollectorKeyRegistry, acquisition_canonical_bytes, collector_registry_canonical_bytes,
    source_registry_canonical_bytes, source_registry_canonical_sha256, verify_acquisition,
    verify_acquisition_metadata, verify_authorized_artifact, verify_collector_key_registry,
    verify_single_artifact,
};
pub use compiler::{
    AuditObservation, BuildSpec, CompileError, EligibilityEntry, EligibilityReport,
    ExclusionReason, ReleaseManifest, ReleasePolicy, UnsignedReleaseBundle, compile_release,
};
pub use indicator::{
    ControlKind, ControlState, IndicatorError, NormalizedSha256Indicator, ReleaseControl,
    SeenTimeStatus, SourceObservation, ValidationDecision, ValidationOutcome,
};
pub use package::{
    ExternalSignature, ExternalSigningRequest, ManifestAuthentication, PackageAssemblyError,
    ReleaseAssemblyReceipt, VerifiedPackageSummary, assemble_external_signature,
    decode_public_key_hex, prepare_external_signing, verify_signed_package,
};
pub use registry::{
    DataClass, DataRight, LicenseDecision, LicenseState, RegistryError, SourceDefinition,
    SourceRegistry, SourceState, ToolIdentity,
};

use serde::Serialize;
use sha2::{Digest, Sha256};

pub const MODEL_SCHEMA_VERSION: u16 = 1;
pub const SHA256_HEX_LENGTH: usize = 64;
pub const MAX_IDENTIFIER_BYTES: usize = 160;
pub const MAX_DISPLAY_TEXT_BYTES: usize = 512;
pub const MAX_THREAT_NAME_BYTES: usize = 240;
pub const MAX_SOURCE_RECORD_ID_BYTES: usize = 512;
pub const MAX_REASON_BYTES: usize = 240;
/// Builder-v1 in-memory scale gate. The runtime `.etdb` format has a separate limit.
pub const MAX_INDICATOR_RECORDS: usize = 250_000;
pub const MAX_OBSERVATIONS_PER_INDICATOR: usize = 64;

pub(crate) fn is_identifier(value: &str, maximum: usize) -> bool {
    !value.is_empty()
        && value.len() <= maximum
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub(crate) fn is_bounded_text(value: &str, maximum: usize) -> bool {
    !value.is_empty() && value.len() <= maximum && !value.chars().any(char::is_control)
}

pub(crate) fn is_lower_sha256(value: &str) -> bool {
    value.len() == SHA256_HEX_LENGTH
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn deterministic_json<T: Serialize>(value: &T) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(value)
}

#[cfg(test)]
mod tests {
    use super::{is_identifier, is_lower_sha256};

    #[test]
    fn identifiers_and_digests_have_one_canonical_spelling() {
        assert!(is_identifier("clamav-main", 120));
        assert!(!is_identifier("clamav main", 120));
        assert!(is_lower_sha256(&"a".repeat(64)));
        assert!(!is_lower_sha256(&"A".repeat(64)));
    }
}
