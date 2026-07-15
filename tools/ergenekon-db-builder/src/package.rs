use crate::compiler::{
    CompileError, EligibilityReport, ExclusionReason, UnsignedReleaseBundle, compute_build_id,
};
use crate::{
    MAX_IDENTIFIER_BYTES, MAX_OBSERVATIONS_PER_INDICATOR, MAX_REASON_BYTES,
    MAX_SOURCE_RECORD_ID_BYTES, MODEL_SCHEMA_VERSION, deterministic_json, is_bounded_text,
    is_identifier, is_lower_sha256, sha256_hex,
};
use ergenekon_threat_db::{
    PackageError, PackageVerifier, SignedDatabasePackage, canonical_signing_bytes,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureAlgorithm {
    Ed25519,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExternalSigningRequest {
    pub schema_version: u16,
    pub algorithm: SignatureAlgorithm,
    pub key_id: String,
    pub signing_input_sha256: String,
    pub signing_input_byte_length: u64,
    pub release_sequence: u64,
    pub version: String,
    pub build_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExternalSignature {
    pub schema_version: u16,
    pub algorithm: SignatureAlgorithm,
    pub key_id: String,
    pub signing_input_sha256: String,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReleaseAssemblyReceipt {
    pub schema_version: u16,
    /// The receipt and its manifest hash are local audit data. They are not covered by
    /// the current `.etdb` Ed25519 signature; only canonical payload bytes are signed.
    pub manifest_authentication: ManifestAuthentication,
    pub key_id: String,
    pub build_id: String,
    pub manifest_sha256: String,
    pub package_sha256: String,
    pub package_byte_length: u64,
    pub version: String,
    pub release_sequence: u64,
    pub signature_count: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ManifestAuthentication {
    NotCryptographicallyBound,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifiedPackageSummary {
    pub package_sha256: String,
    pub package_byte_length: u64,
    pub version: String,
    pub release_sequence: u64,
    pub signature_count: u64,
}

pub fn prepare_external_signing(
    bundle: &UnsignedReleaseBundle,
    verifying_public_key: [u8; 32],
) -> Result<(ExternalSigningRequest, Vec<u8>), PackageAssemblyError> {
    validate_bundle(bundle)?;
    // Reject malformed or weak Ed25519 public keys before a signing job is requested.
    PackageVerifier::new(verifying_public_key, bundle.payload.release_sequence)?;
    let signing_bytes = canonical_signing_bytes(&bundle.payload)?;
    let byte_length =
        u64::try_from(signing_bytes.len()).map_err(|_| PackageAssemblyError::LengthOverflow)?;
    let request = ExternalSigningRequest {
        schema_version: MODEL_SCHEMA_VERSION,
        algorithm: SignatureAlgorithm::Ed25519,
        key_id: public_key_id(&verifying_public_key),
        signing_input_sha256: sha256_hex(&signing_bytes),
        signing_input_byte_length: byte_length,
        release_sequence: bundle.payload.release_sequence,
        version: bundle.payload.version.clone(),
        build_id: bundle.manifest.build_id.clone(),
    };
    Ok((request, signing_bytes))
}

pub fn assemble_external_signature(
    bundle: &UnsignedReleaseBundle,
    external_signature: &ExternalSignature,
    verifying_public_key: [u8; 32],
) -> Result<(Vec<u8>, ReleaseAssemblyReceipt), PackageAssemblyError> {
    validate_bundle(bundle)?;
    let (request, _) = prepare_external_signing(bundle, verifying_public_key)?;
    if external_signature.schema_version != MODEL_SCHEMA_VERSION
        || external_signature.algorithm != SignatureAlgorithm::Ed25519
        || !is_identifier(&external_signature.key_id, MAX_IDENTIFIER_BYTES)
        || external_signature.key_id != request.key_id
    {
        return Err(PackageAssemblyError::WrongSigningKey);
    }
    if external_signature.signing_input_sha256 != request.signing_input_sha256 {
        return Err(PackageAssemblyError::WrongSigningInput);
    }
    if external_signature.signature_hex.len() != 128
        || !external_signature
            .signature_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(PackageAssemblyError::InvalidExternalSignature);
    }

    let package = SignedDatabasePackage {
        payload: bundle.payload.clone(),
        signature: external_signature.signature_hex.clone(),
    };
    let package_bytes = deterministic_json(&package)?;
    let verified = PackageVerifier::new(verifying_public_key, bundle.payload.release_sequence)?
        .verify_json(&package_bytes)?;
    if verified.release_sequence != bundle.payload.release_sequence
        || verified.package_sha256_hex() != sha256_hex(&package_bytes)
    {
        return Err(PackageAssemblyError::VerificationMismatch);
    }

    let receipt = ReleaseAssemblyReceipt {
        schema_version: MODEL_SCHEMA_VERSION,
        manifest_authentication: ManifestAuthentication::NotCryptographicallyBound,
        key_id: request.key_id,
        build_id: bundle.manifest.build_id.clone(),
        manifest_sha256: sha256_hex(&deterministic_json(&bundle.manifest)?),
        package_sha256: verified.package_sha256_hex(),
        package_byte_length: u64::try_from(package_bytes.len())
            .map_err(|_| PackageAssemblyError::LengthOverflow)?,
        version: bundle.payload.version.clone(),
        release_sequence: verified.release_sequence,
        signature_count: verified.database.summary().signature_count,
    };
    Ok((package_bytes, receipt))
}

pub fn verify_signed_package(
    package_bytes: &[u8],
    verifying_public_key: [u8; 32],
) -> Result<VerifiedPackageSummary, PackageAssemblyError> {
    let verified = PackageVerifier::new(verifying_public_key, 0)?.verify_json(package_bytes)?;
    let database_summary = verified.database.summary();
    Ok(VerifiedPackageSummary {
        package_sha256: verified.package_sha256_hex(),
        package_byte_length: u64::try_from(package_bytes.len())
            .map_err(|_| PackageAssemblyError::LengthOverflow)?,
        version: database_summary.version.unwrap_or_default(),
        release_sequence: verified.release_sequence,
        signature_count: database_summary.signature_count,
    })
}

pub fn decode_public_key_hex(value: &str) -> Result<[u8; 32], PackageAssemblyError> {
    let value = value.trim();
    if !is_lower_sha256(value) {
        return Err(PackageAssemblyError::InvalidPublicKeyEncoding);
    }
    let mut bytes = [0_u8; 32];
    hex::decode_to_slice(value, &mut bytes)
        .map_err(|_| PackageAssemblyError::InvalidPublicKeyEncoding)?;
    PackageVerifier::new(bytes, 0)?;
    Ok(bytes)
}

fn public_key_id(public_key: &[u8; 32]) -> String {
    format!("ed25519-sha256.{}", sha256_hex(public_key))
}

fn validate_bundle(bundle: &UnsignedReleaseBundle) -> Result<(), PackageAssemblyError> {
    if bundle.schema_version != MODEL_SCHEMA_VERSION
        || bundle.manifest.schema_version != MODEL_SCHEMA_VERSION
        || bundle.eligibility_report.schema_version != MODEL_SCHEMA_VERSION
        || bundle.manifest.version != bundle.payload.version
        || bundle.manifest.release_sequence != bundle.payload.release_sequence
        || bundle.manifest.created_at_unix != bundle.payload.created_at_unix
        || bundle.manifest.input_record_count != bundle.eligibility_report.input_record_count
        || bundle.manifest.input_record_count != bundle.eligibility_report.entries.len() as u64
        || !is_lower_sha256(&bundle.manifest.build_id)
    {
        return Err(PackageAssemblyError::InvalidBundle);
    }

    let signing_bytes = canonical_signing_bytes(&bundle.payload)?;
    if bundle.manifest.payload_canonical_sha256 != sha256_hex(&signing_bytes)
        || bundle.manifest.eligibility_report_sha256
            != sha256_hex(&deterministic_json(&bundle.eligibility_report)?)
        || bundle.manifest.build_id != compute_build_id(&bundle.manifest)?
    {
        return Err(PackageAssemblyError::BundleDigestMismatch);
    }
    for digest in [
        &bundle.manifest.registry_sha256,
        &bundle.manifest.indicator_snapshot_sha256,
        &bundle.manifest.policy_sha256,
    ] {
        if !is_lower_sha256(digest) {
            return Err(PackageAssemblyError::BundleDigestMismatch);
        }
    }

    validate_eligibility_bindings(
        &bundle.payload.records,
        &bundle.eligibility_report,
        &bundle.manifest.excluded_counts,
    )?;
    if bundle.manifest.selected_record_count != bundle.payload.records.len() as u64 {
        return Err(PackageAssemblyError::InvalidBundle);
    }
    Ok(())
}

fn validate_eligibility_bindings(
    records: &[ergenekon_threat_db::ExactHashRecord],
    report: &EligibilityReport,
    expected_excluded: &BTreeMap<ExclusionReason, u64>,
) -> Result<(), PackageAssemblyError> {
    let release_sources: BTreeMap<&str, &ergenekon_threat_db::SourceReference> = records
        .iter()
        .map(|record| (record.sha256.as_str(), &record.source))
        .collect();
    if release_sources.len() != records.len() {
        return Err(PackageAssemblyError::InvalidBundle);
    }

    let mut seen = BTreeSet::new();
    let mut previous_entry_sha256: Option<&str> = None;
    let mut included_count = 0_u64;
    let mut excluded: BTreeMap<ExclusionReason, u64> = BTreeMap::new();
    for entry in &report.entries {
        if !is_lower_sha256(&entry.sha256)
            || previous_entry_sha256.is_some_and(|previous| previous >= entry.sha256.as_str())
            || !seen.insert(entry.sha256.as_str())
        {
            return Err(PackageAssemblyError::InvalidBundle);
        }
        previous_entry_sha256 = Some(&entry.sha256);
        if entry.observations.is_empty()
            || entry.observations.len() > MAX_OBSERVATIONS_PER_INDICATOR
        {
            return Err(PackageAssemblyError::InvalidBundle);
        }
        let mut observation_ids = BTreeSet::new();
        let mut previous_observation: Option<(&str, &str, &str)> = None;
        for observation in &entry.observations {
            let observation_order = (
                observation.source.source_id.as_str(),
                observation.source.source_record_id.as_str(),
                observation.observation_id.as_str(),
            );
            let seen_time_shape_is_valid = match observation.seen_time_status {
                crate::indicator::SeenTimeStatus::UpstreamProvided => {
                    observation.first_seen_unix.is_some()
                        && observation.last_seen_unix.is_some()
                        && observation.seen_time_reason.is_none()
                }
                crate::indicator::SeenTimeStatus::PartiallyProvided => {
                    (observation.first_seen_unix.is_some() ^ observation.last_seen_unix.is_some())
                        && observation
                            .seen_time_reason
                            .as_deref()
                            .is_some_and(|reason| is_identifier(reason, MAX_REASON_BYTES))
                }
                crate::indicator::SeenTimeStatus::UpstreamNotProvided => {
                    observation.first_seen_unix.is_none()
                        && observation.last_seen_unix.is_none()
                        && observation
                            .seen_time_reason
                            .as_deref()
                            .is_some_and(|reason| is_identifier(reason, MAX_REASON_BYTES))
                }
            };
            if !is_identifier(&observation.observation_id, MAX_IDENTIFIER_BYTES)
                || !observation_ids.insert(observation.observation_id.as_str())
                || previous_observation.is_some_and(|previous| previous >= observation_order)
                || !is_identifier(&observation.source.source_id, 120)
                || !is_bounded_text(
                    &observation.source.source_record_id,
                    MAX_SOURCE_RECORD_ID_BYTES,
                )
                || !is_identifier(&observation.license_decision_id, MAX_IDENTIFIER_BYTES)
                || observation.source_eligible != observation.source_exclusion_reason.is_none()
                || observation
                    .source_exclusion_reason
                    .is_some_and(|reason| !is_observation_level_reason(reason))
                || !is_identifier(&observation.adapter.tool_id, MAX_IDENTIFIER_BYTES)
                || !is_identifier(&observation.adapter.version, MAX_IDENTIFIER_BYTES)
                || !is_lower_sha256(&observation.transform_config_sha256)
                || !is_lower_sha256(&observation.raw_artifact_sha256)
                || observation.acquired_at_unix == 0
                || observation.first_seen_unix == Some(0)
                || observation.last_seen_unix == Some(0)
                || !seen_time_shape_is_valid
                || observation
                    .first_seen_unix
                    .zip(observation.last_seen_unix)
                    .is_some_and(|(first, last)| first > last)
            {
                return Err(PackageAssemblyError::InvalidBundle);
            }
            previous_observation = Some(observation_order);
        }
        if entry.included {
            let source = entry
                .selected_source
                .as_ref()
                .ok_or(PackageAssemblyError::InvalidBundle)?;
            let selected_observation_id = entry
                .selected_observation_id
                .as_deref()
                .ok_or(PackageAssemblyError::InvalidBundle)?;
            let selected_license_decision_id = entry
                .selected_license_decision_id
                .as_deref()
                .ok_or(PackageAssemblyError::InvalidBundle)?;
            if entry.reason.is_some()
                || release_sources.get(entry.sha256.as_str()).copied() != Some(source)
                || !entry.observations.iter().any(|observation| {
                    &observation.source == source
                        && observation.observation_id == selected_observation_id
                        && observation.license_decision_id == selected_license_decision_id
                        && observation.source_eligible
                })
            {
                return Err(PackageAssemblyError::InvalidBundle);
            }
            included_count += 1;
        } else {
            if entry.selected_source.is_some()
                || entry.selected_observation_id.is_some()
                || entry.selected_license_decision_id.is_some()
                || release_sources.contains_key(entry.sha256.as_str())
            {
                return Err(PackageAssemblyError::InvalidBundle);
            }
            let reason = entry.reason.ok_or(PackageAssemblyError::InvalidBundle)?;
            *excluded.entry(reason).or_default() += 1;
        }
    }
    if included_count != records.len() as u64 || &excluded != expected_excluded {
        return Err(PackageAssemblyError::InvalidBundle);
    }
    Ok(())
}

fn is_observation_level_reason(reason: ExclusionReason) -> bool {
    matches!(
        reason,
        ExclusionReason::SourceNotActive
            | ExclusionReason::UnsupportedDataClass
            | ExclusionReason::LicenseNotEffective
            | ExclusionReason::LicenseNotApproved
            | ExclusionReason::LicenseExpired
            | ExclusionReason::LicenseSuperseded
            | ExclusionReason::LicenseRightsMissing
    )
}

#[derive(Debug, Error)]
pub enum PackageAssemblyError {
    #[error(transparent)]
    Compile(#[from] CompileError),
    #[error(transparent)]
    Package(#[from] PackageError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid unsigned release bundle / geçersiz imzasız yayın paketi")]
    InvalidBundle,
    #[error("unsigned bundle digest mismatch / imzasız paket özet uyuşmazlığı")]
    BundleDigestMismatch,
    #[error(
        "external signature uses the wrong signing key / dış imza yanlış imzalama anahtarını kullanıyor"
    )]
    WrongSigningKey,
    #[error("external signature covers different bytes / dış imza farklı baytları kapsıyor")]
    WrongSigningInput,
    #[error("invalid external Ed25519 signature encoding / geçersiz dış Ed25519 imza kodlaması")]
    InvalidExternalSignature,
    #[error("assembled package verification mismatch / oluşturulan paket doğrulama uyuşmazlığı")]
    VerificationMismatch,
    #[error("invalid Ed25519 public-key encoding / geçersiz Ed25519 açık anahtar kodlaması")]
    InvalidPublicKeyEncoding,
    #[error("byte length cannot be represented / bayt uzunluğu gösterilemiyor")]
    LengthOverflow,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{BuildSpec, ReleasePolicy, compile_release};
    use crate::indicator::{
        NormalizedSha256Indicator, SeenTimeStatus, SourceObservation, ValidationDecision,
        ValidationOutcome,
    };
    use crate::registry::{
        DataClass, DataRight, LicenseDecision, LicenseState, SourceDefinition, SourceRegistry,
        SourceState, ToolIdentity,
    };
    use ed25519_dalek::{Signer, SigningKey};

    fn bundle() -> UnsignedReleaseBundle {
        let registry = SourceRegistry {
            schema_version: 1,
            sources: vec![SourceDefinition {
                source_id: "fixture".into(),
                display_name: "Fixture".into(),
                state: SourceState::Active,
                release_priority: 1,
                allowed_adapters: vec![ToolIdentity {
                    tool_id: "fixture-adapter".into(),
                    version: "v1".into(),
                }],
                allowed_data_classes: vec![DataClass::ExactSha256],
            }],
            license_decisions: vec![LicenseDecision {
                decision_id: "fixture-license".into(),
                source_id: "fixture".into(),
                terms_sha256: "a".repeat(64),
                state: LicenseState::Approved,
                rights: baseline_rights(),
                valid_from_unix: 1,
                valid_until_unix: None,
                decided_at_unix: 1,
                approver_id: "reviewer".into(),
                evidence_reference: "evidence".into(),
                supersedes: None,
            }],
        };
        let policy = ReleasePolicy {
            schema_version: 1,
            as_of_unix: 100,
            required_validation_policy_id: "policy".into(),
            required_validation_policy_version: "v1".into(),
            minimum_confidence_basis_points: 8_000,
            required_rights: baseline_rights(),
            maximum_input_records: 10,
            minimum_output_records: 1,
            maximum_output_records: 10,
            maximum_excluded_records: 10,
        };
        let build = BuildSpec {
            schema_version: 1,
            release_sequence: 1,
            version: "fixture-1".into(),
            created_at_unix: 100,
            compiler: ToolIdentity {
                tool_id: "builder".into(),
                version: "v1".into(),
            },
            source_commit: "abcdef1".into(),
        };
        let indicator = NormalizedSha256Indicator {
            schema_version: 1,
            sha256: "b".repeat(64),
            signature_id: "fixture-signature".into(),
            threat_name: "Synthetic.Test.Detection".into(),
            observations: vec![SourceObservation {
                observation_id: "observation-1".into(),
                source_id: "fixture".into(),
                source_record_id: "record-1".into(),
                license_decision_id: "fixture-license".into(),
                adapter: ToolIdentity {
                    tool_id: "fixture-adapter".into(),
                    version: "v1".into(),
                },
                transform_config_sha256: "d".repeat(64),
                raw_artifact_sha256: "c".repeat(64),
                acquired_at_unix: 50,
                first_seen_unix: None,
                last_seen_unix: None,
                seen_time_status: SeenTimeStatus::UpstreamNotProvided,
                seen_time_reason: Some("fixture_has_no_seen_times".into()),
            }],
            validation: ValidationDecision {
                decision_id: "validation-1".into(),
                outcome: ValidationOutcome::AcceptedMalicious,
                confidence_basis_points: 9_000,
                policy_id: "policy".into(),
                policy_version: "v1".into(),
                decided_at_unix: 60,
                decided_by: "validator".into(),
                reason_codes: vec!["fixture".into()],
                evidence_references: vec!["evidence".into()],
            },
            release_controls: vec![],
        };
        compile_release(&registry, &policy, &build, &[indicator]).expect("bundle should compile")
    }

    fn baseline_rights() -> Vec<DataRight> {
        vec![
            DataRight::InternalStorage,
            DataRight::InternalAnalysis,
            DataRight::CreateDerivedIndicators,
            DataRight::RedistributeOriginal,
            DataRight::RedistributeDerived,
            DataRight::CommercialUse,
        ]
    }

    #[test]
    fn external_signature_is_verified_before_assembly() {
        let bundle = bundle();
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let public_key = signing_key.verifying_key().to_bytes();
        let (request, signing_bytes) =
            prepare_external_signing(&bundle, public_key).expect("request should be prepared");
        let response = ExternalSignature {
            schema_version: 1,
            algorithm: SignatureAlgorithm::Ed25519,
            key_id: request.key_id,
            signing_input_sha256: request.signing_input_sha256,
            signature_hex: hex::encode(signing_key.sign(&signing_bytes).to_bytes()),
        };
        let (bytes, receipt) = assemble_external_signature(&bundle, &response, public_key)
            .expect("external signature should assemble");
        assert_eq!(receipt.signature_count, 1);
        assert_eq!(
            verify_signed_package(&bytes, public_key)
                .unwrap()
                .release_sequence,
            1
        );
    }

    #[test]
    fn a_signature_response_for_other_bytes_is_rejected() {
        let bundle = bundle();
        let public_key = SigningKey::from_bytes(&[7_u8; 32])
            .verifying_key()
            .to_bytes();
        let (request, _) =
            prepare_external_signing(&bundle, public_key).expect("request should be prepared");
        let response = ExternalSignature {
            schema_version: 1,
            algorithm: SignatureAlgorithm::Ed25519,
            key_id: request.key_id,
            signing_input_sha256: "0".repeat(64),
            signature_hex: "0".repeat(128),
        };
        assert!(matches!(
            assemble_external_signature(&bundle, &response, public_key),
            Err(PackageAssemblyError::WrongSigningInput)
        ));
    }

    #[test]
    fn manifest_tampering_is_rejected() {
        let mut bundle = bundle();
        bundle.manifest.selected_record_count = 2;
        let public_key = SigningKey::from_bytes(&[7_u8; 32])
            .verifying_key()
            .to_bytes();
        assert!(matches!(
            prepare_external_signing(&bundle, public_key),
            Err(PackageAssemblyError::InvalidBundle)
                | Err(PackageAssemblyError::BundleDigestMismatch)
                | Err(PackageAssemblyError::Compile(_))
        ));
    }

    #[test]
    fn selected_observation_binding_tampering_is_rejected() {
        let mut bundle = bundle();
        bundle.eligibility_report.entries[0].selected_observation_id =
            Some("unrelated-observation".into());
        bundle.manifest.eligibility_report_sha256 =
            sha256_hex(&deterministic_json(&bundle.eligibility_report).unwrap());
        bundle.manifest.build_id = compute_build_id(&bundle.manifest).unwrap();
        let public_key = SigningKey::from_bytes(&[7_u8; 32])
            .verifying_key()
            .to_bytes();

        assert!(matches!(
            prepare_external_signing(&bundle, public_key),
            Err(PackageAssemblyError::InvalidBundle)
        ));
    }

    #[test]
    fn indicator_level_reason_cannot_be_forged_as_a_source_outcome() {
        let mut bundle = bundle();
        let observation = &mut bundle.eligibility_report.entries[0].observations[0];
        observation.source_eligible = false;
        observation.source_exclusion_reason = Some(ExclusionReason::Allowlisted);
        bundle.manifest.eligibility_report_sha256 =
            sha256_hex(&deterministic_json(&bundle.eligibility_report).unwrap());
        bundle.manifest.build_id = compute_build_id(&bundle.manifest).unwrap();
        let public_key = SigningKey::from_bytes(&[7_u8; 32])
            .verifying_key()
            .to_bytes();

        assert!(matches!(
            prepare_external_signing(&bundle, public_key),
            Err(PackageAssemblyError::InvalidBundle)
        ));
    }
}
