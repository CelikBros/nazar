use crate::indicator::{
    ControlKind, IndicatorError, NormalizedSha256Indicator, SeenTimeStatus, SourceObservation,
    ValidationOutcome,
};
use crate::registry::{
    DataClass, DataRight, LicenseDecision, LicenseState, RegistryError, SourceDefinition,
    SourceRegistry, SourceState, ToolIdentity,
};
use crate::{
    MAX_IDENTIFIER_BYTES, MAX_INDICATOR_RECORDS, MODEL_SCHEMA_VERSION, deterministic_json,
    is_identifier, is_lower_sha256, sha256_hex,
};
use nazar_threat_db::{
    DatabasePayload, ExactHashRecord, PackageError, SourceReference, canonical_signing_bytes,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

// Frozen v1 build identity; a new prefix requires a new canonical format version.
// Sabit v1 build kimliğidir; yeni önek yeni bir kanonik format sürümü gerektirir.
const BUILD_DOMAIN: &[u8] = b"ergenekon-database-build-v1\0";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReleasePolicy {
    pub schema_version: u16,
    pub as_of_unix: u64,
    pub required_validation_policy_id: String,
    pub required_validation_policy_version: String,
    pub minimum_confidence_basis_points: u16,
    pub required_rights: Vec<DataRight>,
    pub maximum_input_records: usize,
    pub minimum_output_records: usize,
    pub maximum_output_records: usize,
    pub maximum_excluded_records: usize,
}

impl ReleasePolicy {
    pub fn validate(&self) -> Result<(), CompileError> {
        let unique_rights: BTreeSet<DataRight> = self.required_rights.iter().copied().collect();
        let baseline_rights = BTreeSet::from([
            DataRight::InternalStorage,
            DataRight::InternalAnalysis,
            DataRight::CreateDerivedIndicators,
            DataRight::RedistributeOriginal,
            DataRight::RedistributeDerived,
            DataRight::CommercialUse,
        ]);
        if self.schema_version != MODEL_SCHEMA_VERSION
            || self.as_of_unix == 0
            || !is_identifier(&self.required_validation_policy_id, MAX_IDENTIFIER_BYTES)
            || !is_identifier(
                &self.required_validation_policy_version,
                MAX_IDENTIFIER_BYTES,
            )
            || self.minimum_confidence_basis_points > 10_000
            || self.required_rights.is_empty()
            || unique_rights.len() != self.required_rights.len()
            || !baseline_rights.is_subset(&unique_rights)
            || self.maximum_input_records == 0
            || self.maximum_input_records > MAX_INDICATOR_RECORDS
            || self.minimum_output_records == 0
            || self.maximum_output_records < self.minimum_output_records
            || self.maximum_output_records > self.maximum_input_records
            || self.maximum_excluded_records > self.maximum_input_records
        {
            return Err(CompileError::InvalidPolicy);
        }
        Ok(())
    }

    pub fn canonicalized(&self) -> Self {
        let mut value = self.clone();
        value.required_rights.sort();
        value
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BuildSpec {
    pub schema_version: u16,
    pub release_sequence: u64,
    pub version: String,
    pub created_at_unix: u64,
    pub compiler: ToolIdentity,
    pub source_commit: String,
}

impl BuildSpec {
    fn validate(&self, policy: &ReleasePolicy) -> Result<(), CompileError> {
        if self.schema_version != MODEL_SCHEMA_VERSION
            || self.release_sequence == 0
            || self.created_at_unix < policy.as_of_unix
            || !is_identifier(&self.version, MAX_IDENTIFIER_BYTES)
            || !is_identifier(&self.compiler.tool_id, MAX_IDENTIFIER_BYTES)
            || !is_identifier(&self.compiler.version, MAX_IDENTIFIER_BYTES)
            || !is_identifier(&self.source_commit, MAX_IDENTIFIER_BYTES)
        {
            return Err(CompileError::InvalidBuildSpec);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    Allowlisted,
    Revoked,
    RejectedBenign,
    NeedsReview,
    Inconclusive,
    ValidationPolicyMismatch,
    ValidationNotEffective,
    ConfidenceBelowMinimum,
    SourceNotActive,
    UnsupportedDataClass,
    LicenseNotEffective,
    LicenseNotApproved,
    LicenseExpired,
    LicenseSuperseded,
    LicenseRightsMissing,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AuditObservation {
    pub observation_id: String,
    pub source: SourceReference,
    pub license_decision_id: String,
    pub source_eligible: bool,
    pub source_exclusion_reason: Option<ExclusionReason>,
    pub adapter: ToolIdentity,
    pub transform_config_sha256: String,
    pub raw_artifact_sha256: String,
    pub acquired_at_unix: u64,
    pub first_seen_unix: Option<u64>,
    pub last_seen_unix: Option<u64>,
    pub seen_time_status: SeenTimeStatus,
    pub seen_time_reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EligibilityEntry {
    pub sha256: String,
    pub included: bool,
    pub reason: Option<ExclusionReason>,
    pub selected_source: Option<SourceReference>,
    pub selected_observation_id: Option<String>,
    pub selected_license_decision_id: Option<String>,
    pub observations: Vec<AuditObservation>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EligibilityReport {
    pub schema_version: u16,
    pub input_record_count: u64,
    pub entries: Vec<EligibilityEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReleaseManifest {
    pub schema_version: u16,
    pub build_id: String,
    pub compiler: ToolIdentity,
    pub source_commit: String,
    pub version: String,
    pub release_sequence: u64,
    pub created_at_unix: u64,
    pub registry_sha256: String,
    pub indicator_snapshot_sha256: String,
    pub policy_sha256: String,
    pub eligibility_report_sha256: String,
    pub payload_canonical_sha256: String,
    pub input_record_count: u64,
    pub selected_record_count: u64,
    pub excluded_counts: BTreeMap<ExclusionReason, u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UnsignedReleaseBundle {
    pub schema_version: u16,
    pub payload: DatabasePayload,
    pub manifest: ReleaseManifest,
    pub eligibility_report: EligibilityReport,
}

pub fn compile_release(
    registry: &SourceRegistry,
    policy: &ReleasePolicy,
    build: &BuildSpec,
    indicators: &[NormalizedSha256Indicator],
) -> Result<UnsignedReleaseBundle, CompileError> {
    registry.validate()?;
    policy.validate()?;
    build.validate(policy)?;
    if indicators.len() > policy.maximum_input_records {
        return Err(CompileError::InputRecordLimitExceeded);
    }

    let mut canonical_indicators = Vec::with_capacity(indicators.len());
    let mut digests = BTreeSet::new();
    for indicator in indicators {
        indicator.validate()?;
        if !digests.insert(indicator.sha256.as_str()) {
            return Err(CompileError::DuplicateIndicator(indicator.sha256.clone()));
        }
        canonical_indicators.push(indicator.canonicalized());
    }
    canonical_indicators.sort_by(|left, right| left.sha256.cmp(&right.sha256));

    let mut records = Vec::new();
    let mut eligibility_entries = Vec::with_capacity(canonical_indicators.len());
    let mut excluded_counts: BTreeMap<ExclusionReason, u64> = BTreeMap::new();
    for indicator in &canonical_indicators {
        let selection = select_indicator(registry, policy, indicator)?;
        let audit_observations = indicator
            .observations
            .iter()
            .map(|observation| -> Result<AuditObservation, CompileError> {
                let source = registry.source(&observation.source_id).ok_or_else(|| {
                    CompileError::UnknownObservationSource(observation.source_id.clone())
                })?;
                let decision = registry
                    .license_decision(&observation.license_decision_id)
                    .ok_or_else(|| {
                        CompileError::UnknownObservationLicense(
                            observation.license_decision_id.clone(),
                        )
                    })?;
                let source_exclusion_reason =
                    observation_eligibility(registry, policy, source, decision);
                Ok(AuditObservation {
                    observation_id: observation.observation_id.clone(),
                    source: SourceReference {
                        source_id: observation.source_id.clone(),
                        source_record_id: observation.source_record_id.clone(),
                    },
                    license_decision_id: observation.license_decision_id.clone(),
                    source_eligible: source_exclusion_reason.is_none(),
                    source_exclusion_reason,
                    adapter: observation.adapter.clone(),
                    transform_config_sha256: observation.transform_config_sha256.clone(),
                    raw_artifact_sha256: observation.raw_artifact_sha256.clone(),
                    acquired_at_unix: observation.acquired_at_unix,
                    first_seen_unix: observation.first_seen_unix,
                    last_seen_unix: observation.last_seen_unix,
                    seen_time_status: observation.seen_time_status,
                    seen_time_reason: observation.seen_time_reason.clone(),
                })
            })
            .collect::<Result<Vec<_>, _>>()?;
        match selection {
            Selection::Included(observation) => {
                let source = SourceReference {
                    source_id: observation.source_id.clone(),
                    source_record_id: observation.source_record_id.clone(),
                };
                records.push(ExactHashRecord {
                    sha256: indicator.sha256.clone(),
                    // Release identifiers belong to Nazar's compiler and cannot be
                    // selected by an upstream feed.
                    signature_id: format!("exact.sha256.{}", indicator.sha256),
                    threat_name: indicator.threat_name.clone(),
                    source: source.clone(),
                });
                eligibility_entries.push(EligibilityEntry {
                    sha256: indicator.sha256.clone(),
                    included: true,
                    reason: None,
                    selected_source: Some(source),
                    selected_observation_id: Some(observation.observation_id.clone()),
                    selected_license_decision_id: Some(observation.license_decision_id.clone()),
                    observations: audit_observations,
                });
            }
            Selection::Excluded(reason) => {
                *excluded_counts.entry(reason).or_default() += 1;
                eligibility_entries.push(EligibilityEntry {
                    sha256: indicator.sha256.clone(),
                    included: false,
                    reason: Some(reason),
                    selected_source: None,
                    selected_observation_id: None,
                    selected_license_decision_id: None,
                    observations: audit_observations,
                });
            }
        }
    }

    let excluded_count: usize = excluded_counts.values().try_fold(0_usize, |total, value| {
        usize::try_from(*value)
            .ok()
            .and_then(|value| total.checked_add(value))
            .ok_or(CompileError::CountOverflow)
    })?;
    if excluded_count > policy.maximum_excluded_records {
        return Err(CompileError::ExcludedRecordLimitExceeded);
    }
    if records.len() < policy.minimum_output_records {
        return Err(CompileError::OutputBelowMinimum);
    }
    if records.len() > policy.maximum_output_records {
        return Err(CompileError::OutputRecordLimitExceeded);
    }

    records.sort_by(|left, right| left.sha256.cmp(&right.sha256));
    let payload = DatabasePayload {
        format_version: 1,
        release_sequence: build.release_sequence,
        version: build.version.clone(),
        created_at_unix: build.created_at_unix,
        records,
    };
    let signing_bytes = canonical_signing_bytes(&payload)?;
    let payload_canonical_sha256 = sha256_hex(&signing_bytes);

    let report = EligibilityReport {
        schema_version: MODEL_SCHEMA_VERSION,
        input_record_count: canonical_indicators.len() as u64,
        entries: eligibility_entries,
    };
    let registry_sha256 = hash_serializable(&registry.canonicalized())?;
    let indicator_snapshot_sha256 = hash_serializable(&canonical_indicators)?;
    let policy_sha256 = hash_serializable(&policy.canonicalized())?;
    let eligibility_report_sha256 = hash_serializable(&report)?;
    let mut manifest = ReleaseManifest {
        schema_version: MODEL_SCHEMA_VERSION,
        build_id: String::new(),
        compiler: build.compiler.clone(),
        source_commit: build.source_commit.clone(),
        version: build.version.clone(),
        release_sequence: build.release_sequence,
        created_at_unix: build.created_at_unix,
        registry_sha256,
        indicator_snapshot_sha256,
        policy_sha256,
        eligibility_report_sha256,
        payload_canonical_sha256,
        input_record_count: canonical_indicators.len() as u64,
        selected_record_count: payload.records.len() as u64,
        excluded_counts,
    };
    manifest.build_id = compute_build_id(&manifest)?;

    Ok(UnsignedReleaseBundle {
        schema_version: MODEL_SCHEMA_VERSION,
        payload,
        manifest,
        eligibility_report: report,
    })
}

enum Selection<'a> {
    Included(&'a SourceObservation),
    Excluded(ExclusionReason),
}

fn select_indicator<'a>(
    registry: &'a SourceRegistry,
    policy: &ReleasePolicy,
    indicator: &'a NormalizedSha256Indicator,
) -> Result<Selection<'a>, CompileError> {
    let mut eligible: Vec<(&SourceObservation, &SourceDefinition)> = Vec::new();
    let mut rejected = BTreeSet::new();
    for observation in &indicator.observations {
        if observation.acquired_at_unix > policy.as_of_unix
            || observation
                .first_seen_unix
                .is_some_and(|time| time > policy.as_of_unix)
            || observation
                .last_seen_unix
                .is_some_and(|time| time > policy.as_of_unix)
        {
            return Err(CompileError::ObservationOutsideSnapshot(
                observation.observation_id.clone(),
            ));
        }
        let source = registry
            .source(&observation.source_id)
            .ok_or_else(|| CompileError::UnknownObservationSource(observation.source_id.clone()))?;
        let decision = registry
            .license_decision(&observation.license_decision_id)
            .ok_or_else(|| {
                CompileError::UnknownObservationLicense(observation.license_decision_id.clone())
            })?;
        if decision.source_id != source.source_id {
            return Err(CompileError::ObservationLicenseMismatch(
                observation.observation_id.clone(),
            ));
        }
        let license_was_authoritative_at_acquisition = registry
            .authoritative_license_decision(&source.source_id, observation.acquired_at_unix)
            .is_some_and(|authoritative| authoritative.decision_id == decision.decision_id);
        if decision.decided_at_unix > observation.acquired_at_unix
            || decision.valid_from_unix > observation.acquired_at_unix
            || decision
                .valid_until_unix
                .is_some_and(|until| observation.acquired_at_unix >= until)
            || !license_was_authoritative_at_acquisition
        {
            return Err(CompileError::ObservationLicenseNotEffectiveAtAcquisition(
                observation.observation_id.clone(),
            ));
        }
        if !source.allowed_adapters.contains(&observation.adapter) {
            return Err(CompileError::ObservationAdapterMismatch(
                observation.observation_id.clone(),
            ));
        }
        match observation_eligibility(registry, policy, source, decision) {
            None => eligible.push((observation, source)),
            Some(reason) => {
                rejected.insert(reason);
            }
        }
    }

    // Validate all observation provenance above even when an indicator-level control
    // excludes this record. Otherwise an allowlisted record could conceal broken audit
    // references in a release report.
    if indicator.control_is_active(ControlKind::Allowlist, policy.as_of_unix)? {
        return Ok(Selection::Excluded(ExclusionReason::Allowlisted));
    }
    if indicator.control_is_active(ControlKind::Revocation, policy.as_of_unix)? {
        return Ok(Selection::Excluded(ExclusionReason::Revoked));
    }
    if indicator.validation.decided_at_unix > policy.as_of_unix {
        return Ok(Selection::Excluded(ExclusionReason::ValidationNotEffective));
    }
    if indicator.validation.policy_id != policy.required_validation_policy_id
        || indicator.validation.policy_version != policy.required_validation_policy_version
    {
        return Ok(Selection::Excluded(
            ExclusionReason::ValidationPolicyMismatch,
        ));
    }
    match indicator.validation.outcome {
        ValidationOutcome::AcceptedMalicious => {}
        ValidationOutcome::RejectedBenign => {
            return Ok(Selection::Excluded(ExclusionReason::RejectedBenign));
        }
        ValidationOutcome::NeedsReview => {
            return Ok(Selection::Excluded(ExclusionReason::NeedsReview));
        }
        ValidationOutcome::Inconclusive => {
            return Ok(Selection::Excluded(ExclusionReason::Inconclusive));
        }
    }
    if indicator.validation.confidence_basis_points < policy.minimum_confidence_basis_points {
        return Ok(Selection::Excluded(ExclusionReason::ConfidenceBelowMinimum));
    }

    eligible.sort_by(
        |(left_observation, left_source), (right_observation, right_source)| {
            left_source
                .release_priority
                .cmp(&right_source.release_priority)
                .then_with(|| left_source.source_id.cmp(&right_source.source_id))
                .then_with(|| {
                    left_observation
                        .source_record_id
                        .cmp(&right_observation.source_record_id)
                })
                .then_with(|| {
                    left_observation
                        .observation_id
                        .cmp(&right_observation.observation_id)
                })
        },
    );
    if let Some((observation, _)) = eligible.first() {
        Ok(Selection::Included(observation))
    } else {
        Ok(Selection::Excluded(
            rejected
                .into_iter()
                .next()
                .unwrap_or(ExclusionReason::SourceNotActive),
        ))
    }
}

fn observation_eligibility(
    registry: &SourceRegistry,
    policy: &ReleasePolicy,
    source: &SourceDefinition,
    decision: &LicenseDecision,
) -> Option<ExclusionReason> {
    if source.state != SourceState::Active {
        return Some(ExclusionReason::SourceNotActive);
    }
    if !source
        .allowed_data_classes
        .contains(&DataClass::ExactSha256)
    {
        return Some(ExclusionReason::UnsupportedDataClass);
    }
    if decision.decided_at_unix > policy.as_of_unix || decision.valid_from_unix > policy.as_of_unix
    {
        return Some(ExclusionReason::LicenseNotEffective);
    }
    if registry
        .authoritative_license_decision(&source.source_id, policy.as_of_unix)
        .is_none_or(|authoritative| authoritative.decision_id != decision.decision_id)
    {
        return Some(ExclusionReason::LicenseSuperseded);
    }
    if decision.state != LicenseState::Approved {
        return Some(ExclusionReason::LicenseNotApproved);
    }
    if decision
        .valid_until_unix
        .is_some_and(|until| policy.as_of_unix >= until)
    {
        return Some(ExclusionReason::LicenseExpired);
    }
    if policy
        .required_rights
        .iter()
        .any(|right| !decision.rights.contains(right))
    {
        return Some(ExclusionReason::LicenseRightsMissing);
    }
    None
}

fn hash_serializable<T: Serialize>(value: &T) -> Result<String, CompileError> {
    Ok(sha256_hex(&deterministic_json(value)?))
}

pub(crate) fn compute_build_id(manifest: &ReleaseManifest) -> Result<String, CompileError> {
    for digest in [
        &manifest.registry_sha256,
        &manifest.indicator_snapshot_sha256,
        &manifest.policy_sha256,
        &manifest.eligibility_report_sha256,
        &manifest.payload_canonical_sha256,
    ] {
        if !is_lower_sha256(digest) {
            return Err(CompileError::InvalidManifestDigest);
        }
    }
    let mut bytes = Vec::with_capacity(512);
    bytes.extend_from_slice(BUILD_DOMAIN);
    bytes.extend_from_slice(&manifest.schema_version.to_be_bytes());
    bytes.extend_from_slice(&manifest.release_sequence.to_be_bytes());
    bytes.extend_from_slice(&manifest.created_at_unix.to_be_bytes());
    for value in [
        manifest.compiler.tool_id.as_str(),
        manifest.compiler.version.as_str(),
        manifest.source_commit.as_str(),
        manifest.version.as_str(),
        manifest.registry_sha256.as_str(),
        manifest.indicator_snapshot_sha256.as_str(),
        manifest.policy_sha256.as_str(),
        manifest.eligibility_report_sha256.as_str(),
        manifest.payload_canonical_sha256.as_str(),
    ] {
        let length = u32::try_from(value.len()).map_err(|_| CompileError::InvalidManifestDigest)?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(value.as_bytes());
    }
    bytes.extend_from_slice(&manifest.input_record_count.to_be_bytes());
    bytes.extend_from_slice(&manifest.selected_record_count.to_be_bytes());
    for (reason, count) in &manifest.excluded_counts {
        let reason = serde_json::to_vec(reason)?;
        let length =
            u32::try_from(reason.len()).map_err(|_| CompileError::InvalidManifestDigest)?;
        bytes.extend_from_slice(&length.to_be_bytes());
        bytes.extend_from_slice(&reason);
        bytes.extend_from_slice(&count.to_be_bytes());
    }
    Ok(sha256_hex(&bytes))
}

#[derive(Debug, Error)]
pub enum CompileError {
    #[error(transparent)]
    Registry(#[from] RegistryError),
    #[error(transparent)]
    Indicator(#[from] IndicatorError),
    #[error(transparent)]
    Package(#[from] PackageError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("invalid release policy / geçersiz yayın politikası")]
    InvalidPolicy,
    #[error("invalid build specification / geçersiz derleme tanımı")]
    InvalidBuildSpec,
    #[error("input record limit exceeded / girdi kayıt sınırı aşıldı")]
    InputRecordLimitExceeded,
    #[error("duplicate normalized indicator: {0} / yinelenen normalize gösterge: {0}")]
    DuplicateIndicator(String),
    #[error(
        "observation is outside the immutable snapshot: {0} / gözlem değişmez anlık görüntünün dışında: {0}"
    )]
    ObservationOutsideSnapshot(String),
    #[error(
        "observation references an unknown source: {0} / gözlem bilinmeyen kaynağa başvuruyor: {0}"
    )]
    UnknownObservationSource(String),
    #[error(
        "observation references an unknown license decision: {0} / gözlem bilinmeyen lisans kararına başvuruyor: {0}"
    )]
    UnknownObservationLicense(String),
    #[error("observation and license source differ: {0} / gözlem ve lisans kaynağı farklı: {0}")]
    ObservationLicenseMismatch(String),
    #[error(
        "observation license was not effective at acquisition: {0} / gözlem lisansı edinme anında geçerli değildi: {0}"
    )]
    ObservationLicenseNotEffectiveAtAcquisition(String),
    #[error(
        "observation and registered adapter differ: {0} / gözlem ile kayıtlı bağdaştırıcı farklı: {0}"
    )]
    ObservationAdapterMismatch(String),
    #[error("excluded record limit exceeded / dışlanan kayıt sınırı aşıldı")]
    ExcludedRecordLimitExceeded,
    #[error(
        "release output is below the required minimum / yayın çıktısı gerekli asgari değerin altında"
    )]
    OutputBelowMinimum,
    #[error("release output record limit exceeded / yayın çıktı kayıt sınırı aşıldı")]
    OutputRecordLimitExceeded,
    #[error("record count overflow / kayıt sayısı taşması")]
    CountOverflow,
    #[error("invalid release-manifest digest / geçersiz yayın manifesti özeti")]
    InvalidManifestDigest,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::indicator::{ControlState, ReleaseControl, SourceObservation, ValidationDecision};
    use crate::registry::{LicenseDecision, SourceDefinition};

    fn registry() -> SourceRegistry {
        SourceRegistry {
            schema_version: 1,
            sources: vec![
                SourceDefinition {
                    source_id: "secondary".into(),
                    display_name: "Secondary".into(),
                    state: SourceState::Active,
                    release_priority: 20,
                    allowed_adapters: vec![ToolIdentity {
                        tool_id: "fixture-adapter".into(),
                        version: "v1".into(),
                    }],
                    allowed_data_classes: vec![DataClass::ExactSha256],
                },
                SourceDefinition {
                    source_id: "primary".into(),
                    display_name: "Primary".into(),
                    state: SourceState::Active,
                    release_priority: 10,
                    allowed_adapters: vec![ToolIdentity {
                        tool_id: "fixture-adapter".into(),
                        version: "v1".into(),
                    }],
                    allowed_data_classes: vec![DataClass::ExactSha256],
                },
            ],
            license_decisions: vec![
                license("secondary-license", "secondary"),
                license("primary-license", "primary"),
            ],
        }
    }

    fn license(id: &str, source: &str) -> LicenseDecision {
        LicenseDecision {
            decision_id: id.into(),
            source_id: source.into(),
            terms_sha256: "a".repeat(64),
            state: LicenseState::Approved,
            rights: baseline_rights(),
            valid_from_unix: 1,
            valid_until_unix: None,
            decided_at_unix: 1,
            approver_id: "reviewer".into(),
            evidence_reference: "license-evidence".into(),
            supersedes: None,
        }
    }

    fn policy() -> ReleasePolicy {
        ReleasePolicy {
            schema_version: 1,
            as_of_unix: 100,
            required_validation_policy_id: "exact-policy".into(),
            required_validation_policy_version: "v1".into(),
            minimum_confidence_basis_points: 8_000,
            required_rights: baseline_rights(),
            maximum_input_records: 100,
            minimum_output_records: 1,
            maximum_output_records: 100,
            maximum_excluded_records: 100,
        }
    }

    fn build() -> BuildSpec {
        BuildSpec {
            schema_version: 1,
            release_sequence: 7,
            version: "test-7".into(),
            created_at_unix: 100,
            compiler: ToolIdentity {
                tool_id: "nazar-db-builder".into(),
                version: "v1".into(),
            },
            source_commit: "abcdef1".into(),
        }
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

    fn observation(source: &str, license: &str, suffix: &str) -> SourceObservation {
        SourceObservation {
            observation_id: format!("observation-{suffix}"),
            source_id: source.into(),
            source_record_id: format!("record-{suffix}"),
            license_decision_id: license.into(),
            adapter: ToolIdentity {
                tool_id: "fixture-adapter".into(),
                version: "v1".into(),
            },
            transform_config_sha256: "c".repeat(64),
            raw_artifact_sha256: "b".repeat(64),
            acquired_at_unix: 50,
            first_seen_unix: Some(40),
            last_seen_unix: Some(45),
            seen_time_status: SeenTimeStatus::UpstreamProvided,
            seen_time_reason: None,
        }
    }

    fn indicator(hash_character: char) -> NormalizedSha256Indicator {
        NormalizedSha256Indicator {
            schema_version: 1,
            sha256: hash_character.to_string().repeat(64),
            signature_id: format!("exact-sha256-{hash_character}"),
            threat_name: "Synthetic.Test.Detection".into(),
            observations: vec![
                observation("secondary", "secondary-license", "secondary"),
                observation("primary", "primary-license", "primary"),
            ],
            validation: ValidationDecision {
                decision_id: format!("validation-{hash_character}"),
                outcome: ValidationOutcome::AcceptedMalicious,
                confidence_basis_points: 9_000,
                policy_id: "exact-policy".into(),
                policy_version: "v1".into(),
                decided_at_unix: 60,
                decided_by: "validator".into(),
                reason_codes: vec!["malicious_fixture".into()],
                evidence_references: vec!["fixture-evidence".into()],
            },
            release_controls: vec![],
        }
    }

    #[test]
    fn compiler_is_independent_of_input_and_observation_order() {
        let mut first_a = indicator('a');
        let first_b = indicator('b');
        let first = compile_release(
            &registry(),
            &policy(),
            &build(),
            &[first_b.clone(), first_a.clone()],
        )
        .expect("first build should compile");

        first_a.observations.reverse();
        let mut reordered_registry = registry();
        reordered_registry.sources.reverse();
        reordered_registry.license_decisions.reverse();
        let second = compile_release(
            &reordered_registry,
            &policy(),
            &build(),
            &[first_a, first_b],
        )
        .expect("second build should compile");

        assert_eq!(first, second);
        assert_eq!(first.payload.records[0].source.source_id, "primary");
        assert_eq!(
            first.payload.records[0].signature_id,
            format!("exact.sha256.{}", "a".repeat(64))
        );
    }

    #[test]
    fn audit_binds_selected_observation_license_and_each_source_outcome() {
        let mut registry = registry();
        registry
            .sources
            .iter_mut()
            .find(|source| source.source_id == "secondary")
            .expect("secondary fixture source")
            .state = SourceState::Disabled;

        let result = compile_release(&registry, &policy(), &build(), &[indicator('a')])
            .expect("the primary observation remains eligible");
        let entry = &result.eligibility_report.entries[0];
        assert_eq!(
            entry.selected_observation_id.as_deref(),
            Some("observation-primary")
        );
        assert_eq!(
            entry.selected_license_decision_id.as_deref(),
            Some("primary-license")
        );

        let primary = entry
            .observations
            .iter()
            .find(|observation| observation.observation_id == "observation-primary")
            .expect("primary audit observation");
        assert!(primary.source_eligible);
        assert_eq!(primary.source_exclusion_reason, None);

        let secondary = entry
            .observations
            .iter()
            .find(|observation| observation.observation_id == "observation-secondary")
            .expect("secondary audit observation");
        assert!(!secondary.source_eligible);
        assert_eq!(
            secondary.source_exclusion_reason,
            Some(ExclusionReason::SourceNotActive)
        );
    }

    #[test]
    fn active_allowlist_always_excludes_the_hash() {
        let mut blocked = indicator('a');
        blocked.release_controls.push(ReleaseControl {
            control_id: "allow-1".into(),
            kind: ControlKind::Allowlist,
            state: ControlState::Active,
            reason_code: "known_good".into(),
            effective_at_unix: 70,
            expires_at_unix: None,
            approved_by: "reviewer".into(),
            supersedes: None,
        });
        let result = compile_release(&registry(), &policy(), &build(), &[blocked, indicator('b')])
            .expect("one unblocked record should remain");
        assert_eq!(result.payload.records.len(), 1);
        assert_eq!(
            result.manifest.excluded_counts[&ExclusionReason::Allowlisted],
            1
        );
    }

    #[test]
    fn unapproved_license_never_enters_the_release() {
        let mut value = registry();
        value.license_decisions[0].state = LicenseState::Pending;
        value.license_decisions[1].state = LicenseState::Pending;
        assert!(matches!(
            compile_release(&value, &policy(), &build(), &[indicator('a')]),
            Err(CompileError::OutputBelowMinimum)
        ));
    }

    #[test]
    fn a_future_observation_fails_the_snapshot() {
        let mut value = indicator('a');
        value.observations[0].acquired_at_unix = 101;
        assert!(matches!(
            compile_release(&registry(), &policy(), &build(), &[value]),
            Err(CompileError::ObservationOutsideSnapshot(_))
        ));
    }

    #[test]
    fn duplicate_hashes_are_rejected_instead_of_order_dependent() {
        assert!(matches!(
            compile_release(
                &registry(),
                &policy(),
                &build(),
                &[indicator('a'), indicator('a')]
            ),
            Err(CompileError::DuplicateIndicator(_))
        ));
    }

    #[test]
    fn adapter_not_allowed_by_the_source_fails_closed() {
        let mut value = indicator('a');
        value.observations[0].adapter.version = "v2".into();
        assert!(matches!(
            compile_release(&registry(), &policy(), &build(), &[value]),
            Err(CompileError::ObservationAdapterMismatch(_))
        ));
    }

    #[test]
    fn observation_cannot_use_a_superseded_license_decision() {
        let mut registry = registry();
        for (old_id, new_id, source) in [
            ("primary-license", "primary-license-v2", "primary"),
            ("secondary-license", "secondary-license-v2", "secondary"),
        ] {
            let mut successor = license(new_id, source);
            successor.decided_at_unix = 70;
            successor.valid_from_unix = 70;
            successor.supersedes = Some(old_id.into());
            registry.license_decisions.push(successor);
        }
        registry.validate().expect("chains should be linear");
        assert!(matches!(
            select_indicator(&registry, &policy(), &indicator('a')),
            Ok(Selection::Excluded(ExclusionReason::LicenseSuperseded))
        ));
    }

    #[test]
    fn observation_license_must_have_been_effective_at_acquisition() {
        let mut registry = registry();
        for decision in &mut registry.license_decisions {
            decision.decided_at_unix = 55;
            decision.valid_from_unix = 55;
        }
        registry
            .validate()
            .expect("registry should remain structurally valid");

        assert!(matches!(
            select_indicator(&registry, &policy(), &indicator('a')),
            Err(CompileError::ObservationLicenseNotEffectiveAtAcquisition(_))
        ));
    }

    #[test]
    fn policy_cannot_omit_baseline_provenance_rights() {
        let mut value = policy();
        value
            .required_rights
            .retain(|right| *right != DataRight::InternalAnalysis);
        assert!(matches!(value.validate(), Err(CompileError::InvalidPolicy)));
    }
}
