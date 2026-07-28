use crate::registry::ToolIdentity;
use crate::{
    MAX_DISPLAY_TEXT_BYTES, MAX_IDENTIFIER_BYTES, MAX_OBSERVATIONS_PER_INDICATOR, MAX_REASON_BYTES,
    MAX_SOURCE_RECORD_ID_BYTES, MAX_THREAT_NAME_BYTES, MODEL_SCHEMA_VERSION, is_bounded_text,
    is_identifier, is_lower_sha256,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceObservation {
    pub observation_id: String,
    pub source_id: String,
    pub source_record_id: String,
    pub license_decision_id: String,
    pub adapter: ToolIdentity,
    pub transform_config_sha256: String,
    pub raw_artifact_sha256: String,
    pub acquired_at_unix: u64,
    pub first_seen_unix: Option<u64>,
    pub last_seen_unix: Option<u64>,
    pub seen_time_status: SeenTimeStatus,
    pub seen_time_reason: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SeenTimeStatus {
    UpstreamProvided,
    PartiallyProvided,
    UpstreamNotProvided,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ValidationOutcome {
    AcceptedMalicious,
    RejectedBenign,
    NeedsReview,
    Inconclusive,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ValidationDecision {
    pub decision_id: String,
    pub outcome: ValidationOutcome,
    pub confidence_basis_points: u16,
    pub policy_id: String,
    pub policy_version: String,
    pub decided_at_unix: u64,
    pub decided_by: String,
    pub reason_codes: Vec<String>,
    pub evidence_references: Vec<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ControlKind {
    Allowlist,
    Revocation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum ControlState {
    Active,
    Lifted,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReleaseControl {
    pub control_id: String,
    pub kind: ControlKind,
    pub state: ControlState,
    pub reason_code: String,
    pub effective_at_unix: u64,
    pub expires_at_unix: Option<u64>,
    pub approved_by: String,
    pub supersedes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct NormalizedSha256Indicator {
    pub schema_version: u16,
    pub sha256: String,
    pub signature_id: String,
    pub threat_name: String,
    pub observations: Vec<SourceObservation>,
    pub validation: ValidationDecision,
    pub release_controls: Vec<ReleaseControl>,
}

impl NormalizedSha256Indicator {
    pub fn validate(&self) -> Result<(), IndicatorError> {
        if self.schema_version != MODEL_SCHEMA_VERSION {
            return Err(IndicatorError::UnsupportedSchemaVersion);
        }
        if !is_lower_sha256(&self.sha256) {
            return Err(IndicatorError::InvalidSha256(self.sha256.clone()));
        }
        if !is_identifier(&self.signature_id, MAX_IDENTIFIER_BYTES)
            || !is_bounded_text(&self.threat_name, MAX_THREAT_NAME_BYTES)
        {
            return Err(IndicatorError::InvalidIdentity(self.sha256.clone()));
        }
        if self.observations.is_empty() {
            return Err(IndicatorError::NoObservations(self.sha256.clone()));
        }
        if self.observations.len() > MAX_OBSERVATIONS_PER_INDICATOR {
            return Err(IndicatorError::ObservationLimitExceeded(
                self.sha256.clone(),
            ));
        }

        let mut observation_ids = BTreeSet::new();
        for observation in &self.observations {
            if !is_identifier(&observation.observation_id, MAX_IDENTIFIER_BYTES)
                || !is_identifier(&observation.source_id, 120)
                || !is_bounded_text(&observation.source_record_id, MAX_SOURCE_RECORD_ID_BYTES)
                || !is_identifier(&observation.license_decision_id, MAX_IDENTIFIER_BYTES)
                || !is_identifier(&observation.adapter.tool_id, MAX_IDENTIFIER_BYTES)
                || !is_identifier(&observation.adapter.version, MAX_IDENTIFIER_BYTES)
                || !is_lower_sha256(&observation.transform_config_sha256)
                || !is_lower_sha256(&observation.raw_artifact_sha256)
                || observation.acquired_at_unix == 0
                || observation.first_seen_unix == Some(0)
                || observation.last_seen_unix == Some(0)
                || observation
                    .first_seen_unix
                    .zip(observation.last_seen_unix)
                    .is_some_and(|(first, last)| first > last)
            {
                return Err(IndicatorError::InvalidObservation(
                    observation.observation_id.clone(),
                ));
            }
            let time_shape_is_valid = match observation.seen_time_status {
                SeenTimeStatus::UpstreamProvided => {
                    observation.first_seen_unix.is_some()
                        && observation.last_seen_unix.is_some()
                        && observation.seen_time_reason.is_none()
                }
                SeenTimeStatus::PartiallyProvided => {
                    (observation.first_seen_unix.is_some() ^ observation.last_seen_unix.is_some())
                        && observation
                            .seen_time_reason
                            .as_deref()
                            .is_some_and(|reason| is_identifier(reason, MAX_REASON_BYTES))
                }
                SeenTimeStatus::UpstreamNotProvided => {
                    observation.first_seen_unix.is_none()
                        && observation.last_seen_unix.is_none()
                        && observation
                            .seen_time_reason
                            .as_deref()
                            .is_some_and(|reason| is_identifier(reason, MAX_REASON_BYTES))
                }
            };
            if !time_shape_is_valid {
                return Err(IndicatorError::InvalidObservation(
                    observation.observation_id.clone(),
                ));
            }
            if !observation_ids.insert(observation.observation_id.as_str()) {
                return Err(IndicatorError::DuplicateObservation(
                    observation.observation_id.clone(),
                ));
            }
        }

        self.validate_decision()?;
        self.validate_controls()?;
        Ok(())
    }

    pub fn canonicalized(&self) -> Self {
        let mut value = self.clone();
        value.observations.sort_by(|left, right| {
            left.source_id
                .cmp(&right.source_id)
                .then_with(|| left.source_record_id.cmp(&right.source_record_id))
                .then_with(|| left.observation_id.cmp(&right.observation_id))
        });
        value.validation.reason_codes.sort();
        value.validation.evidence_references.sort();
        value.release_controls.sort_by(|left, right| {
            left.kind
                .cmp(&right.kind)
                .then_with(|| left.effective_at_unix.cmp(&right.effective_at_unix))
                .then_with(|| left.control_id.cmp(&right.control_id))
        });
        value
    }

    pub fn control_is_active(
        &self,
        kind: ControlKind,
        as_of_unix: u64,
    ) -> Result<bool, IndicatorError> {
        self.validate_controls()?;
        let mut controls: Vec<&ReleaseControl> = self
            .release_controls
            .iter()
            .filter(|control| control.kind == kind && control.effective_at_unix <= as_of_unix)
            .collect();
        controls.sort_by(|left, right| {
            left.effective_at_unix
                .cmp(&right.effective_at_unix)
                .then_with(|| left.control_id.cmp(&right.control_id))
        });
        let Some(latest) = controls.last() else {
            return Ok(false);
        };
        Ok(latest.state == ControlState::Active
            && latest
                .expires_at_unix
                .is_none_or(|expires| as_of_unix < expires))
    }

    fn validate_decision(&self) -> Result<(), IndicatorError> {
        let decision = &self.validation;
        if !is_identifier(&decision.decision_id, MAX_IDENTIFIER_BYTES)
            || !is_identifier(&decision.policy_id, MAX_IDENTIFIER_BYTES)
            || !is_identifier(&decision.policy_version, MAX_IDENTIFIER_BYTES)
            || !is_identifier(&decision.decided_by, MAX_IDENTIFIER_BYTES)
            || decision.decided_at_unix == 0
            || decision.confidence_basis_points > 10_000
            || decision.reason_codes.is_empty()
            || decision.evidence_references.is_empty()
            || has_duplicate_strings(&decision.reason_codes)
            || has_duplicate_strings(&decision.evidence_references)
            || decision
                .reason_codes
                .iter()
                .any(|reason| !is_identifier(reason, MAX_REASON_BYTES))
            || decision
                .evidence_references
                .iter()
                .any(|evidence| !is_bounded_text(evidence, MAX_DISPLAY_TEXT_BYTES))
        {
            return Err(IndicatorError::InvalidValidationDecision(
                decision.decision_id.clone(),
            ));
        }
        Ok(())
    }

    fn validate_controls(&self) -> Result<(), IndicatorError> {
        let mut identifiers = BTreeSet::new();
        let mut by_kind: BTreeMap<ControlKind, Vec<&ReleaseControl>> = BTreeMap::new();
        for control in &self.release_controls {
            if !is_identifier(&control.control_id, MAX_IDENTIFIER_BYTES)
                || !is_identifier(&control.reason_code, MAX_REASON_BYTES)
                || !is_identifier(&control.approved_by, MAX_IDENTIFIER_BYTES)
                || control.effective_at_unix == 0
                || control
                    .expires_at_unix
                    .is_some_and(|expires| expires <= control.effective_at_unix)
                || control
                    .supersedes
                    .as_deref()
                    .is_some_and(|id| !is_identifier(id, MAX_IDENTIFIER_BYTES))
            {
                return Err(IndicatorError::InvalidControl(control.control_id.clone()));
            }
            if !identifiers.insert(control.control_id.as_str()) {
                return Err(IndicatorError::DuplicateControl(control.control_id.clone()));
            }
            by_kind.entry(control.kind).or_default().push(control);
        }

        for controls in by_kind.values_mut() {
            controls.sort_by(|left, right| {
                left.effective_at_unix
                    .cmp(&right.effective_at_unix)
                    .then_with(|| left.control_id.cmp(&right.control_id))
            });
            let mut previous: Option<&ReleaseControl> = None;
            for control in controls {
                match previous {
                    None if control.supersedes.is_some() => {
                        return Err(IndicatorError::BrokenControlChain(
                            control.control_id.clone(),
                        ));
                    }
                    Some(prior)
                        if control.effective_at_unix <= prior.effective_at_unix
                            || control.supersedes.as_deref() != Some(prior.control_id.as_str()) =>
                    {
                        return Err(IndicatorError::BrokenControlChain(
                            control.control_id.clone(),
                        ));
                    }
                    _ => {}
                }
                previous = Some(control);
            }
        }
        Ok(())
    }
}

fn has_duplicate_strings(items: &[String]) -> bool {
    let mut seen = BTreeSet::new();
    items.iter().any(|item| !seen.insert(item.as_str()))
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum IndicatorError {
    #[error("unsupported indicator schema version / desteklenmeyen gösterge şeması sürümü")]
    UnsupportedSchemaVersion,
    #[error("invalid SHA-256: {0} / geçersiz SHA-256: {0}")]
    InvalidSha256(String),
    #[error("invalid indicator identity: {0} / geçersiz gösterge kimliği: {0}")]
    InvalidIdentity(String),
    #[error("indicator has no observations: {0} / göstergenin gözlemi yok: {0}")]
    NoObservations(String),
    #[error("indicator observation limit exceeded: {0} / gösterge gözlem sınırı aşıldı: {0}")]
    ObservationLimitExceeded(String),
    #[error("invalid observation: {0} / geçersiz gözlem: {0}")]
    InvalidObservation(String),
    #[error("duplicate observation: {0} / yinelenen gözlem: {0}")]
    DuplicateObservation(String),
    #[error("invalid validation decision: {0} / geçersiz doğrulama kararı: {0}")]
    InvalidValidationDecision(String),
    #[error("invalid release control: {0} / geçersiz yayın kontrolü: {0}")]
    InvalidControl(String),
    #[error("duplicate release control: {0} / yinelenen yayın kontrolü: {0}")]
    DuplicateControl(String),
    #[error("broken release-control chain: {0} / bozuk yayın kontrol zinciri: {0}")]
    BrokenControlChain(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indicator() -> NormalizedSha256Indicator {
        NormalizedSha256Indicator {
            schema_version: 1,
            sha256: "a".repeat(64),
            signature_id: "exact-sha256.fixture".into(),
            threat_name: "Synthetic.Test.Detection".into(),
            observations: vec![SourceObservation {
                observation_id: "observation-1".into(),
                source_id: "fixture".into(),
                source_record_id: "fixture-record".into(),
                license_decision_id: "fixture-license-v1".into(),
                adapter: ToolIdentity {
                    tool_id: "fixture-adapter".into(),
                    version: "v1".into(),
                },
                transform_config_sha256: "c".repeat(64),
                raw_artifact_sha256: "b".repeat(64),
                acquired_at_unix: 10,
                first_seen_unix: Some(1),
                last_seen_unix: Some(2),
                seen_time_status: SeenTimeStatus::UpstreamProvided,
                seen_time_reason: None,
            }],
            validation: ValidationDecision {
                decision_id: "validation-1".into(),
                outcome: ValidationOutcome::AcceptedMalicious,
                confidence_basis_points: 9_000,
                policy_id: "exact-hash-policy".into(),
                policy_version: "v1".into(),
                decided_at_unix: 11,
                decided_by: "test-validator".into(),
                reason_codes: vec!["synthetic_fixture".into()],
                evidence_references: vec!["test-evidence".into()],
            },
            release_controls: vec![],
        }
    }

    #[test]
    fn valid_indicator_is_accepted() {
        indicator().validate().expect("indicator should be valid");
    }

    #[test]
    fn uppercase_hash_is_not_canonical() {
        let mut value = indicator();
        value.sha256 = "A".repeat(64);
        assert!(matches!(
            value.validate(),
            Err(IndicatorError::InvalidSha256(_))
        ));
    }

    #[test]
    fn a_later_lift_disables_an_allowlist_entry() {
        let mut value = indicator();
        value.release_controls = vec![
            ReleaseControl {
                control_id: "allow-1".into(),
                kind: ControlKind::Allowlist,
                state: ControlState::Active,
                reason_code: "known_good".into(),
                effective_at_unix: 20,
                expires_at_unix: None,
                approved_by: "reviewer".into(),
                supersedes: None,
            },
            ReleaseControl {
                control_id: "allow-2".into(),
                kind: ControlKind::Allowlist,
                state: ControlState::Lifted,
                reason_code: "evidence_changed".into(),
                effective_at_unix: 30,
                expires_at_unix: None,
                approved_by: "reviewer".into(),
                supersedes: Some("allow-1".into()),
            },
        ];
        assert!(
            value
                .control_is_active(ControlKind::Allowlist, 25)
                .expect("chain should be valid")
        );
        assert!(
            !value
                .control_is_active(ControlKind::Allowlist, 35)
                .expect("chain should be valid")
        );
    }

    #[test]
    fn unknown_json_fields_are_rejected() {
        let input = r#"{"schemaVersion":1,"sha256":"bad","signatureId":"x","threatName":"x","observations":[],"validation":{},"releaseControls":[],"trusted":true}"#;
        assert!(serde_json::from_str::<NormalizedSha256Indicator>(input).is_err());
    }

    #[test]
    fn missing_seen_times_require_an_explicit_upstream_reason() {
        let mut value = indicator();
        value.observations[0].first_seen_unix = None;
        value.observations[0].last_seen_unix = None;
        value.observations[0].seen_time_status = SeenTimeStatus::UpstreamNotProvided;
        value.observations[0].seen_time_reason = None;
        assert!(matches!(
            value.validate(),
            Err(IndicatorError::InvalidObservation(_))
        ));
    }

    #[test]
    fn observation_fanout_is_bounded() {
        let mut value = indicator();
        let observation = value.observations[0].clone();
        value.observations = (0..=crate::MAX_OBSERVATIONS_PER_INDICATOR)
            .map(|index| {
                let mut item = observation.clone();
                item.observation_id = format!("observation-{index}");
                item
            })
            .collect();
        assert!(matches!(
            value.validate(),
            Err(IndicatorError::ObservationLimitExceeded(_))
        ));
    }
}
