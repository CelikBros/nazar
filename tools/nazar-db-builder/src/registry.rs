use crate::{
    MAX_DISPLAY_TEXT_BYTES, MAX_IDENTIFIER_BYTES, MODEL_SCHEMA_VERSION, is_bounded_text,
    is_identifier, is_lower_sha256,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ToolIdentity {
    pub tool_id: String,
    pub version: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum SourceState {
    Active,
    Disabled,
    Revoked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DataClass {
    ExactSha256,
    FilePattern,
    NetworkIndicator,
    Metadata,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceDefinition {
    pub source_id: String,
    pub display_name: String,
    pub state: SourceState,
    /// Lower values have higher deterministic provenance priority.
    pub release_priority: u16,
    pub allowed_adapters: Vec<ToolIdentity>,
    pub allowed_data_classes: Vec<DataClass>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum LicenseState {
    Pending,
    Approved,
    Rejected,
    Suspended,
    Expired,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DataRight {
    InternalStorage,
    InternalAnalysis,
    CreateDerivedIndicators,
    RedistributeOriginal,
    RedistributeDerived,
    CommercialUse,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LicenseDecision {
    pub decision_id: String,
    pub source_id: String,
    pub terms_sha256: String,
    pub state: LicenseState,
    pub rights: Vec<DataRight>,
    pub valid_from_unix: u64,
    pub valid_until_unix: Option<u64>,
    pub decided_at_unix: u64,
    pub approver_id: String,
    pub evidence_reference: String,
    pub supersedes: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceRegistry {
    pub schema_version: u16,
    pub sources: Vec<SourceDefinition>,
    pub license_decisions: Vec<LicenseDecision>,
}

impl SourceRegistry {
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.schema_version != MODEL_SCHEMA_VERSION {
            return Err(RegistryError::UnsupportedSchemaVersion);
        }
        if self.sources.is_empty() {
            return Err(RegistryError::NoSources);
        }

        let mut source_ids = BTreeSet::new();
        for source in &self.sources {
            if !is_identifier(&source.source_id, 120)
                || !is_bounded_text(&source.display_name, MAX_DISPLAY_TEXT_BYTES)
            {
                return Err(RegistryError::InvalidSource(source.source_id.clone()));
            }
            let mut adapters = BTreeSet::new();
            if source.allowed_adapters.is_empty()
                || source.allowed_adapters.iter().any(|adapter| {
                    !is_identifier(&adapter.tool_id, MAX_IDENTIFIER_BYTES)
                        || !is_identifier(&adapter.version, MAX_IDENTIFIER_BYTES)
                        || !adapters.insert(adapter)
                })
            {
                return Err(RegistryError::InvalidSource(source.source_id.clone()));
            }
            if source.allowed_data_classes.is_empty()
                || has_duplicates(&source.allowed_data_classes)
            {
                return Err(RegistryError::InvalidDataClasses(source.source_id.clone()));
            }
            if !source_ids.insert(source.source_id.as_str()) {
                return Err(RegistryError::DuplicateSource(source.source_id.clone()));
            }
        }

        let mut decisions = BTreeSet::new();
        for decision in &self.license_decisions {
            if !is_identifier(&decision.decision_id, MAX_IDENTIFIER_BYTES)
                || !is_identifier(&decision.source_id, 120)
                || !is_lower_sha256(&decision.terms_sha256)
                || !is_identifier(&decision.approver_id, MAX_IDENTIFIER_BYTES)
                || !is_bounded_text(&decision.evidence_reference, MAX_DISPLAY_TEXT_BYTES)
                || decision.valid_from_unix == 0
                || decision.decided_at_unix == 0
                || decision
                    .valid_until_unix
                    .is_some_and(|until| until <= decision.valid_from_unix)
                || has_duplicates(&decision.rights)
                || decision
                    .supersedes
                    .as_deref()
                    .is_some_and(|id| !is_identifier(id, MAX_IDENTIFIER_BYTES))
            {
                return Err(RegistryError::InvalidLicenseDecision(
                    decision.decision_id.clone(),
                ));
            }
            if decision.state == LicenseState::Approved && decision.rights.is_empty() {
                return Err(RegistryError::InvalidLicenseDecision(
                    decision.decision_id.clone(),
                ));
            }
            if decision.state == LicenseState::Approved
                && decision.terms_sha256.bytes().all(|byte| byte == b'0')
            {
                return Err(RegistryError::InvalidLicenseDecision(
                    decision.decision_id.clone(),
                ));
            }
            if !source_ids.contains(decision.source_id.as_str()) {
                return Err(RegistryError::UnknownLicenseSource(
                    decision.decision_id.clone(),
                ));
            }
            if !decisions.insert(decision.decision_id.as_str()) {
                return Err(RegistryError::DuplicateLicenseDecision(
                    decision.decision_id.clone(),
                ));
            }
        }

        let decisions_by_id: BTreeMap<&str, usize> = self
            .license_decisions
            .iter()
            .enumerate()
            .map(|(index, decision)| (decision.decision_id.as_str(), index))
            .collect();
        for decision in &self.license_decisions {
            if let Some(previous) = decision.supersedes.as_deref() {
                let previous = decisions_by_id
                    .get(previous)
                    .map(|index| &self.license_decisions[*index])
                    .ok_or_else(|| {
                        RegistryError::UnknownSupersededDecision(decision.decision_id.clone())
                    })?;
                if previous.source_id != decision.source_id
                    || previous.decision_id == decision.decision_id
                {
                    return Err(RegistryError::InvalidSupersession(
                        decision.decision_id.clone(),
                    ));
                }
            }
        }
        detect_supersession_cycles(&self.license_decisions, &decisions_by_id)?;
        validate_linear_license_chains(&self.license_decisions, &decisions_by_id)?;
        Ok(())
    }

    pub fn source(&self, source_id: &str) -> Option<&SourceDefinition> {
        self.sources
            .iter()
            .find(|source| source.source_id == source_id)
    }

    pub fn license_decision(&self, decision_id: &str) -> Option<&LicenseDecision> {
        self.license_decisions
            .iter()
            .find(|decision| decision.decision_id == decision_id)
    }

    pub fn authoritative_license_decision(
        &self,
        source_id: &str,
        as_of_unix: u64,
    ) -> Option<&LicenseDecision> {
        self.license_decisions
            .iter()
            .filter(|decision| {
                decision.source_id == source_id
                    && decision.decided_at_unix <= as_of_unix
                    && decision.valid_from_unix <= as_of_unix
            })
            .max_by(|left, right| {
                left.decided_at_unix
                    .cmp(&right.decided_at_unix)
                    .then_with(|| left.valid_from_unix.cmp(&right.valid_from_unix))
            })
    }

    pub fn canonicalized(&self) -> Self {
        let mut value = self.clone();
        for source in &mut value.sources {
            source.allowed_data_classes.sort();
            source.allowed_adapters.sort();
        }
        for decision in &mut value.license_decisions {
            decision.rights.sort();
        }
        value.sources.sort_by(|left, right| {
            left.source_id
                .cmp(&right.source_id)
                .then_with(|| left.release_priority.cmp(&right.release_priority))
        });
        value
            .license_decisions
            .sort_by(|left, right| left.decision_id.cmp(&right.decision_id));
        value
    }
}

fn has_duplicates<T: Ord + Copy>(items: &[T]) -> bool {
    let mut seen = BTreeSet::new();
    items.iter().copied().any(|item| !seen.insert(item))
}

fn detect_supersession_cycles(
    decisions: &[LicenseDecision],
    decisions_by_id: &BTreeMap<&str, usize>,
) -> Result<(), RegistryError> {
    const UNVISITED: u8 = 0;
    const VISITING: u8 = 1;
    const COMPLETE: u8 = 2;

    let mut states = vec![UNVISITED; decisions.len()];
    let mut path = Vec::new();
    for start in 0..decisions.len() {
        if states[start] == COMPLETE {
            continue;
        }
        path.clear();
        let mut cursor = Some(start);
        while let Some(index) = cursor {
            match states[index] {
                COMPLETE => break,
                VISITING => {
                    return Err(RegistryError::SupersessionCycle(
                        decisions[start].decision_id.clone(),
                    ));
                }
                _ => {
                    states[index] = VISITING;
                    path.push(index);
                    cursor = decisions[index]
                        .supersedes
                        .as_deref()
                        .and_then(|previous| decisions_by_id.get(previous).copied());
                }
            }
        }
        for index in path.iter().copied() {
            states[index] = COMPLETE;
        }
    }
    Ok(())
}

fn validate_linear_license_chains(
    decisions: &[LicenseDecision],
    decisions_by_id: &BTreeMap<&str, usize>,
) -> Result<(), RegistryError> {
    let mut successors: BTreeMap<&str, usize> = BTreeMap::new();
    let mut by_source: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, decision) in decisions.iter().enumerate() {
        by_source
            .entry(decision.source_id.as_str())
            .or_default()
            .push(index);
        if let Some(previous_id) = decision.supersedes.as_deref() {
            let previous = decisions_by_id
                .get(previous_id)
                .copied()
                .ok_or_else(|| RegistryError::InvalidLicenseChain(decision.source_id.clone()))?;
            if successors.insert(previous_id, index).is_some()
                || decision.decided_at_unix <= decisions[previous].decided_at_unix
                || decision.valid_from_unix < decisions[previous].valid_from_unix
            {
                return Err(RegistryError::InvalidLicenseChain(
                    decision.source_id.clone(),
                ));
            }
        }
    }

    for (source_id, source_decisions) in by_source {
        let roots: Vec<_> = source_decisions
            .iter()
            .copied()
            .filter(|index| decisions[*index].supersedes.is_none())
            .collect();
        let heads = source_decisions
            .iter()
            .filter(|index| !successors.contains_key(decisions[**index].decision_id.as_str()))
            .count();
        if roots.len() != 1 || heads != 1 {
            return Err(RegistryError::InvalidLicenseChain(source_id.to_owned()));
        }
        let mut visited = 0_usize;
        let mut cursor = roots.first().copied();
        while let Some(index) = cursor {
            visited += 1;
            cursor = successors
                .get(decisions[index].decision_id.as_str())
                .copied();
        }
        if visited != source_decisions.len() {
            return Err(RegistryError::InvalidLicenseChain(source_id.to_owned()));
        }
    }
    Ok(())
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum RegistryError {
    #[error("unsupported registry schema version / desteklenmeyen kayıt şeması sürümü")]
    UnsupportedSchemaVersion,
    #[error("source registry is empty / kaynak kaydı boş")]
    NoSources,
    #[error("invalid source: {0} / geçersiz kaynak: {0}")]
    InvalidSource(String),
    #[error("duplicate source: {0} / yinelenen kaynak: {0}")]
    DuplicateSource(String),
    #[error("invalid source data classes: {0} / geçersiz kaynak veri sınıfları: {0}")]
    InvalidDataClasses(String),
    #[error("invalid license decision: {0} / geçersiz lisans kararı: {0}")]
    InvalidLicenseDecision(String),
    #[error("duplicate license decision: {0} / yinelenen lisans kararı: {0}")]
    DuplicateLicenseDecision(String),
    #[error(
        "license decision references an unknown source: {0} / lisans kararı bilinmeyen kaynağa başvuruyor: {0}"
    )]
    UnknownLicenseSource(String),
    #[error(
        "license decision supersedes an unknown decision: {0} / lisans kararı bilinmeyen kararı geçersiz kılıyor: {0}"
    )]
    UnknownSupersededDecision(String),
    #[error("invalid license supersession: {0} / geçersiz lisans geçersiz kılma ilişkisi: {0}")]
    InvalidSupersession(String),
    #[error("license supersession cycle: {0} / lisans geçersiz kılma döngüsü: {0}")]
    SupersessionCycle(String),
    #[error(
        "license decisions do not form one linear chain: {0} / lisans kararları tek doğrusal zincir oluşturmuyor: {0}"
    )]
    InvalidLicenseChain(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> SourceRegistry {
        SourceRegistry {
            schema_version: 1,
            sources: vec![SourceDefinition {
                source_id: "fixture".into(),
                display_name: "Fixture".into(),
                state: SourceState::Active,
                release_priority: 10,
                allowed_adapters: vec![ToolIdentity {
                    tool_id: "fixture-adapter".into(),
                    version: "v1".into(),
                }],
                allowed_data_classes: vec![DataClass::ExactSha256],
            }],
            license_decisions: vec![LicenseDecision {
                decision_id: "fixture-license-v1".into(),
                source_id: "fixture".into(),
                terms_sha256: "a".repeat(64),
                state: LicenseState::Approved,
                rights: vec![DataRight::CommercialUse, DataRight::RedistributeDerived],
                valid_from_unix: 1,
                valid_until_unix: None,
                decided_at_unix: 1,
                approver_id: "test-reviewer".into(),
                evidence_reference: "test-evidence".into(),
                supersedes: None,
            }],
        }
    }

    #[test]
    fn valid_registry_is_accepted() {
        registry().validate().expect("registry should be valid");
    }

    #[test]
    fn approved_decision_without_rights_is_rejected() {
        let mut value = registry();
        value.license_decisions[0].rights.clear();
        assert!(matches!(
            value.validate(),
            Err(RegistryError::InvalidLicenseDecision(_))
        ));
    }

    #[test]
    fn unknown_json_fields_are_rejected() {
        let input = r#"{"schemaVersion":1,"sources":[],"licenseDecisions":[],"secret":"no"}"#;
        assert!(serde_json::from_str::<SourceRegistry>(input).is_err());
    }

    #[test]
    fn approved_decision_cannot_use_an_all_zero_terms_digest() {
        let mut value = registry();
        value.license_decisions[0].terms_sha256 = "0".repeat(64);
        assert!(matches!(
            value.validate(),
            Err(RegistryError::InvalidLicenseDecision(_))
        ));
    }

    #[test]
    fn branched_license_history_is_rejected() {
        let mut value = registry();
        let mut second = value.license_decisions[0].clone();
        second.decision_id = "fixture-license-v2".into();
        second.decided_at_unix = 2;
        second.valid_from_unix = 2;
        second.supersedes = Some("fixture-license-v1".into());
        let mut branch = second.clone();
        branch.decision_id = "fixture-license-v3".into();
        branch.decided_at_unix = 3;
        branch.valid_from_unix = 3;
        value.license_decisions.extend([second, branch]);
        assert!(matches!(
            value.validate(),
            Err(RegistryError::InvalidLicenseChain(_))
        ));
    }

    #[test]
    fn nonmonotonic_license_history_is_rejected() {
        let mut value = registry();
        let mut second = value.license_decisions[0].clone();
        second.decision_id = "fixture-license-v2".into();
        second.decided_at_unix = value.license_decisions[0].decided_at_unix;
        second.valid_from_unix = 2;
        second.supersedes = Some("fixture-license-v1".into());
        value.license_decisions.push(second);
        assert!(matches!(
            value.validate(),
            Err(RegistryError::InvalidLicenseChain(_))
        ));
    }

    #[test]
    fn authoritative_decision_is_the_effective_chain_head() {
        let mut value = registry();
        let mut second = value.license_decisions[0].clone();
        second.decision_id = "fixture-license-v2".into();
        second.decided_at_unix = 20;
        second.valid_from_unix = 30;
        second.supersedes = Some("fixture-license-v1".into());
        value.license_decisions.push(second);
        value.validate().expect("linear history should be valid");
        assert_eq!(
            value
                .authoritative_license_decision("fixture", 25)
                .unwrap()
                .decision_id,
            "fixture-license-v1"
        );
        assert_eq!(
            value
                .authoritative_license_decision("fixture", 30)
                .unwrap()
                .decision_id,
            "fixture-license-v2"
        );
    }

    #[test]
    fn nonmonotonic_license_timeline_is_rejected() {
        let mut value = registry();
        let mut second = value.license_decisions[0].clone();
        second.decision_id = "fixture-license-v2".into();
        second.decided_at_unix = value.license_decisions[0].decided_at_unix;
        second.valid_from_unix = value.license_decisions[0].valid_from_unix;
        second.supersedes = Some("fixture-license-v1".into());
        value.license_decisions.push(second);
        assert!(matches!(
            value.validate(),
            Err(RegistryError::InvalidLicenseChain(_))
        ));
    }

    #[test]
    fn adversarial_long_license_chain_is_validated_without_quadratic_walks() {
        const DECISION_COUNT: usize = 16_384;

        let mut value = registry();
        let template = value.license_decisions[0].clone();
        value.license_decisions = (0..DECISION_COUNT)
            .map(|index| {
                let sequence = u64::try_from(index).expect("test index fits u64") + 1;
                LicenseDecision {
                    decision_id: format!("fixture-license-{index:05}"),
                    valid_from_unix: sequence,
                    decided_at_unix: sequence,
                    supersedes: (index > 0).then(|| format!("fixture-license-{:05}", index - 1)),
                    ..template.clone()
                }
            })
            .collect();

        value
            .validate()
            .expect("a long linear license chain should remain valid");
    }

    #[test]
    fn iterative_cycle_detection_preserves_the_original_error_identity() {
        let mut value = registry();
        let mut second = value.license_decisions[0].clone();
        second.decision_id = "fixture-license-v2".into();
        second.supersedes = Some("fixture-license-v1".into());
        value.license_decisions[0].supersedes = Some("fixture-license-v2".into());
        value.license_decisions.push(second);

        assert_eq!(
            value.validate(),
            Err(RegistryError::SupersessionCycle(
                "fixture-license-v1".into()
            ))
        );
    }
}
