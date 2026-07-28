//! Authenticated, networkless acquisition-envelope verification.
//! Kimligi dogrulanmis, agsiz edinim zarfi dogrulamasi.
//!
//! This module verifies signatures produced by external collector and registry
//! signers. It intentionally exposes no private-key or network API. Persistence
//! must compare and advance checkpoints in one atomic transaction.
//! Bu modül harici collector ve registry imzalayıcılarının ürettiği imzaları
//! doğrular. Bilinçli olarak özel-anahtar veya ağ API'si sunmaz. Kalıcı katman,
//! checkpoint'leri tek atomik transaction içinde karşılaştırıp ilerletmelidir.

use crate::registry::{
    DataClass, DataRight, LicenseState, SourceRegistry, SourceState, ToolIdentity,
};
use crate::{MAX_IDENTIFIER_BYTES, is_identifier, is_lower_sha256, sha256_hex};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Read};
use thiserror::Error;

// Frozen v1 wire identities preserve previously signed registries and envelopes.
// Sabit v1 wire kimlikleri daha önce imzalanmış registry ve zarfları korur.
const COLLECTOR_REGISTRY_DOMAIN_V1: &[u8] = b"ergenekon-collector-key-registry-v1\0";
const ACQUISITION_ENVELOPE_DOMAIN_V1: &[u8] = b"ergenekon-acquisition-envelope-v1\0";
const SOURCE_REGISTRY_DOMAIN_V1: &[u8] = b"ergenekon-source-registry-v1\0";

const MAX_CANONICAL_BYTES: usize = 16 * 1024 * 1024;
const MAX_COLLECTORS: usize = 1_024;
const MAX_STREAMS: usize = 4_096;
const MAX_KEYS: usize = 4_096;
const MAX_KEY_STREAMS: usize = 128;
const MAX_SOURCE_REGISTRY_SOURCES: usize = 4_096;
const MAX_SOURCE_REGISTRY_LICENSE_DECISIONS: usize = 16_384;
const MAX_SOURCE_ADAPTERS: usize = 128;
const MAX_SOURCE_DATA_CLASSES: usize = 16;
const MAX_LICENSE_RIGHTS: usize = 16;
const MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
const READ_BUFFER_BYTES: usize = 64 * 1024;
const MAX_FUTURE_CLOCK_SKEW_SECONDS: u64 = 300;
const MAX_ATTESTATION_DELAY_SECONDS: u64 = 3_600;
const MAX_SQL_INTEGER_U64: u64 = i64::MAX as u64;
const REQUIRED_ACQUISITION_RIGHTS: [DataRight; 3] = [
    DataRight::InternalStorage,
    DataRight::InternalAnalysis,
    DataRight::CreateDerivedIndicators,
];

/// Wire-format version for collector registries, envelopes, and their signatures.
/// It deliberately evolves independently of normalized indicator schemas.
/// Collector registry, zarf ve imzalarının wire-format sürümüdür; normalize gösterge
/// şemalarından bilinçli olarak bağımsız gelişir.
pub const ACQUISITION_SCHEMA_VERSION: u16 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectorState {
    Active,
    Suspended,
    Revoked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectorStreamState {
    Active,
    Disabled,
    Revoked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CollectorKeyState {
    Active,
    Suspended,
    Retired,
    Revoked,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AcquisitionSignatureAlgorithm {
    Ed25519,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CollectorDefinition {
    pub collector_id: String,
    pub state: CollectorState,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CollectorStreamDefinition {
    pub stream_id: String,
    pub collector_id: String,
    pub state: CollectorStreamState,
    pub source_id: String,
    pub license_decision_id: String,
    pub adapter: ToolIdentity,
    pub adapter_config_sha256: String,
    pub data_class: DataClass,
    /// Trusted internal storage namespaces this stream may reference.
    /// Bu stream'in referans verebileceği güvenilen dahili depolama namespace'leridir.
    pub allowed_store_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CollectorKeyDefinition {
    pub key_id: String,
    pub collector_id: String,
    pub public_key_hex: String,
    pub state: CollectorKeyState,
    pub valid_from_unix: u64,
    pub valid_until_unix: Option<u64>,
    /// Signatures at or after this instant are invalid. Setting it to
    /// `valid_from_unix` invalidates the complete history of a compromised key.
    /// Bu an veya sonrasındaki imzalar geçersizdir. `valid_from_unix` değerine
    /// ayarlanması, ele geçirilmiş anahtarın bütün geçmişini geçersiz kılar.
    pub reject_signatures_from_unix: Option<u64>,
    pub allowed_stream_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CollectorKeyRegistryPayload {
    pub schema_version: u16,
    pub registry_sequence: u64,
    pub created_at_unix: u64,
    pub expires_at_unix: u64,
    pub previous_registry_sha256: Option<String>,
    /// Domain-separated digest of the exact canonical source-policy snapshot
    /// authorized by this offline-root-signed registry.
    /// Bu çevrimdışı-root imzalı registry'nin yetkilendirdiği kesin kanonik
    /// kaynak-policy snapshot'ının domain-ayrımlı digest'idir.
    pub source_registry_canonical_sha256: String,
    /// Collections must already be sorted by their identifiers. This makes one
    /// representation canonical and rejects reorder-only registry variants.
    /// Koleksiyonlar kimliklerine göre önceden sıralı olmalıdır; bu, tek kanonik
    /// gösterim sağlar ve yalnız sıralaması değiştirilmiş registry'leri reddeder.
    pub collectors: Vec<CollectorDefinition>,
    pub streams: Vec<CollectorStreamDefinition>,
    pub keys: Vec<CollectorKeyDefinition>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AcquisitionSignature {
    pub schema_version: u16,
    pub algorithm: AcquisitionSignatureAlgorithm,
    pub key_id: String,
    pub signing_input_sha256: String,
    pub signing_input_byte_length: u64,
    pub signature_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedCollectorKeyRegistry {
    pub payload: CollectorKeyRegistryPayload,
    pub signature: AcquisitionSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CollectorKeyRegistryCheckpoint {
    pub registry_sequence: u64,
    pub registry_sha256: String,
    pub root_key_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AcquisitionObjectReference {
    pub store_id: String,
    /// Content-addressed object identifier. It must be `sha256.<artifact hash>`.
    /// İçerik-adresli nesne kimliğidir; `sha256.<artifact hash>` biçiminde olmalıdır.
    pub object_id: String,
    /// Immutable object-store version, never a URL, path, or credential.
    /// Değişmez nesne-deposu sürümüdür; URL, yol veya kimlik bilgisi değildir.
    pub version_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AcquisitionArtifact {
    /// Collector-generated keyed surrogate for the provider record identity. Raw
    /// provider IDs, URLs, query tokens, and credentials are forbidden here.
    /// Provider kayıt kimliği için collector'ın ürettiği keyed surrogate'dir. Ham
    /// provider kimliği, URL, query token'ı ve kimlik bilgisi burada yasaktır.
    pub upstream_record_id: String,
    pub sha256: String,
    pub byte_length: u64,
    pub object: AcquisitionObjectReference,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AcquisitionEnvelopePayload {
    pub schema_version: u16,
    pub collector_id: String,
    pub collector_key_id: String,
    pub stream_id: String,
    pub stream_sequence: u64,
    pub previous_envelope_sha256: Option<String>,
    pub source_id: String,
    pub license_decision_id: String,
    pub adapter: ToolIdentity,
    pub adapter_config_sha256: String,
    pub data_class: DataClass,
    pub batch_id: String,
    pub batch_item_index: u32,
    pub batch_item_count: u32,
    pub collection_started_at_unix: u64,
    pub collection_completed_at_unix: u64,
    /// Time asserted and signed by the external collector signer.
    /// Harici collector imzalayıcısının bildirdiği ve imzaladığı zamandır.
    pub attested_at_unix: u64,
    pub artifact: AcquisitionArtifact,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SignedAcquisitionEnvelope {
    pub payload: AcquisitionEnvelopePayload,
    pub signature: AcquisitionSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AcquisitionCheckpoint {
    pub collector_id: String,
    pub stream_id: String,
    pub stream_sequence: u64,
    pub envelope_sha256: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedArtifact {
    sha256: String,
    byte_length: u64,
    object: AcquisitionObjectReference,
}

impl VerifiedArtifact {
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    pub fn byte_length(&self) -> u64 {
        self.byte_length
    }

    pub fn object(&self) -> &AcquisitionObjectReference {
        &self.object
    }
}

/// Unforgeable result of metadata authorization. A storage resolver must use
/// the object reference exposed by this capability instead of resolving raw,
/// unverified envelope input.
/// Metadata yetkilendirmesinin üretilemez sonucudur. Depolama resolver'ı ham,
/// doğrulanmamış zarf girdisini çözmek yerine bu capability'nin açtığı nesne
/// referansını kullanmalıdır.
#[derive(Debug)]
pub struct AuthorizedAcquisition {
    envelope_sha256: String,
    previous_envelope_sha256: Option<String>,
    collector_registry_sha256: String,
    source_registry_sha256: String,
    verified_at_unix: u64,
    collector_signature: AcquisitionSignature,
    payload: AcquisitionEnvelopePayload,
    next_checkpoint: AcquisitionCheckpoint,
    was_replay: bool,
}

impl AuthorizedAcquisition {
    pub fn artifact(&self) -> &AcquisitionArtifact {
        &self.payload.artifact
    }

    pub fn object_reference(&self) -> &AcquisitionObjectReference {
        &self.payload.artifact.object
    }

    pub fn canonical_envelope_sha256(&self) -> &str {
        &self.envelope_sha256
    }

    pub fn was_replay(&self) -> bool {
        self.was_replay
    }
}

#[derive(Debug, Clone)]
pub struct VerifiedCollectorKeyRegistry {
    payload: CollectorKeyRegistryPayload,
    registry_sha256: String,
    root_key_id: String,
    next_checkpoint: CollectorKeyRegistryCheckpoint,
    was_replay: bool,
}

impl VerifiedCollectorKeyRegistry {
    pub fn payload(&self) -> &CollectorKeyRegistryPayload {
        &self.payload
    }

    pub fn registry_sha256(&self) -> &str {
        &self.registry_sha256
    }

    pub fn root_key_id(&self) -> &str {
        &self.root_key_id
    }

    pub fn next_checkpoint(&self) -> &CollectorKeyRegistryCheckpoint {
        &self.next_checkpoint
    }

    /// Exact idempotent replay of the current registry checkpoint.
    /// Güncel registry checkpoint'inin kesin idempotent tekrarıdır.
    pub fn was_replay(&self) -> bool {
        self.was_replay
    }
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VerifiedAcquisition {
    /// SHA-256 of the signed canonical envelope payload. This is the stream-chain
    /// digest; it is deliberately distinct from any persistence-layer entry hash.
    /// İmzalı kanonik zarf payload'ının SHA-256 değeridir. Stream-zinciri digest'idir
    /// ve kalıcı katmanın entry hash'inden bilinçli olarak ayrıdır.
    canonical_envelope_sha256: String,
    /// Previous signed canonical envelope digest asserted by this payload.
    /// Bu payload'ın bildirdiği önceki imzalı kanonik zarf digest'idir.
    previous_envelope_sha256: Option<String>,
    /// SHA-256 of the verified canonical collector-registry payload.
    /// Doğrulanmış kanonik collector-registry payload'ının SHA-256 değeridir.
    collector_registry_canonical_sha256: String,
    /// SHA-256 of the canonicalized source-registry snapshot used for authorization.
    /// Yetkilendirmede kullanılan kanonik kaynak-registry snapshot'ının SHA-256 değeridir.
    source_registry_canonical_sha256: String,
    verified_at_unix: u64,
    /// Detached collector-signature metadata verified over the canonical payload.
    /// Kanonik payload üzerinde doğrulanan ayrık collector-imza metadatasıdır.
    collector_signature: AcquisitionSignature,
    payload: AcquisitionEnvelopePayload,
    artifact: VerifiedArtifact,
    next_checkpoint: AcquisitionCheckpoint,
    /// Exact envelope replay at the current stream checkpoint. This fresh
    /// verification's timestamp and receipt are not an idempotent database-append
    /// retry: persistence must look up and return the originally accepted row and
    /// receipt. A retry of the original transaction must reuse its exact
    /// idempotency key, registry digests, verification IDs/times, and receipt bytes.
    /// Güncel stream checkpoint'inde kesin zarf tekrarıdır. Bu yeni doğrulamanın zamanı
    /// ve makbuzu idempotent veritabanı-append tekrarı değildir: kalıcı katman ilk kabul
    /// edilen satır ile makbuzu bulup döndürmelidir. İlk transaction tekrarlanacaksa aynı
    /// idempotency key, registry digest'leri, doğrulama kimlikleri/zamanları ve makbuz
    /// baytları birebir yeniden kullanılmalıdır.
    was_replay: bool,
}

impl VerifiedAcquisition {
    pub fn canonical_envelope_sha256(&self) -> &str {
        &self.canonical_envelope_sha256
    }

    pub fn previous_envelope_sha256(&self) -> Option<&str> {
        self.previous_envelope_sha256.as_deref()
    }

    pub fn collector_registry_canonical_sha256(&self) -> &str {
        &self.collector_registry_canonical_sha256
    }

    pub fn source_registry_canonical_sha256(&self) -> &str {
        &self.source_registry_canonical_sha256
    }

    pub fn verified_at_unix(&self) -> u64 {
        self.verified_at_unix
    }

    pub fn collector_signature(&self) -> &AcquisitionSignature {
        &self.collector_signature
    }

    pub fn payload(&self) -> &AcquisitionEnvelopePayload {
        &self.payload
    }

    pub fn artifact(&self) -> &VerifiedArtifact {
        &self.artifact
    }

    pub fn next_checkpoint(&self) -> &AcquisitionCheckpoint {
        &self.next_checkpoint
    }

    pub fn was_replay(&self) -> bool {
        self.was_replay
    }
}

/// Returns canonical bytes for an externally signed collector-key registry.
/// Harici imzalanmış collector-anahtar registry'sinin kanonik baytlarını döndürür.
pub fn collector_registry_canonical_bytes(
    payload: &CollectorKeyRegistryPayload,
) -> Result<Vec<u8>, AcquisitionError> {
    validate_collector_registry_payload(payload)?;
    let mut output = Vec::with_capacity(4 * 1024);
    append_bytes(&mut output, COLLECTOR_REGISTRY_DOMAIN_V1)?;
    append_u16(&mut output, payload.schema_version)?;
    append_u64(&mut output, payload.registry_sequence)?;
    append_u64(&mut output, payload.created_at_unix)?;
    append_u64(&mut output, payload.expires_at_unix)?;
    append_optional_sha256(&mut output, payload.previous_registry_sha256.as_deref())?;
    append_string(&mut output, &payload.source_registry_canonical_sha256)?;

    append_count(&mut output, payload.collectors.len())?;
    for collector in &payload.collectors {
        append_string(&mut output, &collector.collector_id)?;
        append_u8(&mut output, collector_state_code(collector.state))?;
    }

    append_count(&mut output, payload.streams.len())?;
    for stream in &payload.streams {
        append_string(&mut output, &stream.stream_id)?;
        append_string(&mut output, &stream.collector_id)?;
        append_u8(&mut output, stream_state_code(stream.state))?;
        append_string(&mut output, &stream.source_id)?;
        append_string(&mut output, &stream.license_decision_id)?;
        append_tool(&mut output, &stream.adapter)?;
        append_string(&mut output, &stream.adapter_config_sha256)?;
        append_u8(&mut output, data_class_code(stream.data_class))?;
        append_count(&mut output, stream.allowed_store_ids.len())?;
        for store_id in &stream.allowed_store_ids {
            append_string(&mut output, store_id)?;
        }
    }

    append_count(&mut output, payload.keys.len())?;
    for key in &payload.keys {
        append_string(&mut output, &key.key_id)?;
        append_string(&mut output, &key.collector_id)?;
        append_string(&mut output, &key.public_key_hex)?;
        append_u8(&mut output, key_state_code(key.state))?;
        append_u64(&mut output, key.valid_from_unix)?;
        append_optional_u64(&mut output, key.valid_until_unix)?;
        append_optional_u64(&mut output, key.reject_signatures_from_unix)?;
        append_count(&mut output, key.allowed_stream_ids.len())?;
        for stream_id in &key.allowed_stream_ids {
            append_string(&mut output, stream_id)?;
        }
    }
    Ok(output)
}

/// Returns domain-separated canonical bytes for the source and license policy
/// snapshot. An offline registry signer can bind this digest without any private
/// signing API in the builder.
/// Kaynak ve lisans policy snapshot'ının domain-ayrımlı kanonik baytlarını döndürür.
/// Çevrimdışı registry imzalayıcısı, builder'a özel imzalama API'si eklemeden bu
/// digest'i bağlayabilir.
pub fn source_registry_canonical_bytes(
    registry: &SourceRegistry,
) -> Result<Vec<u8>, AcquisitionError> {
    if registry.sources.is_empty()
        || registry.sources.len() > MAX_SOURCE_REGISTRY_SOURCES
        || registry.license_decisions.len() > MAX_SOURCE_REGISTRY_LICENSE_DECISIONS
        || registry.sources.iter().any(|source| {
            source.allowed_adapters.len() > MAX_SOURCE_ADAPTERS
                || source.allowed_data_classes.len() > MAX_SOURCE_DATA_CLASSES
        })
        || registry
            .license_decisions
            .iter()
            .any(|decision| decision.rights.len() > MAX_LICENSE_RIGHTS)
    {
        return Err(AcquisitionError::SourceRegistryLimitExceeded);
    }
    if registry.license_decisions.iter().any(|decision| {
        !is_sql_time(decision.valid_from_unix)
            || !is_sql_time(decision.decided_at_unix)
            || decision
                .valid_until_unix
                .is_some_and(|until| !is_sql_time(until))
    }) {
        return Err(AcquisitionError::SqlIntegerOutOfRange);
    }
    registry.validate()?;
    let registry = registry.canonicalized();
    let mut output = Vec::with_capacity(4 * 1024);
    append_bytes(&mut output, SOURCE_REGISTRY_DOMAIN_V1)?;
    append_u16(&mut output, registry.schema_version)?;
    append_count(&mut output, registry.sources.len())?;
    for source in &registry.sources {
        append_string(&mut output, &source.source_id)?;
        append_string(&mut output, &source.display_name)?;
        append_u8(&mut output, source_state_code(source.state))?;
        append_u16(&mut output, source.release_priority)?;
        append_count(&mut output, source.allowed_adapters.len())?;
        for adapter in &source.allowed_adapters {
            append_tool(&mut output, adapter)?;
        }
        append_count(&mut output, source.allowed_data_classes.len())?;
        for data_class in &source.allowed_data_classes {
            append_u8(&mut output, data_class_code(*data_class))?;
        }
    }
    append_count(&mut output, registry.license_decisions.len())?;
    for decision in &registry.license_decisions {
        append_string(&mut output, &decision.decision_id)?;
        append_string(&mut output, &decision.source_id)?;
        append_string(&mut output, &decision.terms_sha256)?;
        append_u8(&mut output, license_state_code(decision.state))?;
        append_count(&mut output, decision.rights.len())?;
        for right in &decision.rights {
            append_u8(&mut output, data_right_code(*right))?;
        }
        append_u64(&mut output, decision.valid_from_unix)?;
        append_optional_u64(&mut output, decision.valid_until_unix)?;
        append_u64(&mut output, decision.decided_at_unix)?;
        append_string(&mut output, &decision.approver_id)?;
        append_string(&mut output, &decision.evidence_reference)?;
        append_optional_string(&mut output, decision.supersedes.as_deref())?;
    }
    Ok(output)
}

/// Returns the SHA-256 of `source_registry_canonical_bytes`.
/// `source_registry_canonical_bytes` çıktısının SHA-256 değerini döndürür.
pub fn source_registry_canonical_sha256(
    registry: &SourceRegistry,
) -> Result<String, AcquisitionError> {
    Ok(sha256_hex(&source_registry_canonical_bytes(registry)?))
}

/// Returns canonical bytes for an externally signed acquisition envelope.
/// Harici imzalanmış edinim zarfının kanonik baytlarını döndürür.
pub fn acquisition_canonical_bytes(
    payload: &AcquisitionEnvelopePayload,
) -> Result<Vec<u8>, AcquisitionError> {
    validate_envelope_payload(payload)?;
    let mut output = Vec::with_capacity(2 * 1024);
    append_bytes(&mut output, ACQUISITION_ENVELOPE_DOMAIN_V1)?;
    append_u16(&mut output, payload.schema_version)?;
    append_string(&mut output, &payload.collector_id)?;
    append_string(&mut output, &payload.collector_key_id)?;
    append_string(&mut output, &payload.stream_id)?;
    append_u64(&mut output, payload.stream_sequence)?;
    append_optional_sha256(&mut output, payload.previous_envelope_sha256.as_deref())?;
    append_string(&mut output, &payload.source_id)?;
    append_string(&mut output, &payload.license_decision_id)?;
    append_tool(&mut output, &payload.adapter)?;
    append_string(&mut output, &payload.adapter_config_sha256)?;
    append_u8(&mut output, data_class_code(payload.data_class))?;
    append_string(&mut output, &payload.batch_id)?;
    append_u32(&mut output, payload.batch_item_index)?;
    append_u32(&mut output, payload.batch_item_count)?;
    append_u64(&mut output, payload.collection_started_at_unix)?;
    append_u64(&mut output, payload.collection_completed_at_unix)?;
    append_u64(&mut output, payload.attested_at_unix)?;
    append_string(&mut output, &payload.artifact.upstream_record_id)?;
    append_string(&mut output, &payload.artifact.sha256)?;
    append_u64(&mut output, payload.artifact.byte_length)?;
    append_string(&mut output, &payload.artifact.object.store_id)?;
    append_string(&mut output, &payload.artifact.object.object_id)?;
    append_string(&mut output, &payload.artifact.object.version_id)?;
    Ok(output)
}

/// Verifies an offline-root-signed collector registry and advances its rollback
/// checkpoint. The caller must persist the returned checkpoint atomically.
/// Çevrimdışı-root imzalı collector registry'sini doğrular ve rollback checkpoint'ini
/// ilerletir. Çağıran, dönen checkpoint'i atomik olarak kalıcılaştırmalıdır.
pub fn verify_collector_key_registry(
    signed: &SignedCollectorKeyRegistry,
    pinned_root_public_key: [u8; 32],
    checkpoint: Option<&CollectorKeyRegistryCheckpoint>,
    verification_time_unix: u64,
) -> Result<VerifiedCollectorKeyRegistry, AcquisitionError> {
    if !is_sql_time(verification_time_unix) {
        return Err(AcquisitionError::InvalidVerificationTime);
    }
    let canonical = collector_registry_canonical_bytes(&signed.payload)?;
    if signed.payload.created_at_unix
        > verification_time_unix.saturating_add(MAX_FUTURE_CLOCK_SKEW_SECONDS)
    {
        return Err(AcquisitionError::RegistryFromFuture);
    }
    if verification_time_unix >= signed.payload.expires_at_unix {
        return Err(AcquisitionError::RegistryExpired);
    }

    let root_key = decode_verifying_key(pinned_root_public_key)?;
    let root_key_id = public_key_id(&pinned_root_public_key);
    verify_signature(&signed.signature, &root_key_id, &root_key, &canonical)?;

    let registry_sha256 = sha256_hex(&canonical);
    let was_replay =
        validate_registry_checkpoint(&signed.payload, &registry_sha256, &root_key_id, checkpoint)?;
    let next_checkpoint = CollectorKeyRegistryCheckpoint {
        registry_sequence: signed.payload.registry_sequence,
        registry_sha256: registry_sha256.clone(),
        root_key_id: root_key_id.clone(),
    };
    Ok(VerifiedCollectorKeyRegistry {
        payload: signed.payload.clone(),
        registry_sha256,
        root_key_id,
        next_checkpoint,
        was_replay,
    })
}

/// Verifies signature, policy, bindings, and checkpoint metadata before any
/// untrusted object reference is resolved.
/// Güvenilmeyen hiçbir nesne referansı çözümlenmeden önce imza, policy, bağlar ve
/// checkpoint metadatasını doğrular.
pub fn verify_acquisition_metadata(
    signed: &SignedAcquisitionEnvelope,
    collector_registry: &VerifiedCollectorKeyRegistry,
    source_registry: &SourceRegistry,
    checkpoint: Option<&AcquisitionCheckpoint>,
    verification_time_unix: u64,
) -> Result<AuthorizedAcquisition, AcquisitionError> {
    if !is_sql_time(verification_time_unix) {
        return Err(AcquisitionError::InvalidVerificationTime);
    }
    if verification_time_unix >= collector_registry.payload.expires_at_unix {
        return Err(AcquisitionError::RegistryExpired);
    }
    let canonical = acquisition_canonical_bytes(&signed.payload)?;
    validate_envelope_clock(&signed.payload, verification_time_unix)?;
    let envelope_sha256 = sha256_hex(&canonical);

    let collector = find_collector(&collector_registry.payload, &signed.payload.collector_id)?;
    if collector.state != CollectorState::Active {
        return Err(AcquisitionError::CollectorNotActive);
    }
    let stream = find_stream(&collector_registry.payload, &signed.payload.stream_id)?;
    let key = find_key(
        &collector_registry.payload,
        &signed.payload.collector_key_id,
    )?;
    authorize_collector_binding(
        &signed.payload,
        collector,
        stream,
        key,
        verification_time_unix,
    )?;

    let collector_public_key = decode_public_key_hex(&key.public_key_hex)?;
    let verifying_key = decode_verifying_key(collector_public_key)?;
    verify_signature(
        &signed.signature,
        &signed.payload.collector_key_id,
        &verifying_key,
        &canonical,
    )?;

    source_registry.validate()?;
    authorize_source_binding(
        source_registry,
        stream,
        &signed.payload,
        verification_time_unix,
    )?;
    let source_registry_sha256 = source_registry_canonical_sha256(source_registry)?;
    if source_registry_sha256 != collector_registry.payload.source_registry_canonical_sha256 {
        return Err(AcquisitionError::SourceRegistryDigestMismatch);
    }

    let (next_checkpoint, was_replay) =
        validate_acquisition_checkpoint(&signed.payload, &envelope_sha256, checkpoint)?;

    Ok(AuthorizedAcquisition {
        envelope_sha256,
        previous_envelope_sha256: signed.payload.previous_envelope_sha256.clone(),
        collector_registry_sha256: collector_registry.registry_sha256.clone(),
        source_registry_sha256,
        verified_at_unix: verification_time_unix,
        collector_signature: signed.signature.clone(),
        payload: signed.payload.clone(),
        next_checkpoint,
        was_replay,
    })
}

/// Consumes an authorized capability and verifies the exact artifact stream.
/// Yetkilendirilmiş capability'yi tüketir ve kesin artifact stream'ini doğrular.
pub fn verify_authorized_artifact<R: Read>(
    authorized: AuthorizedAcquisition,
    artifact_reader: R,
) -> Result<VerifiedAcquisition, AcquisitionError> {
    let artifact = verify_single_artifact(&authorized.payload.artifact, artifact_reader)?;
    Ok(VerifiedAcquisition {
        canonical_envelope_sha256: authorized.envelope_sha256,
        previous_envelope_sha256: authorized.previous_envelope_sha256,
        collector_registry_canonical_sha256: authorized.collector_registry_sha256,
        source_registry_canonical_sha256: authorized.source_registry_sha256,
        verified_at_unix: authorized.verified_at_unix,
        collector_signature: authorized.collector_signature,
        payload: authorized.payload,
        artifact,
        next_checkpoint: authorized.next_checkpoint,
        was_replay: authorized.was_replay,
    })
}

/// Convenience path for an already-open local reader. Production storage
/// resolvers should call `verify_acquisition_metadata`, resolve only the returned
/// capability's object reference, and then call `verify_authorized_artifact`.
/// Önceden açılmış yerel reader için kolaylık yoludur. Production depolama resolver'ı
/// `verify_acquisition_metadata` çağırmalı, yalnız dönen capability'nin nesne
/// referansını çözmeli ve ardından `verify_authorized_artifact` çağırmalıdır.
pub fn verify_acquisition<R: Read>(
    signed: &SignedAcquisitionEnvelope,
    collector_registry: &VerifiedCollectorKeyRegistry,
    source_registry: &SourceRegistry,
    checkpoint: Option<&AcquisitionCheckpoint>,
    artifact_reader: R,
    verification_time_unix: u64,
) -> Result<VerifiedAcquisition, AcquisitionError> {
    let authorized = verify_acquisition_metadata(
        signed,
        collector_registry,
        source_registry,
        checkpoint,
        verification_time_unix,
    )?;
    verify_authorized_artifact(authorized, artifact_reader)
}

/// Streams the exact artifact bytes and checks both digest and length.
/// Kesin artifact baytlarını stream eder; hem digest'i hem uzunluğu denetler.
pub fn verify_single_artifact<R: Read>(
    artifact: &AcquisitionArtifact,
    mut reader: R,
) -> Result<VerifiedArtifact, AcquisitionError> {
    validate_artifact(artifact)?;
    let mut digest = Sha256::new();
    let mut byte_length = 0_u64;
    let mut buffer = [0_u8; READ_BUFFER_BYTES];
    loop {
        let count = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(AcquisitionError::ArtifactRead(error)),
        };
        byte_length = byte_length
            .checked_add(u64::try_from(count).map_err(|_| AcquisitionError::LengthOverflow)?)
            .ok_or(AcquisitionError::LengthOverflow)?;
        if byte_length > artifact.byte_length || byte_length > MAX_ARTIFACT_BYTES {
            return Err(AcquisitionError::ArtifactSizeMismatch);
        }
        digest.update(&buffer[..count]);
    }
    if byte_length != artifact.byte_length {
        return Err(AcquisitionError::ArtifactSizeMismatch);
    }
    let actual_sha256 = hex::encode(digest.finalize());
    if actual_sha256 != artifact.sha256 {
        return Err(AcquisitionError::ArtifactDigestMismatch);
    }
    Ok(VerifiedArtifact {
        sha256: actual_sha256,
        byte_length,
        object: artifact.object.clone(),
    })
}

fn validate_collector_registry_payload(
    payload: &CollectorKeyRegistryPayload,
) -> Result<(), AcquisitionError> {
    if payload.schema_version != ACQUISITION_SCHEMA_VERSION {
        return Err(AcquisitionError::UnsupportedSchemaVersion);
    }
    if !is_sql_sequence(payload.registry_sequence)
        || !is_sql_time(payload.created_at_unix)
        || !is_sql_time(payload.expires_at_unix)
        || payload.expires_at_unix <= payload.created_at_unix
        || (payload.registry_sequence == 1) != payload.previous_registry_sha256.is_none()
        || payload
            .previous_registry_sha256
            .as_deref()
            .is_some_and(|digest| !is_lower_sha256(digest))
        || !is_lower_sha256(&payload.source_registry_canonical_sha256)
    {
        return Err(AcquisitionError::InvalidRegistryIdentity);
    }
    if payload.collectors.is_empty()
        || payload.collectors.len() > MAX_COLLECTORS
        || payload.streams.is_empty()
        || payload.streams.len() > MAX_STREAMS
        || payload.keys.is_empty()
        || payload.keys.len() > MAX_KEYS
    {
        return Err(AcquisitionError::RegistryLimitExceeded);
    }
    require_strictly_sorted(
        payload
            .collectors
            .iter()
            .map(|collector| collector.collector_id.as_str()),
    )?;
    require_strictly_sorted(
        payload
            .streams
            .iter()
            .map(|stream| stream.stream_id.as_str()),
    )?;
    require_strictly_sorted(payload.keys.iter().map(|key| key.key_id.as_str()))?;

    let mut collectors = BTreeSet::new();
    for collector in &payload.collectors {
        if !is_safe_opaque_identifier(&collector.collector_id) {
            return Err(AcquisitionError::InvalidCollector);
        }
        collectors.insert(collector.collector_id.as_str());
    }

    let mut streams = BTreeMap::new();
    for stream in &payload.streams {
        if !is_safe_opaque_identifier(&stream.stream_id)
            || !collectors.contains(stream.collector_id.as_str())
            || !is_identifier(&stream.source_id, 120)
            || !is_identifier(&stream.license_decision_id, MAX_IDENTIFIER_BYTES)
            || !valid_tool(&stream.adapter)
            || !is_lower_sha256(&stream.adapter_config_sha256)
            || stream.allowed_store_ids.is_empty()
            || stream.allowed_store_ids.len() > MAX_KEY_STREAMS
        {
            return Err(AcquisitionError::InvalidStream);
        }
        require_strictly_sorted(stream.allowed_store_ids.iter().map(String::as_str))?;
        if stream
            .allowed_store_ids
            .iter()
            .any(|store_id| !is_safe_opaque_identifier(store_id))
        {
            return Err(AcquisitionError::InvalidStream);
        }
        streams.insert(stream.stream_id.as_str(), stream);
    }

    for key in &payload.keys {
        if !is_safe_opaque_identifier(&key.key_id)
            || !collectors.contains(key.collector_id.as_str())
            || !is_lower_sha256(&key.public_key_hex)
            || !is_sql_time(key.valid_from_unix)
            || key
                .valid_until_unix
                .is_some_and(|until| !is_sql_time(until))
            || key
                .reject_signatures_from_unix
                .is_some_and(|cutoff| !is_sql_time(cutoff))
            || key
                .valid_until_unix
                .is_some_and(|until| until <= key.valid_from_unix)
            || key
                .reject_signatures_from_unix
                .is_some_and(|cutoff| cutoff < key.valid_from_unix)
            || key.allowed_stream_ids.is_empty()
            || key.allowed_stream_ids.len() > MAX_KEY_STREAMS
        {
            return Err(AcquisitionError::InvalidCollectorKey);
        }
        require_strictly_sorted(key.allowed_stream_ids.iter().map(String::as_str))?;
        let public_key = decode_public_key_hex(&key.public_key_hex)?;
        decode_verifying_key(public_key)?;
        if key.key_id != public_key_id(&public_key) {
            return Err(AcquisitionError::InvalidCollectorKey);
        }
        for stream_id in &key.allowed_stream_ids {
            let stream = streams
                .get(stream_id.as_str())
                .ok_or(AcquisitionError::InvalidCollectorKey)?;
            if stream.collector_id != key.collector_id {
                return Err(AcquisitionError::InvalidCollectorKey);
            }
        }
    }
    Ok(())
}

fn validate_envelope_payload(payload: &AcquisitionEnvelopePayload) -> Result<(), AcquisitionError> {
    if payload.schema_version != ACQUISITION_SCHEMA_VERSION {
        return Err(AcquisitionError::UnsupportedSchemaVersion);
    }
    if !is_safe_opaque_identifier(&payload.collector_id)
        || !is_safe_opaque_identifier(&payload.collector_key_id)
        || !is_safe_opaque_identifier(&payload.stream_id)
        || !is_sql_sequence(payload.stream_sequence)
        || (payload.stream_sequence == 1) != payload.previous_envelope_sha256.is_none()
        || payload
            .previous_envelope_sha256
            .as_deref()
            .is_some_and(|digest| !is_lower_sha256(digest))
        || !is_identifier(&payload.source_id, 120)
        || !is_identifier(&payload.license_decision_id, MAX_IDENTIFIER_BYTES)
        || !valid_tool(&payload.adapter)
        || !is_lower_sha256(&payload.adapter_config_sha256)
        || !is_safe_opaque_identifier(&payload.batch_id)
        || payload.batch_item_count == 0
        || payload.batch_item_index >= payload.batch_item_count
        || !is_sql_time(payload.collection_started_at_unix)
        || !is_sql_time(payload.collection_completed_at_unix)
        || !is_sql_time(payload.attested_at_unix)
        || payload.collection_completed_at_unix < payload.collection_started_at_unix
        || payload.attested_at_unix < payload.collection_completed_at_unix
        || payload
            .attested_at_unix
            .saturating_sub(payload.collection_completed_at_unix)
            > MAX_ATTESTATION_DELAY_SECONDS
    {
        return Err(AcquisitionError::InvalidEnvelope);
    }
    validate_artifact(&payload.artifact)
}

fn validate_artifact(artifact: &AcquisitionArtifact) -> Result<(), AcquisitionError> {
    if !is_hmac_sha256_surrogate(&artifact.upstream_record_id)
        || !is_lower_sha256(&artifact.sha256)
        || artifact.byte_length == 0
        || artifact.byte_length > MAX_ARTIFACT_BYTES
        || !is_safe_opaque_identifier(&artifact.object.store_id)
        || artifact.object.object_id != format!("sha256.{}", artifact.sha256)
        || !is_safe_opaque_identifier(&artifact.object.version_id)
    {
        return Err(AcquisitionError::InvalidArtifact);
    }
    Ok(())
}

fn is_hmac_sha256_surrogate(value: &str) -> bool {
    value
        .strip_prefix("hmac-sha256.")
        .is_some_and(is_lower_sha256)
}

fn validate_envelope_clock(
    payload: &AcquisitionEnvelopePayload,
    verification_time_unix: u64,
) -> Result<(), AcquisitionError> {
    if payload.attested_at_unix
        > verification_time_unix.saturating_add(MAX_FUTURE_CLOCK_SKEW_SECONDS)
    {
        return Err(AcquisitionError::EnvelopeFromFuture);
    }
    Ok(())
}

fn authorize_collector_binding(
    payload: &AcquisitionEnvelopePayload,
    collector: &CollectorDefinition,
    stream: &CollectorStreamDefinition,
    key: &CollectorKeyDefinition,
    verification_time_unix: u64,
) -> Result<(), AcquisitionError> {
    if stream.state != CollectorStreamState::Active
        || stream.collector_id != collector.collector_id
        || stream.collector_id != payload.collector_id
        || stream.source_id != payload.source_id
        || stream.license_decision_id != payload.license_decision_id
        || stream.adapter != payload.adapter
        || stream.adapter_config_sha256 != payload.adapter_config_sha256
        || stream.data_class != payload.data_class
        || !stream
            .allowed_store_ids
            .contains(&payload.artifact.object.store_id)
        || key.collector_id != payload.collector_id
        || !key.allowed_stream_ids.contains(&payload.stream_id)
    {
        return Err(AcquisitionError::CollectorBindingMismatch);
    }
    if key.state != CollectorKeyState::Active {
        return Err(AcquisitionError::CollectorKeyNotActive);
    }
    for instant in [payload.attested_at_unix, verification_time_unix] {
        if instant < key.valid_from_unix
            || key.valid_until_unix.is_some_and(|until| instant >= until)
            || key
                .reject_signatures_from_unix
                .is_some_and(|cutoff| instant >= cutoff)
        {
            return Err(AcquisitionError::CollectorKeyOutsideValidity);
        }
    }
    Ok(())
}

fn authorize_source_binding(
    registry: &SourceRegistry,
    stream: &CollectorStreamDefinition,
    payload: &AcquisitionEnvelopePayload,
    verification_time_unix: u64,
) -> Result<(), AcquisitionError> {
    let source = registry
        .source(&payload.source_id)
        .ok_or(AcquisitionError::SourceBindingMismatch)?;
    if source.state != SourceState::Active
        || stream.source_id != source.source_id
        || !source.allowed_adapters.contains(&payload.adapter)
        || !source.allowed_data_classes.contains(&payload.data_class)
    {
        return Err(AcquisitionError::SourceBindingMismatch);
    }
    let acquisition_time = payload.collection_completed_at_unix;
    let decision = registry
        .license_decision(&payload.license_decision_id)
        .ok_or(AcquisitionError::LicenseBindingMismatch)?;
    let authoritative_at_acquisition = registry
        .authoritative_license_decision(&source.source_id, acquisition_time)
        .is_some_and(|candidate| candidate.decision_id == decision.decision_id);
    if decision.source_id != source.source_id
        || decision.state != LicenseState::Approved
        || decision.decided_at_unix > acquisition_time
        || decision.valid_from_unix > acquisition_time
        || decision
            .valid_until_unix
            .is_some_and(|until| acquisition_time >= until)
        || !authoritative_at_acquisition
        || REQUIRED_ACQUISITION_RIGHTS
            .iter()
            .any(|right| !decision.rights.contains(right))
    {
        return Err(AcquisitionError::LicenseBindingMismatch);
    }
    let current = registry
        .authoritative_license_decision(&source.source_id, verification_time_unix)
        .ok_or(AcquisitionError::CurrentLicenseNotApproved)?;
    if current.state != LicenseState::Approved
        || current
            .valid_until_unix
            .is_some_and(|until| verification_time_unix >= until)
        || REQUIRED_ACQUISITION_RIGHTS
            .iter()
            .any(|right| !current.rights.contains(right))
    {
        return Err(AcquisitionError::CurrentLicenseNotApproved);
    }
    Ok(())
}

fn validate_registry_checkpoint(
    payload: &CollectorKeyRegistryPayload,
    registry_sha256: &str,
    root_key_id: &str,
    checkpoint: Option<&CollectorKeyRegistryCheckpoint>,
) -> Result<bool, AcquisitionError> {
    match checkpoint {
        None => {
            if payload.registry_sequence != 1 || payload.previous_registry_sha256.is_some() {
                return Err(AcquisitionError::RegistryCheckpointRequired);
            }
        }
        Some(checkpoint) => {
            if !is_sql_sequence(checkpoint.registry_sequence)
                || !is_lower_sha256(&checkpoint.registry_sha256)
                || !is_safe_opaque_identifier(&checkpoint.root_key_id)
            {
                return Err(AcquisitionError::InvalidCheckpoint);
            }
            if checkpoint.root_key_id != root_key_id {
                return Err(AcquisitionError::RegistryRootKeyMismatch);
            }
            if payload.registry_sequence < checkpoint.registry_sequence {
                return Err(AcquisitionError::RegistryRollbackDetected);
            }
            if payload.registry_sequence == checkpoint.registry_sequence {
                return if registry_sha256 == checkpoint.registry_sha256 {
                    Ok(true)
                } else {
                    Err(AcquisitionError::RegistryForkDetected)
                };
            }
            if checkpoint.registry_sequence == MAX_SQL_INTEGER_U64 {
                return Err(AcquisitionError::SequenceExhausted);
            }
            let expected = checkpoint
                .registry_sequence
                .checked_add(1)
                .ok_or(AcquisitionError::SequenceExhausted)?;
            if payload.registry_sequence != expected {
                return Err(AcquisitionError::RegistrySequenceGap);
            }
            if payload.previous_registry_sha256.as_deref()
                != Some(checkpoint.registry_sha256.as_str())
            {
                return Err(AcquisitionError::RegistryForkDetected);
            }
        }
    }
    Ok(false)
}

fn validate_acquisition_checkpoint(
    payload: &AcquisitionEnvelopePayload,
    envelope_sha256: &str,
    checkpoint: Option<&AcquisitionCheckpoint>,
) -> Result<(AcquisitionCheckpoint, bool), AcquisitionError> {
    let mut was_replay = false;
    match checkpoint {
        None => {
            if payload.stream_sequence != 1 || payload.previous_envelope_sha256.is_some() {
                return Err(AcquisitionError::AcquisitionCheckpointRequired);
            }
        }
        Some(checkpoint) => {
            if !is_sql_sequence(checkpoint.stream_sequence)
                || !is_safe_opaque_identifier(&checkpoint.collector_id)
                || !is_safe_opaque_identifier(&checkpoint.stream_id)
                || !is_lower_sha256(&checkpoint.envelope_sha256)
            {
                return Err(AcquisitionError::InvalidCheckpoint);
            }
            if checkpoint.collector_id != payload.collector_id
                || checkpoint.stream_id != payload.stream_id
            {
                return Err(AcquisitionError::CheckpointStreamMismatch);
            }
            if payload.stream_sequence < checkpoint.stream_sequence {
                return Err(AcquisitionError::AcquisitionReplayDetected);
            }
            if payload.stream_sequence == checkpoint.stream_sequence {
                if envelope_sha256 == checkpoint.envelope_sha256 {
                    was_replay = true;
                } else {
                    return Err(AcquisitionError::AcquisitionForkDetected);
                }
            }
            if !was_replay {
                if checkpoint.stream_sequence == MAX_SQL_INTEGER_U64 {
                    return Err(AcquisitionError::SequenceExhausted);
                }
                let expected = checkpoint
                    .stream_sequence
                    .checked_add(1)
                    .ok_or(AcquisitionError::SequenceExhausted)?;
                if payload.stream_sequence != expected {
                    return Err(AcquisitionError::AcquisitionSequenceGap);
                }
                if payload.previous_envelope_sha256.as_deref()
                    != Some(checkpoint.envelope_sha256.as_str())
                {
                    return Err(AcquisitionError::AcquisitionForkDetected);
                }
            }
        }
    }
    Ok((
        AcquisitionCheckpoint {
            collector_id: payload.collector_id.clone(),
            stream_id: payload.stream_id.clone(),
            stream_sequence: payload.stream_sequence,
            envelope_sha256: envelope_sha256.to_owned(),
        },
        was_replay,
    ))
}

fn find_collector<'a>(
    registry: &'a CollectorKeyRegistryPayload,
    collector_id: &str,
) -> Result<&'a CollectorDefinition, AcquisitionError> {
    registry
        .collectors
        .binary_search_by(|candidate| candidate.collector_id.as_str().cmp(collector_id))
        .ok()
        .map(|index| &registry.collectors[index])
        .ok_or(AcquisitionError::UnknownCollector)
}

fn find_stream<'a>(
    registry: &'a CollectorKeyRegistryPayload,
    stream_id: &str,
) -> Result<&'a CollectorStreamDefinition, AcquisitionError> {
    registry
        .streams
        .binary_search_by(|candidate| candidate.stream_id.as_str().cmp(stream_id))
        .ok()
        .map(|index| &registry.streams[index])
        .ok_or(AcquisitionError::UnknownStream)
}

fn find_key<'a>(
    registry: &'a CollectorKeyRegistryPayload,
    key_id: &str,
) -> Result<&'a CollectorKeyDefinition, AcquisitionError> {
    registry
        .keys
        .binary_search_by(|candidate| candidate.key_id.as_str().cmp(key_id))
        .ok()
        .map(|index| &registry.keys[index])
        .ok_or(AcquisitionError::UnknownCollectorKey)
}

fn verify_signature(
    signature: &AcquisitionSignature,
    expected_key_id: &str,
    verifying_key: &VerifyingKey,
    canonical: &[u8],
) -> Result<(), AcquisitionError> {
    if signature.schema_version != ACQUISITION_SCHEMA_VERSION
        || signature.algorithm != AcquisitionSignatureAlgorithm::Ed25519
        || signature.key_id != expected_key_id
        || signature.signing_input_sha256 != sha256_hex(canonical)
        || signature.signing_input_byte_length
            != u64::try_from(canonical.len()).map_err(|_| AcquisitionError::LengthOverflow)?
        || signature.signature_hex.len() != 128
        || !signature
            .signature_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AcquisitionError::InvalidSignatureMetadata);
    }
    let mut signature_bytes = [0_u8; 64];
    hex::decode_to_slice(&signature.signature_hex, &mut signature_bytes)
        .map_err(|_| AcquisitionError::InvalidSignatureEncoding)?;
    verifying_key
        .verify_strict(canonical, &Signature::from_bytes(&signature_bytes))
        .map_err(|_| AcquisitionError::InvalidSignature)
}

fn decode_public_key_hex(value: &str) -> Result<[u8; 32], AcquisitionError> {
    if !is_lower_sha256(value) {
        return Err(AcquisitionError::InvalidPublicKey);
    }
    let mut bytes = [0_u8; 32];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| AcquisitionError::InvalidPublicKey)?;
    Ok(bytes)
}

fn decode_verifying_key(bytes: [u8; 32]) -> Result<VerifyingKey, AcquisitionError> {
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| AcquisitionError::InvalidPublicKey)?;
    if key.is_weak() {
        return Err(AcquisitionError::InvalidPublicKey);
    }
    Ok(key)
}

fn public_key_id(public_key: &[u8; 32]) -> String {
    format!("ed25519-sha256.{}", sha256_hex(public_key))
}

fn require_strictly_sorted<'a>(
    values: impl IntoIterator<Item = &'a str>,
) -> Result<(), AcquisitionError> {
    let mut previous: Option<&str> = None;
    for value in values {
        if previous.is_some_and(|candidate| candidate >= value) {
            return Err(AcquisitionError::NonCanonicalRegistryOrder);
        }
        previous = Some(value);
    }
    Ok(())
}

fn valid_tool(tool: &ToolIdentity) -> bool {
    is_identifier(&tool.tool_id, MAX_IDENTIFIER_BYTES)
        && is_identifier(&tool.version, MAX_IDENTIFIER_BYTES)
}

const fn is_sql_sequence(value: u64) -> bool {
    value > 0 && value <= MAX_SQL_INTEGER_U64
}

const fn is_sql_time(value: u64) -> bool {
    value > 0 && value <= MAX_SQL_INTEGER_U64
}

fn is_safe_opaque_identifier(value: &str) -> bool {
    value != "." && value != ".." && is_identifier(value, MAX_IDENTIFIER_BYTES)
}

fn append_tool(output: &mut Vec<u8>, tool: &ToolIdentity) -> Result<(), AcquisitionError> {
    append_string(output, &tool.tool_id)?;
    append_string(output, &tool.version)
}

fn append_string(output: &mut Vec<u8>, value: &str) -> Result<(), AcquisitionError> {
    let length = u32::try_from(value.len()).map_err(|_| AcquisitionError::LengthOverflow)?;
    append_u32(output, length)?;
    append_bytes(output, value.as_bytes())
}

fn append_optional_sha256(
    output: &mut Vec<u8>,
    value: Option<&str>,
) -> Result<(), AcquisitionError> {
    match value {
        None => append_u8(output, 0),
        Some(value) => {
            append_u8(output, 1)?;
            append_string(output, value)
        }
    }
}

fn append_optional_u64(output: &mut Vec<u8>, value: Option<u64>) -> Result<(), AcquisitionError> {
    match value {
        None => append_u8(output, 0),
        Some(value) => {
            append_u8(output, 1)?;
            append_u64(output, value)
        }
    }
}

fn append_optional_string(
    output: &mut Vec<u8>,
    value: Option<&str>,
) -> Result<(), AcquisitionError> {
    match value {
        None => append_u8(output, 0),
        Some(value) => {
            append_u8(output, 1)?;
            append_string(output, value)
        }
    }
}

fn append_count(output: &mut Vec<u8>, count: usize) -> Result<(), AcquisitionError> {
    append_u32(
        output,
        u32::try_from(count).map_err(|_| AcquisitionError::LengthOverflow)?,
    )
}

fn append_u8(output: &mut Vec<u8>, value: u8) -> Result<(), AcquisitionError> {
    append_bytes(output, &[value])
}

fn append_u16(output: &mut Vec<u8>, value: u16) -> Result<(), AcquisitionError> {
    append_bytes(output, &value.to_be_bytes())
}

fn append_u32(output: &mut Vec<u8>, value: u32) -> Result<(), AcquisitionError> {
    append_bytes(output, &value.to_be_bytes())
}

fn append_u64(output: &mut Vec<u8>, value: u64) -> Result<(), AcquisitionError> {
    append_bytes(output, &value.to_be_bytes())
}

fn append_bytes(output: &mut Vec<u8>, value: &[u8]) -> Result<(), AcquisitionError> {
    if output.len().saturating_add(value.len()) > MAX_CANONICAL_BYTES {
        return Err(AcquisitionError::CanonicalInputTooLarge);
    }
    output.extend_from_slice(value);
    Ok(())
}

const fn collector_state_code(state: CollectorState) -> u8 {
    match state {
        CollectorState::Active => 1,
        CollectorState::Suspended => 2,
        CollectorState::Revoked => 3,
    }
}

const fn stream_state_code(state: CollectorStreamState) -> u8 {
    match state {
        CollectorStreamState::Active => 1,
        CollectorStreamState::Disabled => 2,
        CollectorStreamState::Revoked => 3,
    }
}

const fn key_state_code(state: CollectorKeyState) -> u8 {
    match state {
        CollectorKeyState::Active => 1,
        CollectorKeyState::Suspended => 2,
        CollectorKeyState::Retired => 3,
        CollectorKeyState::Revoked => 4,
    }
}

const fn data_class_code(data_class: DataClass) -> u8 {
    match data_class {
        DataClass::ExactSha256 => 1,
        DataClass::FilePattern => 2,
        DataClass::NetworkIndicator => 3,
        DataClass::Metadata => 4,
    }
}

const fn source_state_code(state: SourceState) -> u8 {
    match state {
        SourceState::Active => 1,
        SourceState::Disabled => 2,
        SourceState::Revoked => 3,
    }
}

const fn license_state_code(state: LicenseState) -> u8 {
    match state {
        LicenseState::Pending => 1,
        LicenseState::Approved => 2,
        LicenseState::Rejected => 3,
        LicenseState::Suspended => 4,
        LicenseState::Expired => 5,
    }
}

const fn data_right_code(right: DataRight) -> u8 {
    match right {
        DataRight::InternalStorage => 1,
        DataRight::InternalAnalysis => 2,
        DataRight::CreateDerivedIndicators => 3,
        DataRight::RedistributeOriginal => 4,
        DataRight::RedistributeDerived => 5,
        DataRight::CommercialUse => 6,
    }
}

#[derive(Debug, Error)]
pub enum AcquisitionError {
    #[error("unsupported acquisition schema version / desteklenmeyen edinim sema surumu")]
    UnsupportedSchemaVersion,
    #[error("invalid collector registry identity / gecersiz collector registry kimligi")]
    InvalidRegistryIdentity,
    #[error("collector registry limit exceeded / collector registry siniri asildi")]
    RegistryLimitExceeded,
    #[error(
        "collector registry is not canonically ordered / collector registry kanonik sirada degil"
    )]
    NonCanonicalRegistryOrder,
    #[error("invalid collector / gecersiz collector")]
    InvalidCollector,
    #[error("invalid collector stream / gecersiz collector akisi")]
    InvalidStream,
    #[error("invalid collector key / gecersiz collector anahtari")]
    InvalidCollectorKey,
    #[error("invalid public key / gecersiz acik anahtar")]
    InvalidPublicKey,
    #[error(
        "collector registry was created in the future / collector registry gelecekte olusturulmus"
    )]
    RegistryFromFuture,
    #[error("collector registry expired / collector registry suresi dolmus")]
    RegistryExpired,
    #[error("invalid verification time / gecersiz dogrulama zamani")]
    InvalidVerificationTime,
    #[error("invalid signature metadata / gecersiz imza metadatasi")]
    InvalidSignatureMetadata,
    #[error("invalid signature encoding / gecersiz imza kodlamasi")]
    InvalidSignatureEncoding,
    #[error("signature verification failed / imza dogrulamasi basarisiz")]
    InvalidSignature,
    #[error("registry checkpoint required / registry checkpoint gerekli")]
    RegistryCheckpointRequired,
    #[error(
        "registry root key does not match checkpoint / registry root anahtari checkpoint ile eslesmiyor"
    )]
    RegistryRootKeyMismatch,
    #[error("invalid checkpoint / gecersiz checkpoint")]
    InvalidCheckpoint,
    #[error("registry rollback detected / registry geri alma algilandi")]
    RegistryRollbackDetected,
    #[error("registry replay detected / registry replay algilandi")]
    RegistryReplayDetected,
    #[error("registry fork detected / registry fork algilandi")]
    RegistryForkDetected,
    #[error("registry sequence gap / registry sira boslugu")]
    RegistrySequenceGap,
    #[error("invalid acquisition envelope / gecersiz edinim zarfi")]
    InvalidEnvelope,
    #[error("acquisition envelope is from the future / edinim zarfi gelecekten")]
    EnvelopeFromFuture,
    #[error("invalid acquisition artifact / gecersiz edinim artefakti")]
    InvalidArtifact,
    #[error("unknown collector / bilinmeyen collector")]
    UnknownCollector,
    #[error("unknown collector stream / bilinmeyen collector akisi")]
    UnknownStream,
    #[error("unknown collector key / bilinmeyen collector anahtari")]
    UnknownCollectorKey,
    #[error("collector is not active / collector etkin degil")]
    CollectorNotActive,
    #[error("collector key is not active / collector anahtari etkin degil")]
    CollectorKeyNotActive,
    #[error("collector key is outside its validity window / collector anahtari gecerlilik disinda")]
    CollectorKeyOutsideValidity,
    #[error("collector binding mismatch / collector baglantisi eslesmiyor")]
    CollectorBindingMismatch,
    #[error("source binding mismatch / kaynak baglantisi eslesmiyor")]
    SourceBindingMismatch,
    #[error("source registry digest mismatch / kaynak registry ozeti eslesmiyor")]
    SourceRegistryDigestMismatch,
    #[error("source registry limit exceeded / kaynak registry siniri asildi")]
    SourceRegistryLimitExceeded,
    #[error("license binding mismatch / lisans baglantisi eslesmiyor")]
    LicenseBindingMismatch,
    #[error("current license is not approved / guncel lisans onayli degil")]
    CurrentLicenseNotApproved,
    #[error("acquisition checkpoint required / edinim checkpoint gerekli")]
    AcquisitionCheckpointRequired,
    #[error("checkpoint belongs to another stream / checkpoint baska akisa ait")]
    CheckpointStreamMismatch,
    #[error("acquisition replay detected / edinim replay algilandi")]
    AcquisitionReplayDetected,
    #[error("acquisition fork detected / edinim fork algilandi")]
    AcquisitionForkDetected,
    #[error("acquisition sequence gap / edinim sira boslugu")]
    AcquisitionSequenceGap,
    #[error("sequence exhausted / sira numarasi tukendi")]
    SequenceExhausted,
    #[error("artifact size mismatch / artefakt boyutu eslesmiyor")]
    ArtifactSizeMismatch,
    #[error("artifact digest mismatch / artefakt ozeti eslesmiyor")]
    ArtifactDigestMismatch,
    #[error("artifact read failed / artefakt okuma basarisiz")]
    ArtifactRead(#[source] io::Error),
    #[error("canonical signing input is too large / kanonik imza girdisi cok buyuk")]
    CanonicalInputTooLarge,
    #[error("length conversion overflow / uzunluk donusumu tasmasi")]
    LengthOverflow,
    #[error("value is outside PostgreSQL bigint range / deger PostgreSQL bigint araligi disinda")]
    SqlIntegerOutOfRange,
    #[error(transparent)]
    SourceRegistry(#[from] crate::registry::RegistryError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{LicenseDecision, SourceDefinition};
    use ed25519_dalek::{Signer, SigningKey};
    use std::io::Cursor;

    const NOW: u64 = 1_700_000_100;
    const ACQUIRED: u64 = 1_700_000_010;

    fn root_key() -> SigningKey {
        SigningKey::from_bytes(&[7_u8; 32])
    }

    fn collector_key() -> SigningKey {
        SigningKey::from_bytes(&[9_u8; 32])
    }

    fn signature(key: &SigningKey, canonical: &[u8]) -> AcquisitionSignature {
        AcquisitionSignature {
            schema_version: ACQUISITION_SCHEMA_VERSION,
            algorithm: AcquisitionSignatureAlgorithm::Ed25519,
            key_id: public_key_id(&key.verifying_key().to_bytes()),
            signing_input_sha256: sha256_hex(canonical),
            signing_input_byte_length: canonical.len() as u64,
            signature_hex: hex::encode(key.sign(canonical).to_bytes()),
        }
    }

    fn registry_payload() -> CollectorKeyRegistryPayload {
        let key = collector_key();
        CollectorKeyRegistryPayload {
            schema_version: ACQUISITION_SCHEMA_VERSION,
            registry_sequence: 1,
            created_at_unix: NOW - 100,
            expires_at_unix: NOW + 1_000,
            previous_registry_sha256: None,
            source_registry_canonical_sha256: source_registry_canonical_sha256(&source_registry())
                .expect("valid source registry"),
            collectors: vec![CollectorDefinition {
                collector_id: "collector-1".into(),
                state: CollectorState::Active,
            }],
            streams: vec![CollectorStreamDefinition {
                stream_id: "clamav-hsb-stream".into(),
                collector_id: "collector-1".into(),
                state: CollectorStreamState::Active,
                source_id: "clamav".into(),
                license_decision_id: "clamav-license-v1".into(),
                adapter: ToolIdentity {
                    tool_id: "nazar-clamav-hsb".into(),
                    version: "v1".into(),
                },
                adapter_config_sha256: "a".repeat(64),
                data_class: DataClass::ExactSha256,
                allowed_store_ids: vec!["raw-store".into()],
            }],
            keys: vec![CollectorKeyDefinition {
                key_id: public_key_id(&key.verifying_key().to_bytes()),
                collector_id: "collector-1".into(),
                public_key_hex: hex::encode(key.verifying_key().to_bytes()),
                state: CollectorKeyState::Active,
                valid_from_unix: NOW - 1_000,
                valid_until_unix: Some(NOW + 500),
                reject_signatures_from_unix: None,
                allowed_stream_ids: vec!["clamav-hsb-stream".into()],
            }],
        }
    }

    fn signed_registry(payload: CollectorKeyRegistryPayload) -> SignedCollectorKeyRegistry {
        let canonical = collector_registry_canonical_bytes(&payload).expect("valid registry");
        SignedCollectorKeyRegistry {
            payload,
            signature: signature(&root_key(), &canonical),
        }
    }

    fn verified_registry() -> VerifiedCollectorKeyRegistry {
        verify_collector_key_registry(
            &signed_registry(registry_payload()),
            root_key().verifying_key().to_bytes(),
            None,
            NOW,
        )
        .expect("registry should verify")
    }

    fn source_registry() -> SourceRegistry {
        SourceRegistry {
            schema_version: crate::MODEL_SCHEMA_VERSION,
            sources: vec![SourceDefinition {
                source_id: "clamav".into(),
                display_name: "Synthetic ClamAV fixture".into(),
                state: SourceState::Active,
                release_priority: 1,
                allowed_adapters: vec![ToolIdentity {
                    tool_id: "nazar-clamav-hsb".into(),
                    version: "v1".into(),
                }],
                allowed_data_classes: vec![DataClass::ExactSha256],
            }],
            license_decisions: vec![LicenseDecision {
                decision_id: "clamav-license-v1".into(),
                source_id: "clamav".into(),
                terms_sha256: "b".repeat(64),
                state: LicenseState::Approved,
                rights: REQUIRED_ACQUISITION_RIGHTS.to_vec(),
                valid_from_unix: NOW - 1_000,
                valid_until_unix: Some(NOW + 1_000),
                decided_at_unix: NOW - 1_000,
                approver_id: "synthetic-legal".into(),
                evidence_reference: "synthetic-test-only".into(),
                supersedes: None,
            }],
        }
    }

    fn envelope_payload(bytes: &[u8]) -> AcquisitionEnvelopePayload {
        let digest = sha256_hex(bytes);
        AcquisitionEnvelopePayload {
            schema_version: ACQUISITION_SCHEMA_VERSION,
            collector_id: "collector-1".into(),
            collector_key_id: public_key_id(&collector_key().verifying_key().to_bytes()),
            stream_id: "clamav-hsb-stream".into(),
            stream_sequence: 1,
            previous_envelope_sha256: None,
            source_id: "clamav".into(),
            license_decision_id: "clamav-license-v1".into(),
            adapter: ToolIdentity {
                tool_id: "nazar-clamav-hsb".into(),
                version: "v1".into(),
            },
            adapter_config_sha256: "a".repeat(64),
            data_class: DataClass::ExactSha256,
            batch_id: "batch-1".into(),
            batch_item_index: 0,
            batch_item_count: 1,
            collection_started_at_unix: ACQUIRED - 1,
            collection_completed_at_unix: ACQUIRED,
            attested_at_unix: ACQUIRED + 1,
            artifact: AcquisitionArtifact {
                upstream_record_id: format!("hmac-sha256.{}", "d".repeat(64)),
                sha256: digest.clone(),
                byte_length: bytes.len() as u64,
                object: AcquisitionObjectReference {
                    store_id: "raw-store".into(),
                    object_id: format!("sha256.{digest}"),
                    version_id: "immutable-version-1".into(),
                },
            },
        }
    }

    fn signed_envelope(payload: AcquisitionEnvelopePayload) -> SignedAcquisitionEnvelope {
        let canonical = acquisition_canonical_bytes(&payload).expect("valid envelope");
        SignedAcquisitionEnvelope {
            payload,
            signature: signature(&collector_key(), &canonical),
        }
    }

    #[test]
    fn offline_root_signature_and_registry_checkpoint_are_verified() {
        let verified = verified_registry();
        assert_eq!(verified.next_checkpoint().registry_sequence, 1);
        assert_eq!(
            verified.root_key_id(),
            public_key_id(&root_key().verifying_key().to_bytes())
        );
    }

    #[test]
    fn registry_tampering_and_wrong_root_fail_closed() {
        let mut signed = signed_registry(registry_payload());
        signed.payload.expires_at_unix += 1;
        assert!(matches!(
            verify_collector_key_registry(
                &signed,
                root_key().verifying_key().to_bytes(),
                None,
                NOW
            ),
            Err(AcquisitionError::InvalidSignatureMetadata)
        ));
        let wrong = SigningKey::from_bytes(&[11_u8; 32]);
        assert!(
            verify_collector_key_registry(
                &signed_registry(registry_payload()),
                wrong.verifying_key().to_bytes(),
                None,
                NOW
            )
            .is_err()
        );

        let checkpoint = verified_registry().next_checkpoint().clone();
        let payload = registry_payload();
        let canonical = collector_registry_canonical_bytes(&payload).expect("registry");
        let attacker_signed = SignedCollectorKeyRegistry {
            payload,
            signature: signature(&wrong, &canonical),
        };
        assert!(matches!(
            verify_collector_key_registry(
                &attacker_signed,
                wrong.verifying_key().to_bytes(),
                Some(&checkpoint),
                NOW
            ),
            Err(AcquisitionError::RegistryRootKeyMismatch)
        ));
    }

    #[test]
    fn registry_order_is_canonical_and_unknown_json_fields_are_rejected() {
        let mut payload = registry_payload();
        payload.collectors.push(CollectorDefinition {
            collector_id: "aaa".into(),
            state: CollectorState::Active,
        });
        assert!(matches!(
            collector_registry_canonical_bytes(&payload),
            Err(AcquisitionError::NonCanonicalRegistryOrder)
        ));
        let json = serde_json::to_string(&envelope_payload(b"abc")).expect("json");
        let json = json.replacen('{', "{\"unexpected\":true,", 1);
        assert!(serde_json::from_str::<AcquisitionEnvelopePayload>(&json).is_err());
    }

    #[test]
    fn registry_replay_gap_and_fork_are_detected() {
        let first = verified_registry();
        let replay = verify_collector_key_registry(
            &signed_registry(registry_payload()),
            root_key().verifying_key().to_bytes(),
            Some(first.next_checkpoint()),
            NOW,
        )
        .expect("exact registry retry is idempotent");
        assert!(replay.was_replay());
        assert_eq!(replay.next_checkpoint(), first.next_checkpoint());

        let mut gap = registry_payload();
        gap.registry_sequence = 3;
        gap.previous_registry_sha256 = Some(first.registry_sha256().into());
        assert!(matches!(
            verify_collector_key_registry(
                &signed_registry(gap),
                root_key().verifying_key().to_bytes(),
                Some(first.next_checkpoint()),
                NOW
            ),
            Err(AcquisitionError::RegistrySequenceGap)
        ));

        let mut fork = registry_payload();
        fork.registry_sequence = 2;
        fork.previous_registry_sha256 = Some("f".repeat(64));
        assert!(matches!(
            verify_collector_key_registry(
                &signed_registry(fork),
                root_key().verifying_key().to_bytes(),
                Some(first.next_checkpoint()),
                NOW
            ),
            Err(AcquisitionError::RegistryForkDetected)
        ));
    }

    #[test]
    fn signed_envelope_and_exact_artifact_produce_next_checkpoint() {
        let bytes = b"synthetic-hsb-artifact";
        let signed = signed_envelope(envelope_payload(bytes));
        let verified = verify_acquisition(
            &signed,
            &verified_registry(),
            &source_registry(),
            None,
            Cursor::new(bytes),
            NOW,
        )
        .expect("acquisition should verify");
        assert_eq!(verified.artifact.byte_length, bytes.len() as u64);
        assert_eq!(verified.next_checkpoint.stream_sequence, 1);
        assert_eq!(
            verified.next_checkpoint.envelope_sha256,
            verified.canonical_envelope_sha256
        );
    }

    #[test]
    fn envelope_signature_binds_every_field() {
        let bytes = b"artifact";
        let mut signed = signed_envelope(envelope_payload(bytes));
        signed.payload.batch_id = "other-batch".into();
        assert!(matches!(
            verify_acquisition(
                &signed,
                &verified_registry(),
                &source_registry(),
                None,
                Cursor::new(bytes),
                NOW
            ),
            Err(AcquisitionError::InvalidSignatureMetadata)
        ));
    }

    #[test]
    fn exact_stream_adapter_config_and_license_binding_are_required() {
        let bytes = b"artifact";
        let mut payload = envelope_payload(bytes);
        payload.adapter_config_sha256 = "c".repeat(64);
        let signed = signed_envelope(payload);
        assert!(matches!(
            verify_acquisition(
                &signed,
                &verified_registry(),
                &source_registry(),
                None,
                Cursor::new(bytes),
                NOW
            ),
            Err(AcquisitionError::CollectorBindingMismatch)
        ));
    }

    #[test]
    fn metadata_capability_exposes_only_an_authorized_store_reference() {
        let bytes = b"artifact";
        let signed = signed_envelope(envelope_payload(bytes));
        let authorized = verify_acquisition_metadata(
            &signed,
            &verified_registry(),
            &source_registry(),
            None,
            NOW,
        )
        .expect("metadata should authorize before object resolution");
        assert_eq!(authorized.object_reference().store_id, "raw-store");
        verify_authorized_artifact(authorized, Cursor::new(bytes))
            .expect("authorized artifact should verify");

        let mut wrong_store = envelope_payload(bytes);
        wrong_store.artifact.object.store_id = "other-store".into();
        assert!(matches!(
            verify_acquisition_metadata(
                &signed_envelope(wrong_store),
                &verified_registry(),
                &source_registry(),
                None,
                NOW
            ),
            Err(AcquisitionError::CollectorBindingMismatch)
        ));
    }

    #[test]
    fn offline_root_binds_the_exact_source_registry_policy_digest() {
        let bytes = b"artifact";
        let mut forged = source_registry();
        forged.license_decisions[0].terms_sha256 = "c".repeat(64);
        forged.license_decisions[0]
            .rights
            .push(DataRight::CommercialUse);
        assert!(matches!(
            verify_acquisition_metadata(
                &signed_envelope(envelope_payload(bytes)),
                &verified_registry(),
                &forged,
                None,
                NOW
            ),
            Err(AcquisitionError::SourceRegistryDigestMismatch)
        ));
    }

    #[test]
    fn current_key_state_validity_and_compromise_cutoff_are_enforced() {
        for mutate in [
            |key: &mut CollectorKeyDefinition| key.state = CollectorKeyState::Suspended,
            |key: &mut CollectorKeyDefinition| key.valid_until_unix = Some(NOW),
            |key: &mut CollectorKeyDefinition| key.reject_signatures_from_unix = Some(ACQUIRED),
        ] {
            let mut payload = registry_payload();
            mutate(&mut payload.keys[0]);
            let verified = verify_collector_key_registry(
                &signed_registry(payload),
                root_key().verifying_key().to_bytes(),
                None,
                NOW,
            )
            .expect("registry signature remains valid");
            let bytes = b"artifact";
            assert!(
                verify_acquisition(
                    &signed_envelope(envelope_payload(bytes)),
                    &verified,
                    &source_registry(),
                    None,
                    Cursor::new(bytes),
                    NOW
                )
                .is_err()
            );
        }
    }

    #[test]
    fn acquisition_replay_gap_and_fork_are_detected_before_artifact_acceptance() {
        let bytes = b"artifact";
        let first_signed = signed_envelope(envelope_payload(bytes));
        let first = verify_acquisition(
            &first_signed,
            &verified_registry(),
            &source_registry(),
            None,
            Cursor::new(bytes),
            NOW,
        )
        .expect("first acquisition");
        let replay = verify_acquisition(
            &first_signed,
            &verified_registry(),
            &source_registry(),
            Some(&first.next_checkpoint),
            Cursor::new(bytes),
            NOW,
        )
        .expect("exact acquisition retry is idempotent");
        assert!(replay.was_replay);
        assert_eq!(replay.next_checkpoint, first.next_checkpoint);

        let mut gap = envelope_payload(bytes);
        gap.stream_sequence = 3;
        gap.previous_envelope_sha256 = Some(first.canonical_envelope_sha256.clone());
        assert!(matches!(
            verify_acquisition(
                &signed_envelope(gap),
                &verified_registry(),
                &source_registry(),
                Some(&first.next_checkpoint),
                Cursor::new(bytes),
                NOW
            ),
            Err(AcquisitionError::AcquisitionSequenceGap)
        ));

        let mut fork = envelope_payload(bytes);
        fork.stream_sequence = 2;
        fork.previous_envelope_sha256 = Some("f".repeat(64));
        assert!(matches!(
            verify_acquisition(
                &signed_envelope(fork),
                &verified_registry(),
                &source_registry(),
                Some(&first.next_checkpoint),
                Cursor::new(bytes),
                NOW
            ),
            Err(AcquisitionError::AcquisitionForkDetected)
        ));
    }

    #[test]
    fn artifact_append_truncation_and_digest_changes_are_rejected() {
        let artifact = envelope_payload(b"expected").artifact;
        assert!(matches!(
            verify_single_artifact(&artifact, Cursor::new(b"expected-extra")),
            Err(AcquisitionError::ArtifactSizeMismatch)
        ));
        assert!(matches!(
            verify_single_artifact(&artifact, Cursor::new(b"expect")),
            Err(AcquisitionError::ArtifactSizeMismatch)
        ));
        assert!(matches!(
            verify_single_artifact(&artifact, Cursor::new(b"mutation")),
            Err(AcquisitionError::ArtifactDigestMismatch)
        ));
    }

    #[test]
    fn source_and_current_license_fail_closed() {
        let bytes = b"artifact";
        let mut registry = source_registry();
        registry.license_decisions[0].state = LicenseState::Suspended;
        assert!(
            verify_acquisition(
                &signed_envelope(envelope_payload(bytes)),
                &verified_registry(),
                &registry,
                None,
                Cursor::new(bytes),
                NOW
            )
            .is_err()
        );
    }

    #[test]
    fn future_and_invalid_timestamp_relationships_are_rejected() {
        let bytes = b"artifact";
        let mut future = envelope_payload(bytes);
        future.collection_started_at_unix = NOW + 500;
        future.collection_completed_at_unix = NOW + 500;
        future.attested_at_unix = NOW + 500;
        assert!(matches!(
            verify_acquisition(
                &signed_envelope(future),
                &verified_registry(),
                &source_registry(),
                None,
                Cursor::new(bytes),
                NOW
            ),
            Err(AcquisitionError::EnvelopeFromFuture)
        ));

        let mut invalid = envelope_payload(bytes);
        invalid.attested_at_unix = invalid.collection_completed_at_unix - 1;
        assert!(matches!(
            acquisition_canonical_bytes(&invalid),
            Err(AcquisitionError::InvalidEnvelope)
        ));
    }

    #[test]
    fn sql_integer_overflow_and_unsafe_object_handles_are_rejected() {
        let mut sequence = envelope_payload(b"artifact");
        sequence.stream_sequence = MAX_SQL_INTEGER_U64 + 1;
        sequence.previous_envelope_sha256 = Some("d".repeat(64));
        assert!(matches!(
            acquisition_canonical_bytes(&sequence),
            Err(AcquisitionError::InvalidEnvelope)
        ));

        let mut registry = registry_payload();
        registry.registry_sequence = MAX_SQL_INTEGER_U64 + 1;
        registry.previous_registry_sha256 = Some("d".repeat(64));
        assert!(matches!(
            collector_registry_canonical_bytes(&registry),
            Err(AcquisitionError::InvalidRegistryIdentity)
        ));

        for unsafe_version in [
            ".",
            "..",
            "../../secret",
            "C:\\secret",
            "token?credential",
            "has space",
        ] {
            let mut artifact = envelope_payload(b"artifact").artifact;
            artifact.object.version_id = unsafe_version.into();
            assert!(matches!(
                verify_single_artifact(&artifact, Cursor::new(b"artifact")),
                Err(AcquisitionError::InvalidArtifact)
            ));
        }

        let mut unsafe_collector = registry_payload();
        unsafe_collector.collectors[0].collector_id = "..".into();
        assert!(matches!(
            collector_registry_canonical_bytes(&unsafe_collector),
            Err(AcquisitionError::InvalidCollector)
        ));

        let mut unsafe_envelope = envelope_payload(b"artifact");
        unsafe_envelope.stream_id = ".".into();
        assert!(matches!(
            acquisition_canonical_bytes(&unsafe_envelope),
            Err(AcquisitionError::InvalidEnvelope)
        ));

        for unsafe_record_id in [
            "provider-record-1",
            "https://provider.invalid/record?token=secret",
            "hmac-sha256.not-a-digest",
        ] {
            let mut artifact = envelope_payload(b"artifact").artifact;
            artifact.upstream_record_id = unsafe_record_id.into();
            assert!(matches!(
                verify_single_artifact(&artifact, Cursor::new(b"artifact")),
                Err(AcquisitionError::InvalidArtifact)
            ));
        }
    }

    #[test]
    fn source_registry_counts_are_bounded_before_serialization() {
        let mut registry = source_registry();
        registry.sources = vec![registry.sources[0].clone(); MAX_SOURCE_REGISTRY_SOURCES + 1];
        assert!(matches!(
            source_registry_canonical_bytes(&registry),
            Err(AcquisitionError::SourceRegistryLimitExceeded)
        ));
    }

    #[test]
    fn checked_in_source_registry_binary_vector_is_stable() {
        let source_registry: SourceRegistry = serde_json::from_str(include_str!(
            "../examples/acquisition/source-registry.synthetic.json"
        ))
        .expect("synthetic source registry");
        assert_eq!(
            source_registry_canonical_sha256(&source_registry).expect("source digest"),
            "693e986a8bdf0677c1daa17a4534c92a0844f08e7b4306b15b0995a1a69caa18"
        );
    }
}
