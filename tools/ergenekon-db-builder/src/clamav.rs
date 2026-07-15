//! Bounded, networkless import of ClamAV whole-file SHA-256 signatures.
//! ClamAV tam-dosya SHA-256 imzalarinin sinirli ve agsiz ice aktarimi.
//!
//! This module accepts only the text content of an already acquired `.hsb` file.
//! It does not download, verify, unpack, load, or execute CVD/CLD containers,
//! ClamAV patterns, YARA rules, or ClamAV bytecode. CVD verification and safe
//! extraction are a separate acquisition trust boundary.
//! Bu modul yalnizca onceden edinilmis bir `.hsb` dosyasinin metin icerigini
//! kabul eder. CVD/CLD kapsayicilarini, ClamAV kaliplarini, YARA kurallarini veya
//! ClamAV bytecode'unu indirmez, dogrulamaz, acmaz, yuklemez ya da calistirmaz.

use crate::indicator::{
    NormalizedSha256Indicator, SeenTimeStatus, SourceObservation, ValidationDecision,
    ValidationOutcome,
};
use crate::registry::ToolIdentity;
use crate::{MAX_DISPLAY_TEXT_BYTES, MAX_IDENTIFIER_BYTES, MODEL_SCHEMA_VERSION, is_identifier};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{self, Read};
use thiserror::Error;

pub const CLAMAV_HSB_IMPORTER_ID: &str = "ergenekon-clamav-hsb";
pub const CLAMAV_HSB_IMPORTER_VERSION: &str = "v1";
pub const MAX_CLAMAV_HSB_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_CLAMAV_HSB_LINE_BYTES: usize = 1_024;
pub const MAX_CLAMAV_HSB_CANDIDATES: usize = crate::MAX_INDICATOR_RECORDS;

const MAX_CLAMAV_DETECTION_NAME_BYTES: usize = 240;
const MAX_CLAMAV_SIZE: u64 = u32::MAX as u64 - 1;
const SHA256_HEX_BYTES: usize = 64;
const SHA1_HEX_BYTES: usize = 40;
const MD5_HEX_BYTES: usize = 32;
const READ_BUFFER_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamAvHsbImportContext {
    pub source_id: String,
    pub license_decision_id: String,
    pub acquired_at_unix: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateDisposition {
    /// A third-party label is evidence, not an Ergenekon release decision.
    /// Ucuncu taraf etiketi kanittir; Ergenekon yayin karari degildir.
    QuarantinedNeedsReview,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantinedHsbCandidate {
    pub source_line: u64,
    pub source_file_size: u32,
    pub disposition: CandidateDisposition,
    pub indicator: NormalizedSha256Indicator,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HsbSkipCounters {
    pub comment_lines: u64,
    pub md5_records: u64,
    pub sha1_records: u64,
    pub wildcard_size_records: u64,
    pub functionality_level_records: u64,
    pub duplicate_records: u64,
}

impl HsbSkipCounters {
    pub fn skipped_records(&self) -> u64 {
        self.md5_records
            + self.sha1_records
            + self.wildcard_size_records
            + self.functionality_level_records
            + self.duplicate_records
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamAvHsbImport {
    /// SHA-256 of the exact input `.hsb` bytes, including line endings.
    pub source_artifact_sha256: String,
    pub source_artifact_size: u64,
    pub physical_line_count: u64,
    pub data_record_count: u64,
    pub skip_counters: HsbSkipCounters,
    pub candidates: Vec<QuarantinedHsbCandidate>,
}

#[derive(Debug, Error)]
pub enum ClamAvHsbImportError {
    #[error("invalid import context / gecersiz ice aktarma baglami")]
    InvalidContext,
    #[error("input is empty / girdi bos")]
    EmptyArtifact,
    #[error("input exceeds the artifact byte limit / girdi artefakt bayt sinirini asiyor")]
    ArtifactTooLarge,
    #[error("line {line} exceeds the byte limit / {line}. satir bayt sinirini asiyor")]
    LineTooLong { line: u64 },
    #[error("line counter overflow / satir sayaci tasmasi")]
    LineCountOverflow,
    #[error("record limit exceeded / kayit siniri asildi")]
    RecordLimitExceeded,
    #[error(
        "CVD or CLD containers are not accepted by the HSB parser / HSB ayrishtiricisi CVD veya CLD kapsayicilarini kabul etmez"
    )]
    ContainerNotSupported,
    #[error("blank line at {line} / {line}. satir bos")]
    BlankLine { line: u64 },
    #[error(
        "line {line} is not bounded printable ASCII / {line}. satir sinirli yazdirilabilir ASCII degil"
    )]
    InvalidText { line: u64 },
    #[error("invalid HSB field count at line {line} / {line}. satirda gecersiz HSB alan sayisi")]
    InvalidFieldCount { line: u64 },
    #[error("invalid hash at line {line} / {line}. satirda gecersiz hash")]
    InvalidHash { line: u64 },
    #[error(
        "unsupported hash length at line {line} / {line}. satirda desteklenmeyen hash uzunlugu"
    )]
    UnsupportedHashLength { line: u64 },
    #[error("invalid size at line {line} / {line}. satirda gecersiz boyut")]
    InvalidSize { line: u64 },
    #[error(
        "invalid ClamAV functionality level at line {line} / {line}. satirda gecersiz ClamAV islev duzeyi"
    )]
    InvalidFunctionalityLevel { line: u64 },
    #[error(
        "wildcard size requires minimum functionality level 73 at line {line} / joker boyut {line}. satirda en az 73 islev duzeyi gerektirir"
    )]
    InvalidWildcardFunctionalityLevel { line: u64 },
    #[error("invalid detection name at line {line} / {line}. satirda gecersiz tespit adi")]
    InvalidDetectionName { line: u64 },
    #[error(
        "conflicting records for one SHA-256 at lines {first_line} and {line} / {first_line} ve {line}. satirlarda ayni SHA-256 icin celisen kayitlar"
    )]
    ConflictingSha256 { first_line: u64, line: u64 },
    #[error("input read failed / girdi okuma basarisiz")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Copy)]
struct ImportLimits {
    artifact_bytes: u64,
    line_bytes: usize,
    candidates: usize,
}

impl Default for ImportLimits {
    fn default() -> Self {
        Self {
            artifact_bytes: MAX_CLAMAV_HSB_ARTIFACT_BYTES,
            line_bytes: MAX_CLAMAV_HSB_LINE_BYTES,
            candidates: MAX_CLAMAV_HSB_CANDIDATES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedCandidate {
    sha256: String,
    file_size: u32,
    detection_name: String,
    line: u64,
}

/// Imports an `.hsb` stream without filesystem, process, or network access.
///
/// Only `SHA256:decimal-size:detection-name` records become candidates. Every
/// candidate is emitted with `NeedsReview`, which makes the release compiler
/// exclude it until a separate validation decision replaces the quarantine.
pub fn import_hsb<R: Read>(
    context: &ClamAvHsbImportContext,
    reader: R,
) -> Result<ClamAvHsbImport, ClamAvHsbImportError> {
    import_hsb_with_limits(context, reader, ImportLimits::default())
}

fn import_hsb_with_limits<R: Read>(
    context: &ClamAvHsbImportContext,
    mut reader: R,
    limits: ImportLimits,
) -> Result<ClamAvHsbImport, ClamAvHsbImportError> {
    validate_context(context)?;

    let mut artifact_hash = Sha256::new();
    let mut artifact_size = 0_u64;
    let mut physical_line_count = 0_u64;
    let mut data_record_count = 0_u64;
    let mut skips = HsbSkipCounters::default();
    let mut parsed = Vec::new();
    let mut by_digest: BTreeMap<String, usize> = BTreeMap::new();
    let mut read_buffer = [0_u8; READ_BUFFER_BYTES];
    let mut line_buffer = Vec::with_capacity(256);

    loop {
        let count = match reader.read(&mut read_buffer) {
            Ok(0) => break,
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        };
        artifact_size = artifact_size
            .checked_add(count as u64)
            .ok_or(ClamAvHsbImportError::ArtifactTooLarge)?;
        if artifact_size > limits.artifact_bytes {
            return Err(ClamAvHsbImportError::ArtifactTooLarge);
        }
        artifact_hash.update(&read_buffer[..count]);

        for byte in &read_buffer[..count] {
            if *byte == b'\n' {
                physical_line_count = physical_line_count
                    .checked_add(1)
                    .ok_or(ClamAvHsbImportError::LineCountOverflow)?;
                process_line(
                    physical_line_count,
                    &line_buffer,
                    limits,
                    &mut data_record_count,
                    &mut skips,
                    &mut parsed,
                    &mut by_digest,
                )?;
                line_buffer.clear();
            } else {
                if line_buffer.len() >= limits.line_bytes {
                    return Err(ClamAvHsbImportError::LineTooLong {
                        line: physical_line_count + 1,
                    });
                }
                line_buffer.push(*byte);
            }
        }
    }

    if artifact_size == 0 {
        return Err(ClamAvHsbImportError::EmptyArtifact);
    }
    if !line_buffer.is_empty() {
        physical_line_count = physical_line_count
            .checked_add(1)
            .ok_or(ClamAvHsbImportError::LineCountOverflow)?;
        process_line(
            physical_line_count,
            &line_buffer,
            limits,
            &mut data_record_count,
            &mut skips,
            &mut parsed,
            &mut by_digest,
        )?;
    }

    let source_artifact_sha256 = hex::encode(artifact_hash.finalize());
    let candidates = parsed
        .into_iter()
        .map(|candidate| make_quarantined_candidate(context, &source_artifact_sha256, candidate))
        .collect();

    Ok(ClamAvHsbImport {
        source_artifact_sha256,
        source_artifact_size: artifact_size,
        physical_line_count,
        data_record_count,
        skip_counters: skips,
        candidates,
    })
}

#[allow(clippy::too_many_arguments)]
fn process_line(
    line_number: u64,
    raw_line: &[u8],
    limits: ImportLimits,
    data_record_count: &mut u64,
    skips: &mut HsbSkipCounters,
    parsed: &mut Vec<ParsedCandidate>,
    by_digest: &mut BTreeMap<String, usize>,
) -> Result<(), ClamAvHsbImportError> {
    let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
    if line.is_empty() {
        return Err(ClamAvHsbImportError::BlankLine { line: line_number });
    }
    if !line
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ' || *byte == b'\t')
    {
        return Err(ClamAvHsbImportError::InvalidText { line: line_number });
    }
    if line.starts_with(b"ClamAV-VDB:") || line.starts_with(b"ClamAV-CLD:") {
        return Err(ClamAvHsbImportError::ContainerNotSupported);
    }
    if line[0] == b'#' {
        skips.comment_lines += 1;
        return Ok(());
    }

    *data_record_count = data_record_count
        .checked_add(1)
        .ok_or(ClamAvHsbImportError::RecordLimitExceeded)?;
    if *data_record_count > limits.candidates as u64 {
        return Err(ClamAvHsbImportError::RecordLimitExceeded);
    }

    let fields: Vec<&[u8]> = line.split(|byte| *byte == b':').collect();
    if !(3..=5).contains(&fields.len()) {
        return Err(ClamAvHsbImportError::InvalidFieldCount { line: line_number });
    }

    let algorithm = parse_hash_algorithm(fields[0], line_number)?;
    let minimum_flevel = fields
        .get(3)
        .map(|value| parse_flevel(value, line_number))
        .transpose()?;
    let maximum_flevel = fields
        .get(4)
        .map(|value| parse_flevel(value, line_number))
        .transpose()?;
    if minimum_flevel
        .zip(maximum_flevel)
        .is_some_and(|(minimum, maximum)| minimum > maximum)
    {
        return Err(ClamAvHsbImportError::InvalidFunctionalityLevel { line: line_number });
    }

    let wildcard_size = fields[1] == b"*";
    let file_size = if wildcard_size {
        if minimum_flevel.is_none_or(|level| level < 73) {
            return Err(ClamAvHsbImportError::InvalidWildcardFunctionalityLevel {
                line: line_number,
            });
        }
        None
    } else {
        Some(parse_size(fields[1], line_number)?)
    };
    let detection_name = parse_detection_name(fields[2], line_number)?;

    match algorithm {
        HashAlgorithm::Md5 => {
            skips.md5_records += 1;
            return Ok(());
        }
        HashAlgorithm::Sha1 => {
            skips.sha1_records += 1;
            return Ok(());
        }
        HashAlgorithm::Sha256 => {}
    }
    if wildcard_size {
        skips.wildcard_size_records += 1;
        return Ok(());
    }
    if minimum_flevel.is_some() {
        skips.functionality_level_records += 1;
        return Ok(());
    }

    let sha256 = String::from_utf8_lossy(fields[0]).to_ascii_lowercase();
    let candidate = ParsedCandidate {
        sha256: sha256.clone(),
        file_size: file_size.ok_or(ClamAvHsbImportError::InvalidSize { line: line_number })?,
        detection_name,
        line: line_number,
    };
    if let Some(index) = by_digest.get(&sha256).copied() {
        let previous = &parsed[index];
        if previous.file_size == candidate.file_size
            && previous.detection_name == candidate.detection_name
        {
            skips.duplicate_records += 1;
            return Ok(());
        }
        return Err(ClamAvHsbImportError::ConflictingSha256 {
            first_line: previous.line,
            line: line_number,
        });
    }
    if parsed.len() >= limits.candidates {
        return Err(ClamAvHsbImportError::RecordLimitExceeded);
    }
    by_digest.insert(sha256, parsed.len());
    parsed.push(candidate);
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HashAlgorithm {
    Md5,
    Sha1,
    Sha256,
}

fn parse_hash_algorithm(value: &[u8], line: u64) -> Result<HashAlgorithm, ClamAvHsbImportError> {
    if !value.iter().all(u8::is_ascii_hexdigit) {
        return Err(ClamAvHsbImportError::InvalidHash { line });
    }
    match value.len() {
        MD5_HEX_BYTES => Ok(HashAlgorithm::Md5),
        SHA1_HEX_BYTES => Ok(HashAlgorithm::Sha1),
        SHA256_HEX_BYTES => Ok(HashAlgorithm::Sha256),
        _ => Err(ClamAvHsbImportError::UnsupportedHashLength { line }),
    }
}

fn parse_size(value: &[u8], line: u64) -> Result<u32, ClamAvHsbImportError> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(ClamAvHsbImportError::InvalidSize { line });
    }
    let value = std::str::from_utf8(value)
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| (1..=MAX_CLAMAV_SIZE).contains(value))
        .ok_or(ClamAvHsbImportError::InvalidSize { line })?;
    Ok(value as u32)
}

fn parse_flevel(value: &[u8], line: u64) -> Result<u32, ClamAvHsbImportError> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(ClamAvHsbImportError::InvalidFunctionalityLevel { line });
    }
    std::str::from_utf8(value)
        .ok()
        .and_then(|value| value.parse::<u32>().ok())
        .ok_or(ClamAvHsbImportError::InvalidFunctionalityLevel { line })
}

fn parse_detection_name(value: &[u8], line: u64) -> Result<String, ClamAvHsbImportError> {
    if value.is_empty()
        || value.len() > MAX_CLAMAV_DETECTION_NAME_BYTES
        || !value
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'.' | b'_' | b'-'))
    {
        return Err(ClamAvHsbImportError::InvalidDetectionName { line });
    }
    Ok(String::from_utf8_lossy(value).into_owned())
}

fn validate_context(context: &ClamAvHsbImportContext) -> Result<(), ClamAvHsbImportError> {
    if !is_identifier(&context.source_id, 120)
        || !is_identifier(&context.license_decision_id, MAX_IDENTIFIER_BYTES)
        || context.acquired_at_unix == 0
    {
        return Err(ClamAvHsbImportError::InvalidContext);
    }
    Ok(())
}

fn make_quarantined_candidate(
    context: &ClamAvHsbImportContext,
    artifact_sha256: &str,
    candidate: ParsedCandidate,
) -> QuarantinedHsbCandidate {
    let short_artifact = &artifact_sha256[..16];
    let record_suffix = format!("{short_artifact}-{}", candidate.line);
    let evidence = format!(
        "clamav-hsb-sha256:{artifact_sha256}:line:{}",
        candidate.line
    );
    debug_assert!(evidence.len() <= MAX_DISPLAY_TEXT_BYTES);

    QuarantinedHsbCandidate {
        source_line: candidate.line,
        source_file_size: candidate.file_size,
        disposition: CandidateDisposition::QuarantinedNeedsReview,
        indicator: NormalizedSha256Indicator {
            schema_version: MODEL_SCHEMA_VERSION,
            signature_id: format!("clamav.sha256.{}", candidate.sha256),
            sha256: candidate.sha256,
            threat_name: candidate.detection_name,
            observations: vec![SourceObservation {
                observation_id: format!("clamav-observation-{record_suffix}"),
                source_id: context.source_id.clone(),
                source_record_id: format!("hsb:{artifact_sha256}:{}", candidate.line),
                license_decision_id: context.license_decision_id.clone(),
                adapter: ToolIdentity {
                    tool_id: CLAMAV_HSB_IMPORTER_ID.to_owned(),
                    version: CLAMAV_HSB_IMPORTER_VERSION.to_owned(),
                },
                transform_config_sha256: hex::encode(Sha256::digest(
                    b"ergenekon-clamav-hsb:v1:exact-sha256-only:needs-review",
                )),
                raw_artifact_sha256: artifact_sha256.to_owned(),
                acquired_at_unix: context.acquired_at_unix,
                first_seen_unix: None,
                last_seen_unix: None,
                seen_time_status: SeenTimeStatus::UpstreamNotProvided,
                seen_time_reason: Some("signature_format_has_no_seen_times".to_owned()),
            }],
            validation: ValidationDecision {
                decision_id: format!("clamav-quarantine-{record_suffix}"),
                outcome: ValidationOutcome::NeedsReview,
                confidence_basis_points: 0,
                policy_id: "clamav-hsb-quarantine".to_owned(),
                policy_version: CLAMAV_HSB_IMPORTER_VERSION.to_owned(),
                decided_at_unix: context.acquired_at_unix,
                decided_by: CLAMAV_HSB_IMPORTER_ID.to_owned(),
                reason_codes: vec!["third_party_import_needs_validation".to_owned()],
                evidence_references: vec![evidence],
            },
            release_controls: vec![],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const HASH: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn context() -> ClamAvHsbImportContext {
        ClamAvHsbImportContext {
            source_id: "clamav-official".to_owned(),
            license_decision_id: "clamav-license-v1".to_owned(),
            acquired_at_unix: 1_700_000_000,
        }
    }

    #[test]
    fn imports_sha256_as_a_quarantined_candidate() {
        let bytes = format!("# fixture\r\n{HASH}:12345:Win.Test.Agent-1\r\n");
        let result = import_hsb(&context(), Cursor::new(bytes.as_bytes()))
            .expect("valid fixture should import");

        assert_eq!(result.source_artifact_size, bytes.len() as u64);
        assert_eq!(
            result.source_artifact_sha256,
            hex::encode(Sha256::digest(bytes.as_bytes()))
        );
        assert_eq!(result.physical_line_count, 2);
        assert_eq!(result.data_record_count, 1);
        assert_eq!(result.skip_counters.comment_lines, 1);
        assert_eq!(result.candidates.len(), 1);
        let candidate = &result.candidates[0];
        assert_eq!(candidate.source_file_size, 12_345);
        assert_eq!(
            candidate.disposition,
            CandidateDisposition::QuarantinedNeedsReview
        );
        assert_eq!(candidate.indicator.sha256, HASH);
        assert_eq!(
            candidate.indicator.validation.outcome,
            ValidationOutcome::NeedsReview
        );
        candidate
            .indicator
            .validate()
            .expect("candidate model should remain valid");
    }

    #[test]
    fn uppercase_sha256_is_normalized_but_exact_artifact_hash_is_preserved() {
        let input = format!("{}:1:Win.Test.Uppercase", HASH.to_ascii_uppercase());
        let result = import_hsb(&context(), input.as_bytes()).expect("record should import");
        assert_eq!(result.candidates[0].indicator.sha256, HASH);
        assert_eq!(
            result.source_artifact_sha256,
            hex::encode(Sha256::digest(input.as_bytes()))
        );
    }

    #[test]
    fn legacy_hashes_and_supported_but_out_of_scope_forms_are_counted() {
        let input = format!(
            "{}:12:Win.Test.Md5\n{}:12:Win.Test.Sha1\n{HASH}:*:Win.Test.Wildcard:73\n{HASH}:12:Win.Test.Flevel:73\n",
            "a".repeat(MD5_HEX_BYTES),
            "b".repeat(SHA1_HEX_BYTES),
        );
        let result = import_hsb(&context(), input.as_bytes())
            .expect("unsupported records should be accounted for");
        assert!(result.candidates.is_empty());
        assert_eq!(result.data_record_count, 4);
        assert_eq!(result.skip_counters.md5_records, 1);
        assert_eq!(result.skip_counters.sha1_records, 1);
        assert_eq!(result.skip_counters.wildcard_size_records, 1);
        assert_eq!(result.skip_counters.functionality_level_records, 1);
        assert_eq!(result.skip_counters.skipped_records(), 4);
    }

    #[test]
    fn raw_cvd_is_rejected_without_unpacking_or_execution() {
        let error = import_hsb(
            &context(),
            b"ClamAV-VDB:build:1:1:1:checksum:signature:builder:1\n".as_slice(),
        )
        .expect_err("container input must fail closed");
        assert!(matches!(error, ClamAvHsbImportError::ContainerNotSupported));
    }

    #[test]
    fn pattern_and_bytecode_inputs_are_data_not_executable_content() {
        let ndb = b"Win.Trojan.Agent:0:*:41424344\n";
        assert!(matches!(
            import_hsb(&context(), ndb.as_slice()),
            Err(ClamAvHsbImportError::InvalidHash { line: 1 })
        ));

        let bytecode_like_binary = [0x00, 0xff, 0x7f, 0x01];
        assert!(matches!(
            import_hsb(&context(), bytecode_like_binary.as_slice()),
            Err(ClamAvHsbImportError::InvalidText { line: 1 })
        ));
    }

    #[test]
    fn wildcard_without_clamav_minimum_flevel_is_malformed() {
        let input = format!("{HASH}:*:Win.Test.Wildcard");
        let error =
            import_hsb(&context(), input.as_bytes()).expect_err("invalid wildcard must fail");
        assert!(matches!(
            error,
            ClamAvHsbImportError::InvalidWildcardFunctionalityLevel { line: 1 }
        ));
    }

    #[test]
    fn malformed_or_ambiguous_records_fail_the_atomic_import() {
        let bad_name = format!("{HASH}:12:Win Test Agent");
        assert!(matches!(
            import_hsb(&context(), bad_name.as_bytes()),
            Err(ClamAvHsbImportError::InvalidDetectionName { line: 1 })
        ));

        let conflict = format!("{HASH}:12:Win.Test.One\n{HASH}:13:Win.Test.Two\n");
        assert!(matches!(
            import_hsb(&context(), conflict.as_bytes()),
            Err(ClamAvHsbImportError::ConflictingSha256 {
                first_line: 1,
                line: 2
            })
        ));
    }

    #[test]
    fn identical_duplicates_are_visible_in_the_report() {
        let input = format!("{HASH}:12:Win.Test.One\n{HASH}:12:Win.Test.One\n");
        let result =
            import_hsb(&context(), input.as_bytes()).expect("exact duplicate may be collapsed");
        assert_eq!(result.candidates.len(), 1);
        assert_eq!(result.skip_counters.duplicate_records, 1);
    }

    #[test]
    fn byte_line_and_record_limits_fail_closed() {
        let small = ImportLimits {
            artifact_bytes: 8,
            line_bytes: 4,
            candidates: 1,
        };
        assert!(matches!(
            import_hsb_with_limits(&context(), b"123456789".as_slice(), small),
            Err(ClamAvHsbImportError::ArtifactTooLarge)
        ));

        let line_limited = ImportLimits {
            artifact_bytes: 1_024,
            line_bytes: 4,
            candidates: 1,
        };
        assert!(matches!(
            import_hsb_with_limits(&context(), b"12345".as_slice(), line_limited),
            Err(ClamAvHsbImportError::LineTooLong { line: 1 })
        ));

        let records = format!(
            "{}:1:A\n{}:1:B",
            "a".repeat(MD5_HEX_BYTES),
            "b".repeat(MD5_HEX_BYTES)
        );
        let record_limited = ImportLimits {
            artifact_bytes: 1_024,
            line_bytes: 128,
            candidates: 1,
        };
        assert!(matches!(
            import_hsb_with_limits(&context(), records.as_bytes(), record_limited),
            Err(ClamAvHsbImportError::RecordLimitExceeded)
        ));
    }

    #[test]
    fn blank_lines_and_non_ascii_are_rejected() {
        assert!(matches!(
            import_hsb(&context(), b"\n".as_slice()),
            Err(ClamAvHsbImportError::BlankLine { line: 1 })
        ));
        assert!(matches!(
            import_hsb(&context(), &[0xff][..]),
            Err(ClamAvHsbImportError::InvalidText { line: 1 })
        ));
    }
}
