use ergenekon_db_builder::acquisition::{
    ACQUISITION_SCHEMA_VERSION, AcquisitionCheckpoint, AcquisitionError,
    CollectorKeyRegistryCheckpoint, SignedAcquisitionEnvelope, SignedCollectorKeyRegistry,
    VerifiedAcquisition, verify_acquisition_metadata, verify_authorized_artifact,
    verify_collector_key_registry,
};
use ergenekon_db_builder::clamav::{
    CLAMAV_HSB_IMPORTER_ID, CLAMAV_HSB_IMPORTER_VERSION, ClamAvHsbImportContext,
    ClamAvHsbImportError, MAX_CLAMAV_HSB_CANDIDATES, import_hsb,
};
use ergenekon_db_builder::compiler::{BuildSpec, ReleasePolicy, compile_release};
use ergenekon_db_builder::indicator::NormalizedSha256Indicator;
use ergenekon_db_builder::io::{
    BuilderIoError, JsonlLimits, MAX_BUNDLE_JSON_BYTES, MAX_PACKAGE_BYTES, MAX_SMALL_JSON_BYTES,
    open_safe_regular_input, preflight_new_outputs, read_bounded_bytes, read_bounded_json_file,
    read_bounded_jsonl_file, read_bounded_text, write_new_bytes, write_new_json,
    write_new_json_bounded, write_new_jsonl,
};
use ergenekon_db_builder::package::{
    ExternalSignature, PackageAssemblyError, assemble_external_signature, decode_public_key_hex,
    prepare_external_signing, verify_signed_package,
};
use ergenekon_db_builder::registry::{
    DataClass, DataRight, LicenseState, SourceRegistry, SourceState,
};
use ergenekon_db_builder::{CompileError, UnsignedReleaseBundle};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

const MAX_ACQUISITION_CLOCK_SKEW_SECONDS: u64 = 300;

fn main() -> ExitCode {
    match run(env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error / hata: {error}");
            eprintln!("\n{}", usage());
            ExitCode::from(2)
        }
    }
}

fn run(arguments: Vec<String>) -> Result<(), CliError> {
    let Some(command) = arguments.first().map(String::as_str) else {
        return Err(CliError::Usage("missing command / komut eksik".into()));
    };
    if matches!(command, "help" | "--help" | "-h") {
        println!("{}", usage());
        return Ok(());
    }
    let flags = parse_flags(&arguments[1..])?;
    match command {
        "compile" => compile_command(&flags),
        "prepare-signing" => prepare_signing_command(&flags),
        "assemble" => assemble_command(&flags),
        "verify" => verify_command(&flags),
        "verify-acquisition" => {
            verify_acquisition_command(&flags, AcquisitionVerificationClock::SystemClock)
        }
        "verify-acquisition-audit" => verify_acquisition_command(
            &flags,
            AcquisitionVerificationClock::OperatorSuppliedHistoricalAudit,
        ),
        "validate-registry" => validate_registry_command(&flags),
        "import-clamav-hsb" => import_clamav_hsb_command(&flags),
        unknown => Err(CliError::Usage(format!(
            "unknown command: {unknown} / bilinmeyen komut: {unknown}"
        ))),
    }
}

fn compile_command(flags: &BTreeMap<String, String>) -> Result<(), CliError> {
    require_exact_flags(flags, &["registry", "policy", "build", "indicators", "out"])?;
    let registry: SourceRegistry =
        read_bounded_json_file(flag(flags, "registry")?, MAX_SMALL_JSON_BYTES)?;
    let policy: ReleasePolicy =
        read_bounded_json_file(flag(flags, "policy")?, MAX_SMALL_JSON_BYTES)?;
    policy.validate()?;
    let build: BuildSpec = read_bounded_json_file(flag(flags, "build")?, MAX_SMALL_JSON_BYTES)?;
    let indicators: Vec<NormalizedSha256Indicator> = read_bounded_jsonl_file(
        flag(flags, "indicators")?,
        JsonlLimits::hardened(policy.maximum_input_records)?,
    )?;
    let bundle = compile_release(&registry, &policy, &build, &indicators)?;
    write_new_json_bounded(flag(flags, "out")?, &bundle, MAX_BUNDLE_JSON_BYTES)?;
    println!(
        "compiled {} signatures as release {} / {} imza {} numaralı yayın olarak derlendi",
        bundle.payload.records.len(),
        bundle.payload.release_sequence,
        bundle.payload.records.len(),
        bundle.payload.release_sequence
    );
    Ok(())
}

fn prepare_signing_command(flags: &BTreeMap<String, String>) -> Result<(), CliError> {
    require_exact_flags(
        flags,
        &["bundle", "public-key", "request-out", "signing-input-out"],
    )?;
    preflight_output_set(flags, &["signing-input-out", "request-out"])?;
    let bundle: UnsignedReleaseBundle =
        read_bounded_json_file(flag(flags, "bundle")?, MAX_BUNDLE_JSON_BYTES)?;
    let public_key = read_public_key(flag(flags, "public-key")?)?;
    let (request, signing_input) = prepare_external_signing(&bundle, public_key)?;
    // The request is the final publication marker. An orphaned signing-input file is harmless.
    write_new_bytes(flag(flags, "signing-input-out")?, &signing_input)?;
    write_new_json(flag(flags, "request-out")?, &request)?;
    println!(
        "external signing request prepared / dış imzalama isteği hazırlandı: {}",
        request.signing_input_sha256
    );
    Ok(())
}

fn assemble_command(flags: &BTreeMap<String, String>) -> Result<(), CliError> {
    require_exact_flags(
        flags,
        &[
            "bundle",
            "signature",
            "public-key",
            "package-out",
            "receipt-out",
        ],
    )?;
    preflight_output_set(flags, &["package-out", "receipt-out"])?;
    let bundle: UnsignedReleaseBundle =
        read_bounded_json_file(flag(flags, "bundle")?, MAX_BUNDLE_JSON_BYTES)?;
    let response: ExternalSignature =
        read_bounded_json_file(flag(flags, "signature")?, MAX_SMALL_JSON_BYTES)?;
    let public_key = read_public_key(flag(flags, "public-key")?)?;
    let (package, receipt) = assemble_external_signature(&bundle, &response, public_key)?;
    // The receipt is the completion marker. The package file is synchronized before its
    // atomic publication, but Windows parent-directory power-loss durability is not claimed.
    write_new_bytes(flag(flags, "package-out")?, &package)?;
    write_new_json(flag(flags, "receipt-out")?, &receipt)?;
    println!(
        "signed package verified and assembled / imzalı paket doğrulandı ve oluşturuldu: {}",
        receipt.package_sha256
    );
    Ok(())
}

fn verify_command(flags: &BTreeMap<String, String>) -> Result<(), CliError> {
    require_exact_flags(flags, &["package", "public-key"])?;
    let package = read_bounded_bytes(flag(flags, "package")?, MAX_PACKAGE_BYTES)?;
    let public_key = read_public_key(flag(flags, "public-key")?)?;
    let summary = verify_signed_package(&package, public_key)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&summary).map_err(CliError::Json)?
    );
    Ok(())
}

fn verify_acquisition_command(
    flags: &BTreeMap<String, String>,
    verification_clock: AcquisitionVerificationClock,
) -> Result<(), CliError> {
    let common_flags = [
        "collector-registry",
        "collector-registry-checkpoint",
        "collector-root-public-key",
        "source-registry",
        "acquisition-envelope",
        "acquisition-checkpoint",
        "artifact",
        "out",
    ];
    match verification_clock {
        AcquisitionVerificationClock::SystemClock => require_exact_flags(flags, &common_flags)?,
        AcquisitionVerificationClock::OperatorSuppliedHistoricalAudit => {
            let mut audit_flags = common_flags.to_vec();
            audit_flags.push("audit-at-unix");
            require_exact_flags(flags, &audit_flags)?;
        }
    }
    preflight_output_set(flags, &["out"])?;

    let signed_collector_registry: SignedCollectorKeyRegistry =
        read_bounded_json_file(flag(flags, "collector-registry")?, MAX_SMALL_JSON_BYTES)?;
    let collector_registry_checkpoint: Option<CollectorKeyRegistryCheckpoint> =
        read_bounded_json_file(
            flag(flags, "collector-registry-checkpoint")?,
            MAX_SMALL_JSON_BYTES,
        )?;
    let source_registry: SourceRegistry =
        read_bounded_json_file(flag(flags, "source-registry")?, MAX_SMALL_JSON_BYTES)?;
    let signed_acquisition: SignedAcquisitionEnvelope =
        read_bounded_json_file(flag(flags, "acquisition-envelope")?, MAX_SMALL_JSON_BYTES)?;
    let acquisition_checkpoint: Option<AcquisitionCheckpoint> =
        read_bounded_json_file(flag(flags, "acquisition-checkpoint")?, MAX_SMALL_JSON_BYTES)?;
    let verified_at_unix = match verification_clock {
        AcquisitionVerificationClock::SystemClock => current_unix_time()?,
        AcquisitionVerificationClock::OperatorSuppliedHistoricalAudit => {
            flag(flags, "audit-at-unix")?
                .parse::<u64>()
                .ok()
                .filter(|value| *value > 0)
                .ok_or(CliError::InvalidUnixTimestamp)?
        }
    };
    let root_public_key = read_public_key(flag(flags, "collector-root-public-key")?)?;

    let verified_collector_registry = verify_collector_key_registry(
        &signed_collector_registry,
        root_public_key,
        collector_registry_checkpoint.as_ref(),
        verified_at_unix,
    )?;
    // Authorize every signed reference before the local artifact path is opened.
    // Yerel artifact yolu açılmadan önce bütün imzalı referansları yetkilendir.
    let authorized = verify_acquisition_metadata(
        &signed_acquisition,
        &verified_collector_registry,
        &source_registry,
        acquisition_checkpoint.as_ref(),
        verified_at_unix,
    )?;
    let artifact = open_safe_regular_input(flag(flags, "artifact")?)?;
    let acquisition = verify_authorized_artifact(authorized, artifact)?;
    let canonical_envelope_sha256 = acquisition.canonical_envelope_sha256().to_owned();
    let persistence_directive =
        AcquisitionPersistenceDirective::for_result(verification_clock, acquisition.was_replay());
    let receipt = AcquisitionVerificationReceipt {
        schema_version: ACQUISITION_SCHEMA_VERSION,
        verification_clock,
        persistence_directive,
        collector_registry_was_replay: verified_collector_registry.was_replay(),
        collector_registry_checkpoint: verified_collector_registry.next_checkpoint().clone(),
        acquisition,
    };
    write_new_json_bounded(flag(flags, "out")?, &receipt, MAX_SMALL_JSON_BYTES)?;
    let clock_notice = match verification_clock {
        AcquisitionVerificationClock::SystemClock => "system clock / sistem saati",
        AcquisitionVerificationClock::OperatorSuppliedHistoricalAudit => {
            "historical audit only / yalnız tarihsel denetim"
        }
    };
    println!(
        "acquisition preflight verified ({clock_notice}); transactional acceptance is still required / edinim ön doğrulaması tamamlandı ({clock_notice}); transaction ile kabul hâlâ gerekli: {canonical_envelope_sha256}"
    );
    Ok(())
}

fn validate_registry_command(flags: &BTreeMap<String, String>) -> Result<(), CliError> {
    require_exact_flags(flags, &["registry"])?;
    let registry: SourceRegistry =
        read_bounded_json_file(flag(flags, "registry")?, MAX_SMALL_JSON_BYTES)?;
    registry.validate()?;
    println!(
        "source registry is valid / kaynak kaydı geçerli: {} sources / {} kaynak",
        registry.sources.len(),
        registry.sources.len()
    );
    Ok(())
}

fn import_clamav_hsb_command(flags: &BTreeMap<String, String>) -> Result<(), CliError> {
    require_exact_flags(
        flags,
        &[
            "input",
            "registry",
            "source-id",
            "license-decision-id",
            "acquired-at-unix",
            "candidates-out",
            "report-out",
        ],
    )?;
    let input_path = Path::new(flag(flags, "input")?);
    if !input_path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("hsb"))
    {
        return Err(CliError::ClamAvExtension);
    }
    let acquired_at_unix = flag(flags, "acquired-at-unix")?
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or(CliError::InvalidUnixTimestamp)?;
    let authorization_time = current_unix_time()?;
    validate_acquisition_clock(acquired_at_unix, authorization_time)?;
    preflight_output_set(flags, &["candidates-out", "report-out"])?;
    let registry: SourceRegistry =
        read_bounded_json_file(flag(flags, "registry")?, MAX_SMALL_JSON_BYTES)?;
    registry.validate()?;
    authorize_clamav_import(
        &registry,
        flag(flags, "source-id")?,
        flag(flags, "license-decision-id")?,
        acquired_at_unix,
        authorization_time,
    )?;
    let artifact = open_safe_regular_input(input_path)?;
    let context = ClamAvHsbImportContext {
        source_id: flag(flags, "source-id")?.to_owned(),
        license_decision_id: flag(flags, "license-decision-id")?.to_owned(),
        acquired_at_unix,
    };
    let imported = import_hsb(&context, artifact)?;
    let candidates: Vec<NormalizedSha256Indicator> = imported
        .candidates
        .into_iter()
        .map(|candidate| candidate.indicator)
        .collect();
    let limits = JsonlLimits::hardened(MAX_CLAMAV_HSB_CANDIDATES)?;
    write_new_jsonl(flag(flags, "candidates-out")?, &candidates, limits)?;

    let skipped = BTreeMap::from([
        (
            "commentLines".to_owned(),
            imported.skip_counters.comment_lines,
        ),
        ("md5Records".to_owned(), imported.skip_counters.md5_records),
        (
            "sha1Records".to_owned(),
            imported.skip_counters.sha1_records,
        ),
        (
            "wildcardSizeRecords".to_owned(),
            imported.skip_counters.wildcard_size_records,
        ),
        (
            "functionalityLevelRecords".to_owned(),
            imported.skip_counters.functionality_level_records,
        ),
        (
            "duplicateRecords".to_owned(),
            imported.skip_counters.duplicate_records,
        ),
    ]);
    let report = ClamAvImportReport {
        schema_version: 1,
        source_id: context.source_id,
        license_decision_id: context.license_decision_id,
        acquired_at_unix,
        source_artifact_sha256: imported.source_artifact_sha256,
        source_artifact_size: imported.source_artifact_size,
        physical_line_count: imported.physical_line_count,
        data_record_count: imported.data_record_count,
        candidate_count: candidates.len() as u64,
        skipped,
    };
    // The report is the completion marker; candidates without this report are orphaned.
    write_new_json(flag(flags, "report-out")?, &report)?;
    println!(
        "imported {} quarantined candidates; none are release-approved / {} karantina adayı içe aktarıldı; hiçbiri yayın için onaylı değil",
        candidates.len(),
        candidates.len()
    );
    Ok(())
}

fn authorize_clamav_import(
    registry: &SourceRegistry,
    source_id: &str,
    license_decision_id: &str,
    acquired_at_unix: u64,
    authorization_time: u64,
) -> Result<(), CliError> {
    let source = registry
        .source(source_id)
        .ok_or(CliError::ClamAvImportAuthorization)?;
    let decision = registry
        .license_decision(license_decision_id)
        .ok_or(CliError::ClamAvImportAuthorization)?;
    let required_rights = [
        DataRight::InternalStorage,
        DataRight::InternalAnalysis,
        DataRight::CreateDerivedIndicators,
    ];
    let authoritative = registry
        .authoritative_license_decision(source_id, acquired_at_unix)
        .is_some_and(|candidate| candidate.decision_id == decision.decision_id);
    let current_decision_is_approved = registry
        .authoritative_license_decision(source_id, authorization_time)
        .is_some_and(|current| {
            current.state == LicenseState::Approved
                && current
                    .valid_until_unix
                    .is_none_or(|until| authorization_time < until)
                && required_rights
                    .iter()
                    .all(|right| current.rights.contains(right))
        });
    if source.state != SourceState::Active
        || !source.allowed_adapters.iter().any(|adapter| {
            adapter.tool_id == CLAMAV_HSB_IMPORTER_ID
                && adapter.version == CLAMAV_HSB_IMPORTER_VERSION
        })
        || !source
            .allowed_data_classes
            .contains(&DataClass::ExactSha256)
        || decision.source_id != source.source_id
        || decision.state != LicenseState::Approved
        || decision.decided_at_unix > acquired_at_unix
        || decision.valid_from_unix > acquired_at_unix
        || decision
            .valid_until_unix
            .is_some_and(|until| acquired_at_unix >= until)
        || !authoritative
        || !current_decision_is_approved
        || required_rights
            .iter()
            .any(|right| !decision.rights.contains(right))
    {
        return Err(CliError::ClamAvImportAuthorization);
    }
    Ok(())
}

fn current_unix_time() -> Result<u64, CliError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| CliError::InvalidSystemClock)
}

fn validate_acquisition_clock(
    acquired_at_unix: u64,
    authorization_time: u64,
) -> Result<(), CliError> {
    if acquired_at_unix > authorization_time.saturating_add(MAX_ACQUISITION_CLOCK_SKEW_SECONDS) {
        return Err(CliError::FutureAcquisitionTimestamp);
    }
    Ok(())
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct ClamAvImportReport {
    schema_version: u16,
    source_id: String,
    license_decision_id: String,
    acquired_at_unix: u64,
    source_artifact_sha256: String,
    source_artifact_size: u64,
    physical_line_count: u64,
    data_record_count: u64,
    candidate_count: u64,
    skipped: BTreeMap<String, u64>,
}

/// Networkless verification receipt. It is evidence for the private ingestion
/// transaction, not a database commit or a maliciousness decision.
/// Ağsız doğrulama makbuzudur; veritabanı commit'i veya zararlılık kararı değildir.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct AcquisitionVerificationReceipt {
    schema_version: u16,
    verification_clock: AcquisitionVerificationClock,
    /// Historical audit output is never persistence-eligible. `append_candidate`
    /// still requires the private atomic transaction. A replay must retrieve the
    /// original acceptance; this fresh receipt cannot replace the committed receipt.
    /// Tarihsel audit çıktısı asla kalıcılık girdisi olamaz. `append_candidate` yine özel
    /// atomik transaction gerektirir. Replay ilk kabulü getirmelidir; bu yeni makbuz
    /// transaction'a bağlanmış ilk makbuzun yerini alamaz.
    persistence_directive: AcquisitionPersistenceDirective,
    collector_registry_was_replay: bool,
    collector_registry_checkpoint: CollectorKeyRegistryCheckpoint,
    acquisition: VerifiedAcquisition,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum AcquisitionVerificationClock {
    SystemClock,
    OperatorSuppliedHistoricalAudit,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum AcquisitionPersistenceDirective {
    AppendCandidate,
    LookupExistingAcceptance,
    HistoricalAuditOnly,
}

impl AcquisitionPersistenceDirective {
    const fn for_result(clock: AcquisitionVerificationClock, was_replay: bool) -> Self {
        match (clock, was_replay) {
            (AcquisitionVerificationClock::OperatorSuppliedHistoricalAudit, _) => {
                Self::HistoricalAuditOnly
            }
            (AcquisitionVerificationClock::SystemClock, true) => Self::LookupExistingAcceptance,
            (AcquisitionVerificationClock::SystemClock, false) => Self::AppendCandidate,
        }
    }
}

fn parse_flags(arguments: &[String]) -> Result<BTreeMap<String, String>, CliError> {
    if !arguments.len().is_multiple_of(2) {
        return Err(CliError::Usage(
            "every flag requires one value / her bayrak bir değer gerektirir".into(),
        ));
    }
    let mut flags = BTreeMap::new();
    for pair in arguments.chunks_exact(2) {
        let name = pair[0].strip_prefix("--").ok_or_else(|| {
            CliError::Usage(format!(
                "expected --flag, found {} / --bayrak bekleniyordu, {} bulundu",
                pair[0], pair[0]
            ))
        })?;
        if name.is_empty() || pair[1].is_empty() {
            return Err(CliError::Usage(
                "empty flag or value / boş bayrak veya değer".into(),
            ));
        }
        if flags.insert(name.to_owned(), pair[1].clone()).is_some() {
            return Err(CliError::Usage(format!(
                "duplicate flag: --{name} / yinelenen bayrak: --{name}"
            )));
        }
    }
    Ok(flags)
}

fn require_exact_flags(
    flags: &BTreeMap<String, String>,
    expected: &[&str],
) -> Result<(), CliError> {
    let expected: BTreeSet<&str> = expected.iter().copied().collect();
    let actual: BTreeSet<&str> = flags.keys().map(String::as_str).collect();
    if actual != expected {
        return Err(CliError::Usage(format!(
            "required flags: {} / gerekli bayraklar: {}",
            expected
                .iter()
                .map(|name| format!("--{name}"))
                .collect::<Vec<_>>()
                .join(", "),
            expected
                .iter()
                .map(|name| format!("--{name}"))
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    Ok(())
}

fn flag<'a>(flags: &'a BTreeMap<String, String>, name: &str) -> Result<&'a str, CliError> {
    flags
        .get(name)
        .map(String::as_str)
        .ok_or_else(|| CliError::Usage(format!("missing --{name} / --{name} eksik")))
}

fn preflight_output_set(flags: &BTreeMap<String, String>, names: &[&str]) -> Result<(), CliError> {
    let paths = names
        .iter()
        .map(|name| flag(flags, name).map(PathBuf::from))
        .collect::<Result<Vec<_>, _>>()?;
    let path_references = paths.iter().map(PathBuf::as_path).collect::<Vec<_>>();
    match preflight_new_outputs(&path_references) {
        Err(BuilderIoError::DuplicateOutputPath(_)) => return Err(CliError::OutputPathsAlias),
        Err(error) => return Err(error.into()),
        Ok(()) => {}
    }

    let mut identities = BTreeSet::new();
    for (name, path) in names.iter().zip(&paths) {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent = fs::canonicalize(parent)
            .map_err(|error| CliError::OutputPreflight(format!("--{name}: {error}")))?;
        let file_name = path
            .file_name()
            .ok_or_else(|| CliError::OutputPreflight(format!("--{name}")))?;
        let identity = output_identity(parent.join(file_name));
        if !identities.insert(identity) {
            return Err(CliError::OutputPathsAlias);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn output_identity(path: PathBuf) -> String {
    path.to_string_lossy().to_ascii_lowercase()
}

#[cfg(not(windows))]
fn output_identity(path: PathBuf) -> String {
    path.to_string_lossy().into_owned()
}

fn read_public_key(path: &str) -> Result<[u8; 32], CliError> {
    Ok(decode_public_key_hex(&read_bounded_text(path, 256)?)?)
}

fn usage() -> &'static str {
    "Ergenekon database builder / Ergenekon veritabanı derleyicisi

Commands / Komutlar:
  compile --registry <json> --policy <json> --build <json> --indicators <jsonl> --out <bundle.json>
  prepare-signing --bundle <json> --public-key <hex-file> --request-out <json> --signing-input-out <bin>
  assemble --bundle <json> --signature <json> --public-key <hex-file> --package-out <etdb> --receipt-out <json>
  verify --package <etdb> --public-key <hex-file>
  verify-acquisition --collector-registry <signed.json> --collector-registry-checkpoint <json-or-null> --collector-root-public-key <hex-file> --source-registry <json> --acquisition-envelope <signed.json> --acquisition-checkpoint <json-or-null> --artifact <file> --out <receipt.json>
  verify-acquisition-audit --collector-registry <signed.json> --collector-registry-checkpoint <json-or-null> --collector-root-public-key <hex-file> --source-registry <json> --acquisition-envelope <signed.json> --acquisition-checkpoint <json-or-null> --artifact <file> --audit-at-unix <seconds> --out <receipt.json>
  validate-registry --registry <json>
  import-clamav-hsb --input <file.hsb> --registry <json> --source-id <id> --license-decision-id <id> --acquired-at-unix <seconds> --candidates-out <jsonl> --report-out <json>

Outputs are never overwritten. This tool has no network client and no private-key API.
An acquisition receipt is a networkless preflight result; only the private atomic
ingestion transaction may accept it and advance a protected checkpoint.
The normal command uses the system clock. The explicit historical-audit command is
non-authoritative and must never be submitted for live transactional acceptance.
For multi-file commands, request, receipt, or report is the final completion marker;
an earlier orphan file must not be consumed.
Çıktıların üzerine yazılmaz. Bu araçta ağ istemcisi veya özel anahtar API'si yoktur.
Edinim makbuzu ağsız bir ön doğrulama sonucudur; onu yalnız özel atomik ingestion
transaction'ı kabul edebilir ve korumalı checkpoint'i ilerletebilir.
Normal komut sistem saatini kullanır. Açık tarihsel-denetim komutu yetkili değildir ve
canlı transaction kabulüne asla gönderilmemelidir.
Çok dosyalı komutlarda request, receipt veya report son tamamlanma işaretidir;
daha önce oluşmuş tek başına dosya kullanılmamalıdır."
}

#[derive(Debug, Error)]
enum CliError {
    #[error("{0}")]
    Usage(String),
    #[error(transparent)]
    Io(#[from] BuilderIoError),
    #[error(transparent)]
    Compile(#[from] CompileError),
    #[error(transparent)]
    Package(#[from] PackageAssemblyError),
    #[error(transparent)]
    Registry(#[from] ergenekon_db_builder::RegistryError),
    #[error(transparent)]
    Acquisition(#[from] AcquisitionError),
    #[error(transparent)]
    ClamAv(#[from] ClamAvHsbImportError),
    #[error(
        "ClamAV input must have the exact .hsb extension / ClamAV girdisi tam .hsb uzantısına sahip olmalı"
    )]
    ClamAvExtension,
    #[error("invalid nonzero Unix timestamp / geçersiz sıfır olmayan Unix zaman damgası")]
    InvalidUnixTimestamp,
    #[error("system clock is before the Unix epoch / sistem saati Unix başlangıcından önce")]
    InvalidSystemClock,
    #[error(
        "acquisition time is unreasonably far in the future / edinme zamanı makul sınırın ötesinde gelecekte"
    )]
    FutureAcquisitionTimestamp,
    #[error(
        "ClamAV source or license is not approved for internal import / ClamAV kaynagi veya lisansi dahili ice aktarma icin onayli degil"
    )]
    ClamAvImportAuthorization,
    #[error("output paths alias each other / çıktı yolları aynı dosyaya işaret ediyor")]
    OutputPathsAlias,
    #[error("output preflight failed: {0} / çıktı ön denetimi başarısız: {0}")]
    OutputPreflight(String),
    #[error("JSON output failure / JSON çıktı hatası")]
    Json(#[source] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use ergenekon_db_builder::registry::{LicenseDecision, SourceDefinition, ToolIdentity};

    #[test]
    fn duplicate_and_unknown_flags_are_not_accepted() {
        let duplicate = vec![
            "--package".to_owned(),
            "first".to_owned(),
            "--package".to_owned(),
            "second".to_owned(),
        ];
        assert!(parse_flags(&duplicate).is_err());

        let flags = BTreeMap::from([
            ("package".to_owned(), "package.etdb".to_owned()),
            ("unexpected".to_owned(), "value".to_owned()),
        ]);
        assert!(require_exact_flags(&flags, &["package", "public-key"]).is_err());
    }

    #[test]
    fn clamav_import_requires_explicit_internal_rights() {
        let mut registry = SourceRegistry {
            schema_version: 1,
            sources: vec![SourceDefinition {
                source_id: "clamav".into(),
                display_name: "ClamAV".into(),
                state: SourceState::Active,
                release_priority: 1,
                allowed_adapters: vec![ToolIdentity {
                    tool_id: CLAMAV_HSB_IMPORTER_ID.into(),
                    version: CLAMAV_HSB_IMPORTER_VERSION.into(),
                }],
                allowed_data_classes: vec![DataClass::ExactSha256],
            }],
            license_decisions: vec![LicenseDecision {
                decision_id: "clamav-license".into(),
                source_id: "clamav".into(),
                terms_sha256: "a".repeat(64),
                state: LicenseState::Approved,
                rights: vec![
                    DataRight::InternalStorage,
                    DataRight::InternalAnalysis,
                    DataRight::CreateDerivedIndicators,
                ],
                valid_from_unix: 1,
                valid_until_unix: None,
                decided_at_unix: 1,
                approver_id: "reviewer".into(),
                evidence_reference: "license-evidence".into(),
                supersedes: None,
            }],
        };
        registry.validate().expect("registry should be valid");
        authorize_clamav_import(&registry, "clamav", "clamav-license", 10, 10)
            .expect("complete internal rights should authorize import");

        let mut revoked = registry.clone();
        let mut successor = revoked.license_decisions[0].clone();
        successor.decision_id = "clamav-license-v2".into();
        successor.state = LicenseState::Suspended;
        successor.decided_at_unix = 20;
        successor.valid_from_unix = 20;
        successor.supersedes = Some("clamav-license".into());
        revoked.license_decisions.push(successor);
        revoked
            .validate()
            .expect("revocation history should be linear");
        assert!(matches!(
            authorize_clamav_import(&revoked, "clamav", "clamav-license", 10, 30),
            Err(CliError::ClamAvImportAuthorization)
        ));

        registry.license_decisions[0]
            .rights
            .retain(|right| *right != DataRight::InternalAnalysis);
        assert!(matches!(
            authorize_clamav_import(&registry, "clamav", "clamav-license", 10, 10),
            Err(CliError::ClamAvImportAuthorization)
        ));
    }

    #[test]
    fn future_acquisition_time_is_bounded() {
        assert!(matches!(
            validate_acquisition_clock(1_301, 1_000),
            Err(CliError::FutureAcquisitionTimestamp)
        ));
        validate_acquisition_clock(1_300, 1_000).expect("configured clock skew should pass");
    }

    #[test]
    fn replay_receipt_requires_existing_acceptance_lookup() {
        assert_eq!(
            AcquisitionPersistenceDirective::for_result(
                AcquisitionVerificationClock::SystemClock,
                false
            ),
            AcquisitionPersistenceDirective::AppendCandidate
        );
        assert_eq!(
            AcquisitionPersistenceDirective::for_result(
                AcquisitionVerificationClock::SystemClock,
                true
            ),
            AcquisitionPersistenceDirective::LookupExistingAcceptance
        );
        for was_replay in [false, true] {
            assert_eq!(
                AcquisitionPersistenceDirective::for_result(
                    AcquisitionVerificationClock::OperatorSuppliedHistoricalAudit,
                    was_replay
                ),
                AcquisitionPersistenceDirective::HistoricalAuditOnly
            );
        }
    }

    #[test]
    fn multi_output_paths_cannot_alias() {
        let root = std::env::temp_dir();
        let name = format!("ergenekon-output-{}.json", std::process::id());
        let first = root.join(&name);
        let second = root.join(".").join(name);
        let flags = BTreeMap::from([
            ("first".to_owned(), first.to_string_lossy().into_owned()),
            ("second".to_owned(), second.to_string_lossy().into_owned()),
        ]);
        assert!(matches!(
            preflight_output_set(&flags, &["first", "second"]),
            Err(CliError::OutputPathsAlias)
        ));
    }

    #[test]
    fn synthetic_acquisition_fixture_verifies_through_the_cli() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("examples")
            .join("acquisition");
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("test clock should follow the Unix epoch")
            .as_nanos();
        let output = std::env::temp_dir().join(format!(
            "ergenekon-acquisition-receipt-{}-{nonce}.json",
            std::process::id()
        ));
        let fixture_path = |name: &str| fixture.join(name).to_string_lossy().into_owned();
        let arguments = vec![
            "verify-acquisition-audit".into(),
            "--collector-registry".into(),
            fixture_path("collector-registry.synthetic.json"),
            "--collector-registry-checkpoint".into(),
            fixture_path("collector-registry-checkpoint.none.json"),
            "--collector-root-public-key".into(),
            fixture_path("root-public-key.hex"),
            "--source-registry".into(),
            fixture_path("source-registry.synthetic.json"),
            "--acquisition-envelope".into(),
            fixture_path("acquisition-envelope.synthetic.json"),
            "--acquisition-checkpoint".into(),
            fixture_path("acquisition-checkpoint.none.json"),
            "--artifact".into(),
            fixture_path("artifact.synthetic.txt"),
            "--audit-at-unix".into(),
            "1700000100".into(),
            "--out".into(),
            output.to_string_lossy().into_owned(),
        ];

        run(arguments).expect("the checked-in harmless acquisition fixture should verify");
        let receipt: serde_json::Value = serde_json::from_slice(
            &fs::read(&output).expect("verification receipt should be published"),
        )
        .expect("verification receipt should be JSON");
        assert_eq!(
            receipt["acquisition"]["canonicalEnvelopeSha256"],
            "9637928b9bfbce111dea82db4c336809311b479e140387188ee3d1cbd89bfc5e"
        );
        assert_eq!(receipt["acquisition"]["artifact"]["byteLength"], 40);
        assert_eq!(receipt["acquisition"]["wasReplay"], false);
        assert_eq!(receipt["persistenceDirective"], "historical_audit_only");
        assert_eq!(
            receipt["verificationClock"],
            "operator_supplied_historical_audit"
        );
        fs::remove_file(&output).expect("test receipt cleanup should succeed");
    }
}
