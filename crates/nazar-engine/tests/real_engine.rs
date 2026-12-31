//! Tests with the real ClamAV and harmless signatures of our own. They run only when
//! `NAZAR_CLAMAV_ENGINE_DIR` (pinned program files) and `NAZAR_CLAMAV_DB_DIR` (official
//! signatures) are set; otherwise each prints a note and returns.
//! Gerçek ClamAV ve kendi zararsız imzalarımızla testler; yalnız iki ayar verilmişse çalışır.
//!
//! The zip fixtures hold only our own harmless text; the password is `nazar`.

use nazar_core::CancellationToken;
#[cfg(windows)]
use nazar_engine::FileErrorCode;
use nazar_engine::clamav::{
    ClamAvConfig, ClamAvEngine, ClamAvLimits, ENGINE_DIR_SETTING, EngineManifest,
    SIGNATURE_DIR_SETTING,
};
use nazar_engine::{
    CoverageCode, EngineFailure, FileOutcome, IncompleteReason, RunReport, RunStatus, ScanEngine,
    ScanRequest,
};
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const SIGNATURES: &str =
    "Nazar.Test.Body:0:*:4e415a41522d4841524d4c4553532d424f44592d4d41524b45522d3766336139316332\n";
const HASH_SIGNATURES: &str =
    "d4c9b69a140975a01cb85cf5a75a4f1dcee2135f061584e024426e7935d6790c:824:Nazar.Test.Marker\n";
const MARKED: &[u8] = b"before NAZAR-HARMLESS-BODY-MARKER-7f3a91c2 after";

struct Lab {
    root: TempDir,
    config: ClamAvConfig,
}

impl Lab {
    /// `None` when the real engine is not configured on this machine.
    fn new() -> Option<Self> {
        let (Some(engine), Some(official)) = (
            std::env::var_os(ENGINE_DIR_SETTING),
            std::env::var_os(SIGNATURE_DIR_SETTING),
        ) else {
            eprintln!("NOT RUN / ÇALIŞTIRILMADI: {ENGINE_DIR_SETTING}, {SIGNATURE_DIR_SETTING}");
            return None;
        };
        assert!(PathBuf::from(&official).is_dir());
        let root = tempfile::tempdir().unwrap();
        let signature_dir = root.path().join("signatures");
        let temp_dir = root.path().join("temp");
        fs::create_dir(&signature_dir).unwrap();
        fs::create_dir(&temp_dir).unwrap();
        fs::write(signature_dir.join("nazar.ndb"), SIGNATURES).unwrap();
        fs::write(signature_dir.join("nazar.hsb"), HASH_SIGNATURES).unwrap();
        let config = ClamAvConfig {
            engine_dir: engine.into(),
            signature_dir,
            temp_dir,
            manifest: EngineManifest::pinned().expect("pinned manifest"),
            limits: ClamAvLimits::default(),
        };
        Some(Self { root, config })
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.root.path().join(name);
        fs::write(&path, content).unwrap();
        path
    }

    fn scan(&self, files: Vec<PathBuf>) -> (RunReport, Vec<Vec<FileOutcome>>) {
        self.scan_until(files, |_| false)
    }

    fn scan_until(
        &self,
        files: Vec<PathBuf>,
        cancel_when: impl Fn(usize) -> bool,
    ) -> (RunReport, Vec<Vec<FileOutcome>>) {
        let cancellation = CancellationToken::default();
        let mut outcomes = vec![Vec::new(); files.len()];
        let request = ScanRequest {
            files,
            deadline: Instant::now() + Duration::from_secs(300),
            cancellation: cancellation.clone(),
        };
        let mut received = 0;
        let report =
            ClamAvEngine::new(self.config.clone())
                .unwrap()
                .scan(&request, &mut |result| {
                    assert!(outcomes[result.index].is_empty(), "second result");
                    outcomes[result.index] = result.outcomes;
                    received += 1;
                    if cancel_when(received) {
                        cancellation.cancel();
                    }
                });
        assert!(outcomes.iter().all(|outcome| !outcome.is_empty()));
        assert!(!report.temp_cleanup_failed);
        assert_eq!(fs::read_dir(&self.config.temp_dir).unwrap().count(), 0);
        (report, outcomes)
    }
}

fn finding(name: &str) -> FileOutcome {
    FileOutcome::Finding {
        rule_name: name.to_owned(),
        inner_path: None,
    }
}

fn encrypted() -> FileOutcome {
    FileOutcome::Coverage(CoverageCode::EncryptedContent { kind: "Zip".into() })
}

fn limit(which: &str) -> FileOutcome {
    FileOutcome::Coverage(CoverageCode::LimitExceeded {
        which: which.into(),
    })
}

#[test]
fn clean_and_marked_files_with_unusual_names() {
    let Some(lab) = Lab::new() else { return };
    let (report, outcomes) = lab.scan(vec![
        lab.file("temiz, dosya.txt", b"ordinary text"),
        lab.file("çğıİöşü ÇĞÖŞÜ.txt", b"ordinary text"),
        lab.file("işaretli ğ.bin", MARKED),
        lab.file("文件 Файл.bin", MARKED),
        lab.file("empty.txt", b""),
    ]);
    assert_eq!(report.status, RunStatus::Complete);
    let found = vec![finding("Nazar.Test.Body.UNOFFICIAL")];
    let clean = vec![FileOutcome::Clean];
    assert_eq!(
        outcomes,
        vec![clean.clone(), clean.clone(), found.clone(), found, clean]
    );
}

#[test]
fn password_protected_archives_are_coverage_issues() {
    let Some(lab) = Lab::new() else { return };
    let (report, outcomes) = lab.scan(vec![
        lab.file("a.zip", include_bytes!("fixtures/encrypted.zip")),
        lab.file(
            "b.zip",
            include_bytes!("fixtures/encrypted-beside-marker.zip"),
        ),
    ]);
    assert_eq!(report.status, RunStatus::Complete);
    assert_eq!(outcomes[0], vec![encrypted()]);
    // The detection must not hide the part that was not examined.
    assert_eq!(
        outcomes[1],
        vec![finding("Nazar.Test.Marker.UNOFFICIAL"), encrypted()]
    );
}

#[test]
fn exceeded_limits_are_coverage_issues() {
    let Some(mut lab) = Lab::new() else { return };
    lab.config.limits.max_files_per_container = 1;
    let archive = lab.file("a.zip", include_bytes!("fixtures/two-files.zip"));
    let (report, outcomes) = lab.scan(vec![archive]);
    assert_eq!(report.status, RunStatus::Complete);
    assert_eq!(outcomes[0], vec![limit("MaxFiles")]);

    // For a file above the size limit the engine also ends with its error code.
    lab.config.limits.max_file_size = 1_000;
    let (report, outcomes) = lab.scan(vec![
        lab.file("large.bin", &[b'x'; 2_000]),
        lab.file("small.txt", b"ordinary text"),
    ]);
    assert_eq!(
        report.status,
        RunStatus::Incomplete(IncompleteReason::EngineFailed(
            EngineFailure::ReportedErrors
        ))
    );
    assert_eq!(outcomes[0], vec![limit("MaxFileSize")]);
    assert_eq!(outcomes[1], vec![FileOutcome::Clean]);
}

#[cfg(windows)]
#[test]
fn a_locked_file_is_an_error_beside_other_results() {
    use std::os::windows::fs::OpenOptionsExt;
    let Some(lab) = Lab::new() else { return };
    let locked = lab.file("locked ş.txt", b"ordinary text");
    let _lock = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&locked)
        .unwrap();
    let (report, outcomes) = lab.scan(vec![locked, lab.file("marked.bin", MARKED)]);
    assert_eq!(report.unrecognised_lines, 0);
    assert_eq!(
        outcomes[0],
        vec![FileOutcome::Error(FileErrorCode::Unreadable)]
    );
    assert_eq!(outcomes[1], vec![finding("Nazar.Test.Body.UNOFFICIAL")]);
}

#[test]
fn a_stopped_scan_is_incomplete_with_partial_results() {
    let Some(lab) = Lab::new() else { return };
    let files = (0..3_000)
        .map(|number| {
            lab.file(
                &format!("dosya {number}.txt"),
                format!("{number}").as_bytes(),
            )
        })
        .collect();
    let (report, outcomes) = lab.scan_until(files, |received| received == 1);
    assert_eq!(
        report.status,
        RunStatus::Incomplete(IncompleteReason::Cancelled)
    );
    assert_eq!(outcomes[0], vec![FileOutcome::Clean]);
    assert!(report.files_without_result > 0);
    eprintln!(
        "{} of 3000 files had a result at the stop",
        3_000 - report.files_without_result
    );
}

#[test]
fn several_thousand_files_and_official_signatures() {
    let Some(mut lab) = Lab::new() else { return };
    lab.config.signature_dir = std::env::var_os(SIGNATURE_DIR_SETTING).unwrap().into();
    let files = (0..3_000)
        .map(|number| lab.file(&format!("ş {number}.txt"), format!("{number}").as_bytes()))
        .collect();
    let (report, outcomes) = lab.scan(files);
    assert_eq!(report.status, RunStatus::Complete);
    assert!(outcomes.iter().all(|o| *o == vec![FileOutcome::Clean]));
    let identity = report.identity.unwrap();
    assert!(
        identity
            .signatures
            .iter()
            .any(|source| source.name.starts_with("main.")
                && source.identity.starts_with("version:"))
    );
    eprintln!("{:?} in {:?}", identity, report.duration);
}

/// Each of the three ways in which the pinned version says that it cannot load its signatures.
#[test]
fn damaged_signature_files_are_named_as_unusable() {
    let Some(lab) = Lab::new() else { return };
    let official = PathBuf::from(std::env::var_os(SIGNATURE_DIR_SETTING).unwrap());
    let file = lab.file("ordinary.txt", b"ordinary text");
    let sound = fs::read(official.join("bytecode.cvd")).unwrap();
    let mut altered = sound.clone();
    altered[sound.len() / 2] ^= 1;
    for (name, content) in [
        ("bytecode.cvd", altered.as_slice()),
        ("bytecode.cvd", &sound[..512]),
        ("bytecode.cld", altered.as_slice()),
    ] {
        let path = lab.config.signature_dir.join(name);
        fs::write(&path, content).unwrap();
        let (report, _) = lab.scan(vec![file.clone()]);
        assert_eq!(
            report.status,
            RunStatus::Incomplete(IncompleteReason::EngineFailed(
                EngineFailure::SignaturesNotLoaded
            )),
            "{name}, {} bytes",
            content.len()
        );
        fs::remove_file(path).unwrap();
    }
    let (report, _) = lab.scan(vec![file]);
    assert_eq!(report.status, RunStatus::Complete);
}
