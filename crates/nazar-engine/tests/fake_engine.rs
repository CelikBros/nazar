//! Process tests against a program that imitates the scanner; they need no ClamAV.
//! Tarayıcıyı taklit eden bir programla süreç testleri; ClamAV gerekmez.

use nazar_core::CancellationToken;
use nazar_engine::clamav::{
    ClamAvConfig, ClamAvEngine, ClamAvLimits, EngineManifest, ManifestFile,
};
use nazar_engine::{
    CoverageCode, EngineFailure, FileErrorCode, FileOutcome, FileResult, IncompleteReason,
    RunReport, RunStatus, ScanEngine, ScanRequest, UnavailableCause,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const PROGRAM: &str = "clamscan.exe";

struct Lab {
    root: TempDir,
    config: ClamAvConfig,
}

fn fake_program() -> PathBuf {
    // target/PROFILE/deps/TEST -> target/PROFILE/examples/fake-clamscan
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.pop();
    path.join("examples")
        .join(format!("fake-clamscan{}", std::env::consts::EXE_SUFFIX))
}

impl Lab {
    fn new(scenario: &str) -> Self {
        // Unix: beside the program, where programs may be started. Windows: in the user's own folder.
        #[cfg(unix)]
        let root = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
        #[cfg(not(unix))]
        let root = tempfile::tempdir().unwrap();
        for directory in ["engine", "signatures", "temp", "user files ğı"] {
            fs::create_dir(root.path().join(directory)).unwrap();
        }
        let engine_dir = root.path().join("engine");
        let signature_dir = root.path().join("signatures");
        // A program that was just written cannot always be started on Unix while other tests
        // start processes of their own, because these inherit the open file; `cp` writes it in its
        // own process. A hard link would do, but every new link changes the state of all others.
        #[cfg(unix)]
        assert!(
            std::process::Command::new("cp")
                .args([fake_program(), engine_dir.join(PROGRAM)])
                .status()
                .unwrap()
                .success()
        );
        #[cfg(not(unix))]
        fs::copy(fake_program(), engine_dir.join(PROGRAM)).unwrap();
        fs::write(engine_dir.join("scenario.txt"), scenario).unwrap();
        fs::write(signature_dir.join("test.ndb"), b"none").unwrap();
        fs::write(
            signature_dir.join("daily.cvd"),
            b"ClamAV-VDB:30 Dec 2026:28226:1:90:x",
        )
        .unwrap();
        let digest = hex::encode(Sha256::digest(fs::read(engine_dir.join(PROGRAM)).unwrap()));
        let config = ClamAvConfig {
            engine_dir,
            signature_dir,
            temp_dir: root.path().join("temp"),
            manifest: EngineManifest {
                version: "1.5.5".to_owned(),
                program: PROGRAM.to_owned(),
                files: vec![ManifestFile {
                    path: PROGRAM.to_owned(),
                    sha256: digest,
                    required: true,
                }],
            },
            limits: ClamAvLimits::default(),
        };
        Self { root, config }
    }

    fn file(&self, name: &str) -> PathBuf {
        let path = self.root.path().join("user files ğı").join(name);
        fs::write(&path, b"content").unwrap();
        path
    }

    /// One file with a detection between two clean ones.
    fn files(&self) -> Vec<PathBuf> {
        ["marker ş.bin", "b.txt", "c.txt"]
            .map(|name| self.file(name))
            .to_vec()
    }

    fn scan_with(&self, request: &ScanRequest) -> (RunReport, Vec<FileResult>) {
        let mut results = Vec::new();
        let report = ClamAvEngine::new(self.config.clone())
            .unwrap()
            .scan(request, &mut |result| results.push(result));
        // Holds for every scenario: one result per file and nothing left on the disk.
        assert_eq!(results.len(), request.files.len());
        results.sort_by_key(|result| result.index);
        assert!(
            results
                .iter()
                .enumerate()
                .all(|(index, result)| result.index == index)
        );
        assert!(!report.temp_cleanup_failed);
        assert_eq!(fs::read_dir(&self.config.temp_dir).unwrap().count(), 0);
        (report, results)
    }

    fn scan(&self) -> (RunReport, Vec<FileResult>) {
        self.scan_with(&request(self.files(), Duration::from_secs(60)))
    }
}

fn request(files: Vec<PathBuf>, time: Duration) -> ScanRequest {
    ScanRequest {
        files,
        deadline: Instant::now() + time,
        cancellation: CancellationToken::default(),
    }
}

fn failed(failure: EngineFailure) -> RunStatus {
    RunStatus::Incomplete(IncompleteReason::EngineFailed(failure))
}

fn found() -> FileOutcome {
    FileOutcome::Finding {
        rule_name: "Test.Marker.UNOFFICIAL".to_owned(),
        inner_path: None,
    }
}

const NO_RESULT: FileOutcome = FileOutcome::Error(FileErrorCode::NoResult);

#[test]
fn a_normal_run_is_complete() {
    let lab = Lab::new("normal");
    let (report, results) = lab.scan();
    assert_eq!(report.status, RunStatus::Complete);
    assert_eq!(report.files_without_result, 0);
    assert_eq!(results[0].outcomes, vec![found()]);
    assert_eq!(results[1].outcomes, vec![FileOutcome::Clean]);

    let identity = report.identity.unwrap();
    assert_eq!(identity.program_version, "1.5.5");
    assert_eq!(identity.signatures[0].identity, "version:28226");
    assert!(identity.signatures[1].identity.starts_with("sha256:"));
    let engine = ClamAvEngine::new(lab.config.clone()).unwrap();
    assert_eq!(engine.identity().unwrap(), identity);
}

#[test]
fn files_that_must_not_reach_the_engine_get_their_own_result() {
    let lab = Lab::new("normal");
    let good = lab.file("a.txt");
    let files = vec![
        good.clone(),
        lab.config.signature_dir.clone(),
        lab.root.path().join("vanished.txt"),
        PathBuf::from("relative.txt"),
        good,
    ];
    let (report, results) = lab.scan_with(&request(files, Duration::from_secs(60)));
    assert_eq!(report.status, RunStatus::Complete);
    let outcomes: Vec<_> = results
        .into_iter()
        .flat_map(|result| result.outcomes)
        .collect();
    assert_eq!(
        outcomes,
        vec![
            FileOutcome::Clean,
            FileOutcome::Error(FileErrorCode::NotARegularFile),
            FileOutcome::Error(FileErrorCode::Unreadable),
            FileOutcome::Error(FileErrorCode::UnsupportedPath),
            FileOutcome::Error(FileErrorCode::DuplicatePath),
        ]
    );
}

#[test]
fn a_crash_keeps_early_results_and_is_incomplete() {
    let (report, results) = Lab::new("crash").scan();
    assert!(matches!(
        report.status,
        RunStatus::Incomplete(IncompleteReason::EngineFailed(
            EngineFailure::ExitCode(_) | EngineFailure::Signalled
        ))
    ));
    assert_eq!(
        results[0].outcomes,
        vec![found(), FileOutcome::Coverage(CoverageCode::Interrupted)]
    );
    assert_eq!(results[1].outcomes, vec![NO_RESULT]);
    assert_eq!(report.files_without_result, 2);
}

#[test]
fn a_hanging_engine_is_stopped_at_the_deadline() {
    let lab = Lab::new("hang");
    let started = Instant::now();
    let (report, results) = lab.scan_with(&request(lab.files(), Duration::from_secs(4)));
    assert!(started.elapsed() < Duration::from_secs(12));
    assert_eq!(
        report.status,
        RunStatus::Incomplete(IncompleteReason::TimedOut)
    );
    assert_eq!(results[0].outcomes[0], found());
    assert_eq!(results[2].outcomes, vec![NO_RESULT]);
}

#[test]
fn cancellation_stops_the_engine_promptly() {
    for scenario in ["hang", "endless"] {
        let lab = Lab::new(scenario);
        let request = request(lab.files(), Duration::from_secs(60));
        let token = request.cancellation.clone();
        let canceller = thread::spawn(move || {
            thread::sleep(Duration::from_secs(2));
            token.cancel();
            Instant::now()
        });
        let (report, _) = lab.scan_with(&request);
        let took = canceller.join().unwrap().elapsed();
        assert!(took < Duration::from_secs(5), "{scenario}: {took:?}");
        assert_eq!(
            report.status,
            RunStatus::Incomplete(IncompleteReason::Cancelled)
        );
    }
}

#[test]
fn a_request_that_is_already_over_starts_nothing() {
    let lab = Lab::new("normal");
    let (report, _) = lab.scan_with(&request(lab.files(), Duration::ZERO));
    assert_eq!(
        report.status,
        RunStatus::Incomplete(IncompleteReason::TimedOut)
    );
    assert_eq!(report.identity, None);
    assert_eq!(report.files_without_result, 3);
}

#[test]
fn dishonest_output_is_never_complete() {
    let (report, results) = Lab::new("garbage").scan();
    assert_eq!(report.status, failed(EngineFailure::MalformedOutput));
    assert_eq!(report.unrecognised_lines, 2);
    assert_eq!(results[0].outcomes, vec![found()]);

    let (report, _) = Lab::new("lying-exit-code").scan();
    assert_eq!(report.status, failed(EngineFailure::ExitCodeContradiction));

    let (report, _) = Lab::new("omit-summary").scan();
    assert_eq!(report.status, failed(EngineFailure::SummaryMissing));

    let (report, results) = Lab::new("omit-line").scan();
    assert_eq!(
        report.status,
        RunStatus::Incomplete(IncompleteReason::NoResult { files: 1 })
    );
    assert_eq!(results[0].outcomes, vec![NO_RESULT]);
}

#[test]
fn a_wrong_or_silent_version_never_scans() {
    let (report, results) = Lab::new("wrong-version").scan();
    assert_eq!(
        report.status,
        RunStatus::Incomplete(IncompleteReason::VersionMismatch)
    );
    assert_eq!(results[0].outcomes, vec![NO_RESULT]);
    assert_eq!(report.identity, None);

    let mut lab = Lab::new("silent-version");
    lab.config.limits.version_time_limit = Duration::from_secs(1);
    let (report, _) = lab.scan();
    assert_eq!(
        report.status,
        RunStatus::Incomplete(IncompleteReason::EngineUnavailable(
            UnavailableCause::NoVersionAnswer
        ))
    );
}

#[test]
fn changed_missing_or_added_engine_files_are_refused() {
    let refused = RunStatus::Incomplete(IncompleteReason::EngineFilesNotTrusted);

    let lab = Lab::new("normal");
    let program = lab.config.engine_dir.join(PROGRAM);
    let mut bytes = fs::read(&program).unwrap();
    bytes.push(0);
    fs::remove_file(&program).unwrap();
    fs::write(&program, bytes).unwrap();
    assert_eq!(lab.scan().0.status, refused);

    fs::remove_file(&program).unwrap();
    assert_eq!(lab.scan().0.status, refused);

    let lab = Lab::new("normal");
    fs::write(lab.config.engine_dir.join("Planted.DLL"), b"x").unwrap();
    assert_eq!(lab.scan().0.status, refused);

    let lab = Lab::new("normal");
    fs::create_dir(lab.config.engine_dir.join("certs")).unwrap();
    fs::write(lab.config.engine_dir.join("certs").join("own.crt"), b"x").unwrap();
    assert_eq!(lab.scan().0.status, refused);
}

#[test]
fn an_optional_engine_file_may_be_absent_but_not_different() {
    let mut lab = Lab::new("normal");
    lab.config.manifest.files.push(ManifestFile {
        path: "libclamunrar.dll".to_owned(),
        sha256: hex::encode(Sha256::digest(b"right")),
        required: false,
    });
    assert_eq!(lab.scan().0.status, RunStatus::Complete);
    fs::write(lab.config.engine_dir.join("libclamunrar.dll"), b"right").unwrap();
    assert_eq!(lab.scan().0.status, RunStatus::Complete);
    fs::write(lab.config.engine_dir.join("libclamunrar.dll"), b"wrong").unwrap();
    assert_eq!(
        lab.scan().0.status,
        RunStatus::Incomplete(IncompleteReason::EngineFilesNotTrusted)
    );
}

#[test]
fn engine_or_signature_files_that_change_during_the_run_make_it_incomplete() {
    type Change = fn(&ClamAvConfig);
    let add_signatures: Change = |config| {
        fs::write(config.signature_dir.join("added.ndb"), b"more").unwrap();
    };
    let add_engine_file: Change = |config| {
        fs::write(config.engine_dir.join("added.txt"), b"more").unwrap();
    };
    // Windows keeps the files that are in use from being changed.
    let replace_signatures: Change = |config| {
        let path = config.signature_dir.join("test.ndb");
        assert_eq!(fs::write(&path, b"else").is_err(), cfg!(windows));
        assert_eq!(fs::remove_file(&path).is_err(), cfg!(windows));
    };
    let update_state: Change = |config| {
        fs::write(config.signature_dir.join("freshclam.dat"), b"state").unwrap();
    };
    let changes = [
        (add_signatures, true),
        (add_engine_file, true),
        (replace_signatures, cfg!(not(windows))),
        (update_state, false),
    ];
    for (number, (change, noticed)) in changes.into_iter().enumerate() {
        let lab = Lab::new("normal");
        let request = request(lab.files(), Duration::from_secs(60));
        let mut results = 0;
        let report = ClamAvEngine::new(lab.config.clone())
            .unwrap()
            .scan(&request, &mut |_| {
                if results == 0 {
                    change(&lab.config);
                }
                results += 1;
            });
        assert_eq!(results, 3);
        if noticed {
            assert_eq!(
                report.status,
                RunStatus::Incomplete(IncompleteReason::EngineFilesChanged),
                "{number}"
            );
            assert_eq!(report.identity, None);
        } else {
            assert_eq!(report.status, RunStatus::Complete, "{number}");
        }
    }
}

#[test]
fn an_empty_signature_directory_is_unavailable() {
    let lab = Lab::new("normal");
    fs::remove_file(lab.config.signature_dir.join("test.ndb")).unwrap();
    fs::remove_file(lab.config.signature_dir.join("daily.cvd")).unwrap();
    assert_eq!(
        lab.scan().0.status,
        RunStatus::Incomplete(IncompleteReason::EngineUnavailable(
            UnavailableCause::SignatureDirectory
        ))
    );
}

/// What the engine process can do beyond reading; on Unix only the environment is closed.
#[test]
fn the_engine_process_is_confined() {
    let (_, results) = Lab::new("probe").scan();
    let expected = if cfg!(windows) {
        "probe[]"
    } else {
        "probe[write-user-file,write-list,second-process]"
    };
    assert_eq!(
        results[0].outcomes,
        vec![FileOutcome::Finding {
            rule_name: expected.to_owned(),
            inner_path: None
        }]
    );
}

#[cfg(windows)]
#[test]
fn the_memory_cap_ends_a_greedy_engine() {
    let mut lab = Lab::new("memory");
    assert_eq!(lab.scan().0.status, RunStatus::Complete);
    lab.config.limits.memory_cap = 256 * 1024 * 1024;
    assert!(matches!(
        lab.scan().0.status,
        RunStatus::Incomplete(IncompleteReason::EngineFailed(EngineFailure::ExitCode(_)))
    ));
}

/// A new folder below `C:\` or on another drive usually lets the user change things, but not give
/// a level to what is in it.
#[cfg(windows)]
#[test]
fn a_temporary_folder_that_only_allows_changes_is_enough() {
    let lab = Lab::new("probe");
    let user = format!("{}:(OI)(CI)M", std::env::var("USERNAME").unwrap());
    let rights = std::process::Command::new("icacls")
        .arg(&lab.config.temp_dir)
        .args(["/inheritance:r", "/grant:r", &user])
        .output()
        .unwrap();
    assert!(rights.status.success(), "{rights:?}");

    let (report, results) = lab.scan();
    assert_eq!(report.status, RunStatus::Complete);
    // The confinement is the one of every other run.
    assert_eq!(
        results[0].outcomes,
        vec![FileOutcome::Finding {
            rule_name: "probe[]".to_owned(),
            inner_path: None,
        }]
    );
}
