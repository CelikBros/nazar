//! The Agent as its own program, configured through its environment.
//!
//! The scans with the real ClamAV run only when `NAZAR_CLAMAV_ENGINE_DIR` (pinned program files)
//! and `NAZAR_CLAMAV_DB_DIR` (official signatures) are set; otherwise each prints a note and
//! returns. All fixtures are harmless; the password of the zip is `nazar`.
//! Gerçek ClamAV taramaları yalnız iki ayar verilmişse çalışır; bütün örnekler zararsızdır.

use nazar_engine::clamav::{ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING, TEMP_DIR_SETTING};
use nazar_ipc_client::AgentClient;
use nazar_protocol::{
    AgentResponse, ContentEngineHealth, ContentEngineState, CoverageCounts, CoverageIssueCode,
    CoverageSource, EngineId, EngineStatus, HealthResponse, OverallCoverage, ScanReportResponse,
};
use std::ffi::OsString;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{TempDir, tempdir};
use zips::{item, parts, zip};

#[path = "../../nazar-coverage/tests/common/mod.rs"]
mod zips;

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
/// The desktop gives the Agent this long to answer for the first time.
const START_LIMIT: Duration = Duration::from_millis(2_500);
const SIGNATURES: &str =
    "Nazar.Test.Body:0:*:4e415a41522d4841524d4c4553532d424f44592d4d41524b45522d3766336139316332\n";
const MARKED: &[u8] = b"before NAZAR-HARMLESS-BODY-MARKER-7f3a91c2 after";
const ENCRYPTED: &[u8] = include_bytes!("../../nazar-engine/tests/fixtures/encrypted.zip");
const PLAIN_ZIP: &[u8] = include_bytes!("../../nazar-engine/tests/fixtures/two-files.zip");

static ENDPOINTS: AtomicU32 = AtomicU32::new(1);

/// Ends the program however the test ends.
struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Agent {
    program: Program,
    client: AgentClient,
    first_health: ContentEngineHealth,
    first_answer: Duration,
}

impl Agent {
    fn start(settings: &[(&str, OsString)]) -> Self {
        let endpoint = format!(
            "nazar-agent-process-{}-{}",
            std::process::id(),
            ENDPOINTS.fetch_add(1, Ordering::Relaxed)
        );
        let mut command = Command::new(env!("CARGO_BIN_EXE_nazar-agent"));
        command
            .args(["serve", &endpoint, TOKEN])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for name in [ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING, TEMP_DIR_SETTING] {
            command.env_remove(name);
        }
        command.envs(settings.iter().map(|(name, value)| (name, value)));
        let started = Instant::now();
        let program = Program(command.spawn().unwrap());
        // macOS does not tell a local-socket client the process id of its peer, so the check
        // of the expected Agent process cannot be used there (a known gap of the macOS build).
        // macOS yerel soket istemcisine karşı sürecin kimliğini vermez; denetim orada kullanılamaz.
        let expected_agent = (!cfg!(target_os = "macos")).then(|| program.0.id());
        let client = AgentClient::new(endpoint, TOKEN.to_owned(), expected_agent).unwrap();
        loop {
            if let Ok(response) = client.health() {
                let AgentResponse::Health(health) = response.response else {
                    panic!("expected health");
                };
                return Self {
                    program,
                    client,
                    first_health: health.content_engine,
                    first_answer: started.elapsed(),
                };
            }
            assert!(started.elapsed() < Duration::from_secs(20), "no answer");
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn health(&self) -> HealthResponse {
        match self.client.health().unwrap().response {
            AgentResponse::Health(health) => health,
            other => panic!("expected health, got {other:?}"),
        }
    }

    fn checked_health(&self) -> ContentEngineHealth {
        let limit = Instant::now() + Duration::from_secs(120);
        loop {
            let health = self.health().content_engine;
            if health.state != ContentEngineState::Checking {
                return health;
            }
            assert!(Instant::now() < limit);
            thread::sleep(Duration::from_millis(50));
        }
    }

    /// The report and the longest time without news; the client itself gives up after 10 s.
    fn scan(&self, path: &Path) -> (ScanReportResponse, Duration) {
        let mut last = Instant::now();
        let mut longest = Duration::ZERO;
        let response = self
            .client
            .scan_path_with_progress(
                "scan-1".to_owned(),
                path.to_str().unwrap().to_owned(),
                |_| {
                    longest = longest.max(last.elapsed());
                    last = Instant::now();
                },
            )
            .unwrap();
        match response.response {
            AgentResponse::ScanCompleted(report) => (report, longest),
            other => panic!("expected a report, got {other:?}"),
        }
    }

    /// Ends the Agent and returns what it wrote to its error output.
    fn log(mut self) -> String {
        self.program.0.kill().unwrap();
        let mut log = String::new();
        let mut output = self.program.0.stderr.take().unwrap();
        output.read_to_string(&mut log).unwrap();
        log
    }
}

struct RealEngine {
    root: TempDir,
    engine_dir: OsString,
    official_signatures: OsString,
}

impl RealEngine {
    fn new() -> Option<Self> {
        let (Some(engine_dir), Some(official_signatures)) = (
            std::env::var_os(ENGINE_DIR_SETTING),
            std::env::var_os(SIGNATURE_DIR_SETTING),
        ) else {
            eprintln!("NOT RUN / ÇALIŞTIRILMADI: {ENGINE_DIR_SETTING}, {SIGNATURE_DIR_SETTING}");
            return None;
        };
        let root = tempdir().unwrap();
        for name in ["temp", "signatures", "files"] {
            fs::create_dir(root.path().join(name)).unwrap();
        }
        fs::write(root.path().join("signatures/nazar.ndb"), SIGNATURES).unwrap();
        Some(Self {
            root,
            engine_dir,
            official_signatures,
        })
    }

    fn files(&self) -> PathBuf {
        self.root.path().join("files")
    }

    fn file(&self, name: &str, content: &[u8]) -> String {
        let path = self.files().join(name);
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    }

    fn agent(&self, signatures: OsString) -> Agent {
        Agent::start(&[
            (ENGINE_DIR_SETTING, self.engine_dir.clone()),
            (SIGNATURE_DIR_SETTING, signatures),
            (TEMP_DIR_SETTING, self.root.path().join("temp").into()),
        ])
    }

    fn no_temporary_files_left(&self) -> bool {
        fs::read_dir(self.root.path().join("temp")).unwrap().count() == 0
    }
}

#[test]
fn without_settings_the_engine_is_not_configured() {
    let agent = Agent::start(&[]);
    assert_eq!(agent.first_health.state, ContentEngineState::NotConfigured);
    assert_eq!(agent.log(), "");
}

#[test]
fn incomplete_or_invalid_settings_are_unavailable_and_named_without_their_value() {
    let place: OsString = std::env::temp_dir().join("nazar-secret-place").into();
    let relative: OsString = "nazar-secret-place".into();
    let rows = [
        (
            vec![(ENGINE_DIR_SETTING, place.clone())],
            SIGNATURE_DIR_SETTING,
        ),
        (
            vec![
                (ENGINE_DIR_SETTING, place.clone()),
                (SIGNATURE_DIR_SETTING, place.clone()),
            ],
            TEMP_DIR_SETTING,
        ),
        (
            vec![
                (ENGINE_DIR_SETTING, relative),
                (SIGNATURE_DIR_SETTING, place.clone()),
                (TEMP_DIR_SETTING, place),
            ],
            ENGINE_DIR_SETTING,
        ),
    ];
    for (settings, named) in rows {
        let agent = Agent::start(&settings);
        assert_eq!(agent.first_health.state, ContentEngineState::Unavailable);
        let log = agent.log();
        assert!(log.contains(named) || cfg!(not(windows)), "{log}");
        assert!(!log.contains("secret-place"), "{log}");
    }
}

#[test]
fn real_engine_reports_every_kind_of_file() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let whole = zip(&[item("a.txt", b"harmless text")]);
    let clean = real.file("clean.txt", b"ordinary text");
    let turkish = real.file("çğıİöşü ÇĞÖŞÜ.txt", b"ordinary text");
    let marked = real.file("işaretli.bin", MARKED);
    let plain_zip = real.file("plain.zip", PLAIN_ZIP);
    let encrypted = real.file("encrypted.zip", ENCRYPTED);
    let zip64 = real.file(
        "zip64.zip",
        &parts(&[item("a.txt", b"harmless text")]).finish_zip64(),
    );
    let truncated = real.file("truncated.zip", &whole[..whole.len() - 30]);
    let rar = real.file("archive.rar", b"Rar!\x1A\x07\x01\x00 not a real archive");

    let agent = real.agent(real.root.path().join("signatures").into());
    eprintln!("first health answer after {:?}", agent.first_answer);
    assert!(agent.first_answer < START_LIMIT);
    assert_eq!(agent.first_health.state, ContentEngineState::Checking);
    let (report, _) = agent.scan(&real.files());

    assert_eq!(report.engines[1].id, EngineId::Clamav);
    assert_eq!(report.engines[1].status, EngineStatus::Ran);
    let identity = agent.checked_health().identity.expect("ready");
    assert_eq!(
        report.engines[1].program_version.as_ref(),
        Some(&identity.program_version)
    );
    assert_eq!(
        report.engines[1].signature_sources,
        identity.signature_sources
    );

    let findings: Vec<_> = report
        .findings
        .iter()
        .map(|finding| (&finding.path, finding.engine_id, finding.rule_name.as_str()))
        .collect();
    assert_eq!(
        findings,
        [(&marked, EngineId::Clamav, "Nazar.Test.Body.UNOFFICIAL")]
    );
    let codes = |path: &str| -> Vec<_> {
        report
            .coverage_issues
            .iter()
            .filter(|issue| issue.path == path)
            .map(|issue| (issue.source, issue.code))
            .collect()
    };
    for path in [&clean, &turkish, &marked, &plain_zip] {
        assert_eq!(codes(path), [], "{path}");
    }
    assert_eq!(
        codes(&encrypted),
        [
            (CoverageSource::Nazar, CoverageIssueCode::EncryptedContent),
            (CoverageSource::Clamav, CoverageIssueCode::EncryptedContent)
        ]
    );
    for (path, code) in [
        (&zip64, CoverageIssueCode::Zip64Entry),
        (&truncated, CoverageIssueCode::DamagedArchive),
        (&rar, CoverageIssueCode::UnsupportedContainer),
    ] {
        assert!(codes(path).contains(&(CoverageSource::Nazar, code)));
    }
    assert_eq!(
        report.coverage_counts,
        CoverageCounts {
            examined: 3,
            structure_verified: 1,
            partially_examined: 4,
            ..CoverageCounts::default()
        }
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    assert!(!report.report_truncated);

    // Without the files that have a gap, nothing is left to complain about.
    for path in [encrypted, zip64, truncated, rar] {
        fs::remove_file(path).unwrap();
    }
    let (report, _) = agent.scan(&real.files());
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
    assert_eq!(report.findings.len(), 1);

    // An empty folder is a run without files, not a failure.
    fs::remove_dir_all(real.files()).unwrap();
    fs::create_dir(real.files()).unwrap();
    let (report, _) = agent.scan(&real.files());
    assert_eq!(report.engines[1].status, EngineStatus::Ran);
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);

    assert!(real.no_temporary_files_left());
    assert_eq!(agent.log(), "");
}

#[test]
fn progress_goes_on_while_official_signatures_are_loaded() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let path = real.file("clean.txt", b"ordinary text");
    let agent = real.agent(real.official_signatures.clone());
    let started = Instant::now();
    let (report, longest) = agent.scan(Path::new(&path));
    eprintln!(
        "first health answer after {:?}, scan {:?}, longest silence {longest:?}",
        agent.first_answer,
        started.elapsed()
    );
    assert!(agent.first_answer < START_LIMIT);
    assert!(longest < Duration::from_secs(5), "{longest:?}");
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
    assert!(
        report.engines[1]
            .signature_sources
            .iter()
            .any(|source| source.name.starts_with("main.")
                && source.identity.starts_with("version:"))
    );
}
