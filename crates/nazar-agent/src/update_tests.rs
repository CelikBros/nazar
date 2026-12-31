//! Signature updates through the Agent as its own process and over IPC, with programs that
//! imitate the updater and the scanner. No network; some tests use the real programs and a
//! server on this machine.
//! Kendi sürecindeki Agent ve IPC üzerinden imza güncellemeleri; güncelleyici ve tarayıcı
//! taklittir. Ağ yok; bazı testler gerçek programlarla ve bu makinedeki bir sunucuyla çalışır.

use crate::content_engine::{ContentEngine, stderr_log};
use crate::{AgentSession, serve_with_engine};
use nazar_engine::clamav::updates::{Clock, SignatureStore, StoreConfig};
use nazar_engine::clamav::{
    ClamAvLimits, ENGINE_DIR_SETTING, EngineManifest, ManifestFile, SIGNATURE_DIR_SETTING,
};
use nazar_ipc_client::AgentClient;
use nazar_protocol::{
    AgentResponse, ContentEngineState, EngineReport, EngineStatus, ErrorCode, HealthResponse,
    MAX_SCAN_DURATION_MS, OverallCoverage, ScanReportResponse, SignatureActivity,
    SignatureFailureCode, SignatureHealth, SignatureUpdateOutcome, SignatureUpdateResult,
    SignatureUpdates, SignatureWayBackOutcome,
};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};
use tempfile::TempDir;

mod failures;

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SCANNER: &str = "clamscan.exe";
const UPDATER: &str = "freshclam.exe";
const BUILT: u64 = 1_798_611_904;
const NAMES: [&str; 3] = ["daily", "main", "bytecode"];
/// Only the child below reads these; the Agent program knows neither them nor another server.
const CHILD_ROOT: &str = "NAZAR_TEST_AGENT_ROOT";
const CHILD_ENDPOINT: &str = "NAZAR_TEST_AGENT_ENDPOINT";
const CHILD_ENGINE: &str = "NAZAR_TEST_AGENT_REAL_ENGINE";
const CHILD_MIRROR: &str = "NAZAR_TEST_AGENT_MIRROR";
/// Seconds since 1970 in this file, if it exists, are the time of the store.
const CLOCK_FILE: &str = "clock";
/// This child was started by another one that plays the desktop.
const CHILD_OF_DESKTOP: &str = "NAZAR_TEST_AGENT_DESKTOP";
static ENDPOINTS: AtomicU32 = AtomicU32::new(1);

/// Not a test of its own: the other tests start it as the Agent.
#[test]
fn child_agent() {
    let Some(root) = std::env::var_os(CHILD_ROOT).map(PathBuf::from) else {
        return;
    };
    let endpoint = std::env::var(CHILD_ENDPOINT).unwrap();
    if std::env::var_os(CHILD_OF_DESKTOP).is_some() {
        crate::end_with_input().unwrap();
        // Nobody else could end it if that failed.
        thread::spawn(|| {
            thread::sleep(Duration::from_secs(60));
            std::process::exit(9);
        });
    }
    let real_engine = std::env::var_os(CHILD_ENGINE).map(PathBuf::from);
    let (engine_dir, scanner, updater, databases) = match real_engine {
        Some(engine) => (
            engine,
            EngineManifest::pinned().unwrap(),
            EngineManifest::pinned_updater().unwrap(),
            vec!["bytecode"],
        ),
        None => {
            let engine = root.join("engine");
            let (scanner, updater) = (stand_in(&engine, SCANNER), stand_in(&engine, UPDATER));
            (engine, scanner, updater, NAMES.to_vec())
        }
    };
    let config = StoreConfig {
        store_dir: root.join("store"),
        engine_dir,
        temp_dir: root.join("temp"),
        scanner,
        updater,
        scanner_limits: ClamAvLimits::default(),
    };
    let mirror = std::env::var(CHILD_MIRROR).unwrap_or("http://127.0.0.1:1".to_owned());
    let clock = Arc::new(FileClock(root.join(CLOCK_FILE)));
    let open = Box::new(move |config| {
        let mut store = SignatureStore::open(config, clock)?;
        store.use_local_source(&mirror, &databases);
        Ok(store)
    });
    let session = AgentSession::new(TOKEN.to_owned()).unwrap();
    serve_with_engine(&endpoint, session, || {
        ContentEngine::with_store(config, open, stderr_log())
    })
    .unwrap();
}

struct FileClock(PathBuf);

impl Clock for FileClock {
    fn now(&self) -> SystemTime {
        fs::read_to_string(&self.0)
            .ok()
            .and_then(|text| text.parse().ok())
            .map_or_else(SystemTime::now, |seconds| {
                SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
            })
    }
}

fn stand_in(engine: &Path, program: &str) -> EngineManifest {
    // Without the file any digest will do: it is missing all the same.
    let content = fs::read(engine.join(program)).unwrap_or_default();
    EngineManifest {
        version: "1.5.5".to_owned(),
        program: program.to_owned(),
        files: vec![ManifestFile {
            path: program.to_owned(),
            sha256: hex::encode(Sha256::digest(content)),
            required: true,
        }],
    }
}

struct Agent {
    process: Child,
    client: AgentClient,
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        // Only the Agent's own words say why something failed.
        if thread::panicking()
            && let Some(mut output) = self.process.stderr.take()
        {
            let mut log = Vec::new();
            let _ = output.read_to_end(&mut log);
            eprintln!("--- Agent ---\n{}", String::from_utf8_lossy(&log));
        }
    }
}

impl Agent {
    fn start(root: &Path, real: Option<(&Path, &str)>) -> Self {
        let endpoint = format!(
            "nazar-update-test-{}-{}",
            std::process::id(),
            ENDPOINTS.fetch_add(1, Ordering::Relaxed)
        );
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "update_tests::child_agent", "--nocapture"])
            .env(CHILD_ROOT, root)
            .env(CHILD_ENDPOINT, &endpoint)
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some((engine, mirror)) = real {
            command.env(CHILD_ENGINE, engine).env(CHILD_MIRROR, mirror);
        }
        let process = command.spawn().unwrap();
        // See `tests/common/mod.rs` about macOS.
        let expected = (!cfg!(target_os = "macos")).then(|| process.id());
        let client = AgentClient::new(endpoint, TOKEN.to_owned(), expected).unwrap();
        let agent = Self { process, client };
        until("the Agent answers", || agent.client.health().ok());
        agent.wait_until_checked();
        agent
    }

    fn wait_until_checked(&self) {
        until("the check has ended", || {
            (self.health().content_engine.state != ContentEngineState::Checking).then_some(())
        });
    }

    fn health(&self) -> HealthResponse {
        let asked = Instant::now();
        let response = self.client.health().unwrap().response;
        assert!(asked.elapsed() < Duration::from_secs(2), "health waited");
        match response {
            AgentResponse::Health(health) => health,
            other => panic!("expected health, got {other:?}"),
        }
    }

    fn signatures(&self) -> SignatureHealth {
        self.health().signatures
    }

    /// The generation the engine is ready with, once it has been looked at.
    fn ready_generation(&self) -> Option<u64> {
        self.wait_until_checked();
        let engine = self.health().content_engine;
        assert_eq!(
            engine.state == ContentEngineState::Ready,
            engine.identity.is_some()
        );
        engine.identity?.signature_generation
    }

    fn start_update(&self, agreed: bool) -> Result<(u64, bool), ErrorCode> {
        match self.client.start_signature_update(agreed).unwrap().response {
            AgentResponse::SignatureUpdateStarted(answer) => {
                Ok((answer.run, answer.already_running))
            }
            AgentResponse::Error(error) => Err(error.code),
            other => panic!("unexpected answer {other:?}"),
        }
    }

    fn cancel_update(&self) -> bool {
        match self.client.cancel_signature_update().unwrap().response {
            AgentResponse::SignatureUpdateCancellation(answer) => answer.was_active,
            other => panic!("unexpected answer {other:?}"),
        }
    }

    fn wait_for(&self, activity: SignatureActivity) {
        until(&format!("{activity:?}"), || {
            (self.signatures().activity == activity).then_some(())
        });
    }

    fn result(&self, run: u64) -> SignatureUpdateResult {
        until("the update has ended", || {
            let signatures = self.signatures();
            let ended = signatures.activity == SignatureActivity::Idle;
            signatures
                .last_result
                .filter(|result| ended && result.run == run)
        })
    }

    fn update(&self) -> SignatureUpdateResult {
        let (run, already_running) = self.start_update(true).unwrap();
        assert!(!already_running);
        self.result(run)
    }

    fn scan(&self, path: &Path, expected: Option<u64>) -> Result<ScanReportResponse, ErrorCode> {
        scan(&self.client, path, expected)
    }

    fn log(mut self) -> String {
        self.process.kill().unwrap();
        let mut log = String::new();
        let mut output = self.process.stderr.take().unwrap();
        output.read_to_string(&mut log).unwrap();
        log
    }
}

fn scan(
    client: &AgentClient,
    path: &Path,
    expected: Option<u64>,
) -> Result<ScanReportResponse, ErrorCode> {
    scan_telling(client, path, expected, || {})
}

/// Calls `on_progress` for the first time when the scan holds its generation.
fn scan_telling(
    client: &AgentClient,
    path: &Path,
    expected: Option<u64>,
    mut on_progress: impl FnMut(),
) -> Result<ScanReportResponse, ErrorCode> {
    static SCANS: AtomicU32 = AtomicU32::new(1);
    let id = format!("scan-{}", SCANS.fetch_add(1, Ordering::Relaxed));
    let path = path.to_str().unwrap().to_owned();
    let response = client
        .scan_path_with_progress_for(id, path, MAX_SCAN_DURATION_MS, expected, |_| on_progress())
        .unwrap();
    match response.response {
        AgentResponse::ScanCompleted(report) => Ok(report),
        AgentResponse::Error(error) => Err(error.code),
        other => panic!("unexpected answer {other:?}"),
    }
}

fn until<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let limit = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(Instant::now() < limit, "still waiting: {what}");
        thread::sleep(Duration::from_millis(10));
    }
}

fn content_engine(report: &ScanReportResponse) -> &EngineReport {
    &report.engines[1]
}

/// The scan ran completely with this generation.
fn ran_with(report: &ScanReportResponse, generation: u64, daily: u32) {
    let engine = content_engine(report);
    assert_eq!(engine.status, EngineStatus::Ran);
    assert_eq!(engine.signature_generation, Some(generation));
    assert_eq!(engine.signatures_built_at, Some(BUILT));
    let daily = format!("version:{daily}");
    assert!(
        engine
            .signature_sources
            .iter()
            .any(|source| source.name == "daily.cvd" && source.identity == daily)
    );
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
}

/// target/PROFILE/deps/TEST -> target/PROFILE
fn build_dir() -> PathBuf {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.pop();
    path
}

struct Lab {
    root: TempDir,
}

impl Lab {
    fn new() -> Self {
        // As for the update tests of the engine crate: on Unix beside the programs.
        let mut builder = tempfile::Builder::new();
        builder.prefix("nazar agent güncelleme ");
        let root = if cfg!(unix) {
            builder.tempdir_in(build_dir()).unwrap()
        } else {
            builder.tempdir().unwrap()
        };
        for name in ["engine", "temp", "hold", "files"] {
            fs::create_dir(root.path().join(name)).unwrap();
        }
        fs::write(root.path().join("files/clean.txt"), b"ordinary text").unwrap();
        Self { root }
    }

    fn with_stand_ins() -> Self {
        let lab = Self::new();
        for (example, program) in [("fake-clamscan", SCANNER), ("fake-freshclam", UPDATER)] {
            let source = build_dir()
                .join("examples")
                .join(format!("{example}{}", std::env::consts::EXE_SUFFIX));
            assert!(source.exists(), "build it with `cargo test --workspace`");
            let target = lab.path("engine").join(program);
            if cfg!(unix) {
                let copied = Command::new("cp").arg(source).arg(target).status();
                assert!(copied.unwrap().success());
            } else {
                fs::copy(source, target).unwrap();
            }
        }
        lab.scenario("signatures");
        lab
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn file(&self) -> PathBuf {
        self.path("files/clean.txt")
    }

    fn agent(&self) -> Agent {
        Agent::start(self.root.path(), None)
    }

    fn scenario(&self, scenario: &str) {
        fs::write(self.path("engine/scenario.txt"), scenario).unwrap();
    }

    /// What the updater does next.
    fn script(&self, script: &str) {
        fs::write(self.path("engine/updater.txt"), script).unwrap();
    }

    /// The updater announces a download and waits for [`Self::go_on`].
    fn delivery_with_a_pause(&self, version: u32) -> String {
        let wait = format!("wait {}\n", self.path("go").display());
        delivery(version).replacen('\n', &format!("\n{wait}"), 1)
    }

    fn go_on(&self) {
        fs::write(self.path("go"), b"").unwrap();
    }

    /// The scanner waits with this file until it is released. The proof of an update examines
    /// `harmless.txt`.
    fn hold(&self, name: &str) {
        fs::write(self.path("hold").join(name), b"").unwrap();
    }

    fn release(&self, name: &str) {
        fs::remove_file(self.path("hold").join(name)).unwrap();
    }

    fn staging_left(&self) -> bool {
        fs::read_dir(self.path("store")).unwrap().any(|entry| {
            let name = entry.unwrap().file_name();
            name.to_string_lossy().starts_with("staging-")
        })
    }

    /// A scan with generation 1 that runs until `clean.txt` is released.
    fn scan_that_waits(&self, agent: &Agent) -> JoinHandle<Result<ScanReportResponse, ErrorCode>> {
        self.scan_that_waits_with("clean.txt", agent)
    }

    fn scan_that_waits_with(
        &self,
        name: &str,
        agent: &Agent,
    ) -> JoinHandle<Result<ScanReportResponse, ErrorCode>> {
        self.hold(name);
        let (client, file) = (agent.client.clone(), self.path("files").join(name));
        let (running, begun) = mpsc::channel();
        let scan = thread::spawn(move || {
            scan_telling(&client, &file, Some(1), || {
                let _ = running.send(());
            })
        });
        begun.recv().unwrap();
        scan
    }

    /// An Agent whose generations 1.. have the databases at these versions.
    fn agent_with(&self, versions: &[u32]) -> Agent {
        let agent = self.agent();
        for version in versions {
            self.script(&delivery(*version));
            assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
        }
        agent
    }
}

fn delivery(version: u32) -> String {
    NAMES
        .map(|name| {
            format!(
                "say {name} database available for download (remote version: {version})\n\
                 db {name}.cvd {version} {BUILT} v{version}\n\
                 say {name}.cvd updated (version: {version}, sigs: 80, f-level: 90, builder: x)\n"
            )
        })
        .concat()
}

#[test]
fn from_no_signatures_to_the_first_scan() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent();
    let health = agent.health();
    assert_eq!(
        health.content_engine.state,
        ContentEngineState::NoSignatures
    );
    assert_eq!(
        health.signatures,
        SignatureHealth::without_store(SignatureUpdates::Available)
    );
    let report = agent.scan(&lab.file(), None).unwrap();
    assert_eq!(content_engine(&report).status, EngineStatus::Unavailable);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);

    // Without the person's consent nothing is started.
    lab.script(&lab.delivery_with_a_pause(5));
    assert_eq!(
        agent.start_update(false),
        Err(ErrorCode::SignatureUpdateNotAgreed)
    );
    assert_eq!(agent.signatures().activity, SignatureActivity::Idle);
    assert!(!lab.staging_left());

    let asked = Instant::now();
    assert_eq!(agent.start_update(true), Ok((1, false)));
    assert!(asked.elapsed() < Duration::from_secs(2));
    agent.wait_for(SignatureActivity::Downloading);
    assert_eq!(agent.start_update(true), Ok((1, true)));
    assert_eq!(agent.signatures().last_result, None);
    lab.go_on();
    let result = agent.result(1);
    assert_eq!(result.outcome, SignatureUpdateOutcome::Updated);
    assert_eq!(result.failure, None);

    // Without a restart.
    let health = agent.health();
    assert_eq!(health.content_engine.state, ContentEngineState::Ready);
    let identity = health.content_engine.identity.unwrap();
    assert_eq!(identity.signature_generation, Some(1));
    assert_eq!(identity.signatures_built_at, Some(BUILT));
    let signatures = health.signatures;
    assert_eq!(signatures.generation, Some(1));
    assert_eq!(signatures.databases.len(), 3);
    assert!(
        signatures
            .databases
            .iter()
            .all(|database| database.version == 5 && database.built_at == BUILT)
    );
    assert!(signatures.last_success.is_some());
    assert_eq!(signatures.last_proven_check, signatures.last_success);
    assert_eq!(signatures.last_failure, None);
    let report = agent.scan(&lab.file(), Some(1)).unwrap();
    ran_with(&report, 1, 5);
    assert_eq!(
        content_engine(&report).signature_sources,
        identity.signature_sources
    );
    assert_eq!(agent.log(), "");
}

#[test]
fn scans_and_an_update_side_by_side() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5]);
    let file = lab.file();

    // During the download.
    lab.script(&lab.delivery_with_a_pause(6));
    let (run, _) = agent.start_update(true).unwrap();
    agent.wait_for(SignatureActivity::Downloading);
    ran_with(&agent.scan(&file, Some(1)).unwrap(), 1, 5);

    // The proof waits for a scan that is running.
    let first = lab.scan_that_waits(&agent);
    lab.hold("harmless.txt");
    lab.go_on();
    agent.wait_for(SignatureActivity::WaitingForScan);
    thread::sleep(Duration::from_millis(500));
    assert_eq!(
        agent.signatures().activity,
        SignatureActivity::WaitingForScan
    );
    lab.release("clean.txt");
    ran_with(&first.join().unwrap().unwrap(), 1, 5);

    // A scan does not wait for the proof.
    agent.wait_for(SignatureActivity::Verifying);
    ran_with(&agent.scan(&file, Some(1)).unwrap(), 1, 5);
    assert_eq!(agent.signatures().activity, SignatureActivity::Verifying);

    // It keeps its generation while another one is activated.
    let second = lab.scan_that_waits(&agent);
    lab.release("harmless.txt");
    assert_eq!(agent.result(run).outcome, SignatureUpdateOutcome::Updated);
    assert_eq!(agent.ready_generation(), Some(2));
    assert!(!second.is_finished());
    lab.release("clean.txt");
    ran_with(&second.join().unwrap().unwrap(), 1, 5);

    // The previous generation stays for one more update.
    ran_with(&agent.scan(&file, Some(1)).unwrap(), 1, 5);
    ran_with(&agent.scan(&file, None).unwrap(), 2, 6);
    lab.script(&delivery(7));
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
    let gone = Err(ErrorCode::SignatureGenerationGone);
    assert_eq!(agent.scan(&file, Some(1)), gone);
    assert_eq!(agent.scan(&file, Some(99)), gone);
    assert_eq!(agent.ready_generation(), Some(3));
    ran_with(&agent.scan(&file, Some(3)).unwrap(), 3, 7);
    assert_eq!(agent.log(), "");
}

#[test]
fn scans_that_follow_health_never_mix_generations_up() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5]);
    let file = lab.file();
    for version in 6..9 {
        lab.script(&delivery(version));
        let (run, _) = agent.start_update(true).unwrap();
        loop {
            let ended = agent
                .signatures()
                .last_result
                .is_some_and(|result| result.run == run);
            let generation = agent.ready_generation().unwrap();
            match agent.scan(&file, Some(generation)) {
                Ok(report) => {
                    ran_with(&report, generation, u32::try_from(generation).unwrap() + 4);
                }
                Err(code) => assert_eq!(code, ErrorCode::SignatureGenerationGone),
            }
            if ended {
                break;
            }
        }
    }
    assert_eq!(agent.ready_generation(), Some(4));
}

#[test]
fn cancelled_and_failed_updates_are_told_apart() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5]);
    assert!(!agent.cancel_update());
    lab.script("say daily database available for download (remote version: 6)\nhang\n");
    let (run, _) = agent.start_update(true).unwrap();
    agent.wait_for(SignatureActivity::Downloading);
    assert!(agent.cancel_update());
    let result = agent.result(run);
    assert_eq!(result.outcome, SignatureUpdateOutcome::Failed);
    assert_eq!(result.failure, Some(SignatureFailureCode::Cancelled));
    // The person's own decision is not kept as a failure.
    assert_eq!(agent.signatures().last_failure, None);
    assert!(!lab.staging_left());
    assert!(!agent.cancel_update());

    // While it waits for a scan it can be cancelled as well.
    lab.script(&delivery(6));
    let running = lab.scan_that_waits(&agent);
    let (run, _) = agent.start_update(true).unwrap();
    agent.wait_for(SignatureActivity::WaitingForScan);
    assert!(agent.cancel_update());
    assert_eq!(
        agent.result(run).failure,
        Some(SignatureFailureCode::Cancelled)
    );
    lab.release("clean.txt");
    ran_with(&running.join().unwrap().unwrap(), 1, 5);

    lab.script("say ERROR: remote_cvdhead: Download failed (6) ERROR:  Message: x\nexit 11\n");
    let result = agent.update();
    assert_eq!(result.failure, Some(SignatureFailureCode::Offline));
    let signatures = agent.signatures();
    assert_eq!(
        signatures.last_failure.unwrap().code,
        SignatureFailureCode::Offline
    );
    assert_eq!(signatures.wait_until, None);
    assert_eq!(agent.ready_generation(), Some(1));

    // A refusal makes our own pause, and then nothing is asked.
    lab.script("say WARNING: FreshClam received error code 429 from x\n");
    assert_eq!(
        agent.update().failure,
        Some(SignatureFailureCode::ServerRefused)
    );
    assert!(agent.signatures().wait_until.is_some());
    lab.script(&delivery(6));
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Waiting);
    assert_eq!(agent.ready_generation(), Some(1));
    let log = agent.log();
    assert!(log.contains("offline"), "{log}");
    assert!(!log.contains("store"), "{log}");
}

#[test]
fn only_signatures_that_cannot_be_loaded_lead_back_to_the_previous_ones() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5, 6]);
    let file = lab.file();

    // A crash says nothing about the signatures.
    lab.scenario("crash");
    let report = agent.scan(&file, Some(2)).unwrap();
    assert_eq!(content_engine(&report).status, EngineStatus::Failed);
    thread::sleep(Duration::from_millis(300));
    let signatures = agent.signatures();
    assert_eq!(signatures.activity, SignatureActivity::Idle);
    assert_eq!(
        (signatures.generation, signatures.went_back),
        (Some(2), None)
    );

    lab.scenario("signatures v6");
    lab.hold("harmless.txt");
    let report = agent.scan(&file, Some(2)).unwrap();
    assert_eq!(content_engine(&report).status, EngineStatus::Failed);
    assert_eq!(content_engine(&report).signature_generation, Some(2));
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    agent.wait_for(SignatureActivity::GoingBack);
    assert_eq!(agent.start_update(true), Err(ErrorCode::AgentBusy));
    assert!(!agent.cancel_update());
    lab.release("harmless.txt");
    agent.wait_for(SignatureActivity::Idle);
    let signatures = agent.signatures();
    assert_eq!(
        signatures.went_back.unwrap().outcome,
        SignatureWayBackOutcome::Previous
    );
    assert_eq!(
        signatures.last_failure.unwrap().code,
        SignatureFailureCode::RefusedGeneration
    );
    assert_eq!(agent.ready_generation(), Some(1));
    assert_eq!(
        agent.scan(&file, Some(2)),
        Err(ErrorCode::SignatureGenerationGone)
    );
    ran_with(&agent.scan(&file, Some(1)).unwrap(), 1, 5);

    // The next good update ends that state.
    lab.script(&delivery(7));
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
    assert_eq!(agent.signatures().went_back, None);
}

#[test]
fn a_load_failure_during_an_update_has_its_turn_after_it() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5, 6]);
    lab.script(&format!(
        "say daily database available for download (remote version: 7)\nwait {}\nexit 11\n",
        lab.path("go").display()
    ));
    let (run, _) = agent.start_update(true).unwrap();
    agent.wait_for(SignatureActivity::Downloading);
    lab.scenario("signatures v6");
    let report = agent.scan(&lab.file(), Some(2)).unwrap();
    assert_eq!(content_engine(&report).status, EngineStatus::Failed);
    lab.go_on();
    assert_eq!(agent.result(run).outcome, SignatureUpdateOutcome::Failed);
    until("the way back", || agent.signatures().went_back);
    assert_eq!(agent.ready_generation(), Some(1));
}

/// Health must not name a lost generation again, or a client that asks it would turn in circles.
#[test]
fn a_generation_that_was_altered_on_the_disk_is_gone_at_once() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5, 6]);
    let gone = Err(ErrorCode::SignatureGenerationGone);
    for (lost, next) in [(2, Some(1)), (1, None)] {
        let database = format!("store/generations/0000000{lost}/db/daily.cvd");
        fs::remove_file(lab.path(&database)).unwrap();
        assert_eq!(agent.scan(&lab.file(), Some(lost)), gone);
        assert_eq!(agent.ready_generation(), next);
    }
    assert_eq!(
        agent.health().content_engine.state,
        ContentEngineState::NoSignatures
    );
}

#[test]
fn the_updater_ends_with_a_killed_agent_and_the_next_one_goes_on() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5]);
    let beat = lab.path("beat");
    lab.script(&format!(
        "say daily database available for download (remote version: 6)\nbeat {}\n",
        beat.display()
    ));
    agent.start_update(true).unwrap();
    let size = || fs::metadata(&beat).map_or(0, |metadata| metadata.len());
    until("the updater works", || (size() > 0).then_some(()));
    assert!(lab.staging_left());
    drop(agent);
    // macOS has no such means; no engine is pinned there.
    if !cfg!(target_os = "macos") {
        thread::sleep(Duration::from_millis(500));
        let before = size();
        thread::sleep(Duration::from_millis(500));
        assert_eq!(size(), before);
    }

    lab.script(&delivery(6));
    let agent = lab.agent();
    assert!(!lab.staging_left());
    let signatures = agent.signatures();
    assert_eq!(signatures.activity, SignatureActivity::Idle);
    assert_eq!(signatures.last_result, None);
    ran_with(&agent.scan(&lab.file(), Some(1)).unwrap(), 1, 5);
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
}

#[test]
fn without_the_updater_scans_still_work() {
    let lab = Lab::with_stand_ins();
    drop(lab.agent_with(&[5]));
    fs::remove_file(lab.path("engine").join(UPDATER)).unwrap();
    let agent = lab.agent();
    assert_eq!(agent.signatures().updates, SignatureUpdates::UpdaterMissing);
    assert_eq!(
        agent.start_update(true),
        Err(ErrorCode::SignatureUpdateUnavailable)
    );
    ran_with(&agent.scan(&lab.file(), Some(1)).unwrap(), 1, 5);
}

/// What the server does instead of handing out the official files.
#[derive(Clone, PartialEq)]
enum Fault {
    None,
    /// Closes the connection in the middle of the file.
    Cut,
    /// Sends half of the file and then nothing more.
    Silence,
    /// A few kilobytes at a time.
    Slow,
    Altered,
    NoSignatureFile,
    /// The headers name a version below the real one.
    LowerVersion,
    /// This code, with the seconds of `Retry-After`.
    Refuse(u16, u64),
    /// Sends everything to this address.
    Redirect(String),
    /// A file without an end; the test stops it at [`ENDLESS`].
    Endless,
}

const ENDLESS: usize = 200 * 1024 * 1024;

/// Hands out official files with the two requests the updater makes.
struct Server {
    url: String,
    fault: Arc<Mutex<Fault>>,
    requests: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
    sent: Arc<AtomicUsize>,
}

impl Server {
    fn start(official: &Path) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let server = Self {
            url: format!("http://{}", listener.local_addr().unwrap()),
            fault: Arc::new(Mutex::new(Fault::None)),
            requests: Arc::default(),
            open: Arc::default(),
            sent: Arc::default(),
        };
        let official = official.to_owned();
        let fault = server.fault.clone();
        let (requests, open) = (server.requests.clone(), server.open.clone());
        let sent = server.sent.clone();
        // Ends with the test program.
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (official, fault) = (official.clone(), fault.lock().unwrap().clone());
                let (open, sent) = (open.clone(), sent.clone());
                requests.fetch_add(1, Ordering::SeqCst);
                open.fetch_add(1, Ordering::SeqCst);
                thread::spawn(move || {
                    let _ = answer(stream, &official, &fault, &sent);
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        server
    }

    fn now(&self, fault: Fault) {
        *self.fault.lock().unwrap() = fault;
    }
}

fn answer(
    mut stream: TcpStream,
    official: &Path,
    fault: &Fault,
    sent: &AtomicUsize,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let name = line.split(' ').nth(1).unwrap_or("/")[1..].to_owned();
    let mut header_only = false;
    loop {
        line.clear();
        if reader.read_line(&mut line)? == 0 || line == "\r\n" {
            break;
        }
        header_only |= line.to_ascii_lowercase().starts_with("range: bytes=0-511");
    }
    let mut body = fs::read(official.join(&name)).ok();
    let mut status = match fault {
        Fault::Refuse(code, seconds) => format!("{code} x\r\nRetry-After: {seconds}"),
        Fault::Redirect(target) => format!("302 x\r\nLocation: {target}/{name}"),
        _ => "200 x".to_owned(),
    };
    if matches!(fault, Fault::Refuse(..) | Fault::Redirect(_)) {
        body = Some(Vec::new());
    } else if *fault == Fault::NoSignatureFile && name.ends_with(".sign") {
        body = None;
    }
    let full = body.is_some() && !header_only && name.ends_with(".cvd");
    if *fault == Fault::LowerVersion
        && let Some(body) = body.as_mut().filter(|_| name.ends_with(".cvd"))
    {
        let mut fields: Vec<_> = body[..512].split(|byte| *byte == b':').collect();
        let version = fields[2].len();
        let lower = [b"1".as_slice(), &vec![b' '; version - 1]].concat();
        fields[2] = &lower;
        let header = fields.join(&b':');
        body.splice(..512, header);
    }
    if *fault == Fault::Altered
        && full
        && let Some(body) = &mut body
    {
        let middle = body.len() / 2;
        body[middle] ^= 1;
    }
    let mut body = body.unwrap_or_else(|| {
        status = "404 x".to_owned();
        Vec::new()
    });
    if header_only && body.len() > 512 {
        status = format!("206 x\r\nContent-Range: bytes 0-511/{}", body.len());
        body.truncate(512);
    }
    write!(stream, "HTTP/1.1 {status}\r\nConnection: close\r\n")?;
    if *fault == Fault::Endless && full {
        write!(stream, "\r\n")?;
        stream.write_all(&body)?;
        while sent.load(Ordering::SeqCst) < ENDLESS {
            stream.write_all(&[b'x'; 65_536])?;
            sent.fetch_add(65_536, Ordering::SeqCst);
        }
        return stream.shutdown(Shutdown::Both);
    }
    write!(stream, "Content-Length: {}\r\n\r\n", body.len())?;
    match fault {
        Fault::Cut if full => stream.write_all(&body[..body.len() / 2])?,
        Fault::Silence if full => {
            stream.write_all(&body[..body.len() / 2])?;
            // Ends when the other side closes the connection.
            let _ = reader.read(&mut [0]);
        }
        Fault::Slow => {
            for part in body.chunks(8 * 1024) {
                stream.write_all(part)?;
                thread::sleep(Duration::from_millis(50));
            }
        }
        _ => stream.write_all(&body)?,
    }
    stream.shutdown(Shutdown::Both)
}

/// Engine and official signatures, when this machine has the real ones.
fn real_programs() -> Option<(PathBuf, PathBuf)> {
    let engine = std::env::var_os(ENGINE_DIR_SETTING).map(PathBuf::from);
    let official = std::env::var_os(SIGNATURE_DIR_SETTING).map(PathBuf::from);
    let (Some(engine), Some(official), Some(updater)) =
        (engine, official, EngineManifest::pinned_updater())
    else {
        eprintln!("NOT RUN / ÇALIŞTIRILMADI: {ENGINE_DIR_SETTING}, {SIGNATURE_DIR_SETTING}");
        return None;
    };
    if !engine.join(updater.program).exists() {
        eprintln!("NOT RUN / ÇALIŞTIRILMADI: no updater in {ENGINE_DIR_SETTING}");
        return None;
    }
    Some((engine, official))
}

#[test]
fn the_real_updater_and_scanner_through_the_agent() {
    let Some((engine, official)) = real_programs() else {
        return;
    };
    let lab = Lab::new();
    let server = Server::start(&official);
    let agent = Agent::start(lab.root.path(), Some((&engine, &server.url)));
    let health = agent.health();
    assert_eq!(
        health.content_engine.state,
        ContentEngineState::NoSignatures
    );
    assert_eq!(health.signatures.updates, SignatureUpdates::Available);

    let started = Instant::now();
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
    eprintln!("update in {:?}", started.elapsed());
    let signatures = agent.signatures();
    eprintln!("{:?}", signatures.databases);
    assert_eq!(signatures.databases.len(), 1);
    let report = agent.scan(&lab.file(), Some(1)).unwrap();
    let engine = content_engine(&report);
    assert_eq!(engine.status, EngineStatus::Ran);
    assert_eq!(engine.program_version.as_deref(), Some("1.5.5"));
    assert_eq!(engine.signature_generation, Some(1));
    assert_eq!(
        engine.signatures_built_at,
        Some(signatures.databases[0].built_at)
    );
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);

    assert_eq!(
        agent.update().outcome,
        SignatureUpdateOutcome::AlreadyCurrent
    );
    assert_eq!(agent.ready_generation(), Some(1));
    assert_eq!(fs::read_dir(lab.path("temp")).unwrap().count(), 0);
    assert_eq!(agent.log(), "");
}
