//! The Agent as its own program and a private folder for one test with the real engine.
//! Kendi sürecinde Agent ve gerçek motorla tek bir test için özel klasör.

#![allow(dead_code)]

use nazar_engine::clamav::{
    ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING, STORE_DIR_SETTING, TEMP_DIR_SETTING,
};
use nazar_ipc_client::AgentClient;
use nazar_protocol::{
    AgentResponse, ContentEngineHealth, ContentEngineState, HealthResponse, MAX_SCAN_DURATION_MS,
    ScanProgressResponse, ScanReportResponse,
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

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
pub const SIGNATURES: &str =
    "Nazar.Test.Body:0:*:4e415a41522d4841524d4c4553532d424f44592d4d41524b45522d3766336139316332\n";
pub const MARKED: &[u8] = b"before NAZAR-HARMLESS-BODY-MARKER-7f3a91c2 after";
static ENDPOINTS: AtomicU32 = AtomicU32::new(1);

/// Ends the program however the test ends.
pub struct Program(Child);

impl Drop for Program {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Agent {
    program: Program,
    pub client: AgentClient,
    pub first_health: ContentEngineHealth,
    pub first_answer: Duration,
}

impl Agent {
    pub fn start(settings: &[(&str, OsString)]) -> Self {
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
        for name in [
            ENGINE_DIR_SETTING,
            SIGNATURE_DIR_SETTING,
            STORE_DIR_SETTING,
            TEMP_DIR_SETTING,
        ] {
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

    pub fn health(&self) -> HealthResponse {
        match self.client.health().unwrap().response {
            AgentResponse::Health(health) => health,
            other => panic!("expected health, got {other:?}"),
        }
    }

    pub fn checked_health(&self) -> ContentEngineHealth {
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

    /// Asks for a scan and returns the last answer, whatever it is.
    pub fn ask(
        &self,
        scan_id: &str,
        path: &Path,
        limit: Duration,
        on_progress: impl FnMut(ScanProgressResponse),
    ) -> AgentResponse {
        self.client
            .scan_path_with_progress_for(
                scan_id.to_owned(),
                path.to_str().unwrap().to_owned(),
                u64::try_from(limit.as_millis()).unwrap(),
                None,
                on_progress,
            )
            .unwrap()
            .response
    }

    /// The report and the longest time without news; the client itself gives up after 10 s.
    pub fn scan(&self, path: &Path) -> (ScanReportResponse, Duration) {
        let mut last = Instant::now();
        let mut longest = Duration::ZERO;
        let limit = Duration::from_millis(MAX_SCAN_DURATION_MS);
        let response = self.ask("scan-1", path, limit, |_| {
            longest = longest.max(last.elapsed());
            last = Instant::now();
        });
        match response {
            AgentResponse::ScanCompleted(report) => (report, longest),
            other => panic!("expected a report, got {other:?}"),
        }
    }

    pub fn process_id(&self) -> u32 {
        self.program.0.id()
    }

    /// Ends the Agent and returns what it wrote to its error output.
    pub fn log(mut self) -> String {
        self.program.0.kill().unwrap();
        let mut log = String::new();
        let mut output = self.program.0.stderr.take().unwrap();
        output.read_to_string(&mut log).unwrap();
        log
    }
}

pub struct RealEngine {
    pub root: TempDir,
    pub engine_dir: OsString,
    pub official_signatures: OsString,
}

impl RealEngine {
    pub fn new() -> Option<Self> {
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

    pub fn files(&self) -> PathBuf {
        self.root.path().join("files")
    }

    pub fn file(&self, name: &str, content: &[u8]) -> String {
        let path = self.files().join(name);
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    }

    pub fn agent(&self, signatures: OsString) -> Agent {
        Agent::start(&[
            (ENGINE_DIR_SETTING, self.engine_dir.clone()),
            (SIGNATURE_DIR_SETTING, signatures),
            (TEMP_DIR_SETTING, self.root.path().join("temp").into()),
        ])
    }

    pub fn no_temporary_files_left(&self) -> bool {
        fs::read_dir(self.root.path().join("temp")).unwrap().count() == 0
    }
}
