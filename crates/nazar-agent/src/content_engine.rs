//! The content engine of an Agent session: its configuration and the check after the start.
//! Agent oturumunun içerik motoru: yapılandırması ve başlangıç sonrası denetimi.
//!
//! Checking the engine hashes all of its program files and starts it once, so it runs in the
//! background: until it ends, health answers `checking` and a scan waits within its own budget.
//! Log lines name a setting or a reason, never a path.

use nazar_core::CancellationToken;
use nazar_coverage::EngineLimits;
use nazar_engine::clamav::{
    ClamAvConfig, ClamAvEngine, ClamAvLimits, ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING,
    TEMP_DIR_SETTING,
};
use nazar_engine::{EngineIdentity, ScanEngine};
use nazar_protocol::{
    ContentEngineHealth, ContentEngineIdentity, ContentEngineState, EngineId, ErrorCode,
    SignatureSourceResponse,
};
use std::fmt;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

const WAIT_INTERVAL: Duration = Duration::from_millis(50);
/// Leaves most of a frame to the rest of the message.
const MAX_IDENTITY_BYTES: usize = 16 * 1024;

const LEFTOVERS_REMAIN: &str = "Files of an earlier engine run could not be removed / \
     Önceki bir motor çalışmasının dosyaları silinemedi";

pub(crate) type LogSink = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub(crate) struct ContentEngine {
    engine: Option<Arc<dyn ScanEngine>>,
    /// Limits the engine runs with; archives are inspected against the same ones.
    limits: EngineLimits,
    check: Arc<Check>,
    log: LogSink,
}

struct Check {
    state: Mutex<CheckState>,
    changed: Condvar,
}

#[derive(Debug, Clone)]
enum CheckState {
    NotConfigured,
    Checking,
    Ready(ContentEngineIdentity),
    Unavailable,
}

/// What a scan may count on once the check has ended.
pub(crate) enum Availability {
    NotConfigured,
    Unavailable,
    Ready(Arc<dyn ScanEngine>),
}

impl fmt::Debug for ContentEngine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ContentEngine")
            .field("state", &*self.check.lock())
            .finish_non_exhaustive()
    }
}

impl ContentEngine {
    pub(crate) fn not_configured() -> Self {
        Self::idle(CheckState::NotConfigured, stderr_log())
    }

    /// Reads the settings of the Agent's own environment and starts the check.
    pub(crate) fn from_environment() -> Self {
        let log = stderr_log();
        let configured = [ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING, TEMP_DIR_SETTING]
            .iter()
            .any(|name| std::env::var_os(name).is_some_and(|value| !value.is_empty()));
        if !configured {
            return Self::not_configured();
        }
        let engine = ClamAvConfig::from_env().and_then(|config| {
            let limits = engine_limits(&config.limits);
            ClamAvEngine::new(config).map(|engine| (engine, limits))
        });
        match engine {
            Ok((engine, limits)) => Self::start(Arc::new(engine), limits, log),
            Err(error) => {
                log(&format!(
                    "Content engine is unavailable / İçerik motoru kullanılamıyor: {error}"
                ));
                Self::idle(CheckState::Unavailable, log)
            }
        }
    }

    /// Takes the engine into use and checks it in the background.
    pub(crate) fn start(engine: Arc<dyn ScanEngine>, limits: EngineLimits, log: LogSink) -> Self {
        let content_engine = Self {
            engine: Some(Arc::clone(&engine)),
            limits,
            check: Arc::new(Check::new(CheckState::Checking)),
            log: Arc::clone(&log),
        };
        let check = Arc::clone(&content_engine.check);
        let started = thread::Builder::new()
            .name("nazar-engine-check".to_owned())
            .spawn(move || {
                let outcome = catch_unwind(AssertUnwindSafe(|| {
                    if !engine.remove_leftovers() {
                        log(LEFTOVERS_REMAIN);
                    }
                    engine.identity()
                }));
                let (state, problem) = match outcome {
                    Ok(Ok(identity)) => {
                        let identity = identity_response(&identity);
                        if fits(&identity) {
                            (CheckState::Ready(identity), None)
                        } else {
                            let problem = "too many signature files / çok fazla imza dosyası";
                            (CheckState::Unavailable, Some(problem.to_owned()))
                        }
                    }
                    Ok(Err(reason)) => (CheckState::Unavailable, Some(reason.to_string())),
                    Err(_) => {
                        let problem = "the check failed / denetim başarısız oldu";
                        (CheckState::Unavailable, Some(problem.to_owned()))
                    }
                };
                if let Some(problem) = problem {
                    log(&format!(
                        "Content engine is unavailable / İçerik motoru kullanılamıyor: {problem}"
                    ));
                }
                check.finish(state);
            });
        if started.is_err() {
            content_engine.check.finish(CheckState::Unavailable);
            (content_engine.log)(
                "Content engine check could not start / İçerik motoru denetimi başlatılamadı",
            );
        }
        content_engine
    }

    fn idle(state: CheckState, log: LogSink) -> Self {
        Self {
            engine: None,
            limits: engine_limits(&ClamAvLimits::default()),
            check: Arc::new(Check::new(state)),
            log,
        }
    }

    pub(crate) fn limits(&self) -> &EngineLimits {
        &self.limits
    }

    pub(crate) fn log(&self, line: &str) {
        (self.log)(line);
    }

    /// Never blocks on the engine.
    pub(crate) fn health(&self) -> ContentEngineHealth {
        let (state, identity) = match &*self.check.lock() {
            CheckState::NotConfigured => (ContentEngineState::NotConfigured, None),
            CheckState::Checking => (ContentEngineState::Checking, None),
            CheckState::Ready(identity) => (ContentEngineState::Ready, Some(identity.clone())),
            CheckState::Unavailable => (ContentEngineState::Unavailable, None),
        };
        ContentEngineHealth { state, identity }
    }

    /// Waits for the end of the check, at most until the scan is cancelled or out of time.
    pub(crate) fn wait_until_checked(
        &self,
        cancellation: &CancellationToken,
        deadline: Instant,
    ) -> Result<Availability, ErrorCode> {
        let mut state = self.check.lock();
        loop {
            match (&*state, &self.engine) {
                (CheckState::Checking, _) => {}
                (CheckState::NotConfigured, _) => return Ok(Availability::NotConfigured),
                (CheckState::Ready(_), Some(engine)) => {
                    return Ok(Availability::Ready(Arc::clone(engine)));
                }
                (CheckState::Ready(_) | CheckState::Unavailable, _) => {
                    return Ok(Availability::Unavailable);
                }
            }
            check_control(cancellation, deadline)?;
            state = self
                .check
                .changed
                .wait_timeout(state, WAIT_INTERVAL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }
}

impl Check {
    fn new(state: CheckState) -> Self {
        Self {
            state: Mutex::new(state),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, CheckState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn finish(&self, state: CheckState) {
        *self.lock() = state;
        self.changed.notify_all();
    }
}

/// Cancellation comes first, so an explicit request is never reported as a timeout.
pub(crate) fn check_control(
    cancellation: &CancellationToken,
    deadline: Instant,
) -> Result<(), ErrorCode> {
    if cancellation.is_cancelled() {
        Err(ErrorCode::ScanCancelled)
    } else if Instant::now() >= deadline {
        Err(ErrorCode::ScanTimedOut)
    } else {
        Ok(())
    }
}

pub(crate) fn identity_response(identity: &EngineIdentity) -> ContentEngineIdentity {
    ContentEngineIdentity {
        id: EngineId::Clamav,
        program_version: identity.program_version.clone(),
        signature_sources: identity
            .signatures
            .iter()
            .map(|source| SignatureSourceResponse {
                name: source.name.clone(),
                identity: source.identity.clone(),
            })
            .collect(),
    }
}

fn fits(identity: &ContentEngineIdentity) -> bool {
    serde_json::to_vec(identity).is_ok_and(|bytes| bytes.len() <= MAX_IDENTITY_BYTES)
}

fn engine_limits(limits: &ClamAvLimits) -> EngineLimits {
    EngineLimits {
        max_file_size: limits.max_file_size,
        max_total_size: limits.max_scan_size,
        max_files: u64::from(limits.max_files_per_container),
    }
}

/// Unlike `eprintln!` this does not panic when nobody reads the error output any more.
fn stderr_log() -> LogSink {
    Arc::new(|line| {
        let _ = writeln!(std::io::stderr(), "{line}");
    })
}
