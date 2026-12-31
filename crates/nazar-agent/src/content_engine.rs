//! The content engine of an Agent session: its configuration and the check after the start.
//! Agent oturumunun içerik motoru: yapılandırması ve başlangıç sonrası denetimi.
//!
//! Checking the engine hashes all of its program files and starts it once, so it runs in the
//! background: until it ends, health answers `checking` and a scan waits within its own budget.
//! Log lines name a setting or a reason, never a path.
//!
//! The signatures come from a folder of the developer's own, or else from the store that updates
//! fill, see [`crate::signatures`].

use crate::signatures::{OpenStore, Signatures, seconds};
use nazar_core::CancellationToken;
use nazar_coverage::EngineLimits;
use nazar_engine::clamav::updates::{
    CurrentGeneration, GenerationGuard, GenerationId, SignatureStore, StoreConfig, SystemClock,
};
use nazar_engine::clamav::{
    ClamAvConfig, ClamAvEngine, ClamAvLimits, ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING,
    STORE_DIR_SETTING, TEMP_DIR_SETTING,
};
use nazar_engine::{EngineIdentity, ScanEngine};
use nazar_protocol::{
    ContentEngineHealth, ContentEngineIdentity, ContentEngineState, EngineId, ErrorCode,
    SignatureHealth, SignatureSourceResponse, SignatureUpdateStartedResponse, SignatureUpdates,
};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

const WAIT_INTERVAL: Duration = Duration::from_millis(50);
/// Leaves most of a frame to the rest of the message.
const MAX_IDENTITY_BYTES: usize = 16 * 1024;

pub(crate) const LEFTOVERS_REMAIN: &str = "Files of an earlier engine run could not be removed / \
     Önceki bir motor çalışmasının dosyaları silinemedi";

pub(crate) type LogSink = Arc<dyn Fn(&str) + Send + Sync>;

#[derive(Clone)]
pub(crate) struct ContentEngine {
    source: Source,
    /// Limits the engine runs with; archives are inspected against the same ones.
    limits: EngineLimits,
    check: Arc<Check>,
    log: LogSink,
    scans: Arc<Scans>,
}

/// Scans that have begun and not ended, numbered in the order of their beginning.
#[derive(Default)]
pub(crate) struct Scans(Mutex<(u64, BTreeSet<u64>)>);

impl Scans {
    fn lock(&self) -> MutexGuard<'_, (u64, BTreeSet<u64>)> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn begin(&self) -> u64 {
        let (next, running) = &mut *self.lock();
        let number = *next;
        *next += 1;
        running.insert(number);
        number
    }

    fn end(&self, number: u64) {
        self.lock().1.remove(&number);
    }

    /// The number the next scan will have.
    pub(crate) fn next(&self) -> u64 {
        self.lock().0
    }

    pub(crate) fn ended_before(&self, number: u64) -> bool {
        self.lock().1.first().is_none_or(|oldest| *oldest >= number)
    }
}

#[derive(Clone)]
enum Source {
    /// No engine, and what that means for updates.
    None(SignatureUpdates),
    /// A signature folder that nobody updates.
    Folder(Arc<dyn ScanEngine>),
    Store(Arc<Signatures>),
}

/// What a scan holds from its start to its end.
pub(crate) struct ScanHold {
    expected: Option<u64>,
    generation: OnceLock<GenerationGuard>,
    number: u64,
    scans: Arc<Scans>,
}

impl ScanHold {
    pub(crate) fn generation(&self) -> Option<&CurrentGeneration> {
        self.generation.get().map(GenerationGuard::generation)
    }
}

impl Drop for ScanHold {
    fn drop(&mut self) {
        self.scans.end(self.number);
    }
}

pub(crate) struct Check {
    state: Mutex<CheckState>,
    changed: Condvar,
}

#[derive(Debug, Clone)]
pub(crate) enum CheckState {
    NotConfigured,
    Checking,
    Ready(ContentEngineIdentity),
    NoSignatures,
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
        Self::idle(
            CheckState::NotConfigured,
            SignatureUpdates::EngineNotConfigured,
            stderr_log(),
        )
    }

    /// Reads the settings of the Agent's own environment and starts the check.
    pub(crate) fn from_environment() -> Self {
        let log = stderr_log();
        let given = |name: &&str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
        // The desktop always names a store, so that alone configures no engine.
        if ![ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING, TEMP_DIR_SETTING]
            .iter()
            .any(given)
        {
            return Self::not_configured();
        }
        let unavailable = |updates, error| {
            log(&format!(
                "Content engine is unavailable / İçerik motoru kullanılamıyor: {error}"
            ));
            Self::idle(CheckState::Unavailable, updates, Arc::clone(&log))
        };
        if !given(&SIGNATURE_DIR_SETTING) && given(&STORE_DIR_SETTING) {
            return match StoreConfig::from_env() {
                Ok(config) => Self::with_store(
                    config,
                    Box::new(|config| SignatureStore::open(config, Arc::new(SystemClock))),
                    Arc::clone(&log),
                ),
                Err(error) => unavailable(SignatureUpdates::EngineUnavailable, error),
            };
        }
        let engine = ClamAvConfig::from_env().and_then(|config| {
            let limits = engine_limits(&config.limits);
            ClamAvEngine::new(config).map(|engine| (engine, limits))
        });
        match engine {
            Ok((engine, limits)) => Self::start(Arc::new(engine), limits, Arc::clone(&log)),
            Err(error) => unavailable(
                if given(&SIGNATURE_DIR_SETTING) {
                    SignatureUpdates::DeveloperFolder
                } else {
                    SignatureUpdates::EngineUnavailable
                },
                error,
            ),
        }
    }

    /// Takes the engine into use and checks it in the background.
    pub(crate) fn start(engine: Arc<dyn ScanEngine>, limits: EngineLimits, log: LogSink) -> Self {
        let content_engine = Self {
            source: Source::Folder(Arc::clone(&engine)),
            limits,
            check: Arc::new(Check::new(CheckState::Checking)),
            log: Arc::clone(&log),
            scans: Arc::default(),
        };
        let check = Arc::clone(&content_engine.check);
        content_engine.check_in_background(move || {
            if !engine.remove_leftovers() {
                log(LEFTOVERS_REMAIN);
            }
            let identity = engine.identity().map_err(|reason| reason.to_string())?;
            check.finish(checked_identity(&identity, None)?);
            Ok(())
        });
        content_engine
    }

    /// As [`Self::start`] with the signatures of the store, which is opened in the background.
    pub(crate) fn with_store(config: StoreConfig, open: OpenStore, log: LogSink) -> Self {
        let check = Arc::new(Check::new(CheckState::Checking));
        let scans = Arc::<Scans>::default();
        let limits = engine_limits(&config.scanner_limits);
        let signatures = Arc::new(Signatures::new(
            config,
            Arc::clone(&check),
            Arc::clone(&scans),
            Arc::clone(&log),
        ));
        let content_engine = Self {
            source: Source::Store(Arc::clone(&signatures)),
            limits,
            check,
            log,
            scans,
        };
        content_engine
            .check_in_background(move || signatures.open(open).map_err(|error| error.to_string()));
        content_engine
    }

    /// `check` ends the state `checking` itself when it succeeds.
    fn check_in_background(&self, check: impl FnOnce() -> Result<(), String> + Send + 'static) {
        let state = Arc::clone(&self.check);
        let log = Arc::clone(&self.log);
        let started = thread::Builder::new()
            .name("nazar-engine-check".to_owned())
            .spawn(move || {
                let problem = match catch_unwind(AssertUnwindSafe(check)) {
                    Ok(Ok(())) => return,
                    Ok(Err(problem)) => problem,
                    Err(_) => "the check failed / denetim başarısız oldu".to_owned(),
                };
                log(&format!(
                    "Content engine is unavailable / İçerik motoru kullanılamıyor: {problem}"
                ));
                state.finish(CheckState::Unavailable);
            });
        if started.is_err() {
            self.check.finish(CheckState::Unavailable);
            (self.log)(
                "Content engine check could not start / İçerik motoru denetimi başlatılamadı",
            );
        }
    }

    fn idle(state: CheckState, updates: SignatureUpdates, log: LogSink) -> Self {
        Self {
            source: Source::None(updates),
            limits: engine_limits(&ClamAvLimits::default()),
            check: Arc::new(Check::new(state)),
            log,
            scans: Arc::default(),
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
            CheckState::NoSignatures => (ContentEngineState::NoSignatures, None),
            CheckState::Unavailable => (ContentEngineState::Unavailable, None),
        };
        ContentEngineHealth { state, identity }
    }

    pub(crate) fn signature_health(&self) -> SignatureHealth {
        match &self.source {
            Source::None(updates) => SignatureHealth::without_store(*updates),
            Source::Folder(_) => SignatureHealth::without_store(SignatureUpdates::DeveloperFolder),
            Source::Store(signatures) => signatures.health(),
        }
    }

    pub(crate) fn start_update(&self) -> Result<SignatureUpdateStartedResponse, ErrorCode> {
        match &self.source {
            Source::Store(signatures) => signatures.start_update(),
            Source::None(_) | Source::Folder(_) => Err(ErrorCode::SignatureUpdateUnavailable),
        }
    }

    pub(crate) fn cancel_update(&self) -> bool {
        matches!(&self.source, Source::Store(signatures) if signatures.cancel_update())
    }

    /// Called at the start of a scan: takes the generation it will use. While the engine is still
    /// being checked that has to wait until [`Self::wait_until_checked`].
    pub(crate) fn hold(&self, expected: Option<u64>) -> Result<ScanHold, ErrorCode> {
        let hold = ScanHold {
            expected,
            generation: OnceLock::new(),
            number: self.scans.begin(),
            scans: Arc::clone(&self.scans),
        };
        let checking = matches!(&*self.check.lock(), CheckState::Checking);
        if !checking {
            self.take_generation(&hold)?;
        }
        Ok(hold)
    }

    fn take_generation(&self, hold: &ScanHold) -> Result<(), ErrorCode> {
        match &self.source {
            Source::Store(signatures) if hold.generation.get().is_none() => {
                if let Some(generation) = signatures.acquire(hold.expected)? {
                    let _ = hold.generation.set(generation);
                }
                Ok(())
            }
            Source::Store(_) => Ok(()),
            Source::None(_) | Source::Folder(_) if hold.expected.is_some() => {
                Err(ErrorCode::SignatureGenerationGone)
            }
            Source::None(_) | Source::Folder(_) => Ok(()),
        }
    }

    /// The engine could not load the signatures the scan held.
    pub(crate) fn load_failed(&self, hold: &ScanHold) {
        let id: Option<GenerationId> = hold.generation().map(|generation| generation.id);
        if let (Source::Store(signatures), Some(id)) = (&self.source, id) {
            signatures.load_failed(id);
        }
    }

    /// Waits for the end of the check, at most until the scan is cancelled or out of time.
    pub(crate) fn wait_until_checked(
        &self,
        hold: &ScanHold,
        cancellation: &CancellationToken,
        deadline: Instant,
    ) -> Result<Availability, ErrorCode> {
        let mut state = self.check.lock();
        while matches!(&*state, CheckState::Checking) {
            check_control(cancellation, deadline)?;
            state = self
                .check
                .changed
                .wait_timeout(state, WAIT_INTERVAL)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let checked = state.clone();
        drop(state);
        self.take_generation(hold)?;
        let engine = match (checked, &self.source, hold.generation.get()) {
            (CheckState::NotConfigured, ..) => return Ok(Availability::NotConfigured),
            (CheckState::Ready(_), Source::Folder(engine), _) => Some(Arc::clone(engine)),
            // The held generation counts, whatever became of the active one since.
            (_, Source::Store(signatures), Some(generation)) => signatures.engine_for(generation),
            _ => None,
        };
        Ok(engine.map_or(Availability::Unavailable, Availability::Ready))
    }
}

impl Check {
    fn new(state: CheckState) -> Self {
        Self {
            state: Mutex::new(state),
            changed: Condvar::new(),
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, CheckState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Back to `checking` when health names this generation; `true` when it did.
    pub(crate) fn begin_again(&self, generation: Option<u64>) -> bool {
        let mut state = self.lock();
        let named = generation.is_some()
            && matches!(&*state, CheckState::Ready(identity)
                if identity.signature_generation == generation);
        if named {
            *state = CheckState::Checking;
        }
        named
    }

    pub(crate) fn finish(&self, state: CheckState) {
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

/// `ready` with this identity, unless it is too long for a message.
pub(crate) fn checked_identity(
    identity: &EngineIdentity,
    generation: Option<&CurrentGeneration>,
) -> Result<CheckState, &'static str> {
    let identity = identity_response(identity, generation);
    if fits(&identity) {
        Ok(CheckState::Ready(identity))
    } else {
        Err("too many signature files / çok fazla imza dosyası")
    }
}

pub(crate) fn identity_response(
    identity: &EngineIdentity,
    generation: Option<&CurrentGeneration>,
) -> ContentEngineIdentity {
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
        signature_generation: generation.map(|generation| generation.id.number()),
        signatures_built_at: generation
            .and_then(|generation| generation.databases.iter().map(|one| one.built).max())
            .map(seconds),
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
pub(crate) fn stderr_log() -> LogSink {
    Arc::new(|line| {
        let _ = writeln!(std::io::stderr(), "{line}");
    })
}
