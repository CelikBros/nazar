//! Signatures from the store: which generation a scan uses, updates, and the way back.
//! Depodaki imzalar: taramanın hangi kuşağı kullandığı, güncellemeler ve geri dönüş.
//!
//! One background thread at a time works on the store. Requests only leave a note for it or read
//! what it wrote down last, so health, cancel and scans never wait for an update.
//!
//! Scan and update: a scan holds its generation from its start to its end, whatever an update
//! does meanwhile. The proof of a new generation, which needs about 1 GB of memory, waits for the
//! scans that were running when it became ready. A scan that starts later waits for nothing, and
//! the proof does not wait for it either, or scans that overlap could put it off for ever: both
//! run side by side, like two scans.

use crate::content_engine::{
    Check, CheckState, LEFTOVERS_REMAIN, LogSink, Scans, checked_identity,
};
use nazar_core::CancellationToken;
use nazar_engine::clamav::updates::{
    ClockProblem, GenerationGuard, GenerationId, GoBackOutcome, SignatureStore, StoreConfig,
    StoreError, StoreNotice, StoreStatus, UpdateFailure, UpdateObserver, UpdateOutcome,
    UpdatePhase,
};
use nazar_engine::clamav::{ClamAvConfig, ClamAvEngine};
use nazar_engine::{IncompleteReason, ScanEngine, UnavailableCause};
use nazar_protocol::{
    ErrorCode, SignatureActivity, SignatureClockProblem, SignatureDatabaseName,
    SignatureDatabaseResponse, SignatureFailureCode, SignatureFailureResponse, SignatureHealth,
    SignatureStoreNotice, SignatureUpdateOutcome, SignatureUpdateResult,
    SignatureUpdateStartedResponse, SignatureUpdates, SignatureWayBack, SignatureWayBackOutcome,
};
use std::any::Any;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::SystemTime;

/// How the store is opened; tests let it ask a server on this machine.
pub(crate) type OpenStore =
    Box<dyn FnOnce(StoreConfig) -> Result<SignatureStore, StoreError> + Send>;

pub(crate) struct Signatures {
    config: StoreConfig,
    /// Empty until it has been opened, and for good when that failed.
    store: OnceLock<SignatureStore>,
    has_updater: OnceLock<bool>,
    check: Arc<Check>,
    scans: Arc<Scans>,
    log: LogSink,
    /// What the store said last; reading it anew would touch the disk.
    status: Mutex<Option<StoreStatus>>,
    work: Mutex<Work>,
    /// Only one look at the active generation at a time, so that the last one wins.
    looking: Mutex<()>,
}

#[derive(Default)]
struct Work {
    running: Option<Running>,
    runs: u64,
    /// A scan could not load this generation; its turn comes after the running update.
    failed: Option<GenerationId>,
    last_result: Option<SignatureUpdateResult>,
    went_back: Option<SignatureWayBack>,
}

struct Running {
    job: Job,
    phase: Option<UpdatePhase>,
}

#[derive(Clone)]
enum Job {
    Update { run: u64, stop: CancellationToken },
    GoBack(GenerationId),
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Signatures {
    pub(crate) fn new(
        config: StoreConfig,
        check: Arc<Check>,
        scans: Arc<Scans>,
        log: LogSink,
    ) -> Self {
        Self {
            config,
            store: OnceLock::new(),
            has_updater: OnceLock::new(),
            check,
            scans,
            log,
            status: Mutex::default(),
            work: Mutex::default(),
            looking: Mutex::default(),
        }
    }

    /// The check after the start: opens the store and looks at the engine and the active
    /// generation. Reads some hundred megabytes, so it runs in the background.
    pub(crate) fn open(&self, open: OpenStore) -> Result<(), StoreError> {
        if !self
            .engine(&self.no_generation())
            .is_none_or(|engine| engine.remove_leftovers())
        {
            (self.log)(LEFTOVERS_REMAIN);
        }
        let store = open(self.config.clone())?;
        let _ = self.has_updater.set(store.has_updater());
        let _ = self.store.set(store);
        self.refresh(true);
        Ok(())
    }

    fn engine(&self, signature_dir: &Path) -> Option<ClamAvEngine> {
        ClamAvEngine::new(ClamAvConfig {
            engine_dir: self.config.engine_dir.clone(),
            signature_dir: signature_dir.to_path_buf(),
            temp_dir: self.config.temp_dir.clone(),
            manifest: self.config.scanner.clone(),
            limits: self.config.scanner_limits.clone(),
        })
        .ok()
    }

    /// A place where nothing is.
    fn no_generation(&self) -> PathBuf {
        self.config.store_dir.join("no-generation")
    }

    pub(crate) fn engine_for(&self, guard: &GenerationGuard) -> Option<Arc<dyn ScanEngine>> {
        let engine = self.engine(&guard.generation().signature_dir)?;
        Some(Arc::new(engine))
    }

    /// Writes down what the store says now. The engine is asked only when another generation is
    /// active than the one health names, or `always`.
    fn refresh(&self, always: bool) {
        let _looking = lock(&self.looking);
        let Some(store) = self.store.get() else {
            return;
        };
        let status = store.status();
        let active = status.current.as_ref().map(|current| current.id.number());
        *lock(&self.status) = Some(status);
        if always || active.is_none() || active != self.named_generation() {
            self.check.finish(self.look(store));
        }
    }

    fn named_generation(&self) -> Option<u64> {
        match &*self.check.lock() {
            CheckState::Ready(identity) => identity.signature_generation,
            _ => None,
        }
    }

    fn look(&self, store: &SignatureStore) -> CheckState {
        let guard = store.acquire();
        // Without a generation the engine finds no signatures at a place that does not exist,
        // but only after it has checked its program files.
        let signature_dir = guard.as_ref().map_or_else(
            || self.no_generation(),
            |guard| guard.generation().signature_dir.clone(),
        );
        let answer = catch_unwind(AssertUnwindSafe(|| {
            self.engine(&signature_dir).map(|engine| engine.identity())
        }));
        let problem = match (answer, &guard) {
            (Ok(Some(Ok(identity))), Some(guard)) => {
                match checked_identity(&identity, Some(guard.generation())) {
                    Ok(state) => return state,
                    Err(problem) => problem.to_owned(),
                }
            }
            (
                Ok(Some(Err(IncompleteReason::EngineUnavailable(
                    UnavailableCause::SignatureDirectory,
                )))),
                None,
            ) => return CheckState::NoSignatures,
            (Ok(Some(Err(reason))), _) => reason.to_string(),
            _ => "the check failed / denetim başarısız oldu".to_owned(),
        };
        (self.log)(&format!(
            "Content engine is unavailable / İçerik motoru kullanılamıyor: {problem}"
        ));
        CheckState::Unavailable
    }

    /// The generation for a scan: the expected one or none. `Ok(None)` when nothing was expected
    /// and there is no generation.
    pub(crate) fn acquire(
        self: &Arc<Self>,
        expected: Option<u64>,
    ) -> Result<Option<GenerationGuard>, ErrorCode> {
        let store = self.store.get();
        let Some(number) = expected else {
            return Ok(store.and_then(SignatureStore::acquire));
        };
        let guard = store
            .zip(GenerationId::from_number(number))
            .and_then(|(store, id)| store.acquire_exactly(id));
        if guard.is_none() {
            // The client asks health again: that must not name the lost one once more. A look
            // at the engine takes longer than the client waits for an answer.
            if self.check.begin_again(expected) {
                self.look_in_background();
            }
            return Err(ErrorCode::SignatureGenerationGone);
        }
        Ok(guard)
    }

    fn look_in_background(self: &Arc<Self>) {
        let signatures = Arc::clone(self);
        let look = move || {
            if catch_unwind(AssertUnwindSafe(|| signatures.refresh(true))).is_err() {
                signatures.check.finish(CheckState::Unavailable);
            }
        };
        let started = thread::Builder::new()
            .name("nazar-engine-check".to_owned())
            .spawn(look);
        if started.is_err() {
            self.check.finish(CheckState::Unavailable);
        }
    }

    fn updates(&self) -> SignatureUpdates {
        match &*self.check.lock() {
            CheckState::Checking => SignatureUpdates::Checking,
            CheckState::NotConfigured => SignatureUpdates::EngineNotConfigured,
            CheckState::Unavailable if self.store.get().is_none() => {
                SignatureUpdates::StoreUnavailable
            }
            CheckState::Unavailable => SignatureUpdates::EngineUnavailable,
            CheckState::Ready(_) | CheckState::NoSignatures => {
                if self.has_updater.get() == Some(&true) {
                    SignatureUpdates::Available
                } else {
                    SignatureUpdates::UpdaterMissing
                }
            }
        }
    }

    pub(crate) fn start_update(
        self: &Arc<Self>,
    ) -> Result<SignatureUpdateStartedResponse, ErrorCode> {
        let mut work = lock(&self.work);
        match work.running.as_ref().map(|running| &running.job) {
            Some(Job::Update { run, .. }) => {
                return Ok(SignatureUpdateStartedResponse {
                    run: *run,
                    already_running: true,
                });
            }
            Some(Job::GoBack(_)) => return Err(ErrorCode::AgentBusy),
            None => {}
        }
        if self.updates() != SignatureUpdates::Available {
            return Err(ErrorCode::SignatureUpdateUnavailable);
        }
        work.runs += 1;
        let run = work.runs;
        let stop = CancellationToken::default();
        if !self.begin(&mut work, Job::Update { run, stop }) {
            return Err(ErrorCode::AgentBusy);
        }
        Ok(SignatureUpdateStartedResponse {
            run,
            already_running: false,
        })
    }

    /// `true` when there was an update to cancel. It ends a moment later.
    pub(crate) fn cancel_update(&self) -> bool {
        match lock(&self.work)
            .running
            .as_ref()
            .map(|running| &running.job)
        {
            Some(Job::Update { stop, .. }) => {
                stop.cancel();
                true
            }
            _ => false,
        }
    }

    /// For a scan that could not load this generation: returns to the previous one as soon as no
    /// update is running and the scans that run now have ended.
    pub(crate) fn load_failed(self: &Arc<Self>, id: GenerationId) {
        let mut work = lock(&self.work);
        match work.running.as_ref().map(|running| &running.job) {
            None => {
                self.begin(&mut work, Job::GoBack(id));
            }
            Some(Job::Update { .. }) => work.failed = Some(id),
            // The scan ran beside the way back, so its generation is the one that is being left.
            Some(Job::GoBack(_)) => {}
        }
    }

    fn begin(self: &Arc<Self>, work: &mut Work, job: Job) -> bool {
        let signatures = Arc::clone(self);
        let first = job.clone();
        let started = thread::Builder::new()
            .name("nazar-signatures".to_owned())
            .spawn(move || signatures.work_on(first))
            .is_ok();
        if started {
            // The thread needs the lock that the caller holds before it can end the job.
            work.running = Some(Running { job, phase: None });
        } else {
            (self.log)("Signature work could not start / İmza işi başlatılamadı");
        }
        started
    }

    fn work_on(self: Arc<Self>, mut job: Job) {
        loop {
            match &job {
                Job::Update { run, stop } => self.update(*run, stop),
                Job::GoBack(id) => self.go_back(*id),
            }
            let mut work = lock(&self.work);
            let Some(id) = work.failed.take() else {
                work.running = None;
                return;
            };
            job = Job::GoBack(id);
            work.running = Some(Running {
                job: job.clone(),
                phase: None,
            });
        }
    }

    fn update(&self, run: u64, stop: &CancellationToken) {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            self.store
                .get()
                .map(|store| store.check_now(stop, &mut Observer::new(self)).outcome)
        }))
        .ok()
        .flatten()
        .unwrap_or(UpdateOutcome::Failed(UpdateFailure::Unknown));
        self.refresh(false);
        let (outcome, failure) = match outcome {
            UpdateOutcome::Updated { newest: true } => (SignatureUpdateOutcome::Updated, None),
            UpdateOutcome::Updated { newest: false } => {
                (SignatureUpdateOutcome::UpdatedNotNewest, None)
            }
            UpdateOutcome::AlreadyCurrent => (SignatureUpdateOutcome::AlreadyCurrent, None),
            UpdateOutcome::Waiting { .. } => (SignatureUpdateOutcome::Waiting, None),
            UpdateOutcome::Failed(failure) => {
                (self.log)(&format!(
                    "Signature update failed / İmza güncellemesi başarısız: {failure}"
                ));
                (SignatureUpdateOutcome::Failed, Some(failure_code(failure)))
            }
        };
        let mut work = lock(&self.work);
        work.last_result = Some(SignatureUpdateResult {
            run,
            outcome,
            failure,
            at: seconds(SystemTime::now()),
        });
        if matches!(
            outcome,
            SignatureUpdateOutcome::Updated | SignatureUpdateOutcome::UpdatedNotNewest
        ) {
            work.went_back = None;
        }
    }

    fn go_back(&self, failed: GenerationId) {
        // Only the end of the Agent stops it.
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            self.store.get().map(|store| {
                store.go_back(
                    failed,
                    &CancellationToken::default(),
                    &mut Observer::new(self),
                )
            })
        }))
        .ok()
        .flatten()
        .unwrap_or(GoBackOutcome::Failed(UpdateFailure::Unknown));
        self.refresh(false);
        let (outcome, text) = match outcome {
            GoBackOutcome::SwitchedTo(_) => (
                SignatureWayBackOutcome::Previous,
                "the previous ones are used / öncekiler kullanılıyor",
            ),
            GoBackOutcome::NoneLeft => (
                SignatureWayBackOutcome::NoneLeft,
                "there are no others / başka imza yok",
            ),
            GoBackOutcome::Kept => (
                SignatureWayBackOutcome::Kept,
                "they can be used after all / yine de kullanılabiliyor",
            ),
            GoBackOutcome::Failed(_) => (
                SignatureWayBackOutcome::Failed,
                "nothing was changed / hiçbir şey değiştirilmedi",
            ),
            // An update or a repair of the store was faster; the store has its own notice.
            GoBackOutcome::NotActive(_) => return,
        };
        (self.log)(&format!(
            "Signatures could not be loaded / İmzalar yüklenemedi: {text}"
        ));
        lock(&self.work).went_back = Some(SignatureWayBack {
            outcome,
            at: seconds(SystemTime::now()),
        });
    }

    /// Never touches the disk.
    pub(crate) fn health(&self) -> SignatureHealth {
        let mut health = SignatureHealth::without_store(self.updates());
        {
            let work = lock(&self.work);
            health.activity = work
                .running
                .as_ref()
                .map_or(SignatureActivity::Idle, Running::activity);
            health.last_result = work.last_result;
            health.went_back = work.went_back;
        }
        let mut status = lock(&self.status);
        let Some(status) = &mut *status else {
            return health;
        };
        if let Some(current) = &status.current {
            health.generation = Some(current.id.number());
            health.databases = current
                .databases
                .iter()
                .filter_map(|database| {
                    Some(SignatureDatabaseResponse {
                        name: database_name(&database.name)?,
                        version: database.version,
                        built_at: seconds(database.built),
                    })
                })
                .collect();
        }
        health.last_proven_check = status.last_proven_check.map(seconds);
        health.last_success = status.last_success.map(seconds);
        health.last_failure = status
            .last_failure
            .map(|(failure, at)| SignatureFailureResponse {
                code: failure_code(failure),
                at: seconds(at),
            });
        // The clock may have changed since the store was read.
        let now = self
            .store
            .get()
            .map_or_else(SystemTime::now, SignatureStore::now);
        health.wait_until = status.wait_until(now).map(seconds);
        health.clock_problem = status.clock_problem(now).map(|problem| match problem {
            ClockProblem::BeforeBuildDate => SignatureClockProblem::BeforeBuildDate,
            ClockProblem::RanBackwards => SignatureClockProblem::RanBackwards,
        });
        health.notices = status
            .notices
            .iter()
            .map(|notice| match notice {
                StoreNotice::FellBack => SignatureStoreNotice::FellBack,
                StoreNotice::StateLost => SignatureStoreNotice::StateLost,
                StoreNotice::StateNotSaved => SignatureStoreNotice::StateNotSaved,
                StoreNotice::LeftoversRemain => SignatureStoreNotice::LeftoversRemain,
            })
            .collect();
        health
    }
}

impl Running {
    fn activity(&self) -> SignatureActivity {
        match (&self.job, self.phase) {
            (Job::GoBack(_), _) => SignatureActivity::GoingBack,
            (Job::Update { .. }, None | Some(UpdatePhase::Checking)) => SignatureActivity::Checking,
            (_, Some(UpdatePhase::Downloading)) => SignatureActivity::Downloading,
            (_, Some(UpdatePhase::WaitingForScan)) => SignatureActivity::WaitingForScan,
            (_, Some(UpdatePhase::Verifying)) => SignatureActivity::Verifying,
            (_, Some(UpdatePhase::Activating)) => SignatureActivity::Activating,
        }
    }
}

struct Observer<'a> {
    signatures: &'a Signatures,
    /// The proof waits for the scans with a lower number.
    waits_for: Option<u64>,
}

impl<'a> Observer<'a> {
    fn new(signatures: &'a Signatures) -> Self {
        Self {
            signatures,
            waits_for: None,
        }
    }
}

impl UpdateObserver for Observer<'_> {
    fn phase(&mut self, phase: UpdatePhase) {
        if let Some(running) = &mut lock(&self.signatures.work).running {
            running.phase = Some(phase);
        }
    }

    fn verification_permit(&mut self) -> Option<Box<dyn Any>> {
        let scans = &self.signatures.scans;
        let waits_for = *self.waits_for.get_or_insert_with(|| scans.next());
        scans
            .ended_before(waits_for)
            .then(|| Box::new(()) as Box<dyn Any>)
    }
}

pub(crate) fn seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

fn database_name(name: &str) -> Option<SignatureDatabaseName> {
    match name {
        "main" => Some(SignatureDatabaseName::Main),
        "daily" => Some(SignatureDatabaseName::Daily),
        "bytecode" => Some(SignatureDatabaseName::Bytecode),
        _ => None,
    }
}

fn failure_code(failure: UpdateFailure) -> SignatureFailureCode {
    match failure {
        UpdateFailure::Offline => SignatureFailureCode::Offline,
        UpdateFailure::ConnectionFailed => SignatureFailureCode::ConnectionFailed,
        UpdateFailure::ServerRefused => SignatureFailureCode::ServerRefused,
        UpdateFailure::ServerError => SignatureFailureCode::ServerError,
        UpdateFailure::PatchUnavailable => SignatureFailureCode::PatchUnavailable,
        UpdateFailure::DamagedData => SignatureFailureCode::DamagedData,
        UpdateFailure::LowerVersion => SignatureFailureCode::LowerVersion,
        UpdateFailure::RefusedGeneration => SignatureFailureCode::RefusedGeneration,
        UpdateFailure::NotEnoughSpace => SignatureFailureCode::NotEnoughSpace,
        UpdateFailure::Cancelled => SignatureFailureCode::Cancelled,
        UpdateFailure::TimedOut => SignatureFailureCode::TimedOut,
        UpdateFailure::UpdaterNotTrusted => SignatureFailureCode::UpdaterNotTrusted,
        UpdateFailure::ScannerFailed => SignatureFailureCode::ScannerFailed,
        UpdateFailure::Busy => SignatureFailureCode::Busy,
        UpdateFailure::StoreFailed => SignatureFailureCode::StoreFailed,
        UpdateFailure::Unknown => SignatureFailureCode::Unknown,
    }
}
