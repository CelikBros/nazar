use nazar_ipc_client::{
    AgentClient, ClientError, RESPONSE_IDLE_TIMEOUT_MS, SCAN_OPERATION_TIMEOUT_MS,
    SCAN_REPORT_GRACE_MS,
};
use nazar_protocol::{
    AgentResponse, ContentEngineHealth, ContentEngineState, END_WITH_INPUT_ARGUMENT, EngineId,
    EngineStatus, ErrorCode, HealthResponse, MAX_QUICK_SCAN_DURATION_MS, MAX_SCAN_DURATION_MS,
    OverallCoverage, ResponseEnvelope, ScanProgressResponse, ScanReportResponse, ScanScope,
    SignatureHealth,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    ffi::OsString,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use tauri::{AppHandle, async_runtime};
use tauri_plugin_shell::{ShellExt, process::CommandChild};

use crate::database_runtime::{
    DatabaseTrustModeDto, database_store_root, database_trust_mode, signature_update_root,
    trusted_database_package_sha256, trusted_database_public_key_hex,
};
use crate::file_dialog;
use crate::scan_history::{HistoryOutcome, HistoryTicket, ScanHistory, clock};
use crate::signature_updates::{SignatureCheckAnswer, SignatureCheckResult};

const AGENT_SIDECAR_NAME: &str = "nazar-agent-sidecar";
/// The environment settings from which the Agent takes its content engine.
const CONTENT_ENGINE_SETTINGS: [&str; 4] = [
    "NAZAR_CLAMAV_ENGINE_DIR",
    "NAZAR_CLAMAV_DB_DIR",
    "NAZAR_CLAMAV_TEMP_DIR",
    SIGNATURE_STORE_SETTING,
];
const SIGNATURE_STORE_SETTING: &str = "NAZAR_CLAMAV_STORE_DIR";
/// Beside the program; `scripts/build-trial.mjs` puts the pinned files there.
#[cfg(feature = "trial")]
const TRIAL_ENGINE_DIRECTORY: &str = "clamav";
const AGENT_READY_ATTEMPTS: usize = 50;
const AGENT_READY_WAIT: Duration = Duration::from_millis(50);

/// How long a scan waits for the Agent's look at the engine after its signatures were gone; the
/// engine itself has 20 seconds for its answer.
const ENGINE_CHECK_WAIT: Duration = Duration::from_secs(30);
const ENGINE_CHECK_INTERVAL: Duration = Duration::from_millis(100);

/// How long the status of a scan that has ended waits for its record. It is normally there within
/// milliseconds; the result is shown without it when the disk takes longer.
const HISTORY_WAIT: Duration = Duration::from_secs(2);

static SCAN_COUNTER: AtomicU64 = AtomicU64::new(1);
static AGENT_GENERATION_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Default)]
pub struct AgentRuntime {
    state: Arc<Mutex<RuntimeState>>,
    history: Option<ScanHistory>,
}

#[derive(Debug, Default)]
struct RuntimeState {
    process: Option<AgentProcess>,
    agent_start_in_progress: bool,
    recovery_block: Option<AgentRecoveryBlock>,
    last_error: Option<String>,
    scans: HashMap<String, ScanJob>,
    database_update_in_progress: bool,
    shutting_down: bool,
}

#[derive(Debug)]
struct AgentProcess {
    client: AgentClient,
    control: Option<Box<dyn AgentProcessControl>>,
    instance: AgentInstance,
}

/// What a scan was asked to look at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ScanTarget {
    /// One file, one folder or one drive.
    Place(String),
    /// The places that the Agent knows itself.
    Quick,
}

impl ScanTarget {
    /// The quick scan has none: nobody chose a place for it.
    pub(crate) fn path(&self) -> Option<String> {
        match self {
            Self::Place(path) => Some(path.clone()),
            Self::Quick => None,
        }
    }

    pub(crate) fn scope(&self) -> ScanScope {
        match self {
            Self::Place(_) => ScanScope::Place,
            Self::Quick => ScanScope::Quick,
        }
    }

    fn max_duration_ms(&self) -> u64 {
        match self {
            Self::Place(_) => MAX_SCAN_DURATION_MS,
            Self::Quick => MAX_QUICK_SCAN_DURATION_MS,
        }
    }
}

#[derive(Debug)]
struct ScanJob {
    target: ScanTarget,
    state: ScanJobState,
    progress: Option<ScanProgressResponse>,
    /// The time that the Agent is given.
    scan_deadline: Instant,
    /// Until then its report counts. The Agent has to end its work before the first deadline, but
    /// a report that comes a moment later says more than that the time was over.
    report_deadline: Instant,
    operation_deadline: Instant,
    agent_instance: Option<AgentInstance>,
    cancel_ipc_in_flight: u32,
    operation_closeout_pending: bool,
    operation_dispatched: bool,
    /// Seconds since 1970, once the scan has ended.
    ended_at: Option<u64>,
    /// Learns the one end of this scan. Absent when nothing can be written down.
    history: Option<Arc<HistoryTicket>>,
}

#[derive(Debug, Clone, Copy)]
struct ScanDeadlines {
    scan_deadline: Instant,
    report_deadline: Instant,
    operation_deadline: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AgentInstance {
    pid: u32,
    generation: u64,
}

#[derive(Debug, Clone)]
struct AgentBinding {
    client: AgentClient,
    instance: AgentInstance,
}

#[derive(Debug, Clone)]
struct AgentRecoveryBlock {
    instance: AgentInstance,
    failure: Option<String>,
}

#[derive(Debug)]
struct AgentSpawnError {
    message: String,
    recovery_block: Option<AgentRecoveryBlock>,
}

impl From<String> for AgentSpawnError {
    fn from(message: String) -> Self {
        Self {
            message,
            recovery_block: None,
        }
    }
}

trait AgentProcessControl: std::fmt::Debug + Send {
    fn terminate(&mut self) -> Result<(), String>;
}

#[derive(Debug)]
struct SidecarProcessControl {
    child: Option<CommandChild>,
}

pub struct DatabaseUpdateGuard {
    state: Arc<Mutex<RuntimeState>>,
    armed: bool,
}

#[derive(Debug)]
enum ScanJobState {
    Queued,
    Starting,
    Running,
    CancellationPendingRegistration,
    CancellationRequested,
    Finished(ScanCommandResult),
    Failed(String),
}

#[derive(Debug)]
struct ScanWorkerResolution {
    next_state: ScanJobState,
    stop_bound_agent: bool,
    stop_message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancellationDecision {
    CompleteLocally,
    DeferUntilRegistration,
    SendToAgent,
    AlreadyRequested,
    Ignore,
}

impl AgentProcess {
    fn binding(&self) -> AgentBinding {
        AgentBinding {
            client: self.client.clone(),
            instance: self.instance,
        }
    }

    fn terminate(&mut self) -> Result<(), String> {
        let Some(control) = self.control.as_mut() else {
            return Ok(());
        };

        let result = control.terminate();
        if result.is_ok() {
            self.control = None;
        }
        result
    }
}

impl AgentProcessControl for SidecarProcessControl {
    fn terminate(&mut self) -> Result<(), String> {
        let Some(child) = self.child.take() else {
            return Ok(());
        };

        child.kill().map_err(|error| {
            format!("Agent sidecar could not be stopped / Agent yan süreç durdurulamadı: {error}")
        })
    }
}

impl AgentRecoveryBlock {
    fn message(&self) -> String {
        self.failure.clone().unwrap_or_else(|| {
            format!(
                "Agent recovery is still in progress for PID {} / PID {} için Agent toparlaması sürüyor",
                self.instance.pid, self.instance.pid
            )
        })
    }
}

impl ScanDeadlines {
    fn starting_now(max_duration_ms: u64) -> Self {
        /// What the client waits beyond the time that the Agent is given.
        const TRANSPORT_GRACE_MS: u64 = SCAN_OPERATION_TIMEOUT_MS - MAX_SCAN_DURATION_MS;
        let now = Instant::now();
        Self {
            scan_deadline: now + Duration::from_millis(max_duration_ms),
            report_deadline: now + Duration::from_millis(max_duration_ms + SCAN_REPORT_GRACE_MS),
            operation_deadline: now + Duration::from_millis(max_duration_ms + TRANSPORT_GRACE_MS),
        }
    }
}

fn remaining_duration_millis(deadline: Instant, now: Instant) -> Option<u64> {
    let remaining = deadline.checked_duration_since(now)?;
    let millis = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
    (millis > 0).then_some(millis)
}

fn join_scan_deadline_watchdog(
    watchdog: &Arc<Mutex<Option<thread::JoinHandle<()>>>>,
) -> Result<(), String> {
    let handle = watchdog
        .lock()
        .expect("scan deadline watchdog lock poisoned")
        .take();
    handle.map_or(Ok(()), |handle| {
        handle
            .join()
            .map_err(|_| "scan deadline watchdog panicked".to_owned())
    })
}

fn begin_agent_stop(state: &mut RuntimeState, expected: AgentInstance) -> Option<AgentProcess> {
    if state.recovery_block.is_some()
        || !state
            .process
            .as_ref()
            .is_some_and(|process| process.instance == expected)
    {
        return None;
    }

    let process = state.process.take();
    state.recovery_block = Some(AgentRecoveryBlock {
        instance: expected,
        failure: None,
    });
    process
}

fn finish_agent_stop(
    state: &Arc<Mutex<RuntimeState>>,
    mut process: AgentProcess,
    success_message: Option<String>,
) -> Result<(), String> {
    let instance = process.instance;
    let result = process.terminate();
    let mut state = state.lock().expect("Agent runtime lock poisoned");
    let same_recovery = state
        .recovery_block
        .as_ref()
        .is_some_and(|block| block.instance == instance);

    match result {
        Ok(()) => {
            if same_recovery {
                state.recovery_block = None;
            }
            for job in state
                .scans
                .values_mut()
                .filter(|job| job.agent_instance == Some(instance))
            {
                job.operation_closeout_pending = false;
            }
            if let Some(message) = success_message {
                state.last_error = Some(message);
            }
            Ok(())
        }
        Err(error) => {
            let failure = format!(
                "Agent recovery failed for PID {} / PID {} için Agent toparlaması başarısız: {error}",
                instance.pid, instance.pid
            );
            state.recovery_block = Some(AgentRecoveryBlock {
                instance,
                failure: Some(failure.clone()),
            });
            state.last_error = Some(failure.clone());
            Err(failure)
        }
    }
}

fn terminate_uncommitted_process(
    state: &Arc<Mutex<RuntimeState>>,
    mut process: AgentProcess,
) -> Result<(), String> {
    let instance = process.instance;
    match process.terminate() {
        Ok(()) => Ok(()),
        Err(error) => {
            let failure = format!(
                "Uncommitted Agent PID {} could not be stopped / Kaydedilmemiş Agent PID {} durdurulamadı: {error}",
                instance.pid, instance.pid
            );
            let mut state = state.lock().expect("Agent runtime lock poisoned");
            state.recovery_block = Some(AgentRecoveryBlock {
                instance,
                failure: Some(failure.clone()),
            });
            state.last_error = Some(failure.clone());
            Err(failure)
        }
    }
}

fn settle_scan_worker_outcome(
    state: &Arc<Mutex<RuntimeState>>,
    scan_id: &str,
    agent_instance: AgentInstance,
    next_state: ScanJobState,
    stop_bound_agent: bool,
) -> Option<AgentProcess> {
    let mut state = state.lock().expect("Agent runtime lock poisoned");
    let has_matching_job = if let Some(job) = state
        .scans
        .get_mut(scan_id)
        .filter(|job| job.agent_instance == Some(agent_instance))
    {
        job.commit_terminal(next_state);
        if !stop_bound_agent {
            job.operation_closeout_pending = false;
        }
        true
    } else {
        false
    };
    if stop_bound_agent {
        if has_matching_job {
            claim_scan_agent_stop(&mut state, scan_id)
        } else {
            begin_agent_stop(&mut state, agent_instance)
        }
    } else {
        None
    }
}

fn record_spawn_failure(state: &mut RuntimeState, error: AgentSpawnError) -> String {
    let message = error.message;
    if state.recovery_block.is_none() {
        state.recovery_block = error.recovery_block;
    }
    state.last_error = Some(message.clone());
    message
}

impl Drop for DatabaseUpdateGuard {
    fn drop(&mut self) {
        if self.armed
            && let Ok(mut state) = self.state.lock()
        {
            state.database_update_in_progress = false;
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatusDto {
    pub state: AgentStateDto,
    pub agent_version: Option<String>,
    pub protocol_version: Option<u16>,
    pub platform: Option<String>,
    pub database_version: Option<String>,
    pub database_release_sequence: Option<u64>,
    pub database_package_sha256: Option<String>,
    pub signature_count: u64,
    /// Absent while no Agent answers.
    pub content_engine: Option<ContentEngineHealth>,
    /// Absent while no Agent answers.
    pub signatures: Option<SignatureHealth>,
    pub process_id: Option<u32>,
    pub last_error: Option<String>,
}

#[derive(Debug)]
pub struct VerifiedAgentScanBinding {
    binding: AgentBinding,
    health: AgentStatusDto,
    identity: VerifiedScanIdentity,
}

/// What the Agent said about its engines when the scan was reserved. A completed report must
/// say the same.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedScanIdentity {
    database: VerifiedDatabaseIdentity,
    content_engine: ContentEngineHealth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct VerifiedDatabaseIdentity {
    version: Option<String>,
    release_sequence: Option<u64>,
    package_sha256: Option<String>,
    signature_count: u64,
}

impl VerifiedAgentScanBinding {
    pub fn health(&self) -> &AgentStatusDto {
        &self.health
    }
}

impl VerifiedScanIdentity {
    fn from_health(health: &HealthResponse) -> Self {
        Self {
            database: VerifiedDatabaseIdentity::from_health(health),
            content_engine: health.content_engine.clone(),
        }
    }

    /// A scan needs something to compare with: a complete threat database, or no database at
    /// all beside a ready content engine. While the engine is being checked its identity is
    /// unknown, so nothing could be bound to it.
    fn is_complete_for_scan(&self) -> bool {
        match self.content_engine.state {
            ContentEngineState::Checking => false,
            ContentEngineState::Ready => {
                self.content_engine.identity.is_some()
                    && (self.database.is_complete_for_scan() || self.database.is_absent())
            }
            ContentEngineState::NotConfigured
            | ContentEngineState::NoSignatures
            | ContentEngineState::Unavailable => self.database.is_complete_for_scan(),
        }
    }

    /// Absent without an engine and with an engine that has no generations.
    fn signature_generation(&self) -> Option<u64> {
        self.content_engine.identity.as_ref()?.signature_generation
    }

    /// The identity to bind to instead, after the Agent said that the expected signatures are
    /// gone. Only the signatures may be others than before.
    fn with_other_signatures(&self, health: &HealthResponse) -> Option<Self> {
        let now = Self::from_health(health);
        let program = |identity: &Self| {
            let engine = identity.content_engine.identity.as_ref()?;
            Some((engine.id, engine.program_version.clone()))
        };
        let same_but_for_signatures = now.database == self.database
            && now.content_engine.state == ContentEngineState::Ready
            && program(&now).is_some()
            && program(&now) == program(self);
        let other = now.signature_generation();
        (same_but_for_signatures
            && now.is_complete_for_scan()
            && other.is_some()
            && other != self.signature_generation())
        .then_some(now)
    }

    fn check_report(&self, report: &ScanReportResponse) -> Result<(), String> {
        if !self.database.matches_report(report) {
            return Err(
                "Agent scan report threat database identity did not match the verified pre-scan identity / Agent tarama raporu tehdit veritabanı kimliği tarama öncesi doğrulanan kimlikle eşleşmedi"
                    .to_owned(),
            );
        }
        if !content_engine_matches_report(&self.content_engine, report) {
            return Err(
                "Agent scan report content engine identity did not match the verified pre-scan identity / Agent tarama raporu içerik motoru kimliği tarama öncesi doğrulanan kimlikle eşleşmedi"
                    .to_owned(),
            );
        }
        Ok(())
    }
}

/// The report must name exactly one content engine. An identity it names must be the expected
/// one. It may name none only if it does not claim that the engine worked: then it has no
/// finding of that engine, and is incomplete when a ready engine was expected.
fn content_engine_matches_report(
    expected: &ContentEngineHealth,
    report: &ScanReportResponse,
) -> bool {
    let mut entries = report
        .engines
        .iter()
        .filter(|engine| engine.id == EngineId::Clamav);
    let (Some(entry), None) = (entries.next(), entries.next()) else {
        return false;
    };
    if entry.program_version.is_some()
        || !entry.signature_sources.is_empty()
        || entry.signature_generation.is_some()
        || entry.signatures_built_at.is_some()
    {
        return expected.identity.as_ref().is_some_and(|identity| {
            identity.id == entry.id
                && entry.program_version.as_ref() == Some(&identity.program_version)
                && entry.signature_sources == identity.signature_sources
                && entry.signature_generation == identity.signature_generation
                && entry.signatures_built_at == identity.signatures_built_at
        });
    }
    let claims_nothing = entry.status != EngineStatus::Ran
        && !report
            .findings
            .iter()
            .any(|finding| finding.engine_id == EngineId::Clamav);
    let gap_is_stated = report.overall_coverage == OverallCoverage::Incomplete
        && entry.status != EngineStatus::NotConfigured;
    claims_nothing && (expected.identity.is_none() || gap_is_stated)
}

impl VerifiedDatabaseIdentity {
    fn from_health(health: &HealthResponse) -> Self {
        Self {
            version: health.database_version.clone(),
            release_sequence: health.database_release_sequence,
            package_sha256: health.database_package_sha256.clone(),
            signature_count: health.signature_count,
        }
    }

    fn is_complete_for_scan(&self) -> bool {
        self.version
            .as_deref()
            .is_some_and(|value| !value.is_empty())
            && self.release_sequence.is_some_and(|sequence| sequence > 0)
            && self.package_sha256.as_deref().is_some_and(is_lower_sha256)
            && self.signature_count > 0
    }

    fn is_absent(&self) -> bool {
        self.version.is_none()
            && self.release_sequence.is_none()
            && self.package_sha256.is_none()
            && self.signature_count == 0
    }

    fn matches_report(&self, report: &ScanReportResponse) -> bool {
        self.version == report.database_version
            && self.release_sequence == report.database_release_sequence
            && self.package_sha256 == report.database_package_sha256
            && self.signature_count == report.signature_count
    }
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentStateDto {
    Running,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ScanCommandResult {
    pub state: ScanCommandState,
    /// Absent for a quick scan.
    pub selected_path: Option<String>,
    /// The Agent's report as it is. `overall_coverage` is the Agent's own judgement; the
    /// interface shows it and never computes a better one.
    pub report: Option<Box<ScanReportResponse>>,
    pub error_code: Option<ErrorCode>,
    pub database_trust_mode: Option<DatabaseTrustModeDto>,
    /// The report belongs to the guided harmless test, not to a file the user chose.
    pub development_fixture: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanCommandState {
    Completed,
    AgentRejected,
    CancelledByUser,
    TimedOut,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStartResult {
    pub state: ScanStartState,
    pub scan_id: Option<String>,
    pub selected_path: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanStartState {
    Started,
    CancelledByUser,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanStatusDto {
    pub scan_id: String,
    pub scope: ScanScope,
    /// Absent for a quick scan.
    pub selected_path: Option<String>,
    pub state: ScanStatusState,
    pub progress: Option<ScanProgressResponse>,
    pub result: Option<ScanCommandResult>,
    pub error: Option<String>,
    /// Seconds since 1970, the same as in the record. Absent until the scan has ended.
    pub ended_at: Option<u64>,
    /// The record of this scan in the history, while there is one.
    pub history_id: Option<String>,
    /// Absent until the scan has ended, and after that only while its record is still being
    /// written.
    pub history: Option<HistoryOutcome>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanStatusState {
    Queued,
    Running,
    CancellationRequested,
    Completed,
    AgentRejected,
    CancelledByUser,
    TimedOut,
    Failed,
}

impl AgentRuntime {
    pub fn with_history(history: ScanHistory) -> Self {
        Self {
            state: Arc::default(),
            history: Some(history),
        }
    }

    pub fn start(&self, app: &AppHandle) -> Result<(), String> {
        self.ensure_started(app).map(|_| ())
    }

    pub fn record_start_error(&self, error: String) {
        let mut state = self.state.lock().expect("Agent runtime lock poisoned");
        state.last_error = Some(error);
    }

    pub fn restart(&self, app: &AppHandle) -> Result<(), String> {
        let process = {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            if state.shutting_down {
                return Err("Agent is shutting down / Agent kapatılıyor".to_owned());
            }
            let instance = state.process.as_ref().map(|process| process.instance);
            instance.and_then(|instance| begin_agent_stop(&mut state, instance))
        };
        if let Some(process) = process {
            finish_agent_stop(
                &self.state,
                process,
                Some(
                    "Agent stopped for restart / Agent yeniden başlatma için durduruldu".to_owned(),
                ),
            )?;
        }
        self.ensure_started(app).map(|_| ())
    }

    pub fn shutdown(&self) -> Result<(), String> {
        let process = {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            state.shutting_down = true;
            // The Agent is stopped below, and that is no end of a scan that still runs: its record
            // stays without one and shows that the program ended first.
            for job in state.scans.values_mut().filter(|job| job.is_active()) {
                job.history = None;
            }
            if let Some(block) = &state.recovery_block {
                return Err(block.message());
            }
            if state.agent_start_in_progress && state.process.is_none() {
                return Err(
                    "Agent start cleanup is still in progress / Agent başlatma temizliği hâlâ sürüyor"
                        .to_owned(),
                );
            }
            let process = state.process.take();
            if let Some(process) = &process {
                state.recovery_block = Some(AgentRecoveryBlock {
                    instance: process.instance,
                    failure: None,
                });
            }
            process
        };

        if let Some(process) = process {
            finish_agent_stop(&self.state, process, None)
        } else {
            Ok(())
        }
    }

    pub fn health(&self, app: &AppHandle) -> AgentStatusDto {
        match self.verify_scan_binding(app) {
            Ok(binding) => binding.health,
            Err(error) => AgentStatusDto::unavailable(Some(error)),
        }
    }

    /// The Agent that is running now. Unlike the other questions these never start one.
    fn running_agent(&self) -> Option<AgentBinding> {
        let state = self.state.lock().expect("Agent runtime lock poisoned");
        state.process.as_ref().map(AgentProcess::binding)
    }

    pub fn signature_health(&self) -> Option<SignatureHealth> {
        match self.running_agent()?.client.health().ok()?.response {
            AgentResponse::Health(health) => Some(health.signatures),
            _ => None,
        }
    }

    /// Only for a caller that has made sure of the person's consent.
    pub fn start_agreed_signature_update(&self) -> Option<SignatureCheckResult> {
        let response = self.running_agent()?.client.start_signature_update(true);
        let (answer, run) = match response.ok()?.response {
            AgentResponse::SignatureUpdateStarted(started) => (
                if started.already_running {
                    SignatureCheckAnswer::AlreadyRunning
                } else {
                    SignatureCheckAnswer::Started
                },
                Some(started.run),
            ),
            AgentResponse::Error(error) => match error.code {
                ErrorCode::AgentBusy => (SignatureCheckAnswer::AgentBusy, None),
                ErrorCode::SignatureUpdateUnavailable => {
                    (SignatureCheckAnswer::UpdatesUnavailable, None)
                }
                _ => return None,
            },
            _ => return None,
        };
        Some(SignatureCheckResult {
            run,
            ..SignatureCheckResult::new(answer)
        })
    }

    /// `true` when no update goes on. An Agent that does not answer is stopped, and its updater
    /// ends with it.
    pub fn stop_signature_update(&self) -> bool {
        let Some(binding) = self.running_agent() else {
            return self.is_gone(None);
        };
        let answered = binding
            .client
            .cancel_signature_update()
            .is_ok_and(|answer| {
                matches!(
                    answer.response,
                    AgentResponse::SignatureUpdateCancellation(_)
                )
            });
        if !answered {
            self.invalidate_process(
                Some(binding.instance),
                "Agent did not confirm the end of a signature update and was stopped / Agent imza güncellemesinin bittiğini doğrulamadı ve durduruldu"
                    .to_owned(),
            );
        }
        answered || self.is_gone(Some(binding.instance))
    }

    /// Whether this Agent, or without one named any Agent, has certainly ended. One that could not
    /// be stopped may still be at work.
    fn is_gone(&self, instance: Option<AgentInstance>) -> bool {
        let state = self.state.lock().expect("Agent runtime lock poisoned");
        state
            .process
            .iter()
            .map(|process| process.instance)
            .chain(state.recovery_block.iter().map(|block| block.instance))
            .all(|known| instance.is_some_and(|instance| instance != known))
    }

    pub fn verify_scan_binding(&self, app: &AppHandle) -> Result<VerifiedAgentScanBinding, String> {
        let binding = self.ensure_started(app)?;
        let pid = Some(binding.instance.pid);

        match binding.client.health() {
            Ok(response) => match response.response {
                AgentResponse::Health(health) => {
                    let identity = VerifiedScanIdentity::from_health(&health);
                    let is_current = {
                        let state = self.state.lock().expect("Agent runtime lock poisoned");
                        !state.shutting_down
                            && state.recovery_block.is_none()
                            && state
                                .process
                                .as_ref()
                                .is_some_and(|process| process.instance == binding.instance)
                    };
                    if is_current {
                        Ok(VerifiedAgentScanBinding {
                            binding,
                            health: AgentStatusDto::running(health, pid),
                            identity,
                        })
                    } else {
                        Err(
                            "Agent generation changed during health verification / Sağlık doğrulaması sırasında Agent nesli değişti"
                                .to_owned(),
                        )
                    }
                }
                AgentResponse::Error(error) => {
                    let error = format!("agent error: {:?}", error.code);
                    self.invalidate_process(Some(binding.instance), error.clone());
                    Err(error)
                }
                _ => {
                    let error = "unexpected Agent response".to_owned();
                    self.invalidate_process(Some(binding.instance), error.clone());
                    Err(error)
                }
            },
            Err(error) => {
                let error = error.to_string();
                self.invalidate_process(Some(binding.instance), error.clone());
                Err(error)
            }
        }
    }

    pub fn begin_database_update(&self) -> Result<DatabaseUpdateGuard, String> {
        let mut state = self.state.lock().expect("Agent runtime lock poisoned");
        if state.database_update_in_progress {
            return Err("a database update is already active".to_owned());
        }
        if state.scans.values().any(ScanJob::blocks_new_work) {
            return Err("the threat database cannot change during an active scan".to_owned());
        }
        state.database_update_in_progress = true;
        Ok(DatabaseUpdateGuard {
            state: Arc::clone(&self.state),
            armed: true,
        })
    }

    pub fn start_scan_path_after_database_update(
        &self,
        app: &AppHandle,
        selected_path: PathBuf,
        database_update: DatabaseUpdateGuard,
    ) -> Result<ScanStartResult, String> {
        self.start_scan(app, place(selected_path)?, Some(database_update), None)
    }

    pub fn start_scan_path_with_verified_agent_after_database_update(
        &self,
        app: &AppHandle,
        selected_path: PathBuf,
        database_update: DatabaseUpdateGuard,
        verified_agent: VerifiedAgentScanBinding,
    ) -> Result<ScanStartResult, String> {
        self.start_scan(
            app,
            place(selected_path)?,
            Some(database_update),
            Some(verified_agent),
        )
    }

    pub fn start_quick_scan_with_verified_agent_after_database_update(
        &self,
        app: &AppHandle,
        database_update: DatabaseUpdateGuard,
        verified_agent: VerifiedAgentScanBinding,
    ) -> Result<ScanStartResult, String> {
        self.start_scan(
            app,
            ScanTarget::Quick,
            Some(database_update),
            Some(verified_agent),
        )
    }

    fn start_scan(
        &self,
        app: &AppHandle,
        target: ScanTarget,
        database_update: Option<DatabaseUpdateGuard>,
        verified_agent: Option<VerifiedAgentScanBinding>,
    ) -> Result<ScanStartResult, String> {
        let scan_id = format!("ui-scan-{}", SCAN_COUNTER.fetch_add(1, Ordering::Relaxed));
        let (verified_binding, expected_identity) = match verified_agent {
            Some(verified) if verified.identity.is_complete_for_scan() => {
                (Some(verified.binding), Some(verified.identity))
            }
            Some(_) => {
                return Err(
                    "the verified Agent does not expose a complete engine identity / doğrulanan Agent eksiksiz bir motor kimliği sunmuyor"
                        .to_owned(),
                );
            }
            None => (None, None),
        };
        let expected_agent = verified_binding.as_ref().map(|binding| binding.instance);

        self.reserve_scan(
            scan_id.clone(),
            target.clone(),
            database_update,
            expected_agent,
        )?;
        let scan_deadline = self
            .state
            .lock()
            .expect("Agent runtime lock poisoned")
            .scans
            .get(&scan_id)
            .map(|job| job.scan_deadline)
            .ok_or_else(|| "scan is no longer available".to_owned())?;

        let (deadline_sender, deadline_receiver) = mpsc::channel();
        let deadline_state = Arc::clone(&self.state);
        let deadline_scan_id = scan_id.clone();
        let deadline_target = target.clone();
        let deadline_watchdog = thread::Builder::new()
            .name("nazar-scan-deadline".to_owned())
            .spawn(move || {
                watch_scan(
                    deadline_receiver,
                    deadline_state,
                    deadline_scan_id,
                    deadline_target,
                );
            })
            .map_err(|error| {
                let message = format!("scan deadline watchdog could not be started: {error}");
                let mut state = self.state.lock().expect("Agent runtime lock poisoned");
                if let Some(job) = state.scans.get_mut(&scan_id) {
                    job.commit_terminal(ScanJobState::Failed(message.clone()));
                }
                message
            })?;
        let deadline_watchdog = Arc::new(Mutex::new(Some(deadline_watchdog)));

        let binding = match verified_binding {
            Some(binding) => binding,
            None => match self.ensure_started(app) {
                Ok(binding) => binding,
                Err(error) => {
                    let _ = deadline_sender.send(ScanDeadlineEvent::Completed(Instant::now()));
                    let _ = join_scan_deadline_watchdog(&deadline_watchdog);
                    self.remove_failed_scan(&scan_id, error.clone());
                    return Err(error);
                }
            },
        };

        let scan_is_active = {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            let Some(job) = state.scans.get_mut(&scan_id) else {
                let _ = deadline_sender.send(ScanDeadlineEvent::Completed(Instant::now()));
                drop(state);
                let _ = join_scan_deadline_watchdog(&deadline_watchdog);
                return Err("scan is no longer available".to_owned());
            };
            if job.is_active() {
                job.agent_instance = Some(binding.instance);
                true
            } else {
                false
            }
        };

        if !scan_is_active {
            let _ = deadline_sender.send(ScanDeadlineEvent::Completed(Instant::now()));
            let _ = join_scan_deadline_watchdog(&deadline_watchdog);
            return Ok(ScanStartResult {
                state: ScanStartState::Started,
                scan_id: Some(scan_id),
                selected_path: target.path(),
            });
        }

        let state = Arc::clone(&self.state);
        let worker_scan_id = scan_id.clone();
        let worker_target = target.clone();
        let worker_binding = binding.clone();
        let worker_deadline_sender = deadline_sender.clone();
        let worker_deadline_watchdog = Arc::clone(&deadline_watchdog);
        let worker = thread::Builder::new()
            .name("nazar-desktop-scan".to_owned())
            .spawn(move || {
                let may_begin = {
                    let mut state = state.lock().expect("Agent runtime lock poisoned");
                    let Some(job) = state.scans.get_mut(&worker_scan_id) else {
                        return;
                    };
                    if !job.begin_dispatch() {
                        false
                    } else if remaining_duration_millis(job.scan_deadline, Instant::now())
                        .is_some()
                    {
                        job.operation_dispatched = true;
                        true
                    } else {
                        job.commit_terminal(ScanJobState::Finished(timed_out_scan_result(
                            &worker_target,
                        )));
                        false
                    }
                };
                if !may_begin {
                    let _ = worker_deadline_sender
                        .send(ScanDeadlineEvent::Completed(Instant::now()));
                    let _ = join_scan_deadline_watchdog(&worker_deadline_watchdog);
                    return;
                }
                let scan = |signature_generation| {
                    let _ = worker_deadline_sender
                        .send(ScanDeadlineEvent::DispatchStarted(Instant::now()));
                    let progress_deadline_sender = worker_deadline_sender.clone();
                    let progress_state = Arc::clone(&state);
                    let progress_scan_id = worker_scan_id.clone();
                    let cancellation_scan_id = worker_scan_id.clone();
                    let cancellation_client = worker_binding.client.clone();
                    let cancellation_agent_instance = worker_binding.instance;
                    // Too late: the Agent answers with its timeout.
                    let time_left =
                        remaining_duration_millis(scan_deadline, Instant::now()).unwrap_or(1);
                    let on_progress =
                        move |progress| {
                            let _ = progress_deadline_sender
                                .send(ScanDeadlineEvent::Progress(Instant::now()));
                            let forward_cancellation = {
                                let mut state =
                                    progress_state.lock().expect("Agent runtime lock poisoned");
                                state.scans.get_mut(&progress_scan_id).is_some_and(|scan| {
                                    let forward_cancellation = scan.record_progress(progress);
                                    if forward_cancellation {
                                        scan.begin_cancel_ipc();
                                    }
                                    forward_cancellation
                                })
                            };
                            if forward_cancellation {
                                let cancellation_error = match cancellation_client
                                    .cancel_scan(cancellation_scan_id.clone())
                                {
                                    Ok(response)
                                        if matches!(
                                            response.response,
                                            AgentResponse::CancellationRequested(_)
                                        ) =>
                                    {
                                        None
                                    }
                                    Ok(_) => Some(
                                        "unexpected Agent cancellation response".to_owned(),
                                    ),
                                    Err(error) => Some(error.to_string()),
                                };
                                if let Some(error) = cancellation_error {
                                    let _ = fail_closed_cancel_after_ipc_error(
                                        &progress_state,
                                        &cancellation_scan_id,
                                        cancellation_agent_instance,
                                        error,
                                    );
                                } else {
                                    let mut state = progress_state
                                        .lock()
                                        .expect("Agent runtime lock poisoned");
                                    if let Some(job) = state.scans.get_mut(&cancellation_scan_id) {
                                        job.finish_cancel_ipc();
                                    }
                                }
                            }
                        };
                    match &worker_target {
                        ScanTarget::Place(path) => {
                            worker_binding.client.scan_path_with_progress_for(
                                worker_scan_id.clone(),
                                path.clone(),
                                time_left,
                                signature_generation,
                                on_progress,
                            )
                        }
                        ScanTarget::Quick => worker_binding.client.scan_quick_with_progress_for(
                            worker_scan_id.clone(),
                            time_left,
                            signature_generation,
                            on_progress,
                        ),
                    }
                };
                let (outcome, expected_identity) =
                    scan_with_present_signatures(expected_identity, scan, |expected| {
                        signatures_after_the_check(
                            expected,
                            scan_deadline.min(Instant::now() + ENGINE_CHECK_WAIT),
                            // A cancellation that comes after the last look waits for the second
                            // scan.
                            || {
                                state
                                    .lock()
                                    .expect("Agent runtime lock poisoned")
                                    .scans
                                    .get_mut(&worker_scan_id)
                                    .is_some_and(ScanJob::dispatch_again)
                            },
                            || {
                                let response = worker_binding.client.health().ok()?.response;
                                // The Agent answers, so it is not to be stopped for silence.
                                let _ = worker_deadline_sender
                                    .send(ScanDeadlineEvent::Progress(Instant::now()));
                                match response {
                                    AgentResponse::Health(health) => Some(health),
                                    _ => None,
                                }
                            },
                        )
                    });
                let _ = worker_deadline_sender
                    .send(ScanDeadlineEvent::Completed(Instant::now()));
                let _ = join_scan_deadline_watchdog(&worker_deadline_watchdog);
                let resolution = match outcome {
                    Ok(response) => resolve_agent_scan_response(
                        response,
                        &worker_target,
                        expected_identity.as_ref(),
                    ),
                    Err(ClientError::OperationTimedOut) => ScanWorkerResolution {
                        next_state: ScanJobState::Finished(timed_out_scan_result(
                            &worker_target,
                        )),
                        stop_bound_agent: true,
                        stop_message: Some(
                            "Agent scan IPC deadline exceeded; the timed-out Agent was stopped / Agent tarama IPC süre sınırı aşıldı; zaman aşımına uğrayan Agent durduruldu"
                                .to_owned(),
                        ),
                    },
                    Err(error) => ScanWorkerResolution {
                        next_state: ScanJobState::Failed(error.to_string()),
                        stop_bound_agent: true,
                        stop_message: Some(
                            "Agent scan IPC outcome was uncertain; the bound Agent was stopped fail-closed / Agent tarama IPC sonucu belirsizdi; bağlı Agent güvenli biçimde durduruldu"
                                .to_owned(),
                        ),
                    },
                };
                let ScanWorkerResolution {
                    next_state,
                    stop_bound_agent,
                    stop_message,
                } = resolution;
                let expired_process = settle_scan_worker_outcome(
                    &state,
                    &worker_scan_id,
                    worker_binding.instance,
                    next_state,
                    stop_bound_agent,
                );
                if let Some(process) = expired_process {
                    let _ = finish_agent_stop(&state, process, stop_message);
                }
            });
        if let Err(error) = worker {
            let _ = deadline_sender.send(ScanDeadlineEvent::Completed(Instant::now()));
            let _ = join_scan_deadline_watchdog(&deadline_watchdog);
            let message = format!("scan worker could not be started: {error}");
            self.remove_failed_scan(&scan_id, message.clone());
            return Err(message);
        }

        Ok(ScanStartResult {
            state: ScanStartState::Started,
            scan_id: Some(scan_id),
            selected_path: target.path(),
        })
    }

    fn reserve_scan(
        &self,
        scan_id: String,
        target: ScanTarget,
        mut database_update: Option<DatabaseUpdateGuard>,
        expected_agent: Option<AgentInstance>,
    ) -> Result<(), String> {
        let deadlines = ScanDeadlines::starting_now(target.max_duration_ms());
        {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            let finishing_database_update = database_update.as_ref().is_some_and(|guard| {
                Arc::ptr_eq(&self.state, &guard.state) && state.database_update_in_progress
            });
            if database_update.is_some() && !finishing_database_update {
                return Err("database update guard does not belong to this runtime".to_owned());
            }
            if database_update.is_none() && state.database_update_in_progress {
                return Err("the threat database is being updated".to_owned());
            }
            if expected_agent.is_some_and(|expected| {
                !state
                    .process
                    .as_ref()
                    .is_some_and(|process| process.instance == expected)
            }) {
                return Err(
                    "the Agent generation verified for this scan is no longer current / bu tarama için doğrulanan Agent nesli artık güncel değil"
                        .to_owned(),
                );
            }
            if state.scans.values().any(ScanJob::blocks_new_work) {
                return Err("a desktop scan is already active".to_owned());
            }
            state.scans.clear();
            // Only the guided harmless test starts without a verified Agent.
            let history = self
                .history
                .as_ref()
                .and_then(|history| history.begin(&target, expected_agent.is_none()));
            state.scans.insert(
                scan_id.clone(),
                ScanJob {
                    target,
                    state: ScanJobState::Queued,
                    progress: None,
                    scan_deadline: deadlines.scan_deadline,
                    report_deadline: deadlines.report_deadline,
                    operation_deadline: deadlines.operation_deadline,
                    agent_instance: expected_agent,
                    cancel_ipc_in_flight: 0,
                    operation_closeout_pending: false,
                    operation_dispatched: false,
                    ended_at: None,
                    history,
                },
            );
            if finishing_database_update {
                database_update
                    .as_mut()
                    .expect("the database update guard was validated above")
                    .armed = false;
                state.database_update_in_progress = false;
            }
        }
        drop(database_update);
        Ok(())
    }

    pub fn scan_status(&self, scan_id: &str) -> Result<ScanStatusDto, String> {
        let (mut present, ticket) = {
            let state = self.state.lock().expect("Agent runtime lock poisoned");
            state
                .scans
                .get(scan_id)
                .map(|scan| (scan.status(scan_id), scan.history.clone()))
                .ok_or_else(|| "scan is no longer available".to_owned())?
        };
        let has_ended = present.result.is_some() || present.error.is_some();
        if has_ended
            && present.history.is_none()
            && let Some(ticket) = ticket
        {
            ticket.wait(HISTORY_WAIT);
            present.history = ticket.outcome();
            present.history_id = ticket.id();
        }
        Ok(present)
    }

    pub fn cancel_scan(&self, scan_id: &str) -> Result<bool, String> {
        let decision = {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            let Some(scan) = state.scans.get_mut(scan_id) else {
                return Err("scan is no longer available".to_owned());
            };
            scan.request_cancellation()
        };
        match decision {
            CancellationDecision::CompleteLocally
            | CancellationDecision::DeferUntilRegistration
            | CancellationDecision::AlreadyRequested => return Ok(true),
            CancellationDecision::Ignore => return Ok(false),
            CancellationDecision::SendToAgent => {}
        }

        let binding = {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            let Some(scan) = state.scans.get(scan_id) else {
                return Err("scan is no longer available".to_owned());
            };
            if !scan.is_active() {
                return Ok(false);
            }
            let expected_instance = scan
                .agent_instance
                .ok_or_else(|| "scan has not been registered with the Agent yet".to_owned())?;
            let binding = state
                .process
                .as_ref()
                .filter(|process| process.instance == expected_instance)
                .map(AgentProcess::binding)
                .ok_or_else(|| "the Agent bound to this scan is not running".to_owned())?;
            state
                .scans
                .get_mut(scan_id)
                .expect("scan was validated while the runtime lock was held")
                .begin_cancel_ipc();
            binding
        };

        let response = match binding.client.cancel_scan(scan_id.to_owned()) {
            Ok(response) => response,
            Err(error) => {
                fail_closed_cancel_after_ipc_error(
                    &self.state,
                    scan_id,
                    binding.instance,
                    error.to_string(),
                )?;
                return Ok(true);
            }
        };
        let AgentResponse::CancellationRequested(cancellation) = response.response else {
            fail_closed_cancel_after_ipc_error(
                &self.state,
                scan_id,
                binding.instance,
                "unexpected Agent cancellation response".to_owned(),
            )?;
            return Ok(true);
        };

        {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            let scan = state
                .scans
                .get_mut(scan_id)
                .ok_or_else(|| "scan disappeared while cancellation IPC was active".to_owned())?;
            scan.finish_cancel_ipc();
            if cancellation.was_active && scan.is_active() {
                scan.state = ScanJobState::CancellationRequested;
            }
        }
        Ok(cancellation.was_active)
    }

    fn ensure_started(&self, app: &AppHandle) -> Result<AgentBinding, String> {
        loop {
            let existing = {
                let mut state = self.state.lock().expect("Agent runtime lock poisoned");
                if state.shutting_down {
                    return Err("Agent is shutting down / Agent kapatılıyor".to_owned());
                }
                if let Some(block) = &state.recovery_block {
                    return Err(block.message());
                }
                if let Some(process) = &state.process {
                    Some(process.binding())
                } else {
                    if state.agent_start_in_progress {
                        return Err(
                            "Agent start is already in progress / Agent başlatma zaten sürüyor"
                                .to_owned(),
                        );
                    }
                    state.agent_start_in_progress = true;
                    None
                }
            };

            if let Some(binding) = existing {
                let health_result = binding.client.health();
                let health_error = match health_result {
                    Ok(response) if matches!(response.response, AgentResponse::Health(_)) => {
                        let state = self.state.lock().expect("Agent runtime lock poisoned");
                        if state
                            .process
                            .as_ref()
                            .is_some_and(|process| process.instance == binding.instance)
                        {
                            return Ok(binding);
                        }
                        continue;
                    }
                    Ok(_) => "unexpected Agent health response".to_owned(),
                    Err(error) => error.to_string(),
                };

                let process = {
                    let mut state = self.state.lock().expect("Agent runtime lock poisoned");
                    let process = begin_agent_stop(&mut state, binding.instance);
                    if process.is_some() {
                        state.last_error = Some(health_error.clone());
                    }
                    process
                };
                if let Some(process) = process {
                    finish_agent_stop(&self.state, process, Some(health_error))?;
                }
                continue;
            }

            let spawned = spawn_agent(app);
            let mut uncommitted = None;
            let result = {
                let mut state = self.state.lock().expect("Agent runtime lock poisoned");
                state.agent_start_in_progress = false;
                match spawned {
                    Ok(process)
                        if !state.shutting_down
                            && state.recovery_block.is_none()
                            && state.process.is_none() =>
                    {
                        let binding = process.binding();
                        state.process = Some(process);
                        state.last_error = None;
                        Ok(binding)
                    }
                    Ok(process) => {
                        uncommitted = Some(process);
                        Err(
                            "Agent start completed after runtime state changed / Runtime durumu değiştikten sonra Agent başlatıldı"
                                .to_owned(),
                        )
                    }
                    Err(error) => {
                        let message = record_spawn_failure(&mut state, error);
                        Err(message)
                    }
                }
            };

            if let Some(process) = uncommitted {
                terminate_uncommitted_process(&self.state, process)?;
            }
            return result;
        }
    }

    fn invalidate_process(&self, instance: Option<AgentInstance>, error: String) {
        let process = {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            let expected =
                instance.or_else(|| state.process.as_ref().map(|process| process.instance));
            let process = expected.and_then(|expected| begin_agent_stop(&mut state, expected));
            if process.is_some() {
                state.last_error = Some(error.clone());
            }
            process
        };
        if let Some(process) = process {
            let _ = finish_agent_stop(&self.state, process, Some(error));
        }
    }

    /// The interface learns the error from the start itself, so it needs no status any more.
    fn remove_failed_scan(&self, scan_id: &str, error: String) {
        let mut state = self.state.lock().expect("Agent runtime lock poisoned");
        if let Some(mut job) = state.scans.remove(scan_id) {
            job.commit_terminal(ScanJobState::Failed(error));
        }
    }
}

impl Drop for AgentRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl ScanJob {
    fn blocks_new_work(&self) -> bool {
        self.is_active() || self.cancel_ipc_in_flight > 0 || self.operation_closeout_pending
    }

    fn begin_cancel_ipc(&mut self) {
        self.cancel_ipc_in_flight = self.cancel_ipc_in_flight.saturating_add(1);
    }

    fn finish_cancel_ipc(&mut self) {
        debug_assert!(self.cancel_ipc_in_flight > 0);
        self.cancel_ipc_in_flight = self.cancel_ipc_in_flight.saturating_sub(1);
    }

    fn commit_terminal(&mut self, candidate: ScanJobState) -> bool {
        if !self.is_active() {
            return false;
        }
        debug_assert!(matches!(
            candidate,
            ScanJobState::Finished(_) | ScanJobState::Failed(_)
        ));

        let cancellation_has_precedence = matches!(
            self.state,
            ScanJobState::CancellationPendingRegistration | ScanJobState::CancellationRequested
        );
        self.state = if cancellation_has_precedence {
            ScanJobState::Finished(cancelled_scan_result(&self.target))
        } else {
            candidate
        };
        // The only place where a scan ends, so the history learns every end once and as it is.
        let ended_at = clock();
        self.ended_at = Some(ended_at);
        if let Some(history) = &self.history {
            history.end(
                ended_at,
                match &self.state {
                    ScanJobState::Finished(result) => Some(result.clone()),
                    _ => None,
                },
            );
        }
        true
    }

    fn begin_dispatch(&mut self) -> bool {
        if !matches!(&self.state, ScanJobState::Queued) {
            return false;
        }
        self.state = ScanJobState::Starting;
        true
    }

    /// Before a second request for the same scan; `false` when the scan was cancelled or ended.
    fn dispatch_again(&mut self) -> bool {
        if !matches!(&self.state, ScanJobState::Starting | ScanJobState::Running) {
            return false;
        }
        self.state = ScanJobState::Starting;
        true
    }

    fn record_progress(&mut self, progress: ScanProgressResponse) -> bool {
        let forward_cancellation = match &self.state {
            ScanJobState::Starting => {
                self.state = ScanJobState::Running;
                false
            }
            ScanJobState::CancellationPendingRegistration => {
                self.state = ScanJobState::CancellationRequested;
                true
            }
            ScanJobState::Running | ScanJobState::CancellationRequested => false,
            ScanJobState::Queued | ScanJobState::Finished(_) | ScanJobState::Failed(_) => {
                return false;
            }
        };
        self.progress = Some(progress);
        forward_cancellation
    }

    fn request_cancellation(&mut self) -> CancellationDecision {
        if matches!(&self.state, ScanJobState::Queued) {
            self.commit_terminal(ScanJobState::Finished(cancelled_scan_result(&self.target)));
            CancellationDecision::CompleteLocally
        } else if matches!(&self.state, ScanJobState::Starting) {
            self.state = ScanJobState::CancellationPendingRegistration;
            CancellationDecision::DeferUntilRegistration
        } else if matches!(&self.state, ScanJobState::Running) {
            self.state = ScanJobState::CancellationRequested;
            CancellationDecision::SendToAgent
        } else if matches!(
            &self.state,
            ScanJobState::CancellationPendingRegistration | ScanJobState::CancellationRequested
        ) {
            CancellationDecision::AlreadyRequested
        } else {
            CancellationDecision::Ignore
        }
    }

    fn is_active(&self) -> bool {
        matches!(
            self.state,
            ScanJobState::Queued
                | ScanJobState::Starting
                | ScanJobState::Running
                | ScanJobState::CancellationPendingRegistration
                | ScanJobState::CancellationRequested
        )
    }

    fn status(&self, scan_id: &str) -> ScanStatusDto {
        let (state, result, error) = match &self.state {
            ScanJobState::Queued | ScanJobState::Starting => (ScanStatusState::Queued, None, None),
            ScanJobState::Running => (ScanStatusState::Running, None, None),
            ScanJobState::CancellationPendingRegistration | ScanJobState::CancellationRequested => {
                (ScanStatusState::CancellationRequested, None, None)
            }
            ScanJobState::Finished(result) => (
                match result.state {
                    ScanCommandState::Completed => ScanStatusState::Completed,
                    ScanCommandState::AgentRejected => ScanStatusState::AgentRejected,
                    ScanCommandState::CancelledByUser => ScanStatusState::CancelledByUser,
                    ScanCommandState::TimedOut => ScanStatusState::TimedOut,
                },
                Some(result.clone()),
                None,
            ),
            ScanJobState::Failed(error) => (ScanStatusState::Failed, None, Some(error.clone())),
        };
        ScanStatusDto {
            scan_id: scan_id.to_owned(),
            scope: self.target.scope(),
            selected_path: self.target.path(),
            state,
            progress: self.progress.clone(),
            history: match &self.history {
                _ if self.is_active() => None,
                Some(history) => history.outcome(),
                None => Some(HistoryOutcome::NotSaved),
            },
            history_id: self.history.as_ref().and_then(|history| history.id()),
            result,
            error,
            ended_at: self.ended_at,
        }
    }
}

/// Scans with the signatures that were seen when the scan was reserved. An update can take them
/// away before the scan begins: then `present` reads health again, and the scan is asked for once
/// more, bound to what health says now. Returns the identity the answer has to be compared with.
fn scan_with_present_signatures(
    expected: Option<VerifiedScanIdentity>,
    mut scan: impl FnMut(Option<u64>) -> Result<ResponseEnvelope, ClientError>,
    present: impl FnOnce(&VerifiedScanIdentity) -> Option<VerifiedScanIdentity>,
) -> (
    Result<ResponseEnvelope, ClientError>,
    Option<VerifiedScanIdentity>,
) {
    let Some(expected) = expected else {
        return (scan(None), None);
    };
    let outcome = scan(expected.signature_generation());
    let gone = matches!(
        &outcome,
        Ok(ResponseEnvelope { response: AgentResponse::Error(error), .. })
            if error.code == ErrorCode::SignatureGenerationGone
    );
    match gone.then(|| present(&expected)).flatten() {
        Some(present) => (scan(present.signature_generation()), Some(present)),
        None => (outcome, Some(expected)),
    }
}

/// What health says about the signatures once the Agent has looked at the engine again, which it
/// does after it has lost a generation. Gives up at `limit` and when `may_go_on` says that the
/// scan was cancelled or has ended.
fn signatures_after_the_check(
    expected: &VerifiedScanIdentity,
    limit: Instant,
    mut may_go_on: impl FnMut() -> bool,
    mut health: impl FnMut() -> Option<HealthResponse>,
) -> Option<VerifiedScanIdentity> {
    while may_go_on() {
        let health = health()?;
        if health.content_engine.state != ContentEngineState::Checking {
            return expected.with_other_signatures(&health);
        }
        if Instant::now() + ENGINE_CHECK_INTERVAL >= limit {
            break;
        }
        thread::sleep(ENGINE_CHECK_INTERVAL);
    }
    None
}

fn scan_command_result(
    response: nazar_protocol::ResponseEnvelope,
    target: &ScanTarget,
    expected_identity: Option<&VerifiedScanIdentity>,
) -> Result<ScanCommandResult, String> {
    match response.response {
        AgentResponse::ScanCompleted(report) => {
            if report.scope != target.scope() {
                return Err(
                    "the Agent answered with the report of another kind of scan / Agent başka türden bir taramanın raporuyla yanıt verdi"
                        .to_owned(),
                );
            }
            if let Some(expected) = expected_identity {
                expected.check_report(&report)?;
            }
            Ok(ScanCommandResult {
                state: ScanCommandState::Completed,
                selected_path: target.path(),
                report: Some(Box::new(report)),
                error_code: None,
                database_trust_mode: Some(database_trust_mode()),
                // Only the guided harmless test starts without a verified identity.
                development_fixture: expected_identity.is_none(),
            })
        }
        AgentResponse::Error(error) if error.code == ErrorCode::ScanCancelled => {
            Ok(ScanCommandResult {
                state: ScanCommandState::CancelledByUser,
                selected_path: target.path(),
                report: None,
                error_code: Some(error.code),
                database_trust_mode: None,
                development_fixture: false,
            })
        }
        AgentResponse::Error(error) if error.code == ErrorCode::ScanTimedOut => {
            Ok(ScanCommandResult {
                state: ScanCommandState::TimedOut,
                selected_path: target.path(),
                report: None,
                error_code: Some(error.code),
                database_trust_mode: None,
                development_fixture: false,
            })
        }
        AgentResponse::Error(error) => Ok(ScanCommandResult {
            state: ScanCommandState::AgentRejected,
            selected_path: target.path(),
            report: None,
            error_code: Some(error.code),
            database_trust_mode: None,
            development_fixture: false,
        }),
        _ => Ok(ScanCommandResult {
            state: ScanCommandState::AgentRejected,
            selected_path: target.path(),
            report: None,
            error_code: Some(ErrorCode::ScanFailed),
            database_trust_mode: None,
            development_fixture: false,
        }),
    }
}

fn resolve_agent_scan_response(
    response: nazar_protocol::ResponseEnvelope,
    target: &ScanTarget,
    expected_identity: Option<&VerifiedScanIdentity>,
) -> ScanWorkerResolution {
    match scan_command_result(response, target, expected_identity) {
        Ok(result) => ScanWorkerResolution {
            next_state: ScanJobState::Finished(result),
            stop_bound_agent: false,
            stop_message: None,
        },
        Err(error) => ScanWorkerResolution {
            next_state: ScanJobState::Failed(error),
            stop_bound_agent: true,
            stop_message: Some(
                "Agent scan report identity mismatch; the bound Agent was stopped fail-closed / Agent tarama raporunun kimliği eşleşmedi; bağlı Agent güvenli biçimde durduruldu"
                    .to_owned(),
            ),
        },
    }
}

fn timed_out_scan_result(target: &ScanTarget) -> ScanCommandResult {
    ScanCommandResult {
        state: ScanCommandState::TimedOut,
        selected_path: target.path(),
        report: None,
        error_code: Some(ErrorCode::ScanTimedOut),
        database_trust_mode: None,
        development_fixture: false,
    }
}

#[derive(Debug, Clone, Copy)]
enum ScanDeadlineEvent {
    DispatchStarted(Instant),
    Progress(Instant),
    Completed(Instant),
}

fn mark_scan_semantic_timeout(
    state: &Arc<Mutex<RuntimeState>>,
    scan_id: &str,
    target: &ScanTarget,
) {
    let mut state = state.lock().expect("Agent runtime lock poisoned");
    let Some(job) = state.scans.get_mut(scan_id) else {
        return;
    };
    let owns_agent_operation = job.operation_dispatched && job.agent_instance.is_some();
    let committed = job.commit_terminal(ScanJobState::Finished(timed_out_scan_result(target)));
    if committed && owns_agent_operation {
        job.operation_closeout_pending = true;
    }
}

fn claim_scan_agent_stop(state: &mut RuntimeState, scan_id: &str) -> Option<AgentProcess> {
    let instance = state.scans.get(scan_id).and_then(|job| job.agent_instance);
    let process = instance.and_then(|instance| begin_agent_stop(state, instance));
    if process.is_none() {
        let unresolved = instance.is_some_and(|instance| {
            state
                .process
                .as_ref()
                .is_some_and(|process| process.instance == instance)
                || state
                    .recovery_block
                    .as_ref()
                    .is_some_and(|block| block.instance == instance)
        });
        if !unresolved && let Some(job) = state.scans.get_mut(scan_id) {
            job.operation_closeout_pending = false;
        }
    }
    process
}

/// Watches a reserved scan with the deadlines it was given: its report counts until the second one.
fn watch_scan(
    receiver: mpsc::Receiver<ScanDeadlineEvent>,
    state: Arc<Mutex<RuntimeState>>,
    scan_id: String,
    target: ScanTarget,
) {
    let deadlines = state
        .lock()
        .expect("Agent runtime lock poisoned")
        .scans
        .get(&scan_id)
        .map(|job| (job.report_deadline, job.operation_deadline));
    let Some((report_deadline, operation_deadline)) = deadlines else {
        return;
    };
    watch_scan_deadline(
        receiver,
        state,
        scan_id,
        target,
        report_deadline,
        operation_deadline,
        Duration::from_millis(RESPONSE_IDLE_TIMEOUT_MS),
    );
}

fn watch_scan_deadline(
    receiver: mpsc::Receiver<ScanDeadlineEvent>,
    state: Arc<Mutex<RuntimeState>>,
    scan_id: String,
    target: ScanTarget,
    semantic_deadline: Instant,
    operation_deadline: Instant,
    idle_timeout: Duration,
) {
    debug_assert!(operation_deadline >= semantic_deadline);
    let mut semantic_expired = false;
    let mut idle_deadline: Option<Instant> = None;
    loop {
        let idle_boundary = idle_deadline.unwrap_or(operation_deadline);
        let semantic_is_next = !semantic_expired
            && semantic_deadline < operation_deadline
            && semantic_deadline < idle_boundary;
        let deadline = if semantic_expired {
            operation_deadline.min(idle_boundary)
        } else {
            semantic_deadline.min(operation_deadline).min(idle_boundary)
        };
        let event = match receiver.try_recv() {
            Ok(event) => event,
            Err(mpsc::TryRecvError::Empty) => {
                let now = Instant::now();
                if let Some(remaining) = deadline.checked_duration_since(now) {
                    match receiver.recv_timeout(remaining) {
                        Ok(event) => event,
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(mpsc::RecvTimeoutError::Disconnected) => {
                            fail_scan_and_stop_agent(
                                &state,
                                &scan_id,
                                "scan deadline channel disconnected before completion".to_owned(),
                            );
                            return;
                        }
                    }
                } else {
                    match receiver.try_recv() {
                        Ok(event) => event,
                        Err(mpsc::TryRecvError::Empty) if semantic_is_next => {
                            mark_scan_semantic_timeout(&state, &scan_id, &target);
                            semantic_expired = true;
                            continue;
                        }
                        Err(mpsc::TryRecvError::Empty) => {
                            expire_scan_and_stop_agent(&state, &scan_id, &target);
                            return;
                        }
                        Err(mpsc::TryRecvError::Disconnected) => {
                            fail_scan_and_stop_agent(
                                &state,
                                &scan_id,
                                "scan deadline channel disconnected before completion".to_owned(),
                            );
                            return;
                        }
                    }
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                fail_scan_and_stop_agent(
                    &state,
                    &scan_id,
                    "scan deadline channel disconnected before completion".to_owned(),
                );
                return;
            }
        };

        match event {
            ScanDeadlineEvent::DispatchStarted(sent_at) | ScanDeadlineEvent::Progress(sent_at) => {
                let missed_operation = sent_at >= operation_deadline;
                let missed_idle = idle_deadline.is_some_and(|deadline| sent_at >= deadline);
                if missed_operation || missed_idle {
                    expire_scan_and_stop_agent(&state, &scan_id, &target);
                    return;
                }
                idle_deadline = sent_at.checked_add(idle_timeout);
                if sent_at >= semantic_deadline {
                    mark_scan_semantic_timeout(&state, &scan_id, &target);
                    semantic_expired = true;
                }
            }
            ScanDeadlineEvent::Completed(sent_at) => {
                if sent_at >= operation_deadline
                    || idle_deadline.is_some_and(|deadline| sent_at >= deadline)
                {
                    expire_scan_and_stop_agent(&state, &scan_id, &target);
                } else if sent_at >= semantic_deadline {
                    mark_scan_semantic_timeout(&state, &scan_id, &target);
                }
                return;
            }
        }
    }
}

fn expire_scan_and_stop_agent(
    state: &Arc<Mutex<RuntimeState>>,
    scan_id: &str,
    target: &ScanTarget,
) {
    let expired_process = {
        let mut state = state.lock().expect("Agent runtime lock poisoned");
        let Some(job) = state.scans.get_mut(scan_id) else {
            return;
        };
        let was_dispatched = job.operation_dispatched;
        job.commit_terminal(ScanJobState::Finished(timed_out_scan_result(target)));
        if was_dispatched {
            claim_scan_agent_stop(&mut state, scan_id)
        } else {
            None
        }
    };
    if let Some(process) = expired_process {
        let _ = finish_agent_stop(
            state,
            process,
            Some(
                "Agent scan deadline exceeded; the bound Agent was stopped / Agent tarama süre sınırı aşıldı; bağlı Agent durduruldu"
                    .to_owned(),
            ),
        );
    }
}

fn fail_scan_and_stop_agent(state: &Arc<Mutex<RuntimeState>>, scan_id: &str, error: String) {
    let failed_process = {
        let mut state = state.lock().expect("Agent runtime lock poisoned");
        let Some(job) = state.scans.get_mut(scan_id) else {
            return;
        };
        let was_dispatched = job.operation_dispatched;
        job.commit_terminal(ScanJobState::Failed(error));
        if was_dispatched {
            claim_scan_agent_stop(&mut state, scan_id)
        } else {
            None
        }
    };
    if let Some(process) = failed_process {
        let _ = finish_agent_stop(
            state,
            process,
            Some(
                "Agent stopped after scan watchdog failure / Tarama watchdog hatasından sonra Agent durduruldu"
                    .to_owned(),
            ),
        );
    }
}

fn fail_closed_cancel_after_ipc_error(
    state: &Arc<Mutex<RuntimeState>>,
    scan_id: &str,
    expected_instance: AgentInstance,
    ipc_error: String,
) -> Result<(), String> {
    let (process, recovery_error) = {
        let mut state = state.lock().expect("Agent runtime lock poisoned");
        if let Some(job) = state.scans.get_mut(scan_id) {
            job.finish_cancel_ipc();
            let result = cancelled_scan_result(&job.target);
            job.commit_terminal(ScanJobState::Finished(result));
        }
        let process = begin_agent_stop(&mut state, expected_instance);
        let recovery_error = if process.is_none() {
            state
                .recovery_block
                .as_ref()
                .filter(|block| block.instance == expected_instance)
                .map(AgentRecoveryBlock::message)
                .or_else(|| {
                    state.process.as_ref().and_then(|process| {
                        (process.instance != expected_instance).then(|| {
                            "Agent generation changed before fail-closed cancellation recovery / Güvenli iptal toparlamasından önce Agent nesli değişti"
                                .to_owned()
                        })
                    })
                })
        } else {
            None
        };
        (process, recovery_error)
    };

    if let Some(process) = process {
        finish_agent_stop(
            state,
            process,
            Some(format!(
                "Agent cancellation IPC failed, so the bound Agent was stopped fail-closed / Agent iptal IPC'si başarısız olduğu için bağlı Agent güvenli biçimde durduruldu: {ipc_error}"
            )),
        )
    } else if let Some(error) = recovery_error {
        Err(error)
    } else {
        let mut state = state.lock().expect("Agent runtime lock poisoned");
        if state.recovery_block.is_none() {
            state.last_error = Some(format!(
                "Agent cancellation IPC failed; no matching Agent generation remained / Agent iptal IPC'si başarısız; eşleşen Agent nesli kalmadı: {ipc_error}"
            ));
        }
        Ok(())
    }
}

fn cancelled_scan_result(target: &ScanTarget) -> ScanCommandResult {
    ScanCommandResult {
        state: ScanCommandState::CancelledByUser,
        selected_path: target.path(),
        report: None,
        error_code: Some(ErrorCode::ScanCancelled),
        database_trust_mode: None,
        development_fixture: false,
    }
}

fn place(selected_path: PathBuf) -> Result<ScanTarget, String> {
    selected_path
        .into_os_string()
        .into_string()
        .map(ScanTarget::Place)
        .map_err(|_| "selected path is not valid Unicode".to_owned())
}

impl AgentStatusDto {
    fn running(health: HealthResponse, process_id: Option<u32>) -> Self {
        Self {
            state: AgentStateDto::Running,
            agent_version: Some(health.agent_version),
            protocol_version: Some(health.protocol_version),
            platform: Some(health.platform),
            database_version: health.database_version,
            database_release_sequence: health.database_release_sequence,
            database_package_sha256: health.database_package_sha256,
            signature_count: health.signature_count,
            content_engine: Some(health.content_engine),
            signatures: Some(health.signatures),
            process_id,
            last_error: None,
        }
    }

    fn unavailable(last_error: Option<String>) -> Self {
        Self {
            state: AgentStateDto::Unavailable,
            agent_version: None,
            protocol_version: None,
            platform: None,
            database_version: None,
            database_release_sequence: None,
            database_package_sha256: None,
            signature_count: 0,
            content_engine: None,
            signatures: None,
            process_id: None,
            last_error,
        }
    }
}

pub async fn pick_scan_file(app: AppHandle) -> Result<Option<PathBuf>, String> {
    let (tx, mut rx) = async_runtime::channel(1);

    file_dialog(&app)
        .set_title("Select a file to scan / Taranacak dosyayı seçin")
        .pick_file(move |selection| {
            let _ = tx.blocking_send(selection);
        });

    let selection = rx
        .recv()
        .await
        .ok_or_else(|| "file dialog closed unexpectedly".to_owned())?;

    selection
        .map(|file_path| {
            file_path
                .into_path()
                .map_err(|error| format!("invalid selected file path: {error}"))
        })
        .transpose()
}

pub async fn pick_scan_folder(app: AppHandle) -> Result<Option<PathBuf>, String> {
    let (tx, mut rx) = async_runtime::channel(1);

    file_dialog(&app)
        .set_title("Select a folder to scan / Taranacak klasörü seçin")
        .pick_folder(move |selection| {
            let _ = tx.blocking_send(selection);
        });

    let selection = rx
        .recv()
        .await
        .ok_or_else(|| "folder dialog closed unexpectedly".to_owned())?;

    selection
        .map(|file_path| {
            file_path
                .into_path()
                .map_err(|error| format!("invalid selected folder path: {error}"))
        })
        .transpose()
}

pub fn cancelled_scan_start() -> ScanStartResult {
    ScanStartResult {
        state: ScanStartState::CancelledByUser,
        scan_id: None,
        selected_path: None,
    }
}

fn cleanup_failed_spawn(
    child: CommandChild,
    instance: AgentInstance,
    cause: String,
) -> AgentSpawnError {
    match child.kill() {
        Ok(()) => AgentSpawnError {
            message: cause,
            recovery_block: None,
        },
        Err(error) => {
            let message = format!(
                "{cause}; spawned Agent PID {} could not be stopped / başlatılmış Agent PID {} durdurulamadı: {error}",
                instance.pid, instance.pid
            );
            AgentSpawnError {
                message: message.clone(),
                recovery_block: Some(AgentRecoveryBlock {
                    instance,
                    failure: Some(message),
                }),
            }
        }
    }
}

/// The content engine is attached in development builds only, with a signature store of the
/// program's own; any other build hands the Agent empty settings, which it reads as "not
/// configured", and `store` is not asked for.
#[cfg(any(test, not(feature = "trial")))]
fn content_engine_environment(
    development: bool,
    store: impl FnOnce() -> Result<PathBuf, String>,
) -> Result<Vec<(&'static str, OsString)>, String> {
    if development {
        Ok(vec![(SIGNATURE_STORE_SETTING, store()?.into())])
    } else {
        Ok(CONTENT_ENGINE_SETTINGS
            .map(|setting| (setting, OsString::new()))
            .to_vec())
    }
}

/// A trial build names every place itself, so that no setting of the computer counts: the engine
/// lies in the installation, everything else in the user's local data. The Agent compares the
/// engine files with its pinned list and reports the engine as unavailable when one differs.
#[cfg(feature = "trial")]
fn trial_engine_environment(
    installation: &std::path::Path,
    store: PathBuf,
    temp: PathBuf,
) -> Vec<(&'static str, OsString)> {
    let [
        engine_setting,
        signature_setting,
        temp_setting,
        store_setting,
    ] = CONTENT_ENGINE_SETTINGS;
    vec![
        (
            engine_setting,
            installation.join(TRIAL_ENGINE_DIRECTORY).into(),
        ),
        // Empty means "not given": the store is used and updates stay possible.
        (signature_setting, OsString::new()),
        (temp_setting, temp.into()),
        (store_setting, store.into()),
    ]
}

#[cfg(feature = "trial")]
fn engine_environment(app: &AppHandle) -> Result<Vec<(&'static str, OsString)>, String> {
    use tauri::Manager;

    let installation = app
        .path()
        .resource_dir()
        .map_err(|error| format!("installation directory is unavailable: {error}"))?;
    Ok(trial_engine_environment(
        &installation,
        signature_update_root(app)?.join("store"),
        crate::database_runtime::scan_temp_root(app)?,
    ))
}

#[cfg(not(feature = "trial"))]
fn engine_environment(app: &AppHandle) -> Result<Vec<(&'static str, OsString)>, String> {
    content_engine_environment(crate::development_fixture::is_available(), || {
        Ok(signature_update_root(app)?.join("store"))
    })
}

fn spawn_agent(app: &AppHandle) -> Result<AgentProcess, AgentSpawnError> {
    let endpoint = format!("nazar-agent-{}-{}", std::process::id(), random_hex(8)?);
    let token = random_hex(32)?;
    let database_root = database_store_root(app)?
        .into_os_string()
        .into_string()
        .map_err(|_| "database path is not valid Unicode".to_owned())?;
    let public_key = trusted_database_public_key_hex();
    let mut arguments = vec![
        END_WITH_INPUT_ARGUMENT.to_owned(),
        "serve".to_owned(),
        endpoint.clone(),
        token.clone(),
        database_root,
        public_key.to_owned(),
    ];
    if let Some(expected_package_sha256) = trusted_database_package_sha256() {
        arguments.push(expected_package_sha256.to_owned());
    }
    let mut command = app
        .shell()
        .sidecar(AGENT_SIDECAR_NAME)
        .map_err(|error| format!("Agent sidecar is not available: {error}"))?
        .args(arguments);
    for (setting, value) in engine_environment(app)? {
        command = command.env(setting, value);
    }
    let (mut rx, child) = command
        .spawn()
        .map_err(|error| format!("Agent sidecar could not be started: {error}"))?;

    let pid = child.pid();
    let instance = AgentInstance {
        pid,
        generation: AGENT_GENERATION_COUNTER.fetch_add(1, Ordering::Relaxed),
    };
    async_runtime::spawn(async move { while rx.recv().await.is_some() {} });

    let client = match AgentClient::new(endpoint, token, Some(pid)) {
        Ok(client) => client,
        Err(error) => {
            return Err(cleanup_failed_spawn(
                child,
                instance,
                format!("Agent IPC client could not be created: {error}"),
            ));
        }
    };

    for _ in 0..AGENT_READY_ATTEMPTS {
        if matches!(
            client.health().map(|response| response.response),
            Ok(AgentResponse::Health(_))
        ) {
            return Ok(AgentProcess {
                client,
                control: Some(Box::new(SidecarProcessControl { child: Some(child) })),
                instance,
            });
        }
        thread::sleep(AGENT_READY_WAIT);
    }

    Err(cleanup_failed_spawn(
        child,
        instance,
        "Agent sidecar did not become ready in time / Agent yan süreç zamanında hazır olmadı"
            .to_owned(),
    ))
}

fn random_hex(byte_count: usize) -> Result<String, String> {
    let mut bytes = vec![0_u8; byte_count];
    getrandom::fill(&mut bytes)
        .map_err(|error| format!("secure random generator failed: {error}"))?;
    Ok(hex::encode(bytes))
}

#[cfg(test)]
mod tests {
    use super::{
        AgentInstance, AgentProcess, AgentProcessControl, AgentRecoveryBlock, AgentRuntime,
        AgentSpawnError, AgentStateDto, AgentStatusDto, CONTENT_ENGINE_SETTINGS,
        CancellationDecision, ClientError, RuntimeState, SIGNATURE_STORE_SETTING, ScanCommandState,
        ScanDeadlineEvent, ScanDeadlines, ScanJob, ScanJobState, ScanStartState, ScanStatusState,
        ScanTarget, VerifiedDatabaseIdentity, VerifiedScanIdentity, cancelled_scan_result,
        cancelled_scan_start, content_engine_environment, expire_scan_and_stop_agent,
        fail_closed_cancel_after_ipc_error, finish_agent_stop, record_spawn_failure,
        remaining_duration_millis, resolve_agent_scan_response, scan_command_result,
        scan_with_present_signatures, settle_scan_worker_outcome, signatures_after_the_check,
        timed_out_scan_result, watch_scan, watch_scan_deadline,
    };
    use nazar_protocol::{
        ActionPolicy, AgentResponse, ContentEngineHealth, ContentEngineIdentity,
        ContentEngineState, CoverageCounts, CoverageIssueCode, CoverageIssueResponse,
        CoverageSource, EngineId, EngineReport, EngineStatus, ErrorCode, ErrorResponse,
        FindingResponse, HealthResponse, MAX_SCAN_DURATION_MS, OverallCoverage, PROTOCOL_VERSION,
        ResponseEnvelope, ScanReportResponse, ScanScope, SignatureHealth, SignatureSourceResponse,
        SignatureUpdates,
    };
    use std::{
        ffi::OsString,
        path::PathBuf,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
            mpsc,
        },
        time::{Duration, Instant},
    };

    fn chosen(path: &str) -> ScanTarget {
        ScanTarget::Place(path.to_owned())
    }

    fn scan_job(selected_path: &str, state: ScanJobState) -> ScanJob {
        let target = chosen(selected_path);
        let deadlines = ScanDeadlines::starting_now(target.max_duration_ms());
        let operation_dispatched = !matches!(&state, ScanJobState::Queued);
        ScanJob {
            target,
            state,
            progress: None,
            scan_deadline: deadlines.scan_deadline,
            report_deadline: deadlines.report_deadline,
            operation_deadline: deadlines.operation_deadline,
            agent_instance: None,
            cancel_ipc_in_flight: 0,
            operation_closeout_pending: false,
            operation_dispatched,
            ended_at: None,
            history: None,
        }
    }

    #[derive(Debug)]
    struct RecordingProcessControl {
        terminated: Arc<AtomicBool>,
        failure: Option<String>,
    }

    impl AgentProcessControl for RecordingProcessControl {
        fn terminate(&mut self) -> Result<(), String> {
            self.terminated.store(true, Ordering::SeqCst);
            match &self.failure {
                Some(error) => Err(error.clone()),
                None => Ok(()),
            }
        }
    }

    fn test_client(pid: u32) -> nazar_ipc_client::AgentClient {
        nazar_ipc_client::AgentClient::new(
            format!("nazar-runtime-test-{pid}"),
            "00".repeat(32),
            Some(pid),
        )
        .expect("test client should be valid")
    }

    fn verified_database_identity() -> VerifiedDatabaseIdentity {
        VerifiedDatabaseIdentity {
            version: Some("fixture-1".to_owned()),
            release_sequence: Some(7),
            package_sha256: Some("ab".repeat(32)),
            signature_count: 42,
        }
    }

    fn content_engine_identity() -> ContentEngineIdentity {
        ContentEngineIdentity {
            id: EngineId::Clamav,
            program_version: "1.5.5".to_owned(),
            signature_sources: vec![
                SignatureSourceResponse {
                    name: "daily.cvd".to_owned(),
                    identity: "version:28226".to_owned(),
                },
                SignatureSourceResponse {
                    name: "main.cvd".to_owned(),
                    identity: "version:63".to_owned(),
                },
            ],
            signature_generation: Some(4),
            signatures_built_at: Some(1_798_600_000),
        }
    }

    fn content_engine_health(state: ContentEngineState) -> ContentEngineHealth {
        ContentEngineHealth {
            state,
            identity: (state == ContentEngineState::Ready).then(content_engine_identity),
        }
    }

    fn verified_scan_identity() -> VerifiedScanIdentity {
        VerifiedScanIdentity {
            database: verified_database_identity(),
            content_engine: content_engine_health(ContentEngineState::Ready),
        }
    }

    fn engine_report(
        identity: Option<ContentEngineIdentity>,
        status: EngineStatus,
    ) -> EngineReport {
        let signature_generation = identity.as_ref().and_then(|it| it.signature_generation);
        let signatures_built_at = identity.as_ref().and_then(|it| it.signatures_built_at);
        let (program_version, signature_sources) = identity
            .map_or((None, Vec::new()), |identity| {
                (Some(identity.program_version), identity.signature_sources)
            });
        EngineReport {
            id: EngineId::Clamav,
            program_version,
            signature_sources,
            signature_generation,
            signatures_built_at,
            status,
        }
    }

    fn matching_scan_report() -> ScanReportResponse {
        let identity = verified_database_identity();
        ScanReportResponse {
            target: "C:\\fixture.txt".to_owned(),
            database_version: identity.version,
            database_release_sequence: identity.release_sequence,
            database_package_sha256: identity.package_sha256,
            signature_count: identity.signature_count,
            files_seen: 1,
            files_scanned: 1,
            bytes_scanned: 128,
            engines: vec![engine_report(
                Some(content_engine_identity()),
                EngineStatus::Ran,
            )],
            coverage_counts: CoverageCounts {
                examined: 1,
                ..CoverageCounts::default()
            },
            overall_coverage: OverallCoverage::Unverified,
            findings: Vec::new(),
            coverage_issues: Vec::new(),
            scan_notes: Vec::new(),
            file_list_complete: true,
            scope: ScanScope::Place,
            places: Vec::new(),
            entries_without_effect: Vec::new(),
            actions: Vec::new(),
            action_policy: ActionPolicy::ReportOnly,
            report_truncated: false,
        }
    }

    fn completed_response(request_id: &str, report: ScanReportResponse) -> ResponseEnvelope {
        ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.to_owned(),
            response: AgentResponse::ScanCompleted(report),
        }
    }

    #[test]
    fn completed_scan_keeps_agent_database_identity_and_build_trust_mode() {
        let identity = verified_scan_identity();
        let result = scan_command_result(
            completed_response("scan-identity", matching_scan_report()),
            &chosen("C:\\fixture.txt"),
            Some(&identity),
        )
        .expect("matching database identity should be accepted");

        assert_eq!(result.state, ScanCommandState::Completed);
        assert_eq!(
            result.database_trust_mode,
            Some(super::database_trust_mode())
        );
        let report = result
            .report
            .expect("completed scan should keep its report");
        assert_eq!(report.database_version.as_deref(), Some("fixture-1"));
        assert_eq!(report.database_release_sequence, Some(7));
        assert_eq!(
            report.database_package_sha256.as_deref(),
            identity.database.package_sha256.as_deref()
        );
        assert_eq!(report.signature_count, 42);
    }

    #[test]
    fn the_interface_receives_every_part_of_the_agent_report() {
        let mut report = matching_scan_report();
        report.findings = [EngineId::NazarHash, EngineId::Clamav]
            .map(|engine_id| FindingResponse {
                path: "C:\\fixture.txt".to_owned(),
                sha256: "ab".repeat(32),
                engine_id,
                rule_name: "Test.Rule".to_owned(),
            })
            .to_vec();
        report.coverage_issues = vec![CoverageIssueResponse {
            path: "C:\\fixture.zip".to_owned(),
            source: CoverageSource::Nazar,
            code: CoverageIssueCode::EncryptedContent,
        }];

        for (coverage, shown_coverage) in [
            (OverallCoverage::NoKnownGap, "no_known_gap"),
            (OverallCoverage::Unverified, "unverified"),
            (OverallCoverage::Incomplete, "incomplete"),
        ] {
            report.overall_coverage = coverage;
            let result = scan_command_result(
                completed_response("scan-mapping", report.clone()),
                &chosen("C:\\fixture.txt"),
                Some(&verified_scan_identity()),
            )
            .expect("report should be accepted");
            assert!(!result.development_fixture);

            let shown = serde_json::to_value(&result).expect("result should serialize");
            let shown = &shown["report"];
            assert_eq!(shown["overallCoverage"], shown_coverage);
            assert_eq!(shown["coverageCounts"]["examined"], 1);
            assert_eq!(shown["findings"][0]["engineId"], "nazar-hash");
            assert_eq!(shown["findings"][1]["engineId"], "clamav");
            assert_eq!(shown["findings"][1]["ruleName"], "Test.Rule");
            assert_eq!(shown["coverageIssues"][0]["source"], "nazar");
            assert_eq!(shown["coverageIssues"][0]["code"], "encrypted_content");
            assert_eq!(shown["actionPolicy"], "report_only");
            assert_eq!(shown["actions"], serde_json::json!([]));
            assert_eq!(shown["engines"][0]["programVersion"], "1.5.5");
            assert_eq!(shown["engines"][0]["status"], "ran");
            assert_eq!(
                shown["engines"][0]["signatureSources"][0]["identity"],
                "version:28226"
            );
        }
    }

    #[test]
    fn the_interface_receives_the_content_engine_state() {
        for (state, shown_state) in [
            (ContentEngineState::NotConfigured, "not_configured"),
            (ContentEngineState::Checking, "checking"),
            (ContentEngineState::Ready, "ready"),
            (ContentEngineState::NoSignatures, "no_signatures"),
            (ContentEngineState::Unavailable, "unavailable"),
        ] {
            let status = AgentStatusDto::running(health(content_engine_health(state)), Some(1));
            let shown = serde_json::to_value(&status).expect("status should serialize");
            assert_eq!(shown["contentEngine"]["state"], shown_state);
            assert_eq!(
                shown["contentEngine"]["identity"]["programVersion"].as_str(),
                (state == ContentEngineState::Ready).then_some("1.5.5")
            );
        }
        let offline = serde_json::to_value(AgentStatusDto::unavailable(None))
            .expect("status should serialize");
        assert!(offline["contentEngine"].is_null());
        assert!(offline["signatures"].is_null());
    }

    #[test]
    fn a_signature_store_is_handed_over_in_development_builds_only() {
        let environment =
            content_engine_environment(true, || Ok(PathBuf::from("channel").join("store")))
                .expect("the store has a place");
        assert_eq!(
            environment,
            [(
                SIGNATURE_STORE_SETTING,
                PathBuf::from("channel").join("store").into_os_string()
            )]
        );
        assert!(content_engine_environment(true, || Err("no place".to_owned())).is_err());

        let environment = content_engine_environment(false, || panic!("no store may be made"))
            .expect("nothing can fail");
        assert_eq!(
            environment,
            CONTENT_ENGINE_SETTINGS.map(|setting| (setting, OsString::new()))
        );
    }

    #[cfg(feature = "trial")]
    #[test]
    fn a_trial_build_names_every_engine_setting_itself() {
        let environment = super::trial_engine_environment(
            std::path::Path::new("installation"),
            PathBuf::from("store"),
            PathBuf::from("temp"),
        );
        // One that is left out would be taken from the environment of the computer.
        assert_eq!(
            environment
                .iter()
                .map(|(setting, _)| *setting)
                .collect::<Vec<_>>(),
            CONTENT_ENGINE_SETTINGS
        );
        assert_eq!(
            environment
                .into_iter()
                .map(|(_, value)| value)
                .collect::<Vec<_>>(),
            [
                PathBuf::from("installation")
                    .join("clamav")
                    .into_os_string(),
                OsString::new(),
                OsString::from("temp"),
                OsString::from("store"),
            ]
        );
    }

    fn health(content_engine: ContentEngineHealth) -> HealthResponse {
        let database = verified_database_identity();
        HealthResponse {
            agent_version: "0.1.0".to_owned(),
            protocol_version: PROTOCOL_VERSION,
            platform: "test".to_owned(),
            database_version: database.version,
            database_release_sequence: database.release_sequence,
            database_package_sha256: database.package_sha256,
            signature_count: database.signature_count,
            content_engine,
            signatures: SignatureHealth::without_store(SignatureUpdates::Available),
        }
    }

    /// What health says after an update has put generation 5 in place.
    fn health_after_an_update() -> HealthResponse {
        let mut engine = content_engine_health(ContentEngineState::Ready);
        let identity = engine.identity.as_mut().expect("a ready engine has one");
        identity.signature_generation = Some(5);
        identity.signature_sources[0].identity = "version:28227".to_owned();
        health(engine)
    }

    fn generation_gone() -> ResponseEnvelope {
        ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "gone".to_owned(),
            response: AgentResponse::Error(ErrorResponse {
                code: ErrorCode::SignatureGenerationGone,
            }),
        }
    }

    #[test]
    fn a_scan_is_asked_for_once_more_when_its_signatures_are_gone() {
        let mut asked = Vec::new();
        let (outcome, identity) = scan_with_present_signatures(
            Some(verified_scan_identity()),
            |generation| {
                asked.push(generation);
                Ok(generation_gone())
            },
            |expected| expected.with_other_signatures(&health_after_an_update()),
        );
        // Gone again: that answer stands, there is no third request.
        assert_eq!(asked, [Some(4), Some(5)]);
        assert!(matches!(
            outcome.expect("an answer").response,
            AgentResponse::Error(_)
        ));
        assert_eq!(
            identity.expect("an identity").signature_generation(),
            Some(5)
        );
    }

    #[test]
    fn a_repeated_scan_waits_for_the_check_of_the_engine() {
        let expected = verified_scan_identity();
        let checking = || health(content_engine_health(ContentEngineState::Checking));
        let in_a_minute = Instant::now() + Duration::from_secs(60);
        let mut asked = 0;
        let present = signatures_after_the_check(
            &expected,
            in_a_minute,
            || true,
            || {
                asked += 1;
                Some(if asked < 4 {
                    checking()
                } else {
                    health_after_an_update()
                })
            },
        );
        assert_eq!(asked, 4);
        assert_eq!(present.unwrap().signature_generation(), Some(5));

        // It ends with a cancellation, with an Agent that is gone and in time.
        let mut looks = 0;
        let cancelled = signatures_after_the_check(
            &expected,
            in_a_minute,
            || {
                looks += 1;
                looks < 3
            },
            || Some(checking()),
        );
        assert_eq!((cancelled, looks), (None, 3));
        assert_eq!(
            signatures_after_the_check(&expected, in_a_minute, || true, || None),
            None
        );
        let started = Instant::now();
        let limit = started + Duration::from_millis(300);
        assert_eq!(
            signatures_after_the_check(&expected, limit, || true, || Some(checking())),
            None
        );
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    /// Withdrawing the consent must not report an end that nobody has seen.
    #[test]
    fn an_update_counts_as_stopped_only_when_the_agent_is_really_gone() {
        for (failure, stopped) in [
            (None, true),
            (Some("synthetic kill failure".to_owned()), false),
        ] {
            let runtime = AgentRuntime::default();
            // Nobody listens at this client's endpoint.
            runtime.state.lock().unwrap().process = Some(AgentProcess {
                client: test_client(4_242),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::new(AtomicBool::new(false)),
                    failure,
                })),
                instance: AgentInstance {
                    pid: 4_242,
                    generation: 1,
                },
            });
            assert_eq!(runtime.stop_signature_update(), stopped);
            // Asked again, the answer is the same.
            assert_eq!(runtime.stop_signature_update(), stopped);
        }
        assert!(AgentRuntime::default().stop_signature_update());
    }

    #[test]
    fn a_repeated_scan_is_compared_with_the_new_signatures() {
        let scan = |report: ScanReportResponse| {
            let mut answers = vec![completed_response("second", report), generation_gone()];
            let (outcome, identity) = scan_with_present_signatures(
                Some(verified_scan_identity()),
                |_| Ok(answers.pop().expect("two requests at most")),
                |expected| expected.with_other_signatures(&health_after_an_update()),
            );
            resolve_agent_scan_response(
                outcome.expect("an answer"),
                &chosen("C:\\fixture.txt"),
                identity.as_ref(),
            )
        };
        // A report of the earlier signatures is still refused.
        assert!(scan(matching_scan_report()).stop_bound_agent);
        let mut report = matching_scan_report();
        report.engines = vec![engine_report(
            health_after_an_update().content_engine.identity,
            EngineStatus::Ran,
        )];
        assert!(!scan(report).stop_bound_agent);
    }

    #[test]
    fn a_scan_is_not_repeated_for_any_other_reason() {
        let once = |answer: fn() -> Result<ResponseEnvelope, ClientError>, repeat: bool| {
            let mut asked = 0;
            let (_, identity) = scan_with_present_signatures(
                Some(verified_scan_identity()),
                |_| {
                    asked += 1;
                    answer()
                },
                |_| {
                    assert!(repeat, "health need not be read");
                    None
                },
            );
            assert_eq!(asked, 1);
            assert_eq!(
                identity.expect("an identity").signature_generation(),
                Some(4)
            );
        };
        once(
            || Ok(completed_response("done", matching_scan_report())),
            false,
        );
        once(
            || {
                let mut busy = generation_gone();
                if let AgentResponse::Error(error) = &mut busy.response {
                    error.code = ErrorCode::AgentBusy;
                }
                Ok(busy)
            },
            false,
        );
        // Cancelled meanwhile, or health does not allow another scan.
        once(|| Ok(generation_gone()), true);
    }

    #[test]
    fn only_the_signatures_may_have_changed_for_a_repeated_scan() {
        let expected = verified_scan_identity();
        let other = |change: fn(&mut HealthResponse)| {
            let mut health = health_after_an_update();
            change(&mut health);
            expected.with_other_signatures(&health).is_some()
        };
        assert!(other(|_| {}));
        assert!(!other(|health| health.signature_count += 1));
        assert!(!other(|health| {
            health.content_engine = content_engine_health(ContentEngineState::Checking);
        }));
        assert!(!other(|health| {
            health.content_engine = content_engine_health(ContentEngineState::NoSignatures);
        }));
        // Still the same generation: the Agent contradicts itself.
        assert!(!other(|health| {
            health.content_engine = content_engine_health(ContentEngineState::Ready);
        }));
        assert!(!other(|health| {
            if let Some(identity) = &mut health.content_engine.identity {
                identity.program_version = "1.5.6".to_owned();
            }
        }));
    }

    #[test]
    fn a_report_of_another_content_engine_is_refused() {
        let expected = verified_scan_identity();
        let with_engines = |engines| {
            let mut report = matching_scan_report();
            report.engines = engines;
            report
        };
        let changed = |change: fn(&mut ContentEngineIdentity)| {
            let mut identity = content_engine_identity();
            change(&mut identity);
            with_engines(vec![engine_report(Some(identity), EngineStatus::Ran)])
        };
        let same = engine_report(Some(content_engine_identity()), EngineStatus::Ran);
        let mut silent_but_unverified =
            with_engines(vec![engine_report(None, EngineStatus::Unavailable)]);
        silent_but_unverified.overall_coverage = OverallCoverage::Unverified;
        let mut silent_with_finding = silent_but_unverified.clone();
        silent_with_finding.overall_coverage = OverallCoverage::Incomplete;
        silent_with_finding.findings = vec![FindingResponse {
            path: "C:\\fixture.txt".to_owned(),
            sha256: "ab".repeat(32),
            engine_id: EngineId::Clamav,
            rule_name: "Test.Rule".to_owned(),
        }];
        let mut silent_but_ran = with_engines(vec![engine_report(None, EngineStatus::Ran)]);
        silent_but_ran.overall_coverage = OverallCoverage::Incomplete;
        let mut not_configured =
            with_engines(vec![engine_report(None, EngineStatus::NotConfigured)]);
        not_configured.overall_coverage = OverallCoverage::Incomplete;

        for (case, report) in [
            (
                "other program version",
                changed(|identity| identity.program_version = "1.5.6".to_owned()),
            ),
            (
                "other signature version",
                changed(|identity| {
                    identity.signature_sources[0].identity = "version:28227".to_owned();
                }),
            ),
            (
                "other signature generation",
                changed(|identity| identity.signature_generation = Some(5)),
            ),
            (
                "other build date",
                changed(|identity| identity.signatures_built_at = None),
            ),
            (
                "missing signature source",
                changed(|identity| {
                    identity.signature_sources.pop();
                }),
            ),
            ("no engine entry", with_engines(Vec::new())),
            ("two engine entries", with_engines(vec![same.clone(), same])),
            (
                "no identity without a stated gap",
                silent_but_unverified.clone(),
            ),
            ("no identity but a finding", silent_with_finding),
            ("no identity but it ran", silent_but_ran),
            ("no longer configured", not_configured),
        ] {
            let resolution = resolve_agent_scan_response(
                completed_response(case, report),
                &chosen("C:\\fixture.txt"),
                Some(&expected),
            );
            assert!(resolution.stop_bound_agent, "{case}");
            assert!(
                matches!(&resolution.next_state, ScanJobState::Failed(error) if error.contains("content engine identity")),
                "{case}"
            );
        }
    }

    #[test]
    fn an_engine_that_failed_during_the_scan_keeps_its_incomplete_report() {
        let expected = verified_scan_identity();
        for engine in [
            engine_report(Some(content_engine_identity()), EngineStatus::Failed),
            engine_report(Some(content_engine_identity()), EngineStatus::TimedOut),
            engine_report(None, EngineStatus::Unavailable),
        ] {
            let mut report = matching_scan_report();
            report.engines = vec![engine];
            report.overall_coverage = OverallCoverage::Incomplete;
            assert_eq!(expected.check_report(&report), Ok(()));
        }
    }

    #[test]
    fn without_a_ready_engine_the_report_may_not_name_one() {
        for state in [
            ContentEngineState::NotConfigured,
            ContentEngineState::Unavailable,
        ] {
            let expected = VerifiedScanIdentity {
                content_engine: content_engine_health(state),
                ..verified_scan_identity()
            };
            assert!(expected.check_report(&matching_scan_report()).is_err());
            let mut report = matching_scan_report();
            report.engines = vec![engine_report(None, EngineStatus::NotConfigured)];
            assert_eq!(expected.check_report(&report), Ok(()));
        }
    }

    #[test]
    fn a_scan_needs_a_database_or_a_ready_engine_and_never_starts_during_the_check() {
        let absent = VerifiedDatabaseIdentity {
            version: None,
            release_sequence: None,
            package_sha256: None,
            signature_count: 0,
        };
        let partial = VerifiedDatabaseIdentity {
            signature_count: 1,
            ..absent.clone()
        };
        for (state, with_database, without_database) in [
            (ContentEngineState::NotConfigured, true, false),
            (ContentEngineState::Checking, false, false),
            (ContentEngineState::Ready, true, true),
            (ContentEngineState::NoSignatures, true, false),
            (ContentEngineState::Unavailable, true, false),
        ] {
            let complete = |database: &VerifiedDatabaseIdentity| {
                VerifiedScanIdentity {
                    database: database.clone(),
                    content_engine: content_engine_health(state),
                }
                .is_complete_for_scan()
            };
            assert_eq!(complete(&verified_database_identity()), with_database);
            assert_eq!(complete(&absent), without_database);
            assert!(!complete(&partial));
        }
    }

    #[test]
    fn completed_report_database_identity_mismatch_matrix_fails_closed() {
        let expected = verified_scan_identity();
        let base = matching_scan_report();

        let mut wrong_version = base.clone();
        wrong_version.database_version = Some("fixture-2".to_owned());
        let mut missing_version = base.clone();
        missing_version.database_version = None;
        let mut wrong_sequence = base.clone();
        wrong_sequence.database_release_sequence = Some(8);
        let mut missing_sequence = base.clone();
        missing_sequence.database_release_sequence = None;
        let mut wrong_digest = base.clone();
        wrong_digest.database_package_sha256 = Some("cd".repeat(32));
        let mut uppercase_digest = base.clone();
        uppercase_digest.database_package_sha256 = Some("AB".repeat(32));
        let mut missing_digest = base.clone();
        missing_digest.database_package_sha256 = None;
        let mut wrong_signature_count = base;
        wrong_signature_count.signature_count = 41;

        for (case, report) in [
            ("wrong version", wrong_version),
            ("missing version", missing_version),
            ("wrong sequence", wrong_sequence),
            ("missing sequence", missing_sequence),
            ("wrong digest", wrong_digest),
            ("uppercase digest", uppercase_digest),
            ("missing digest", missing_digest),
            ("wrong signature count", wrong_signature_count),
        ] {
            let error = scan_command_result(
                completed_response(case, report),
                &chosen("C:\\fixture.txt"),
                Some(&expected),
            )
            .expect_err(case);
            assert!(error.contains("identity"), "{case}: {error}");
        }
    }

    #[test]
    fn non_completed_or_unbound_demo_responses_do_not_invent_an_identity_mismatch() {
        let expected = verified_scan_identity();
        let cancelled = scan_command_result(
            ResponseEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id: "scan-cancelled".to_owned(),
                response: AgentResponse::Error(ErrorResponse {
                    code: ErrorCode::ScanCancelled,
                }),
            },
            &chosen("C:\\fixture.txt"),
            Some(&expected),
        )
        .expect("a cancellation response has no report identity to compare");
        assert_eq!(cancelled.state, ScanCommandState::CancelledByUser);

        let mut unbound_report = matching_scan_report();
        unbound_report.database_version = Some("development-demo".to_owned());
        let unbound = scan_command_result(
            completed_response("scan-development-demo", unbound_report),
            &chosen("C:\\fixture.txt"),
            None,
        )
        .expect("the pinned development fixture has no general-scan identity token");
        assert_eq!(unbound.state, ScanCommandState::Completed);
        assert!(unbound.development_fixture);
    }

    #[test]
    fn report_identity_mismatch_stops_the_exact_bound_generation() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 901,
            generation: 31,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime.scans.insert("ui-scan-db-mismatch".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }
        let expected = verified_scan_identity();
        let mut report = matching_scan_report();
        report.database_release_sequence = Some(8);
        let resolution = resolve_agent_scan_response(
            completed_response("ui-scan-db-mismatch", report),
            &chosen("C:\\fixture.txt"),
            Some(&expected),
        );
        assert!(resolution.stop_bound_agent);
        assert!(matches!(&resolution.next_state, ScanJobState::Failed(_)));

        let process = settle_scan_worker_outcome(
            &state,
            "ui-scan-db-mismatch",
            instance,
            resolution.next_state,
            resolution.stop_bound_agent,
        )
        .expect("the exact bound generation should be claimed for stop");
        finish_agent_stop(&state, process, resolution.stop_message)
            .expect("the bound generation should stop cleanly");

        let runtime = state.lock().expect("runtime state should be available");
        assert!(terminated.load(Ordering::SeqCst));
        assert!(runtime.process.is_none());
        assert_eq!(
            runtime
                .scans
                .get("ui-scan-db-mismatch")
                .expect("failed scan should remain queryable")
                .status("ui-scan-db-mismatch")
                .state,
            ScanStatusState::Failed
        );
    }

    #[test]
    fn late_report_mismatch_never_stops_a_replacement_generation() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let bound_instance = AgentInstance {
            pid: 902,
            generation: 32,
        };
        let replacement_instance = AgentInstance {
            pid: 902,
            generation: 33,
        };
        let replacement_terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(bound_instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime
                .scans
                .insert("ui-scan-late-mismatch".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(replacement_instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&replacement_terminated),
                    failure: None,
                })),
                instance: replacement_instance,
            });
        }
        let expected = verified_scan_identity();
        let mut report = matching_scan_report();
        report.signature_count += 1;
        let resolution = resolve_agent_scan_response(
            completed_response("ui-scan-late-mismatch", report),
            &chosen("C:\\fixture.txt"),
            Some(&expected),
        );

        assert!(
            settle_scan_worker_outcome(
                &state,
                "ui-scan-late-mismatch",
                bound_instance,
                resolution.next_state,
                resolution.stop_bound_agent,
            )
            .is_none()
        );

        let runtime = state.lock().expect("runtime state should be available");
        assert!(!replacement_terminated.load(Ordering::SeqCst));
        assert!(
            runtime
                .process
                .as_ref()
                .is_some_and(|process| process.instance == replacement_instance)
        );
        assert!(runtime.recovery_block.is_none());
        assert!(runtime.last_error.is_none());
        assert_eq!(
            runtime
                .scans
                .get("ui-scan-late-mismatch")
                .expect("failed scan should remain queryable")
                .status("ui-scan-late-mismatch")
                .state,
            ScanStatusState::Failed
        );
    }

    #[test]
    fn stale_worker_cannot_mutate_a_job_rebound_to_another_generation() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let stale_instance = AgentInstance {
            pid: 903,
            generation: 34,
        };
        let current_instance = AgentInstance {
            pid: 903,
            generation: 35,
        };
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(current_instance);
        state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert("ui-scan-rebound".to_owned(), job);

        assert!(
            settle_scan_worker_outcome(
                &state,
                "ui-scan-rebound",
                stale_instance,
                ScanJobState::Failed("stale worker result".to_owned()),
                true,
            )
            .is_none()
        );
        assert_eq!(
            state
                .lock()
                .expect("runtime state should be available")
                .scans
                .get("ui-scan-rebound")
                .expect("current scan should remain available")
                .status("ui-scan-rebound")
                .state,
            ScanStatusState::Running
        );
    }

    #[test]
    fn unavailable_status_never_claims_agent_protection() {
        let status = AgentStatusDto::unavailable(Some("not started".to_owned()));

        assert_eq!(status.state, AgentStateDto::Unavailable);
        assert_eq!(status.signature_count, 0);
        assert!(status.process_id.is_none());
    }

    #[test]
    fn cancelled_scan_start_has_no_target() {
        let result = cancelled_scan_start();

        assert_eq!(result.state, ScanStartState::CancelledByUser);
        assert!(result.scan_id.is_none());
        assert!(result.selected_path.is_none());
    }

    #[test]
    fn cancelled_agent_result_is_exposed_as_cancelled_status() {
        let job = scan_job(
            "C:\\fixture.txt",
            super::ScanJobState::Finished(super::ScanCommandResult {
                state: super::ScanCommandState::CancelledByUser,
                selected_path: Some("C:\\fixture.txt".to_owned()),
                report: None,
                error_code: Some(nazar_protocol::ErrorCode::ScanCancelled),
                database_trust_mode: None,
                development_fixture: false,
            }),
        );

        assert_eq!(
            job.status("ui-scan-1").state,
            ScanStatusState::CancelledByUser
        );
    }

    #[test]
    fn timed_out_agent_result_is_exposed_without_a_scan_report() {
        let result = scan_command_result(
            ResponseEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id: "scan-timeout".to_owned(),
                response: AgentResponse::Error(ErrorResponse {
                    code: ErrorCode::ScanTimedOut,
                }),
            },
            &chosen("C:\\fixture.txt"),
            None,
        )
        .expect("Agent error responses do not carry a completed report identity");
        assert_eq!(result.state, ScanCommandState::TimedOut);
        assert_eq!(result.error_code, Some(ErrorCode::ScanTimedOut));
        assert!(result.report.is_none());

        let job = scan_job("C:\\fixture.txt", ScanJobState::Finished(result));
        assert_eq!(
            job.status("ui-scan-timeout").state,
            ScanStatusState::TimedOut
        );
    }

    #[test]
    fn transport_timeout_uses_the_same_fail_closed_result_boundary() {
        let result = timed_out_scan_result(&chosen("C:\\slow-target.bin"));
        assert_eq!(result.state, ScanCommandState::TimedOut);
        assert_eq!(result.error_code, Some(ErrorCode::ScanTimedOut));
        assert_eq!(result.selected_path.as_deref(), Some("C:\\slow-target.bin"));
        assert!(result.report.is_none());
        assert!(result.database_trust_mode.is_none());
    }

    #[test]
    fn watchdog_expiry_finishes_an_active_scan_as_timed_out() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert(
                "ui-scan-watchdog".to_owned(),
                scan_job("C:\\slow-target.bin", ScanJobState::Running),
            );

        expire_scan_and_stop_agent(&state, "ui-scan-watchdog", &chosen("C:\\slow-target.bin"));

        let state = state.lock().expect("runtime state should be available");
        let status = state
            .scans
            .get("ui-scan-watchdog")
            .expect("scan should remain queryable")
            .status("ui-scan-watchdog");
        assert_eq!(status.state, ScanStatusState::TimedOut);
        assert!(status.result.is_some_and(|result| result.report.is_none()));
    }

    #[test]
    fn watchdog_preserves_user_cancellation_precedence() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert(
                "ui-scan-cancelling".to_owned(),
                scan_job("C:\\slow-target.bin", ScanJobState::CancellationRequested),
            );

        expire_scan_and_stop_agent(&state, "ui-scan-cancelling", &chosen("C:\\slow-target.bin"));

        let state = state.lock().expect("runtime state should be available");
        assert_eq!(
            state
                .scans
                .get("ui-scan-cancelling")
                .expect("scan should remain queryable")
                .status("ui-scan-cancelling")
                .state,
            ScanStatusState::CancelledByUser
        );
    }

    #[test]
    fn running_cancellation_is_persisted_before_ipc_and_precedes_timeout() {
        let mut job = scan_job("C:\\slow-target.bin", ScanJobState::Running);

        assert_eq!(
            job.request_cancellation(),
            CancellationDecision::SendToAgent
        );
        assert!(matches!(job.state, ScanJobState::CancellationRequested));
        assert!(
            job.commit_terminal(ScanJobState::Finished(timed_out_scan_result(&chosen(
                "C:\\slow-target.bin"
            ),)))
        );
        assert_eq!(
            job.status("ui-scan-cancel-timeout").state,
            ScanStatusState::CancelledByUser
        );
        assert!(!job.commit_terminal(ScanJobState::Failed("late worker result".to_owned())));
        assert_eq!(
            job.status("ui-scan-cancel-timeout").state,
            ScanStatusState::CancelledByUser
        );
    }

    #[test]
    fn cancellation_precedes_late_completed_and_failed_worker_outcomes() {
        let mut completed_job = scan_job("C:\\fixture.txt", ScanJobState::CancellationRequested);
        assert!(
            completed_job.commit_terminal(ScanJobState::Finished(super::ScanCommandResult {
                state: ScanCommandState::Completed,
                selected_path: Some("C:\\fixture.txt".to_owned()),
                report: None,
                error_code: None,
                database_trust_mode: None,
                development_fixture: false,
            },))
        );
        assert_eq!(
            completed_job.status("ui-scan-late-completed").state,
            ScanStatusState::CancelledByUser
        );

        let mut failed_job = scan_job("C:\\fixture.txt", ScanJobState::CancellationRequested);
        assert!(
            failed_job.commit_terminal(ScanJobState::Failed("late transport failure".to_owned()))
        );
        assert_eq!(
            failed_job.status("ui-scan-late-failed").state,
            ScanStatusState::CancelledByUser
        );
    }

    #[test]
    fn cancellation_ipc_failure_after_terminal_race_still_stops_bound_agent() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 76,
            generation: 9,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::CancellationRequested);
        job.agent_instance = Some(instance);
        job.begin_cancel_ipc();
        assert!(job.commit_terminal(ScanJobState::Failed(
            "worker transport failed first".to_owned()
        )));
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime
                .scans
                .insert("ui-scan-cancel-ipc-error".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }

        fail_closed_cancel_after_ipc_error(
            &state,
            "ui-scan-cancel-ipc-error",
            instance,
            "synthetic cancel timeout".to_owned(),
        )
        .expect("forced Agent stop should complete cancellation");

        let runtime = state.lock().expect("runtime state should be available");
        assert!(terminated.load(Ordering::SeqCst));
        assert!(runtime.process.is_none());
        assert!(runtime.recovery_block.is_none());
        assert_eq!(
            runtime
                .scans
                .get("ui-scan-cancel-ipc-error")
                .expect("scan should remain queryable")
                .status("ui-scan-cancel-ipc-error")
                .state,
            ScanStatusState::CancelledByUser
        );
    }

    #[test]
    fn unresolved_cancel_ipc_blocks_a_new_scan_reservation() {
        let runtime = AgentRuntime::default();
        let mut job = scan_job(
            "C:\\fixture.txt",
            ScanJobState::Finished(cancelled_scan_result(&chosen("C:\\fixture.txt"))),
        );
        job.begin_cancel_ipc();
        runtime
            .state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert("ui-scan-cancel-in-flight".to_owned(), job);

        assert!(
            runtime
                .reserve_scan(
                    "ui-scan-too-early".to_owned(),
                    chosen("C:\\next.txt"),
                    None,
                    None,
                )
                .is_err()
        );

        runtime
            .state
            .lock()
            .expect("runtime state should be available")
            .scans
            .get_mut("ui-scan-cancel-in-flight")
            .expect("original scan should remain")
            .finish_cancel_ipc();
        runtime
            .reserve_scan(
                "ui-scan-after-cancel".to_owned(),
                chosen("C:\\next.txt"),
                None,
                None,
            )
            .expect("new work may start after cancellation ownership resolves");
    }

    #[test]
    fn uncertain_worker_error_stops_exact_agent_even_when_ui_is_already_cancelled() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 761,
            generation: 91,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::CancellationRequested);
        job.agent_instance = Some(instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime.scans.insert("ui-scan-worker-error".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }

        let process = settle_scan_worker_outcome(
            &state,
            "ui-scan-worker-error",
            instance,
            ScanJobState::Failed("synthetic broken pipe".to_owned()),
            true,
        )
        .expect("an uncertain transport result must claim the exact Agent");
        finish_agent_stop(&state, process, None).expect("claimed Agent should stop");

        let runtime = state.lock().expect("runtime state should be available");
        assert!(terminated.load(Ordering::SeqCst));
        assert!(runtime.process.is_none());
        assert_eq!(
            runtime
                .scans
                .get("ui-scan-worker-error")
                .expect("scan should remain queryable")
                .status("ui-scan-worker-error")
                .state,
            ScanStatusState::CancelledByUser
        );
    }

    #[test]
    fn late_transport_error_clears_closeout_if_exact_agent_is_already_gone() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 764,
            generation: 94,
        };
        let mut job = scan_job(
            "C:\\fixture.txt",
            ScanJobState::Finished(timed_out_scan_result(&chosen("C:\\fixture.txt"))),
        );
        job.agent_instance = Some(instance);
        job.operation_closeout_pending = true;
        state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert("ui-scan-already-stopped".to_owned(), job);

        assert!(
            settle_scan_worker_outcome(
                &state,
                "ui-scan-already-stopped",
                instance,
                ScanJobState::Failed("late broken pipe".to_owned()),
                true,
            )
            .is_none()
        );

        let state = state.lock().expect("runtime state should be available");
        let scan = state
            .scans
            .get("ui-scan-already-stopped")
            .expect("scan should remain queryable");
        assert!(!scan.operation_closeout_pending);
        assert!(!scan.blocks_new_work());
    }

    #[test]
    fn timestamped_progress_extends_idle_only_from_sender_time() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert(
                "ui-scan-events".to_owned(),
                scan_job("C:\\fixture.txt", ScanJobState::Running),
            );
        let (sender, receiver) = mpsc::channel();
        let started = Instant::now();
        sender
            .send(ScanDeadlineEvent::DispatchStarted(started))
            .expect("dispatch event should be queued");
        sender
            .send(ScanDeadlineEvent::Progress(
                started + Duration::from_millis(5),
            ))
            .expect("progress event should be queued");
        sender
            .send(ScanDeadlineEvent::Completed(
                started + Duration::from_millis(14),
            ))
            .expect("completion event should be queued");

        watch_scan_deadline(
            receiver,
            Arc::clone(&state),
            "ui-scan-events".to_owned(),
            chosen("C:\\fixture.txt"),
            started + Duration::from_secs(1),
            started + Duration::from_secs(2),
            Duration::from_millis(10),
        );

        assert_eq!(
            state
                .lock()
                .expect("runtime state should be available")
                .scans
                .get("ui-scan-events")
                .expect("scan should remain available")
                .status("ui-scan-events")
                .state,
            ScanStatusState::Running
        );
    }

    #[test]
    fn queued_timely_completion_survives_a_late_watchdog_consumer() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert(
                "ui-scan-late-consumer".to_owned(),
                scan_job("C:\\fixture.txt", ScanJobState::Running),
            );
        let (sender, receiver) = mpsc::channel();
        let semantic_deadline = Instant::now() - Duration::from_secs(1);
        let started = semantic_deadline - Duration::from_millis(20);
        sender
            .send(ScanDeadlineEvent::DispatchStarted(started))
            .expect("dispatch event should be queued");
        sender
            .send(ScanDeadlineEvent::Progress(
                started + Duration::from_millis(5),
            ))
            .expect("progress event should be queued");
        sender
            .send(ScanDeadlineEvent::Completed(
                started + Duration::from_millis(14),
            ))
            .expect("completion event should be queued");

        watch_scan_deadline(
            receiver,
            Arc::clone(&state),
            "ui-scan-late-consumer".to_owned(),
            chosen("C:\\fixture.txt"),
            semantic_deadline,
            semantic_deadline + Duration::from_secs(5),
            Duration::from_millis(10),
        );

        assert_eq!(
            state
                .lock()
                .expect("runtime state should be available")
                .scans
                .get("ui-scan-late-consumer")
                .expect("scan should remain available")
                .status("ui-scan-late-consumer")
                .state,
            ScanStatusState::Running
        );
    }

    #[test]
    fn a_report_that_comes_a_moment_after_the_limit_of_the_agent_still_counts() {
        let state_after = |late: Duration| {
            let state = Arc::new(Mutex::new(RuntimeState::default()));
            let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
            // As when the scan began so long ago that the Agent's own limit has just passed.
            let grace = job.report_deadline - job.scan_deadline;
            job.scan_deadline = Instant::now() - Duration::from_secs(1);
            job.report_deadline = job.scan_deadline + grace;
            job.operation_deadline = job.report_deadline + Duration::from_secs(5);
            let completed_at = job.scan_deadline + late;
            let mut scans = state.lock().expect("runtime state should be available");
            scans.scans.insert("ui-scan-late-report".to_owned(), job);
            drop(scans);
            let (sender, receiver) = mpsc::channel();
            sender
                .send(ScanDeadlineEvent::Completed(completed_at))
                .expect("completion event should be queued");

            watch_scan(
                receiver,
                Arc::clone(&state),
                "ui-scan-late-report".to_owned(),
                chosen("C:\\fixture.txt"),
            );
            let state = state.lock().expect("runtime state should be available");
            state.scans["ui-scan-late-report"]
                .status("ui-scan-late-report")
                .state
        };
        // Still running: the worker is free to hand over its report.
        let running = state_after(Duration::from_millis(500));
        assert_eq!(running, ScanStatusState::Running);
        let too_late = Duration::from_millis(super::SCAN_REPORT_GRACE_MS);
        assert_eq!(state_after(too_late), ScanStatusState::TimedOut);
    }

    #[test]
    fn completion_at_semantic_deadline_is_rejected_before_operation_grace() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 762,
            generation: 92,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime
                .scans
                .insert("ui-scan-semantic-boundary".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }
        let (sender, receiver) = mpsc::channel();
        let semantic_deadline = Instant::now() + Duration::from_secs(1);
        sender
            .send(ScanDeadlineEvent::Completed(semantic_deadline))
            .expect("completion event should be queued");

        watch_scan_deadline(
            receiver,
            Arc::clone(&state),
            "ui-scan-semantic-boundary".to_owned(),
            chosen("C:\\fixture.txt"),
            semantic_deadline,
            semantic_deadline + Duration::from_secs(5),
            Duration::from_millis(10),
        );

        {
            let runtime = state.lock().expect("runtime state should be available");
            let scan = runtime
                .scans
                .get("ui-scan-semantic-boundary")
                .expect("scan should remain available");
            assert_eq!(
                scan.status("ui-scan-semantic-boundary").state,
                ScanStatusState::TimedOut
            );
            assert!(scan.operation_closeout_pending);
            assert!(runtime.process.is_some());
            assert!(!terminated.load(Ordering::SeqCst));
        }

        assert!(
            settle_scan_worker_outcome(
                &state,
                "ui-scan-semantic-boundary",
                instance,
                ScanJobState::Failed("late authoritative closeout".to_owned()),
                false,
            )
            .is_none()
        );
        let runtime = state.lock().expect("runtime state should be available");
        assert!(
            !runtime
                .scans
                .get("ui-scan-semantic-boundary")
                .expect("scan should remain available")
                .operation_closeout_pending
        );
        assert!(runtime.process.is_some());
        assert!(!terminated.load(Ordering::SeqCst));
    }

    #[test]
    fn post_semantic_progress_refreshes_idle_during_operation_closeout() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 765,
            generation: 95,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime
                .scans
                .insert("ui-scan-closeout-progress".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }
        let (sender, receiver) = mpsc::channel();
        let started = Instant::now() - Duration::from_millis(20);
        let semantic_deadline = started + Duration::from_millis(9);
        let operation_deadline = started + Duration::from_millis(14);
        sender
            .send(ScanDeadlineEvent::DispatchStarted(started))
            .expect("dispatch event should be queued");
        sender
            .send(ScanDeadlineEvent::Progress(
                started + Duration::from_micros(9_500),
            ))
            .expect("post-semantic progress should be queued");
        sender
            .send(ScanDeadlineEvent::Completed(
                started + Duration::from_millis(13),
            ))
            .expect("authoritative closeout should be queued");

        watch_scan_deadline(
            receiver,
            Arc::clone(&state),
            "ui-scan-closeout-progress".to_owned(),
            chosen("C:\\fixture.txt"),
            semantic_deadline,
            operation_deadline,
            Duration::from_millis(10),
        );

        {
            let runtime = state.lock().expect("runtime state should be available");
            let scan = runtime
                .scans
                .get("ui-scan-closeout-progress")
                .expect("scan should remain queryable");
            assert_eq!(
                scan.status("ui-scan-closeout-progress").state,
                ScanStatusState::TimedOut
            );
            assert!(scan.operation_closeout_pending);
            assert!(runtime.process.is_some());
            assert!(!terminated.load(Ordering::SeqCst));
        }

        assert!(
            settle_scan_worker_outcome(
                &state,
                "ui-scan-closeout-progress",
                instance,
                ScanJobState::Failed("late authoritative closeout".to_owned()),
                false,
            )
            .is_none()
        );
        assert!(
            !state
                .lock()
                .expect("runtime state should be available")
                .scans
                .get("ui-scan-closeout-progress")
                .expect("scan should remain queryable")
                .operation_closeout_pending
        );
    }

    #[test]
    fn operation_deadline_stops_the_agent_when_closeout_never_arrives() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 763,
            generation: 93,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime
                .scans
                .insert("ui-scan-operation-boundary".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }
        let (_sender, receiver) = mpsc::channel();
        let operation_deadline = Instant::now();

        watch_scan_deadline(
            receiver,
            Arc::clone(&state),
            "ui-scan-operation-boundary".to_owned(),
            chosen("C:\\fixture.txt"),
            operation_deadline - Duration::from_secs(1),
            operation_deadline,
            Duration::from_secs(10),
        );

        let runtime = state.lock().expect("runtime state should be available");
        assert!(terminated.load(Ordering::SeqCst));
        assert!(runtime.process.is_none());
        let scan = runtime
            .scans
            .get("ui-scan-operation-boundary")
            .expect("scan should remain available");
        assert_eq!(
            scan.status("ui-scan-operation-boundary").state,
            ScanStatusState::TimedOut
        );
        assert!(!scan.operation_closeout_pending);
    }

    #[test]
    fn operation_deadline_does_not_kill_an_agent_before_scan_dispatch() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 766,
            generation: 96,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Queued);
        job.agent_instance = Some(instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime
                .scans
                .insert("ui-scan-not-dispatched".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }
        let (_sender, receiver) = mpsc::channel();
        let operation_deadline = Instant::now();

        watch_scan_deadline(
            receiver,
            Arc::clone(&state),
            "ui-scan-not-dispatched".to_owned(),
            chosen("C:\\fixture.txt"),
            operation_deadline - Duration::from_secs(1),
            operation_deadline,
            Duration::from_secs(10),
        );

        let runtime = state.lock().expect("runtime state should be available");
        assert!(!terminated.load(Ordering::SeqCst));
        assert!(
            runtime
                .process
                .as_ref()
                .is_some_and(|process| process.instance == instance)
        );
        let scan = runtime
            .scans
            .get("ui-scan-not-dispatched")
            .expect("scan should remain queryable");
        assert_eq!(
            scan.status("ui-scan-not-dispatched").state,
            ScanStatusState::TimedOut
        );
        assert!(!scan.operation_closeout_pending);
    }

    #[test]
    fn completion_at_idle_boundary_is_rejected_even_when_already_queued() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert(
                "ui-scan-late-completion".to_owned(),
                scan_job("C:\\fixture.txt", ScanJobState::Running),
            );
        let (sender, receiver) = mpsc::channel();
        let started = Instant::now();
        sender
            .send(ScanDeadlineEvent::DispatchStarted(started))
            .expect("dispatch event should be queued");
        sender
            .send(ScanDeadlineEvent::Completed(
                started + Duration::from_millis(10),
            ))
            .expect("completion event should be queued");

        watch_scan_deadline(
            receiver,
            Arc::clone(&state),
            "ui-scan-late-completion".to_owned(),
            chosen("C:\\fixture.txt"),
            started + Duration::from_secs(1),
            started + Duration::from_secs(2),
            Duration::from_millis(10),
        );

        assert_eq!(
            state
                .lock()
                .expect("runtime state should be available")
                .scans
                .get("ui-scan-late-completion")
                .expect("scan should remain available")
                .status("ui-scan-late-completion")
                .state,
            ScanStatusState::TimedOut
        );
    }

    #[test]
    fn watchdog_disconnect_fails_closed_instead_of_leaving_scan_active() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert(
                "ui-scan-disconnected".to_owned(),
                scan_job("C:\\fixture.txt", ScanJobState::Running),
            );
        let (sender, receiver) = mpsc::channel();
        drop(sender);

        watch_scan_deadline(
            receiver,
            Arc::clone(&state),
            "ui-scan-disconnected".to_owned(),
            chosen("C:\\fixture.txt"),
            Instant::now() + Duration::from_secs(1),
            Instant::now() + Duration::from_secs(2),
            Duration::from_millis(10),
        );

        assert_eq!(
            state
                .lock()
                .expect("runtime state should be available")
                .scans
                .get("ui-scan-disconnected")
                .expect("scan should remain available")
                .status("ui-scan-disconnected")
                .state,
            ScanStatusState::Failed
        );
    }

    #[test]
    fn watchdog_stops_only_the_matching_agent_generation() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let bound_instance = AgentInstance {
            pid: 77,
            generation: 10,
        };
        let current_instance = AgentInstance {
            pid: 77,
            generation: 11,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(bound_instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime.scans.insert("ui-scan-generation".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(current_instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance: current_instance,
            });
        }

        expire_scan_and_stop_agent(&state, "ui-scan-generation", &chosen("C:\\fixture.txt"));

        let runtime = state.lock().expect("runtime state should be available");
        assert!(!terminated.load(Ordering::SeqCst));
        assert!(
            runtime
                .process
                .as_ref()
                .is_some_and(|process| process.instance == current_instance)
        );
    }

    #[test]
    fn matching_generation_is_stopped_and_success_is_recorded_after_kill() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 78,
            generation: 12,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime.scans.insert("ui-scan-stop".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }

        expire_scan_and_stop_agent(&state, "ui-scan-stop", &chosen("C:\\fixture.txt"));

        let runtime = state.lock().expect("runtime state should be available");
        assert!(terminated.load(Ordering::SeqCst));
        assert!(runtime.process.is_none());
        assert!(runtime.recovery_block.is_none());
        assert!(
            runtime
                .last_error
                .as_deref()
                .is_some_and(|error| error.contains("bound Agent was stopped"))
        );
    }

    #[test]
    fn kill_failure_blocks_restart_and_never_claims_success() {
        let state = Arc::new(Mutex::new(RuntimeState::default()));
        let instance = AgentInstance {
            pid: 79,
            generation: 13,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        job.agent_instance = Some(instance);
        {
            let mut runtime = state.lock().expect("runtime state should be available");
            runtime.scans.insert("ui-scan-kill-failure".to_owned(), job);
            runtime.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: Some("synthetic kill failure".to_owned()),
                })),
                instance,
            });
        }

        expire_scan_and_stop_agent(&state, "ui-scan-kill-failure", &chosen("C:\\fixture.txt"));

        let runtime = state.lock().expect("runtime state should be available");
        assert!(terminated.load(Ordering::SeqCst));
        assert!(runtime.process.is_none());
        let failure = runtime
            .recovery_block
            .as_ref()
            .and_then(|block| block.failure.as_deref())
            .expect("kill failure should block subsequent Agent starts");
        assert!(failure.contains("synthetic kill failure"));
        assert!(!failure.contains("was stopped"));
        assert_eq!(runtime.last_error.as_deref(), Some(failure));
    }

    #[test]
    fn stale_health_failure_cannot_dirty_or_stop_a_new_generation() {
        let runtime = AgentRuntime::default();
        let stale_instance = AgentInstance {
            pid: 880,
            generation: 20,
        };
        let current_instance = AgentInstance {
            pid: 880,
            generation: 21,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        {
            let mut state = runtime
                .state
                .lock()
                .expect("runtime state should be available");
            state.last_error = Some("current generation is healthy".to_owned());
            state.process = Some(AgentProcess {
                client: test_client(current_instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance: current_instance,
            });
        }

        runtime.invalidate_process(
            Some(stale_instance),
            "stale generation health failed".to_owned(),
        );

        let state = runtime
            .state
            .lock()
            .expect("runtime state should be available");
        assert!(!terminated.load(Ordering::SeqCst));
        assert_eq!(
            state.last_error.as_deref(),
            Some("current generation is healthy")
        );
        assert!(
            state
                .process
                .as_ref()
                .is_some_and(|process| process.instance == current_instance)
        );
    }

    #[test]
    fn a_quick_scan_is_given_its_own_shorter_time() {
        let deadlines = ScanDeadlines::starting_now(ScanTarget::Quick.max_duration_ms());
        let given = deadlines
            .scan_deadline
            .saturating_duration_since(Instant::now());
        assert!(given <= Duration::from_secs(600) && given > Duration::from_secs(590));
        assert_eq!(
            deadlines
                .operation_deadline
                .duration_since(deadlines.scan_deadline),
            Duration::from_secs(30)
        );
    }

    #[test]
    fn a_quick_scan_names_no_place_and_only_its_own_kind_of_report_counts() {
        let status = |target| {
            let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
            job.target = target;
            let status = job.status("ui-scan-kind");
            (status.scope, status.selected_path)
        };
        assert_eq!(status(ScanTarget::Quick), (ScanScope::Quick, None));
        assert_eq!(
            status(chosen("C:\\fixture.txt")),
            (ScanScope::Place, Some("C:\\fixture.txt".to_owned()))
        );

        let answer = |scope, target: &ScanTarget| {
            let mut report = matching_scan_report();
            report.scope = scope;
            scan_command_result(completed_response("ui-scan-kind", report), target, None)
        };
        let quick = answer(ScanScope::Quick, &ScanTarget::Quick).unwrap();
        assert_eq!(quick.selected_path, None);
        assert_eq!(quick.report.unwrap().scope, ScanScope::Quick);
        // The report of a folder for a quick scan, and the other way round.
        assert!(answer(ScanScope::Place, &ScanTarget::Quick).is_err());
        assert!(answer(ScanScope::Quick, &chosen("C:\\fixture.txt")).is_err());
    }

    #[test]
    fn reservation_deadlines_share_one_end_to_end_origin() {
        let before = Instant::now();
        let deadlines = ScanDeadlines::starting_now(MAX_SCAN_DURATION_MS);
        let after = Instant::now();

        assert!(deadlines.scan_deadline >= before + Duration::from_millis(MAX_SCAN_DURATION_MS));
        assert!(deadlines.scan_deadline <= after + Duration::from_millis(MAX_SCAN_DURATION_MS));
        assert_eq!(
            deadlines
                .operation_deadline
                .duration_since(deadlines.scan_deadline),
            Duration::from_millis(super::SCAN_OPERATION_TIMEOUT_MS - MAX_SCAN_DURATION_MS)
        );
        // A report at the limit that the Agent was given is not thrown away.
        assert_eq!(
            deadlines
                .report_deadline
                .duration_since(deadlines.scan_deadline),
            Duration::from_millis(super::SCAN_REPORT_GRACE_MS)
        );
        assert!(deadlines.report_deadline < deadlines.operation_deadline);
    }

    #[test]
    fn remaining_budget_is_floored_and_never_crosses_the_deadline() {
        let now = Instant::now();
        assert_eq!(
            remaining_duration_millis(now + Duration::from_millis(2), now),
            Some(2)
        );
        assert_eq!(
            remaining_duration_millis(now + Duration::from_micros(1_999), now),
            Some(1)
        );
        assert_eq!(
            remaining_duration_millis(now + Duration::from_micros(999), now),
            None
        );
        assert_eq!(remaining_duration_millis(now, now), None);
        assert_eq!(
            remaining_duration_millis(now, now + Duration::from_nanos(1)),
            None
        );
    }

    #[test]
    fn expired_budget_before_dispatch_never_claims_or_stops_the_agent() {
        let runtime = AgentRuntime::default();
        let instance = AgentInstance {
            pid: 767,
            generation: 97,
        };
        let terminated = Arc::new(AtomicBool::new(false));
        let semantic_deadline = Instant::now();
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Queued);
        job.agent_instance = Some(instance);
        job.scan_deadline = semantic_deadline;
        assert!(job.begin_dispatch());
        assert_eq!(
            remaining_duration_millis(job.scan_deadline, semantic_deadline),
            None
        );
        assert!(!job.operation_dispatched);
        job.commit_terminal(ScanJobState::Finished(timed_out_scan_result(&chosen(
            "C:\\fixture.txt",
        ))));
        {
            let mut state = runtime
                .state
                .lock()
                .expect("runtime state should be available");
            state
                .scans
                .insert("ui-scan-expired-before-dispatch".to_owned(), job);
            state.process = Some(AgentProcess {
                client: test_client(instance.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::clone(&terminated),
                    failure: None,
                })),
                instance,
            });
        }
        let (sender, receiver) = mpsc::channel();
        sender
            .send(ScanDeadlineEvent::Completed(semantic_deadline))
            .expect("no-dispatch completion should be queued");

        watch_scan_deadline(
            receiver,
            Arc::clone(&runtime.state),
            "ui-scan-expired-before-dispatch".to_owned(),
            chosen("C:\\fixture.txt"),
            semantic_deadline,
            semantic_deadline + Duration::from_secs(5),
            Duration::from_secs(10),
        );

        {
            let state = runtime
                .state
                .lock()
                .expect("runtime state should be available");
            let scan = state
                .scans
                .get("ui-scan-expired-before-dispatch")
                .expect("scan should remain queryable");
            assert!(!scan.operation_dispatched);
            assert!(!scan.operation_closeout_pending);
            assert!(!scan.blocks_new_work());
            assert!(state.process.is_some());
            assert!(!terminated.load(Ordering::SeqCst));
        }
        runtime
            .reserve_scan(
                "ui-scan-after-expired-budget".to_owned(),
                chosen("C:\\next.txt"),
                None,
                None,
            )
            .expect("an undispatched expired scan must not block future work");
    }

    #[test]
    fn typed_spawn_cleanup_failure_blocks_replacement() {
        let instance = AgentInstance {
            pid: 901,
            generation: 44,
        };
        let failure =
            "spawned Agent could not be stopped / başlatılan Agent durdurulamadı".to_owned();
        let mut state = RuntimeState::default();
        let message = record_spawn_failure(
            &mut state,
            AgentSpawnError {
                message: failure.clone(),
                recovery_block: Some(AgentRecoveryBlock {
                    instance,
                    failure: Some(failure.clone()),
                }),
            },
        );

        assert_eq!(message, failure);
        assert_eq!(state.last_error.as_deref(), Some(failure.as_str()));
        assert!(
            state
                .recovery_block
                .as_ref()
                .is_some_and(|block| block.instance == instance)
        );
    }

    #[test]
    fn queued_scan_is_reported_and_can_be_cancelled_before_agent_start() {
        let runtime = AgentRuntime::default();
        runtime
            .state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert(
                "ui-scan-queued".to_owned(),
                scan_job("C:\\fixture.txt", ScanJobState::Queued),
            );

        assert_eq!(
            runtime
                .scan_status("ui-scan-queued")
                .expect("queued scan should be visible")
                .state,
            ScanStatusState::Queued
        );
        assert!(
            runtime
                .cancel_scan("ui-scan-queued")
                .expect("queued scan cancellation should succeed")
        );
        assert_eq!(
            runtime
                .scan_status("ui-scan-queued")
                .expect("cancelled queued scan should remain visible")
                .state,
            ScanStatusState::CancelledByUser
        );
    }

    #[test]
    fn cancellation_during_registration_is_forwarded_after_agent_acknowledgement() {
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Starting);

        assert_eq!(
            job.request_cancellation(),
            CancellationDecision::DeferUntilRegistration
        );
        assert!(matches!(
            job.state,
            ScanJobState::CancellationPendingRegistration
        ));

        let should_forward = job.record_progress(nazar_protocol::ScanProgressResponse {
            scan_id: "ui-scan-starting".to_owned(),
            target: "C:\\fixture.txt".to_owned(),
            place: None,
            current_path: None,
            files_seen: 0,
            files_scanned: 0,
            bytes_scanned: 0,
        });

        assert!(should_forward);
        assert_eq!(
            job.status("ui-scan-starting").state,
            ScanStatusState::CancellationRequested
        );
    }

    #[test]
    fn a_cancellation_between_two_requests_of_a_scan_is_not_lost() {
        let mut job = scan_job("C:\\fixture.txt", ScanJobState::Running);
        assert!(job.dispatch_again());
        assert_eq!(
            job.request_cancellation(),
            CancellationDecision::DeferUntilRegistration
        );
        // Requested before health is read again: no second request.
        assert!(!job.dispatch_again());
        assert!(matches!(
            job.state,
            ScanJobState::CancellationPendingRegistration
        ));
    }

    #[test]
    fn database_update_guard_blocks_parallel_updates_and_scans() {
        let runtime = AgentRuntime::default();
        let guard = runtime
            .begin_database_update()
            .expect("first database update should be reserved");

        assert!(runtime.begin_database_update().is_err());
        assert!(
            runtime
                .state
                .lock()
                .expect("runtime state should be available")
                .database_update_in_progress
        );

        drop(guard);
        assert!(runtime.begin_database_update().is_ok());
    }

    #[test]
    fn database_update_handoff_reserves_the_scan_atomically() {
        let runtime = AgentRuntime::default();
        let guard = runtime
            .begin_database_update()
            .expect("database update should be reserved");

        runtime
            .reserve_scan(
                "ui-scan-after-update".to_owned(),
                chosen("C:\\fixture.txt"),
                Some(guard),
                None,
            )
            .expect("database update should hand off to the scan");

        let state = runtime
            .state
            .lock()
            .expect("runtime state should be available");
        assert!(!state.database_update_in_progress);
        assert!(
            state
                .scans
                .get("ui-scan-after-update")
                .is_some_and(ScanJob::is_active)
        );
        drop(state);
        assert!(runtime.begin_database_update().is_err());
    }

    #[test]
    fn verified_agent_reservation_pins_the_exact_current_generation() {
        let runtime = AgentRuntime::default();
        let verified_instance = AgentInstance {
            pid: 73,
            generation: 1,
        };
        runtime
            .state
            .lock()
            .expect("runtime state should be available")
            .process = Some(AgentProcess {
            client: test_client(verified_instance.pid),
            control: None,
            instance: verified_instance,
        });
        let guard = runtime
            .begin_database_update()
            .expect("database identity check should reserve the handoff");

        runtime
            .reserve_scan(
                "ui-scan-verified-generation".to_owned(),
                chosen("C:\\fixture.txt"),
                Some(guard),
                Some(verified_instance),
            )
            .expect("the exact health-checked generation should reserve the scan");

        let state = runtime
            .state
            .lock()
            .expect("runtime state should be available");
        assert_eq!(
            state
                .scans
                .get("ui-scan-verified-generation")
                .expect("scan should be reserved")
                .agent_instance,
            Some(verified_instance)
        );
        assert!(!state.database_update_in_progress);
    }

    #[test]
    fn replaced_verified_agent_generation_is_rejected_without_a_scan() {
        let runtime = AgentRuntime::default();
        let verified_instance = AgentInstance {
            pid: 73,
            generation: 1,
        };
        let replacement_instance = AgentInstance {
            pid: 73,
            generation: 2,
        };
        runtime
            .state
            .lock()
            .expect("runtime state should be available")
            .process = Some(AgentProcess {
            client: test_client(replacement_instance.pid),
            control: None,
            instance: replacement_instance,
        });
        let guard = runtime
            .begin_database_update()
            .expect("database identity check should reserve the handoff");

        assert!(
            runtime
                .reserve_scan(
                    "ui-scan-stale-generation".to_owned(),
                    chosen("C:\\fixture.txt"),
                    Some(guard),
                    Some(verified_instance),
                )
                .is_err()
        );

        let state = runtime
            .state
            .lock()
            .expect("runtime state should be available");
        assert!(state.scans.is_empty());
        assert!(!state.database_update_in_progress);
        assert!(
            state
                .process
                .as_ref()
                .is_some_and(|process| process.instance == replacement_instance)
        );
    }

    #[test]
    fn disarmed_handoff_guard_cannot_release_a_newer_database_reservation() {
        let runtime = AgentRuntime::default();
        let mut handed_off = runtime
            .begin_database_update()
            .expect("first database update should be reserved");
        {
            let mut state = runtime
                .state
                .lock()
                .expect("runtime state should be available");
            handed_off.armed = false;
            state.database_update_in_progress = false;
        }
        let newer = runtime
            .begin_database_update()
            .expect("a newer database reservation should now start");

        drop(handed_off);
        assert!(
            runtime
                .state
                .lock()
                .expect("runtime state should be available")
                .database_update_in_progress
        );

        drop(newer);
        assert!(
            !runtime
                .state
                .lock()
                .expect("runtime state should be available")
                .database_update_in_progress
        );
    }

    #[test]
    fn database_update_handoff_rejects_a_foreign_guard() {
        let first_runtime = AgentRuntime::default();
        let second_runtime = AgentRuntime::default();
        let guard = first_runtime
            .begin_database_update()
            .expect("database update should be reserved");

        assert!(
            second_runtime
                .reserve_scan(
                    "ui-scan-foreign".to_owned(),
                    chosen("C:\\fixture.txt"),
                    Some(guard),
                    None,
                )
                .is_err()
        );
        assert!(first_runtime.begin_database_update().is_ok());
    }

    #[test]
    fn active_scan_blocks_database_update() {
        let runtime = AgentRuntime::default();
        runtime
            .state
            .lock()
            .expect("runtime state should be available")
            .scans
            .insert(
                "ui-scan-active".to_owned(),
                scan_job("C:\\fixture.txt", ScanJobState::Running),
            );

        assert!(runtime.begin_database_update().is_err());
    }

    #[test]
    fn shutdown_detaches_the_agent_and_is_idempotent() {
        let runtime = AgentRuntime::default();
        let client = nazar_ipc_client::AgentClient::new(
            "nazar-shutdown-test".to_owned(),
            "00".repeat(32),
            Some(42),
        )
        .expect("test client should be valid");
        runtime
            .state
            .lock()
            .expect("runtime state should be available")
            .process = Some(AgentProcess {
            client,
            control: None,
            instance: AgentInstance {
                pid: 42,
                generation: 1,
            },
        });

        assert!(runtime.shutdown().is_ok());
        assert!(runtime.shutdown().is_ok());

        let state = runtime
            .state
            .lock()
            .expect("runtime state should be available");
        assert!(state.shutting_down);
        assert!(state.process.is_none());
    }

    #[test]
    fn shutdown_never_reports_success_for_a_known_recovery_failure() {
        let runtime = AgentRuntime::default();
        let instance = AgentInstance {
            pid: 991,
            generation: 71,
        };
        runtime
            .state
            .lock()
            .expect("runtime state should be available")
            .recovery_block = Some(AgentRecoveryBlock {
            instance,
            failure: Some("synthetic Agent kill failure".to_owned()),
        });

        let error = runtime
            .shutdown()
            .expect_err("known kill failure must keep shutdown fail-closed");
        assert!(error.contains("synthetic Agent kill failure"));
    }

    mod history {
        use super::*;
        use crate::agent_runtime::{
            ScanCommandResult, ScanStatusDto, database_trust_mode, mark_scan_semantic_timeout,
        };
        use crate::scan_history::{
            HistoryOutcome, ScanHistory, ScanHistoryEntry, ScanHistoryState,
            tests::{TestFolder, told},
        };

        const ID: &str = "ui-scan-history";
        const PATH: &str = "C:\\fixture.txt";
        const AGENT: AgentInstance = AgentInstance {
            pid: 1_201,
            generation: 201,
        };

        /// A scan that the Agent works on.
        fn running_scan(history: &ScanHistory) -> AgentRuntime {
            let runtime = AgentRuntime::with_history(history.clone());
            runtime.state.lock().unwrap().process = Some(AgentProcess {
                client: test_client(AGENT.pid),
                control: Some(Box::new(RecordingProcessControl {
                    terminated: Arc::new(AtomicBool::new(false)),
                    failure: None,
                })),
                instance: AGENT,
            });
            runtime
                .reserve_scan(ID.to_owned(), chosen(PATH), None, Some(AGENT))
                .unwrap();
            set_state(&runtime, ScanJobState::Running);
            runtime
        }

        fn set_state(runtime: &AgentRuntime, state: ScanJobState) {
            let mut runtime = runtime.state.lock().unwrap();
            let job = runtime.scans.get_mut(ID).unwrap();
            job.state = state;
            job.operation_dispatched = true;
        }

        fn settle(runtime: &AgentRuntime, state: ScanJobState) {
            let _ = settle_scan_worker_outcome(&runtime.state, ID, AGENT, state, false);
        }

        /// The record says what the status says, and there is only this one.
        fn recorded(history: &ScanHistory, status: &ScanStatusDto) -> ScanHistoryEntry {
            assert_eq!(status.history, Some(HistoryOutcome::Saved));
            let id = status.history_id.as_deref().expect("a saved scan has one");
            let mut entries = history.entries();
            assert_eq!(entries.len(), 1);
            let entry = entries.remove(0);
            assert_eq!(entry.id, id);
            assert_eq!(history.result(id), status.result);
            assert!(status.ended_at.is_some());
            assert_eq!(entry.ended_at, status.ended_at);
            entry
        }

        #[test]
        fn every_end_of_a_scan_is_recorded_once_and_as_the_interface_sees_it() {
            let answer = |code| AgentResponse::Error(ErrorResponse { code });
            let resolved = |response| {
                resolve_agent_scan_response(
                    ResponseEnvelope {
                        protocol_version: PROTOCOL_VERSION,
                        request_id: ID.to_owned(),
                        response,
                    },
                    &chosen(PATH),
                    Some(&verified_scan_identity()),
                )
                .next_state
            };
            type End<'a> = Box<dyn Fn(&AgentRuntime) + 'a>;
            let ends: [(&str, End, ScanHistoryState); 11] = [
                (
                    "completed",
                    Box::new(|runtime| {
                        settle(
                            runtime,
                            resolved(AgentResponse::ScanCompleted(matching_scan_report())),
                        );
                    }),
                    ScanHistoryState::Completed,
                ),
                (
                    "cancelled by the Agent",
                    Box::new(|runtime| settle(runtime, resolved(answer(ErrorCode::ScanCancelled)))),
                    ScanHistoryState::CancelledByUser,
                ),
                (
                    "completed too late for a cancellation",
                    Box::new(|runtime| {
                        set_state(runtime, ScanJobState::CancellationRequested);
                        settle(
                            runtime,
                            resolved(AgentResponse::ScanCompleted(matching_scan_report())),
                        );
                    }),
                    ScanHistoryState::CancelledByUser,
                ),
                (
                    "cancelled before the start",
                    Box::new(|runtime| {
                        set_state(runtime, ScanJobState::Queued);
                        assert!(runtime.cancel_scan(ID).unwrap());
                    }),
                    ScanHistoryState::CancelledByUser,
                ),
                (
                    "cancelled, and the Agent does not answer",
                    Box::new(|runtime| assert!(runtime.cancel_scan(ID).unwrap())),
                    ScanHistoryState::CancelledByUser,
                ),
                (
                    "timed out in the Agent",
                    Box::new(|runtime| settle(runtime, resolved(answer(ErrorCode::ScanTimedOut)))),
                    ScanHistoryState::TimedOut,
                ),
                (
                    "watchdog",
                    Box::new(|runtime| {
                        expire_scan_and_stop_agent(&runtime.state, ID, &chosen(PATH))
                    }),
                    ScanHistoryState::TimedOut,
                ),
                (
                    "watchdog before the Agent has closed the scan",
                    Box::new(|runtime| {
                        mark_scan_semantic_timeout(&runtime.state, ID, &chosen(PATH))
                    }),
                    ScanHistoryState::TimedOut,
                ),
                (
                    "rejected",
                    Box::new(|runtime| settle(runtime, resolved(answer(ErrorCode::InvalidPath)))),
                    ScanHistoryState::AgentRejected,
                ),
                (
                    "a report of another database",
                    Box::new(|runtime| {
                        let mut report = matching_scan_report();
                        report.signature_count += 1;
                        settle(runtime, resolved(AgentResponse::ScanCompleted(report)));
                    }),
                    ScanHistoryState::Failed,
                ),
                (
                    "broken connection",
                    Box::new(|runtime| {
                        settle(runtime, ScanJobState::Failed("broken pipe".to_owned()));
                    }),
                    ScanHistoryState::Failed,
                ),
            ];
            for (case, end, state) in ends {
                let folder = TestFolder::new();
                let history = folder.window();
                let runtime = running_scan(&history);
                let running = runtime.scan_status(ID).unwrap();
                assert_eq!((running.history, running.ended_at), (None, None), "{case}");
                end(&runtime);
                let status = runtime.scan_status(ID).unwrap();
                let entry = recorded(&history, &status);
                assert_eq!(entry.state, state, "{case}");
                assert_eq!(entry.selected_path.as_deref(), Some(PATH));
                assert!(!entry.development_fixture);
                assert_eq!(
                    serde_json::to_value(entry.state).unwrap(),
                    serde_json::to_value(status.state).unwrap()
                );

                // Whatever comes later changes neither the status nor the record.
                settle(
                    &runtime,
                    ScanJobState::Finished(told(ScanCommandState::Completed)),
                );
                expire_scan_and_stop_agent(&runtime.state, ID, &chosen(PATH));
                history.settle(Duration::from_secs(60));
                let later = runtime.scan_status(ID).unwrap();
                assert_eq!(later.state, status.state, "{case}");
                assert_eq!(recorded(&history, &later).state, state, "{case}");
            }
        }

        #[test]
        fn the_guided_harmless_test_is_marked_whatever_its_end() {
            for completed in [true, false] {
                let folder = TestFolder::new();
                let history = folder.window();
                let runtime = AgentRuntime::with_history(history.clone());
                runtime
                    .reserve_scan(ID.to_owned(), chosen(PATH), None, None)
                    .unwrap();
                if completed {
                    let result = scan_command_result(
                        completed_response(ID, matching_scan_report()),
                        &chosen(PATH),
                        None,
                    )
                    .unwrap();
                    let mut state = runtime.state.lock().unwrap();
                    let job = state.scans.get_mut(ID).unwrap();
                    job.commit_terminal(ScanJobState::Finished(result));
                } else {
                    runtime.cancel_scan(ID).unwrap();
                }
                let entry = recorded(&history, &runtime.scan_status(ID).unwrap());
                assert!(entry.development_fixture);
                assert_eq!(
                    entry.database_trust_mode,
                    completed.then(database_trust_mode)
                );
            }
        }

        #[test]
        fn a_scan_that_could_not_be_started_is_recorded_as_failed() {
            let folder = TestFolder::new();
            let history = folder.window();
            let runtime = AgentRuntime::with_history(history.clone());
            runtime
                .reserve_scan(ID.to_owned(), chosen(PATH), None, None)
                .unwrap();
            runtime.remove_failed_scan(ID, "no Agent".to_owned());
            history.settle(Duration::from_secs(60));
            assert!(runtime.scan_status(ID).is_err());
            assert_eq!(history.entries()[0].state, ScanHistoryState::Failed);

            // A refused start is no scan.
            let runtime = running_scan(&history);
            assert!(
                runtime
                    .reserve_scan("second".to_owned(), chosen(PATH), None, None)
                    .is_err()
            );
            history.settle(Duration::from_secs(60));
            assert_eq!(history.entries().len(), 2);
        }

        #[test]
        fn closing_the_window_leaves_a_running_scan_without_an_end() {
            let folder = TestFolder::new();
            let history = folder.window();
            let runtime = running_scan(&history);
            runtime.shutdown().unwrap();
            settle(&runtime, ScanJobState::Failed("broken pipe".to_owned()));
            history.settle(Duration::from_secs(60));
            // Its program lives until the end of this test; then it is interrupted.
            assert_eq!(history.entries()[0].state, ScanHistoryState::Running);
        }

        /// The place of the folder is asked for by the writing thread, so it can stand for a disk
        /// that does not answer.
        #[test]
        fn a_disk_that_hangs_delays_neither_a_cancellation_nor_the_state_of_the_scan() {
            let folder = TestFolder::new();
            let path = folder.0.clone();
            let (disk, waiting) = mpsc::channel::<()>();
            let waiting = Mutex::new(waiting);
            let history = ScanHistory::default();
            history.open_at(move || {
                let _ = waiting.lock().unwrap().recv();
                Ok(path.clone())
            });
            let runtime = running_scan(&history);
            set_state(&runtime, ScanJobState::Queued);
            let started = Instant::now();
            assert!(runtime.cancel_scan(ID).unwrap());
            assert!(started.elapsed() < Duration::from_secs(1));
            let status = runtime.scan_status(ID).unwrap();
            assert!(started.elapsed() < Duration::from_secs(10));
            assert_eq!(status.state, ScanStatusState::CancelledByUser);
            // Not known yet, so nothing is claimed.
            assert_eq!((status.history, status.history_id), (None, None));

            drop(disk);
            history.settle(Duration::from_secs(60));
            let status = runtime.scan_status(ID).unwrap();
            assert_eq!(
                recorded(&history, &status).state,
                ScanHistoryState::CancelledByUser
            );
        }

        #[test]
        fn a_scan_result_does_not_depend_on_its_record() {
            let history = ScanHistory::default();
            history.open_at(|| Err("no place".to_owned()));
            let runtime = running_scan(&history);
            let result: ScanCommandResult = told(ScanCommandState::Completed);
            settle(&runtime, ScanJobState::Finished(result.clone()));
            let status = runtime.scan_status(ID).unwrap();
            assert_eq!(status.state, ScanStatusState::Completed);
            assert_eq!(status.result, Some(result));
            let shown = serde_json::to_value(&status).unwrap();
            assert_eq!(shown["history"], "not_saved");
            assert!(shown["historyId"].is_null());
            assert!(shown["endedAt"].is_u64());
        }
    }
}
