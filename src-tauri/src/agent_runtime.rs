use ergenekon_ipc_client::AgentClient;
use ergenekon_protocol::{
    AgentResponse, ErrorCode, HealthResponse, ScanProgressResponse, ScanReportResponse,
};
use serde::Serialize;
use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use tauri::{AppHandle, async_runtime};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_shell::{ShellExt, process::CommandChild};

use crate::database_runtime::{
    DatabaseTrustModeDto, database_store_root, database_trust_mode,
    trusted_database_package_sha256, trusted_database_public_key_hex,
};

const AGENT_SIDECAR_NAME: &str = "ergenekon-agent-sidecar";
const AGENT_READY_ATTEMPTS: usize = 50;
const AGENT_READY_WAIT: Duration = Duration::from_millis(50);

static SCAN_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Default)]
pub struct AgentRuntime {
    state: Arc<Mutex<RuntimeState>>,
}

#[derive(Debug, Default)]
struct RuntimeState {
    process: Option<AgentProcess>,
    last_error: Option<String>,
    scans: HashMap<String, ScanJob>,
    database_update_in_progress: bool,
    shutting_down: bool,
}

#[derive(Debug)]
struct AgentProcess {
    client: AgentClient,
    child: Option<CommandChild>,
    pid: u32,
}

#[derive(Debug)]
struct ScanJob {
    selected_path: String,
    state: ScanJobState,
    progress: Option<ScanProgressResponse>,
}

pub struct DatabaseUpdateGuard {
    state: Arc<Mutex<RuntimeState>>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CancellationDecision {
    CompleteLocally,
    DeferUntilRegistration,
    SendToAgent,
    AlreadyRequested,
    Ignore,
}

impl Drop for AgentProcess {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

impl AgentProcess {
    fn terminate(&mut self) -> Result<(), String> {
        let Some(child) = self.child.take() else {
            return Ok(());
        };

        child.kill().map_err(|error| {
            format!("Agent sidecar could not be stopped / Agent yan süreç durdurulamadı: {error}")
        })
    }
}

impl Drop for DatabaseUpdateGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = self.state.lock() {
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
    pub process_id: Option<u32>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentStateDto {
    Running,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanCommandResult {
    pub state: ScanCommandState,
    pub selected_path: Option<String>,
    pub report: Option<ScanReportResponse>,
    pub error_code: Option<ErrorCode>,
    pub database_trust_mode: Option<DatabaseTrustModeDto>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanCommandState {
    Completed,
    AgentRejected,
    CancelledByUser,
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
    pub selected_path: String,
    pub state: ScanStatusState,
    pub progress: Option<ScanProgressResponse>,
    pub result: Option<ScanCommandResult>,
    pub error: Option<String>,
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
    Failed,
}

impl AgentRuntime {
    pub fn start(&self, app: &AppHandle) -> Result<(), String> {
        self.ensure_started(app).map(|_| ())
    }

    pub fn record_start_error(&self, error: String) {
        let mut state = self.state.lock().expect("Agent runtime lock poisoned");
        state.last_error = Some(error);
    }

    pub fn restart(&self, app: &AppHandle) -> Result<(), String> {
        {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            if state.shutting_down {
                return Err("Agent is shutting down / Agent kapatılıyor".to_owned());
            }
            state.process = None;
        }
        self.ensure_started(app).map(|_| ())
    }

    pub fn shutdown(&self) -> Result<(), String> {
        let mut process = {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            state.shutting_down = true;
            state.process.take()
        };

        let result = process
            .as_mut()
            .map(AgentProcess::terminate)
            .transpose()
            .map(|_| ());
        if let Err(error) = &result {
            self.state
                .lock()
                .expect("Agent runtime lock poisoned")
                .last_error = Some(error.clone());
        }
        result
    }

    pub fn health(&self, app: &AppHandle) -> AgentStatusDto {
        let client = match self.ensure_started(app) {
            Ok(client) => client,
            Err(error) => return AgentStatusDto::unavailable(Some(error)),
        };
        let pid = self
            .state
            .lock()
            .expect("Agent runtime lock poisoned")
            .process
            .as_ref()
            .map(|process| process.pid);

        match client.health() {
            Ok(response) => match response.response {
                AgentResponse::Health(health) => AgentStatusDto::running(health, pid),
                AgentResponse::Error(error) => {
                    let error = format!("agent error: {:?}", error.code);
                    self.invalidate_process(pid, error.clone());
                    AgentStatusDto::unavailable(Some(error))
                }
                _ => {
                    let error = "unexpected Agent response".to_owned();
                    self.invalidate_process(pid, error.clone());
                    AgentStatusDto::unavailable(Some(error))
                }
            },
            Err(error) => {
                let error = error.to_string();
                self.invalidate_process(pid, error.clone());
                AgentStatusDto::unavailable(Some(error))
            }
        }
    }

    pub fn begin_database_update(&self) -> Result<DatabaseUpdateGuard, String> {
        let mut state = self.state.lock().expect("Agent runtime lock poisoned");
        if state.database_update_in_progress {
            return Err("a database update is already active".to_owned());
        }
        if state.scans.values().any(ScanJob::is_active) {
            return Err("the threat database cannot change during an active scan".to_owned());
        }
        state.database_update_in_progress = true;
        Ok(DatabaseUpdateGuard {
            state: Arc::clone(&self.state),
        })
    }

    pub fn start_scan_path(
        &self,
        app: &AppHandle,
        selected_path: PathBuf,
    ) -> Result<ScanStartResult, String> {
        self.start_scan_path_inner(app, selected_path, None)
    }

    pub fn start_scan_path_after_database_update(
        &self,
        app: &AppHandle,
        selected_path: PathBuf,
        database_update: DatabaseUpdateGuard,
    ) -> Result<ScanStartResult, String> {
        self.start_scan_path_inner(app, selected_path, Some(database_update))
    }

    fn start_scan_path_inner(
        &self,
        app: &AppHandle,
        selected_path: PathBuf,
        database_update: Option<DatabaseUpdateGuard>,
    ) -> Result<ScanStartResult, String> {
        let selected_path = selected_path
            .into_os_string()
            .into_string()
            .map_err(|_| "selected path is not valid Unicode".to_owned())?;
        let scan_id = format!("ui-scan-{}", SCAN_COUNTER.fetch_add(1, Ordering::Relaxed));

        self.reserve_scan(scan_id.clone(), selected_path.clone(), database_update)?;

        let client = match self.ensure_started(app) {
            Ok(client) => client,
            Err(error) => {
                self.remove_scan(&scan_id);
                return Err(error);
            }
        };

        let state = Arc::clone(&self.state);
        let progress_state = Arc::clone(&state);
        let worker_scan_id = scan_id.clone();
        let progress_scan_id = scan_id.clone();
        let cancellation_scan_id = scan_id.clone();
        let worker_selected_path = selected_path.clone();
        let cancellation_client = client.clone();
        let worker = thread::Builder::new()
            .name("ergenekon-desktop-scan".to_owned())
            .spawn(move || {
                {
                    let mut state = state.lock().expect("Agent runtime lock poisoned");
                    let Some(job) = state.scans.get_mut(&worker_scan_id) else {
                        return;
                    };
                    if !job.begin_dispatch() {
                        return;
                    }
                }
                let outcome = client
                    .scan_path_with_progress(
                        worker_scan_id.clone(),
                        worker_selected_path.clone(),
                        move |progress| {
                            let forward_cancellation = {
                                let mut state =
                                    progress_state.lock().expect("Agent runtime lock poisoned");
                                state
                                    .scans
                                    .get_mut(&progress_scan_id)
                                    .is_some_and(|scan| scan.record_progress(progress))
                            };
                            if forward_cancellation {
                                let _ =
                                    cancellation_client.cancel_scan(cancellation_scan_id.clone());
                            }
                        },
                    )
                    .map(|response| scan_command_result(response, worker_selected_path));
                let mut state = state.lock().expect("Agent runtime lock poisoned");
                let Some(job) = state.scans.get_mut(&worker_scan_id) else {
                    return;
                };
                job.state = match outcome {
                    Ok(result) => ScanJobState::Finished(result),
                    Err(error) => ScanJobState::Failed(error.to_string()),
                };
            });
        if let Err(error) = worker {
            self.remove_scan(&scan_id);
            return Err(format!("scan worker could not be started: {error}"));
        }

        Ok(ScanStartResult {
            state: ScanStartState::Started,
            scan_id: Some(scan_id),
            selected_path: Some(selected_path),
        })
    }

    fn reserve_scan(
        &self,
        scan_id: String,
        selected_path: String,
        database_update: Option<DatabaseUpdateGuard>,
    ) -> Result<(), String> {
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
            if state.scans.values().any(ScanJob::is_active) {
                return Err("a desktop scan is already active".to_owned());
            }
            state.scans.clear();
            state.scans.insert(
                scan_id.clone(),
                ScanJob {
                    selected_path: selected_path.clone(),
                    state: ScanJobState::Queued,
                    progress: None,
                },
            );
            if finishing_database_update {
                state.database_update_in_progress = false;
            }
        }
        drop(database_update);
        Ok(())
    }

    pub fn scan_status(&self, scan_id: &str) -> Result<ScanStatusDto, String> {
        let state = self.state.lock().expect("Agent runtime lock poisoned");
        state
            .scans
            .get(scan_id)
            .map(|scan| scan.status(scan_id))
            .ok_or_else(|| "scan is no longer available".to_owned())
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

        let client = {
            let state = self.state.lock().expect("Agent runtime lock poisoned");
            let Some(scan) = state.scans.get(scan_id) else {
                return Err("scan is no longer available".to_owned());
            };
            if !scan.is_active() {
                return Ok(false);
            }
            state
                .process
                .as_ref()
                .map(|process| process.client.clone())
                .ok_or_else(|| "Agent is not running".to_owned())?
        };

        let response = client
            .cancel_scan(scan_id.to_owned())
            .map_err(|error| error.to_string())?;
        let AgentResponse::CancellationRequested(cancellation) = response.response else {
            return Err("unexpected Agent response".to_owned());
        };

        if cancellation.was_active {
            let mut state = self.state.lock().expect("Agent runtime lock poisoned");
            if let Some(scan) = state.scans.get_mut(scan_id)
                && scan.is_active()
            {
                scan.state = ScanJobState::CancellationRequested;
            }
        }
        Ok(cancellation.was_active)
    }

    fn ensure_started(&self, app: &AppHandle) -> Result<AgentClient, String> {
        let mut state = self.state.lock().expect("Agent runtime lock poisoned");

        if state.shutting_down {
            return Err("Agent is shutting down / Agent kapatılıyor".to_owned());
        }

        if let Some(process) = &state.process {
            let client = process.client.clone();
            match client.health() {
                Ok(response) if matches!(response.response, AgentResponse::Health(_)) => {
                    return Ok(client);
                }
                Ok(_) => {
                    state.last_error = Some("unexpected Agent health response".to_owned());
                }
                Err(error) => {
                    state.last_error = Some(error.to_string());
                }
            }
            state.process = None;
        }

        match spawn_agent(app) {
            Ok(process) => {
                let client = process.client.clone();
                state.process = Some(process);
                state.last_error = None;
                Ok(client)
            }
            Err(error) => {
                state.last_error = Some(error.clone());
                Err(error)
            }
        }
    }

    fn invalidate_process(&self, pid: Option<u32>, error: String) {
        let mut state = self.state.lock().expect("Agent runtime lock poisoned");
        if pid.is_none()
            || state
                .process
                .as_ref()
                .is_some_and(|process| Some(process.pid) == pid)
        {
            state.process = None;
        }
        state.last_error = Some(error);
    }

    fn remove_scan(&self, scan_id: &str) {
        self.state
            .lock()
            .expect("Agent runtime lock poisoned")
            .scans
            .remove(scan_id);
    }
}

impl Drop for AgentRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

impl ScanJob {
    fn begin_dispatch(&mut self) -> bool {
        if !matches!(&self.state, ScanJobState::Queued) {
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
            self.state = ScanJobState::Finished(ScanCommandResult {
                state: ScanCommandState::CancelledByUser,
                selected_path: Some(self.selected_path.clone()),
                report: None,
                error_code: Some(ErrorCode::ScanCancelled),
                database_trust_mode: None,
            });
            CancellationDecision::CompleteLocally
        } else if matches!(&self.state, ScanJobState::Starting) {
            self.state = ScanJobState::CancellationPendingRegistration;
            CancellationDecision::DeferUntilRegistration
        } else if matches!(&self.state, ScanJobState::Running) {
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
                },
                Some(result.clone()),
                None,
            ),
            ScanJobState::Failed(error) => (ScanStatusState::Failed, None, Some(error.clone())),
        };
        ScanStatusDto {
            scan_id: scan_id.to_owned(),
            selected_path: self.selected_path.clone(),
            state,
            progress: self.progress.clone(),
            result,
            error,
        }
    }
}

fn scan_command_result(
    response: ergenekon_protocol::ResponseEnvelope,
    selected_path: String,
) -> ScanCommandResult {
    match response.response {
        AgentResponse::ScanCompleted(report) => ScanCommandResult {
            state: ScanCommandState::Completed,
            selected_path: Some(selected_path),
            report: Some(report),
            error_code: None,
            database_trust_mode: Some(database_trust_mode()),
        },
        AgentResponse::Error(error) if error.code == ErrorCode::ScanCancelled => {
            ScanCommandResult {
                state: ScanCommandState::CancelledByUser,
                selected_path: Some(selected_path),
                report: None,
                error_code: Some(error.code),
                database_trust_mode: None,
            }
        }
        AgentResponse::Error(error) => ScanCommandResult {
            state: ScanCommandState::AgentRejected,
            selected_path: Some(selected_path),
            report: None,
            error_code: Some(error.code),
            database_trust_mode: None,
        },
        _ => ScanCommandResult {
            state: ScanCommandState::AgentRejected,
            selected_path: Some(selected_path),
            report: None,
            error_code: Some(ErrorCode::ScanFailed),
            database_trust_mode: None,
        },
    }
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
            process_id: None,
            last_error,
        }
    }
}

pub async fn pick_scan_file(app: AppHandle) -> Result<Option<PathBuf>, String> {
    let (tx, mut rx) = async_runtime::channel(1);

    app.dialog()
        .file()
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

    app.dialog()
        .file()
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

fn spawn_agent(app: &AppHandle) -> Result<AgentProcess, String> {
    let endpoint = format!("ergenekon-agent-{}-{}", std::process::id(), random_hex(8)?);
    let token = random_hex(32)?;
    let database_root = database_store_root(app)?
        .into_os_string()
        .into_string()
        .map_err(|_| "database path is not valid Unicode".to_owned())?;
    let public_key = trusted_database_public_key_hex();
    let mut arguments = vec![
        "serve".to_owned(),
        endpoint.clone(),
        token.clone(),
        database_root,
        public_key.to_owned(),
    ];
    if let Some(expected_package_sha256) = trusted_database_package_sha256() {
        arguments.push(expected_package_sha256.to_owned());
    }
    let (mut rx, child) = app
        .shell()
        .sidecar(AGENT_SIDECAR_NAME)
        .map_err(|error| format!("Agent sidecar is not available: {error}"))?
        .args(arguments)
        .spawn()
        .map_err(|error| format!("Agent sidecar could not be started: {error}"))?;

    let pid = child.pid();
    async_runtime::spawn(async move { while rx.recv().await.is_some() {} });

    let client = AgentClient::new(endpoint, token, Some(pid))
        .map_err(|error| format!("Agent IPC client could not be created: {error}"))?;

    for _ in 0..AGENT_READY_ATTEMPTS {
        if matches!(
            client.health().map(|response| response.response),
            Ok(AgentResponse::Health(_))
        ) {
            return Ok(AgentProcess {
                client,
                child: Some(child),
                pid,
            });
        }
        thread::sleep(AGENT_READY_WAIT);
    }

    let _ = child.kill();
    Err("Agent sidecar did not become ready in time".to_owned())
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
        AgentProcess, AgentRuntime, AgentStateDto, AgentStatusDto, CancellationDecision,
        ScanCommandState, ScanJob, ScanJobState, ScanStartState, ScanStatusState,
        cancelled_scan_start, scan_command_result,
    };
    use ergenekon_protocol::{
        AgentResponse, PROTOCOL_VERSION, ResponseEnvelope, ScanReportResponse,
    };

    #[test]
    fn completed_scan_keeps_agent_database_identity_and_build_trust_mode() {
        let package_sha256 = "ab".repeat(32);
        let result = scan_command_result(
            ResponseEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id: "scan-identity".to_owned(),
                response: AgentResponse::ScanCompleted(ScanReportResponse {
                    target: "C:\\fixture.txt".to_owned(),
                    database_version: Some("fixture-1".to_owned()),
                    database_release_sequence: Some(7),
                    database_package_sha256: Some(package_sha256.clone()),
                    signature_count: 42,
                    files_seen: 1,
                    files_scanned: 1,
                    bytes_scanned: 128,
                    detections: Vec::new(),
                    issues: Vec::new(),
                    report_truncated: false,
                }),
            },
            "C:\\fixture.txt".to_owned(),
        );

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
            Some(package_sha256.as_str())
        );
        assert_eq!(report.signature_count, 42);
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
        let job = super::ScanJob {
            selected_path: "C:\\fixture.txt".to_owned(),
            state: super::ScanJobState::Finished(super::ScanCommandResult {
                state: super::ScanCommandState::CancelledByUser,
                selected_path: Some("C:\\fixture.txt".to_owned()),
                report: None,
                error_code: Some(ergenekon_protocol::ErrorCode::ScanCancelled),
                database_trust_mode: None,
            }),
            progress: None,
        };

        assert_eq!(
            job.status("ui-scan-1").state,
            ScanStatusState::CancelledByUser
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
                ScanJob {
                    selected_path: "C:\\fixture.txt".to_owned(),
                    state: ScanJobState::Queued,
                    progress: None,
                },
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
        let mut job = ScanJob {
            selected_path: "C:\\fixture.txt".to_owned(),
            state: ScanJobState::Starting,
            progress: None,
        };

        assert_eq!(
            job.request_cancellation(),
            CancellationDecision::DeferUntilRegistration
        );
        assert!(matches!(
            job.state,
            ScanJobState::CancellationPendingRegistration
        ));

        let should_forward = job.record_progress(ergenekon_protocol::ScanProgressResponse {
            scan_id: "ui-scan-starting".to_owned(),
            target: "C:\\fixture.txt".to_owned(),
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
                "C:\\fixture.txt".to_owned(),
                Some(guard),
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
                    "C:\\fixture.txt".to_owned(),
                    Some(guard),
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
                ScanJob {
                    selected_path: "C:\\fixture.txt".to_owned(),
                    state: ScanJobState::Running,
                    progress: None,
                },
            );

        assert!(runtime.begin_database_update().is_err());
    }

    #[test]
    fn shutdown_detaches_the_agent_and_is_idempotent() {
        let runtime = AgentRuntime::default();
        let client = ergenekon_ipc_client::AgentClient::new(
            "ergenekon-shutdown-test".to_owned(),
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
            child: None,
            pid: 42,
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
}
