use ergenekon_ipc_client::AgentClient;
use ergenekon_protocol::{AgentResponse, ErrorCode, HealthResponse, ScanReportResponse};
use serde::Serialize;
use std::{
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use tauri::{AppHandle, async_runtime};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_shell::{ShellExt, process::CommandChild};

use crate::database_runtime::{database_store_root, trusted_database_public_key_hex};

const AGENT_SIDECAR_NAME: &str = "ergenekon-agent-sidecar";
const AGENT_READY_ATTEMPTS: usize = 50;
const AGENT_READY_WAIT: Duration = Duration::from_millis(50);

static SCAN_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Default)]
pub struct AgentRuntime {
    state: Mutex<RuntimeState>,
}

#[derive(Debug, Default)]
struct RuntimeState {
    process: Option<AgentProcess>,
    last_error: Option<String>,
}

#[derive(Debug)]
struct AgentProcess {
    client: AgentClient,
    child: Option<CommandChild>,
    pid: u32,
}

impl Drop for AgentProcess {
    fn drop(&mut self) {
        if let Some(child) = self.child.take() {
            let _ = child.kill();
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
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanCommandState {
    Completed,
    AgentRejected,
    CancelledByUser,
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
            state.process = None;
        }
        self.ensure_started(app).map(|_| ())
    }

    pub fn health(&self) -> AgentStatusDto {
        let (client, pid, last_error) = {
            let state = self.state.lock().expect("Agent runtime lock poisoned");
            (
                state.process.as_ref().map(|process| process.client.clone()),
                state.process.as_ref().map(|process| process.pid),
                state.last_error.clone(),
            )
        };

        let Some(client) = client else {
            return AgentStatusDto::unavailable(last_error);
        };

        match client.health() {
            Ok(response) => match response.response {
                AgentResponse::Health(health) => AgentStatusDto::running(health, pid),
                AgentResponse::Error(error) => {
                    AgentStatusDto::unavailable(Some(format!("agent error: {:?}", error.code)))
                }
                _ => AgentStatusDto::unavailable(Some("unexpected Agent response".to_owned())),
            },
            Err(error) => AgentStatusDto::unavailable(Some(error.to_string())),
        }
    }

    pub fn scan_path(
        &self,
        app: &AppHandle,
        selected_path: PathBuf,
    ) -> Result<ScanCommandResult, String> {
        let client = self.ensure_started(app)?;
        let selected_path = selected_path
            .into_os_string()
            .into_string()
            .map_err(|_| "selected path is not valid Unicode".to_owned())?;
        let scan_id = format!("ui-scan-{}", SCAN_COUNTER.fetch_add(1, Ordering::Relaxed));

        let response = client
            .scan_path(scan_id, selected_path.clone())
            .map_err(|error| error.to_string())?;

        match response.response {
            AgentResponse::ScanCompleted(report) => Ok(ScanCommandResult {
                state: ScanCommandState::Completed,
                selected_path: Some(selected_path),
                report: Some(report),
                error_code: None,
            }),
            AgentResponse::Error(error) => Ok(ScanCommandResult {
                state: ScanCommandState::AgentRejected,
                selected_path: Some(selected_path),
                report: None,
                error_code: Some(error.code),
            }),
            _ => Err("unexpected Agent response".to_owned()),
        }
    }

    fn ensure_started(&self, app: &AppHandle) -> Result<AgentClient, String> {
        let mut state = self.state.lock().expect("Agent runtime lock poisoned");

        if let Some(process) = &state.process {
            return Ok(process.client.clone());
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
}

impl AgentStatusDto {
    fn running(health: HealthResponse, process_id: Option<u32>) -> Self {
        Self {
            state: AgentStateDto::Running,
            agent_version: Some(health.agent_version),
            protocol_version: Some(health.protocol_version),
            platform: Some(health.platform),
            database_version: health.database_version,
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

pub fn cancelled_scan_result() -> ScanCommandResult {
    ScanCommandResult {
        state: ScanCommandState::CancelledByUser,
        selected_path: None,
        report: None,
        error_code: None,
    }
}

fn spawn_agent(app: &AppHandle) -> Result<AgentProcess, String> {
    let endpoint = format!("ergenekon-agent-{}-{}", std::process::id(), random_hex(8)?);
    let token = random_hex(32)?;
    let database_root = database_store_root(app)
        .into_os_string()
        .into_string()
        .map_err(|_| "database path is not valid Unicode".to_owned())?;
    let public_key = trusted_database_public_key_hex();
    let (mut rx, child) = app
        .shell()
        .sidecar(AGENT_SIDECAR_NAME)
        .map_err(|error| format!("Agent sidecar is not available: {error}"))?
        .args([
            "serve",
            endpoint.as_str(),
            token.as_str(),
            database_root.as_str(),
            public_key,
        ])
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
    use super::{AgentStateDto, AgentStatusDto, ScanCommandState, cancelled_scan_result};

    #[test]
    fn unavailable_status_never_claims_agent_protection() {
        let status = AgentStatusDto::unavailable(Some("not started".to_owned()));

        assert_eq!(status.state, AgentStateDto::Unavailable);
        assert_eq!(status.signature_count, 0);
        assert!(status.process_id.is_none());
    }

    #[test]
    fn cancelled_scan_result_has_no_report() {
        let result = cancelled_scan_result();

        assert_eq!(result.state, ScanCommandState::CancelledByUser);
        assert!(result.report.is_none());
    }
}
