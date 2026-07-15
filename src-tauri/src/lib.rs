mod agent_runtime;
mod dashboard;
mod database_runtime;

use agent_runtime::{
    AgentRuntime, AgentStatusDto, ScanStartResult, ScanStatusDto, cancelled_scan_start,
    pick_scan_file, pick_scan_folder,
};
use dashboard::DashboardSnapshot;
use database_runtime::{
    DatabaseActivationResult, DatabaseRuntime, DatabaseStatusDto, cancelled_database_activation,
    pick_database_package,
};
use tauri::Manager;

#[tauri::command]
fn get_dashboard_snapshot() -> DashboardSnapshot {
    DashboardSnapshot::initial()
}

#[tauri::command]
fn get_agent_status(
    app: tauri::AppHandle,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> AgentStatusDto {
    agent_runtime.health(&app)
}

#[tauri::command]
fn get_database_status(
    app: tauri::AppHandle,
    database_runtime: tauri::State<'_, DatabaseRuntime>,
) -> DatabaseStatusDto {
    database_runtime.status(&app)
}

#[tauri::command]
async fn pick_file_and_start_scan(
    app: tauri::AppHandle,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<ScanStartResult, String> {
    let Some(selected_path) = pick_scan_file(app.clone()).await? else {
        return Ok(cancelled_scan_start());
    };

    agent_runtime.start_scan_path(&app, selected_path)
}

#[tauri::command]
async fn pick_folder_and_start_scan(
    app: tauri::AppHandle,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<ScanStartResult, String> {
    let Some(selected_path) = pick_scan_folder(app.clone()).await? else {
        return Ok(cancelled_scan_start());
    };

    agent_runtime.start_scan_path(&app, selected_path)
}

#[tauri::command]
fn get_scan_status(
    scan_id: String,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<ScanStatusDto, String> {
    agent_runtime.scan_status(&scan_id)
}

#[tauri::command]
fn cancel_active_scan(
    scan_id: String,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<bool, String> {
    agent_runtime.cancel_scan(&scan_id)
}

#[tauri::command]
async fn pick_database_package_and_activate(
    app: tauri::AppHandle,
    database_runtime: tauri::State<'_, DatabaseRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<DatabaseActivationResult, String> {
    let Some(selected_path) = pick_database_package(app.clone()).await? else {
        return Ok(cancelled_database_activation());
    };

    let _database_update = agent_runtime.begin_database_update()?;
    let mut result = database_runtime.activate_package(&app, selected_path);
    if matches!(
        result.state,
        database_runtime::DatabaseActivationState::Activated
    ) && let Err(error) = agent_runtime.restart(&app)
    {
        result.agent_restart_error = Some(error);
    }
    Ok(result)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AgentRuntime::default())
        .manage(DatabaseRuntime::default())
        .setup(|app| {
            let runtime = app.state::<AgentRuntime>();
            if let Err(error) = runtime.start(app.handle()) {
                runtime.record_start_error(error);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_dashboard_snapshot,
            get_agent_status,
            get_database_status,
            pick_file_and_start_scan,
            pick_folder_and_start_scan,
            get_scan_status,
            cancel_active_scan,
            pick_database_package_and_activate
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|app, event| {
        if matches!(event, tauri::RunEvent::Exit) {
            let runtime = app.state::<AgentRuntime>();
            if let Err(error) = runtime.shutdown() {
                eprintln!("{error}");
            }
        }
    });
}
