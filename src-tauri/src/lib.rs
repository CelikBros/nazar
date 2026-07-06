mod agent_runtime;
mod dashboard;

use agent_runtime::{
    AgentRuntime, AgentStatusDto, ScanCommandResult, cancelled_scan_result, pick_scan_file,
};
use dashboard::DashboardSnapshot;
use tauri::Manager;

#[tauri::command]
fn get_dashboard_snapshot() -> DashboardSnapshot {
    DashboardSnapshot::initial()
}

#[tauri::command]
fn get_agent_status(agent_runtime: tauri::State<'_, AgentRuntime>) -> AgentStatusDto {
    agent_runtime.health()
}

#[tauri::command]
async fn pick_file_and_scan(
    app: tauri::AppHandle,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<ScanCommandResult, String> {
    let Some(selected_path) = pick_scan_file(app.clone()).await? else {
        return Ok(cancelled_scan_result());
    };

    agent_runtime.scan_path(&app, selected_path)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AgentRuntime::default())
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
            pick_file_and_scan
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
