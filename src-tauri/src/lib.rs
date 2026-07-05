mod dashboard;

use dashboard::DashboardSnapshot;

#[tauri::command]
fn get_dashboard_snapshot() -> DashboardSnapshot {
    DashboardSnapshot::initial()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![get_dashboard_snapshot])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
