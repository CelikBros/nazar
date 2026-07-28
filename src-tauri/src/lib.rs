mod agent_runtime;
mod dashboard;
mod database_runtime;
mod development_fixture;

use agent_runtime::{
    AgentRuntime, AgentStatusDto, ScanStartResult, ScanStatusDto, cancelled_scan_start,
    pick_scan_file, pick_scan_folder,
};
use dashboard::DashboardSnapshot;
use database_runtime::{
    DatabaseActivationResult, DatabaseActivationState, DatabaseRuntime, DatabaseStatusDto,
    DatabaseTrustModeDto, cancelled_database_activation, database_trust_mode,
    pick_database_package,
};
use development_fixture::{DATABASE_PACKAGE, materialize_sample_file};
use serde::Serialize;
use tauri::Manager;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DevelopmentFixtureScanStartResult {
    database_activation: DatabaseActivationResult,
    scan: Option<ScanStartResult>,
    scan_error: Option<String>,
}

fn ensure_general_scan_allowed(trust_mode: DatabaseTrustModeDto) -> Result<(), String> {
    if trust_mode == DatabaseTrustModeDto::DevelopmentDemo {
        return Err(
            "general file and folder scans are disabled for the harmless development database / zararsız geliştirme veritabanıyla genel dosya ve klasör taraması devre dışıdır"
                .to_owned(),
        );
    }
    Ok(())
}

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
    ensure_general_scan_allowed(database_trust_mode())?;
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
    ensure_general_scan_allowed(database_trust_mode())?;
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

#[tauri::command]
fn start_development_fixture_scan(
    app: tauri::AppHandle,
    database_runtime: tauri::State<'_, DatabaseRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<DevelopmentFixtureScanStartResult, String> {
    let database_update = agent_runtime.begin_database_update()?;
    let selected_path = materialize_sample_file(&app)?;
    let mut database_activation =
        database_runtime.activate_development_fixture(&app, DATABASE_PACKAGE);
    if database_activation.state != DatabaseActivationState::Activated {
        return Ok(DevelopmentFixtureScanStartResult {
            database_activation,
            scan: None,
            scan_error: None,
        });
    }

    if let Err(error) = agent_runtime.restart(&app) {
        database_activation.agent_restart_error = Some(error);
        return Ok(DevelopmentFixtureScanStartResult {
            database_activation,
            scan: None,
            scan_error: None,
        });
    }

    let (scan, scan_error) = match agent_runtime.start_scan_path_after_database_update(
        &app,
        selected_path,
        database_update,
    ) {
        Ok(scan) => (Some(scan), None),
        Err(error) => (None, Some(error)),
    };
    Ok(DevelopmentFixtureScanStartResult {
        database_activation,
        scan,
        scan_error,
    })
}

#[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
const SMOKE_WEBVIEW2_PORT_ENV: &str = "NAZAR_SMOKE_WEBVIEW2_PORT";
#[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
const SMOKE_WEBVIEW2_DATA_ROOT_ENV: &str = "NAZAR_SMOKE_WEBVIEW2_DATA_ROOT";
#[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
const WRY_DEFAULT_BROWSER_ARGUMENTS: &str =
    "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection";

#[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
fn parse_desktop_smoke_port(value: &str) -> Result<u16, String> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(format!(
            "{SMOKE_WEBVIEW2_PORT_ENV} must contain only decimal digits / {SMOKE_WEBVIEW2_PORT_ENV} yalnızca ondalık rakamlar içermelidir"
        ));
    }

    let port = value.parse::<u16>().map_err(|_| {
        format!(
            "{SMOKE_WEBVIEW2_PORT_ENV} must be between 1 and 65535 / {SMOKE_WEBVIEW2_PORT_ENV} 1 ile 65535 arasında olmalıdır"
        )
    })?;
    if port == 0 {
        return Err(format!(
            "{SMOKE_WEBVIEW2_PORT_ENV} must be between 1 and 65535 / {SMOKE_WEBVIEW2_PORT_ENV} 1 ile 65535 arasında olmalıdır"
        ));
    }
    Ok(port)
}

#[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
fn configure_desktop_smoke_context(
    context: &mut tauri::Context<tauri::Wry>,
) -> Result<std::path::PathBuf, String> {
    let port_value = std::env::var(SMOKE_WEBVIEW2_PORT_ENV).map_err(|_| {
        format!(
            "{SMOKE_WEBVIEW2_PORT_ENV} is required for desktop-smoke builds / desktop-smoke derlemelerinde {SMOKE_WEBVIEW2_PORT_ENV} zorunludur"
        )
    })?;
    let port = parse_desktop_smoke_port(&port_value)?;

    let data_directory = std::env::var_os(SMOKE_WEBVIEW2_DATA_ROOT_ENV)
        .map(std::path::PathBuf::from)
        .ok_or_else(|| {
            format!(
                "{SMOKE_WEBVIEW2_DATA_ROOT_ENV} is required for desktop-smoke builds / desktop-smoke derlemelerinde {SMOKE_WEBVIEW2_DATA_ROOT_ENV} zorunludur"
            )
        })?;
    if !data_directory.is_absolute() || !data_directory.is_dir() {
        return Err(format!(
            "{SMOKE_WEBVIEW2_DATA_ROOT_ENV} must be an existing absolute directory / {SMOKE_WEBVIEW2_DATA_ROOT_ENV} mevcut bir mutlak dizin olmalıdır"
        ));
    }

    let main_window = context
        .config_mut()
        .app
        .windows
        .iter_mut()
        .find(|window| window.label == "main")
        .ok_or_else(|| {
            "the desktop-smoke build requires the main window / desktop-smoke derlemesi main penceresini gerektirir"
                .to_owned()
        })?;
    let browser_arguments = main_window
        .additional_browser_args
        .take()
        .unwrap_or_else(|| WRY_DEFAULT_BROWSER_ARGUMENTS.to_owned());
    let normalized_arguments = browser_arguments.to_ascii_lowercase();
    if normalized_arguments.contains("--remote-debugging-port")
        || normalized_arguments.contains("--remote-debugging-address")
    {
        return Err(
            "the main window already defines remote-debugging arguments / main penceresi zaten remote-debugging argümanları tanımlıyor"
                .to_owned(),
        );
    }

    // GitHub-hosted Windows runners are elevated, so WebView2 ignores WEBVIEW2_* overrides.
    // GitHub-hosted Windows runner'ları yükseltilmiştir; WebView2 bu yüzden WEBVIEW2_* geçersiz kılmalarını yok sayar.
    main_window.additional_browser_args = Some(format!(
        "{browser_arguments} --remote-debugging-address=127.0.0.1 --remote-debugging-port={port}"
    ));
    // The absolute smoke profile must be supplied through WebviewWindowBuilder.
    // Mutlak smoke profili WebviewWindowBuilder üzerinden verilmelidir.
    main_window.create = false;
    Ok(data_directory)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let context = tauri::generate_context!();
    #[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
    let (context, desktop_smoke_data_directory) = {
        let mut context = context;
        let data_directory = configure_desktop_smoke_context(&mut context)
            .expect("invalid desktop-smoke WebView2 configuration / geçersiz desktop-smoke WebView2 yapılandırması");
        (context, data_directory)
    };

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AgentRuntime::default())
        .manage(DatabaseRuntime::default())
        .setup(move |app| {
            #[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
            {
                let main_window = app
                    .config()
                    .app
                    .windows
                    .iter()
                    .find(|window| window.label == "main")
                    .expect("validated desktop-smoke main window is missing");
                tauri::WebviewWindowBuilder::from_config(app.handle(), main_window)?
                    .data_directory(desktop_smoke_data_directory.clone())
                    .build()?;
            }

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
            pick_database_package_and_activate,
            start_development_fixture_scan
        ])
        .build(context)
        .expect("error while building tauri application");

    app.run(|app, event| match event {
        tauri::RunEvent::WindowEvent {
            label,
            event: tauri::WindowEvent::CloseRequested { api, .. },
            ..
        } if label == "main" => {
            api.prevent_close();
            shutdown_agent(app);
            app.exit(0);
        }
        tauri::RunEvent::Exit => shutdown_agent(app),
        _ => {}
    });
}

fn shutdown_agent(app: &tauri::AppHandle) {
    let runtime = app.state::<AgentRuntime>();
    if let Err(error) = runtime.shutdown() {
        eprintln!("{error}");
    }
}

#[cfg(test)]
mod tests {
    use super::ensure_general_scan_allowed;
    #[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
    use super::parse_desktop_smoke_port;
    use crate::database_runtime::DatabaseTrustModeDto;

    #[test]
    fn general_scan_is_rejected_only_for_the_harmless_demo_trust_mode() {
        assert!(ensure_general_scan_allowed(DatabaseTrustModeDto::DevelopmentDemo).is_err());
        assert!(ensure_general_scan_allowed(DatabaseTrustModeDto::Preview).is_ok());
        assert!(ensure_general_scan_allowed(DatabaseTrustModeDto::Stable).is_ok());
    }

    #[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
    #[test]
    fn desktop_smoke_port_is_strictly_bounded() {
        assert_eq!(parse_desktop_smoke_port("1"), Ok(1));
        assert_eq!(parse_desktop_smoke_port("65535"), Ok(65535));
        for invalid in ["", "0", "65536", " 42", "42 ", "+42", "42x"] {
            assert!(
                parse_desktop_smoke_port(invalid).is_err(),
                "unexpectedly accepted {invalid:?}"
            );
        }
    }
}
