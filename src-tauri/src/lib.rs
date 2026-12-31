#[cfg(all(feature = "trial", feature = "desktop-smoke"))]
compile_error!(
    "trial and desktop-smoke exclude each other / trial ile desktop-smoke birlikte kullanılamaz"
);

mod agent_runtime;
mod dashboard;
mod database_runtime;
mod development_fixture;
mod notices;
mod remote_places;
mod report_export;
mod scan_history;
mod signature_updates;
mod usb_sticks;

use agent_runtime::{
    AgentRuntime, AgentStateDto, AgentStatusDto, ScanStartResult, ScanStatusDto,
    VerifiedAgentScanBinding, cancelled_scan_start, pick_scan_file, pick_scan_folder,
};
use dashboard::DashboardSnapshot;
use database_runtime::{
    DatabaseActivationResult, DatabaseActivationState, DatabaseRuntime, DatabaseStatusDto,
    DatabaseTrustModeDto, cancelled_database_activation, pick_database_package,
};
use development_fixture::{DATABASE_PACKAGE, materialize_sample_file};
use nazar_protocol::ContentEngineState;
use scan_history::ScanHistory;
use serde::Serialize;
use signature_updates::SignatureUpdateRuntime;
use std::time::Duration;
use tauri::{AppHandle, Manager, Wry};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder};

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct DevelopmentFixtureScanStartResult {
    database_activation: DatabaseActivationResult,
    scan: Option<ScanStartResult>,
    scan_error: Option<String>,
}

/// Belongs to the main window: it stays in front of it, and the window waits until it is closed.
pub(crate) fn file_dialog(app: &AppHandle) -> FileDialogBuilder<Wry> {
    let dialog = app.dialog().file();
    match app.get_webview_window("main") {
        Some(window) => dialog.set_parent(&window),
        None => dialog,
    }
}

/// The demo database of development builds recognizes one harmless file, so there a scan of
/// real files needs a ready content engine. An engine that is still being checked blocks a scan
/// in every build: the report could not be bound to it.
fn ensure_general_scan_allowed(
    trust_mode: DatabaseTrustModeDto,
    content_engine: Option<ContentEngineState>,
) -> Result<(), String> {
    let reason = match content_engine {
        Some(ContentEngineState::Ready) => return Ok(()),
        Some(ContentEngineState::Checking) => {
            "the content engine is still being checked / içerik motoru hâlâ denetleniyor"
        }
        _ if trust_mode != DatabaseTrustModeDto::DevelopmentDemo => return Ok(()),
        Some(ContentEngineState::NoSignatures) => {
            "the content engine has no signatures yet / içerik motorunun henüz imzası yok"
        }
        Some(ContentEngineState::Unavailable) => {
            "the content engine is unavailable / içerik motoru kullanılamıyor"
        }
        Some(ContentEngineState::NotConfigured) | None => {
            "no content engine is configured / içerik motoru ayarlanmamış"
        }
    };
    Err(format!(
        "general file and folder scans are disabled / genel dosya ve klasör taraması kapalı: {reason}"
    ))
}

fn ensure_general_scan_database_binding(
    database: &DatabaseStatusDto,
    agent: &AgentStatusDto,
) -> Result<(), String> {
    ensure_general_scan_allowed(
        database.trust_mode,
        agent.content_engine.as_ref().map(|engine| engine.state),
    )?;

    // Without an installed database only the content engine examines; the Agent must agree
    // that there is none.
    if database.trust_mode == DatabaseTrustModeDto::DevelopmentDemo
        && database.state == database_runtime::DatabaseStateDto::NotInstalled
        && agent.state == AgentStateDto::Running
        && agent.database_version.is_none()
        && agent.database_release_sequence.is_none()
        && agent.database_package_sha256.is_none()
        && agent.signature_count == 0
    {
        return Ok(());
    }

    let database_is_ready = database.state == database_runtime::DatabaseStateDto::Active
        && database
            .version
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        && database
            .release_sequence
            .is_some_and(|sequence| sequence > 0)
        && database
            .package_sha256
            .as_deref()
            .is_some_and(is_lower_sha256)
        && database.signature_count > 0;
    let agent_is_ready = agent.state == AgentStateDto::Running
        && agent
            .database_version
            .as_deref()
            .is_some_and(|value| !value.is_empty())
        && agent
            .database_release_sequence
            .is_some_and(|sequence| sequence > 0)
        && agent
            .database_package_sha256
            .as_deref()
            .is_some_and(is_lower_sha256)
        && agent.signature_count > 0;
    let identities_match = database.version == agent.database_version
        && database.release_sequence == agent.database_release_sequence
        && database.package_sha256 == agent.database_package_sha256
        && database.signature_count == agent.signature_count;

    if database_is_ready && agent_is_ready && identities_match {
        Ok(())
    } else {
        Err(
            "scan requires a verified active threat database bound to the running Agent / tarama çalışan Agent'a bağlı doğrulanmış etkin bir tehdit veritabanı gerektirir"
                .to_owned(),
        )
    }
}

fn ensure_general_scan_runtime_ready(
    app: &tauri::AppHandle,
    database_runtime: &DatabaseRuntime,
    agent_runtime: &AgentRuntime,
) -> Result<VerifiedAgentScanBinding, String> {
    let database = database_runtime.status(app);
    let agent = agent_runtime.verify_scan_binding(app)?;
    ensure_general_scan_database_binding(&database, agent.health())?;
    Ok(agent)
}

fn is_lower_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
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

/// Starts the Agent again, because it checks the content engine only at its start.
#[tauri::command]
async fn recheck_content_engine(
    app: tauri::AppHandle,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<AgentStatusDto, String> {
    // Refused during a scan or a database update; keeps both from starting meanwhile.
    let _no_other_work = agent_runtime.begin_database_update()?;
    agent_runtime.restart(&app)?;
    Ok(agent_runtime.health(&app))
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
    language: Option<String>,
    database_runtime: tauri::State<'_, DatabaseRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<ScanStartResult, String> {
    // Reject before native UI; repeat authoritatively under the handoff guard after selection.
    // Native arayüzden önce reddet; seçimden sonra devir kilidi altında kesin doğrulamayı tekrarla.
    let _ = ensure_general_scan_runtime_ready(&app, &database_runtime, &agent_runtime)?;
    let Some(selected_path) = pick_scan_file(app.clone()).await? else {
        return Ok(cancelled_scan_start());
    };
    if !remote_places::may_scan(&app, &selected_path, language.as_deref()).await {
        return Ok(cancelled_scan_start());
    }

    let database_binding = agent_runtime.begin_database_update()?;
    let verified_agent =
        ensure_general_scan_runtime_ready(&app, &database_runtime, &agent_runtime)?;
    agent_runtime.start_scan_path_with_verified_agent_after_database_update(
        &app,
        selected_path,
        database_binding,
        verified_agent,
    )
}

#[tauri::command]
async fn pick_folder_and_start_scan(
    app: tauri::AppHandle,
    language: Option<String>,
    database_runtime: tauri::State<'_, DatabaseRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<ScanStartResult, String> {
    // Reject before native UI; repeat authoritatively under the handoff guard after selection.
    // Native arayüzden önce reddet; seçimden sonra devir kilidi altında kesin doğrulamayı tekrarla.
    let _ = ensure_general_scan_runtime_ready(&app, &database_runtime, &agent_runtime)?;
    let Some(selected_path) = pick_scan_folder(app.clone()).await? else {
        return Ok(cancelled_scan_start());
    };
    if !remote_places::may_scan(&app, &selected_path, language.as_deref()).await {
        return Ok(cancelled_scan_start());
    }

    let database_binding = agent_runtime.begin_database_update()?;
    let verified_agent =
        ensure_general_scan_runtime_ready(&app, &database_runtime, &agent_runtime)?;
    agent_runtime.start_scan_path_with_verified_agent_after_database_update(
        &app,
        selected_path,
        database_binding,
        verified_agent,
    )
}

/// Takes nothing from the window: the Agent alone knows the places of a quick scan.
#[tauri::command]
async fn start_quick_scan(
    app: tauri::AppHandle,
    database_runtime: tauri::State<'_, DatabaseRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<ScanStartResult, String> {
    let database_binding = agent_runtime.begin_database_update()?;
    let verified_agent =
        ensure_general_scan_runtime_ready(&app, &database_runtime, &agent_runtime)?;
    agent_runtime.start_quick_scan_with_verified_agent_after_database_update(
        &app,
        database_binding,
        verified_agent,
    )
}

/// `id` is one that `list_usb_sticks` gave; only a stick that is still plugged in is scanned.
#[tauri::command]
async fn scan_usb_stick(
    app: tauri::AppHandle,
    id: String,
    language: Option<String>,
    database_runtime: tauri::State<'_, DatabaseRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<ScanStartResult, String> {
    let Some(stick) = usb_sticks::present(&id) else {
        // Known to the window, which has the words for it.
        return Err("usb_stick_gone".to_owned());
    };
    let root = stick.root();
    if !remote_places::may_scan(&app, &root, language.as_deref()).await {
        return Ok(cancelled_scan_start());
    }

    let database_binding = agent_runtime.begin_database_update()?;
    let verified_agent =
        ensure_general_scan_runtime_ready(&app, &database_runtime, &agent_runtime)?;
    agent_runtime.start_scan_path_with_verified_agent_after_database_update(
        &app,
        root,
        database_binding,
        verified_agent,
    )
}

/// Not on the main thread: once the scan has ended it waits a moment for its record.
#[tauri::command]
async fn get_scan_status(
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

    let scan_history = ScanHistory::default();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .manage(AgentRuntime::with_history(scan_history.clone()))
        .manage(scan_history)
        .manage(DatabaseRuntime::default())
        .manage(SignatureUpdateRuntime::new(
            development_fixture::is_available(),
        ))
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

            if database_runtime::earlier_signature_root_exists(app.handle()) {
                eprintln!(
                    "Signatures of an earlier build are left unused in the roaming application data / \
                     Önceki bir derlemenin imzaları gezici uygulama verilerinde kullanılmadan duruyor"
                );
            }
            app.state::<ScanHistory>().open(app.handle());
            let runtime = app.state::<AgentRuntime>();
            if let Err(error) = runtime.start(app.handle()) {
                runtime.record_start_error(error);
            }
            signature_updates::watch(app.handle().clone())?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_dashboard_snapshot,
            get_agent_status,
            recheck_content_engine,
            get_database_status,
            pick_file_and_start_scan,
            pick_folder_and_start_scan,
            start_quick_scan,
            scan_usb_stick,
            usb_sticks::list_usb_sticks,
            get_scan_status,
            cancel_active_scan,
            pick_database_package_and_activate,
            start_development_fixture_scan,
            signature_updates::get_signature_update_status,
            signature_updates::set_signature_update_consent,
            signature_updates::set_automatic_signature_checks,
            signature_updates::check_signatures_now,
            signature_updates::cancel_signature_update,
            scan_history::get_scan_history,
            scan_history::get_scan_record,
            scan_history::delete_scan_record,
            scan_history::delete_scan_history,
            scan_history::set_scan_history_saving,
            report_export::save_report_text,
            notices::get_third_party_notices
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

/// The end of a scan may be on its way to the disk when the window is closed.
const LAST_RECORD_WAIT: Duration = Duration::from_secs(3);

fn shutdown_agent(app: &tauri::AppHandle) {
    let runtime = app.state::<AgentRuntime>();
    if let Err(error) = runtime.shutdown() {
        eprintln!("{error}");
    }
    app.state::<ScanHistory>().settle(LAST_RECORD_WAIT);
}

#[cfg(test)]
mod tests {
    #[cfg(all(target_os = "windows", feature = "desktop-smoke"))]
    use super::parse_desktop_smoke_port;
    use super::{ensure_general_scan_allowed, ensure_general_scan_database_binding};
    use crate::{
        agent_runtime::{AgentStateDto, AgentStatusDto},
        database_runtime::{DatabaseStateDto, DatabaseStatusDto, DatabaseTrustModeDto},
    };
    use nazar_protocol::{ContentEngineHealth, ContentEngineState};

    fn engine(state: ContentEngineState) -> ContentEngineHealth {
        ContentEngineHealth {
            state,
            identity: None,
        }
    }

    fn ready_database() -> DatabaseStatusDto {
        DatabaseStatusDto {
            state: DatabaseStateDto::Active,
            version: Some("fixture-7".to_owned()),
            release_sequence: Some(7),
            package_sha256: Some("ab".repeat(32)),
            signature_count: 42,
            trust_mode: DatabaseTrustModeDto::Preview,
            public_key_fingerprint: "0123456789abcdef".to_owned(),
            last_error: None,
        }
    }

    fn ready_agent() -> AgentStatusDto {
        AgentStatusDto {
            state: AgentStateDto::Running,
            agent_version: Some("0.1.0".to_owned()),
            protocol_version: Some(nazar_protocol::PROTOCOL_VERSION),
            platform: Some(std::env::consts::OS.to_owned()),
            database_version: Some("fixture-7".to_owned()),
            database_release_sequence: Some(7),
            database_package_sha256: Some("ab".repeat(32)),
            signature_count: 42,
            content_engine: Some(engine(ContentEngineState::NotConfigured)),
            signatures: None,
            process_id: Some(42),
            last_error: None,
        }
    }

    #[test]
    fn general_scan_permission_follows_the_content_engine_state() {
        use ContentEngineState::{Checking, NoSignatures, NotConfigured, Ready, Unavailable};
        use DatabaseTrustModeDto::{DevelopmentDemo, Preview, Stable};

        for (trust_mode, state, allowed) in [
            (DevelopmentDemo, Some(Ready), true),
            (DevelopmentDemo, Some(NotConfigured), false),
            (DevelopmentDemo, Some(Checking), false),
            (DevelopmentDemo, Some(NoSignatures), false),
            (DevelopmentDemo, Some(Unavailable), false),
            (DevelopmentDemo, None, false),
            (Preview, Some(NotConfigured), true),
            (Preview, Some(NoSignatures), true),
            (Preview, Some(Unavailable), true),
            (Preview, Some(Checking), false),
            (Stable, Some(NotConfigured), true),
            (Stable, Some(Ready), true),
        ] {
            assert_eq!(
                ensure_general_scan_allowed(trust_mode, state).is_ok(),
                allowed,
                "{trust_mode:?} {state:?}"
            );
        }
    }

    #[test]
    fn general_scan_requires_the_same_complete_database_identity_on_both_sides() {
        let database = ready_database();
        let agent = ready_agent();
        assert!(ensure_general_scan_database_binding(&database, &agent).is_ok());

        let mut not_installed = database.clone();
        not_installed.state = DatabaseStateDto::NotInstalled;
        assert!(ensure_general_scan_database_binding(&not_installed, &agent).is_err());

        let mut unavailable_agent = agent.clone();
        unavailable_agent.state = AgentStateDto::Unavailable;
        assert!(ensure_general_scan_database_binding(&database, &unavailable_agent).is_err());

        let mut empty_version_database = database.clone();
        empty_version_database.version = Some(String::new());
        let mut empty_version_agent = agent.clone();
        empty_version_agent.database_version = Some(String::new());
        assert!(
            ensure_general_scan_database_binding(&empty_version_database, &empty_version_agent)
                .is_err()
        );

        let mut zero_sequence_database = database.clone();
        zero_sequence_database.release_sequence = Some(0);
        let mut zero_sequence_agent = agent.clone();
        zero_sequence_agent.database_release_sequence = Some(0);
        assert!(
            ensure_general_scan_database_binding(&zero_sequence_database, &zero_sequence_agent)
                .is_err()
        );

        let mut missing_sequence_database = database.clone();
        missing_sequence_database.release_sequence = None;
        let mut missing_sequence_agent = agent.clone();
        missing_sequence_agent.database_release_sequence = None;
        assert!(
            ensure_general_scan_database_binding(
                &missing_sequence_database,
                &missing_sequence_agent,
            )
            .is_err()
        );

        let mut zero_signatures_database = database.clone();
        zero_signatures_database.signature_count = 0;
        let mut zero_signatures_agent = agent.clone();
        zero_signatures_agent.signature_count = 0;
        assert!(
            ensure_general_scan_database_binding(
                &zero_signatures_database,
                &zero_signatures_agent,
            )
            .is_err()
        );

        let mut missing_digest_database = database.clone();
        missing_digest_database.package_sha256 = None;
        let mut missing_digest_agent = agent.clone();
        missing_digest_agent.database_package_sha256 = None;
        assert!(
            ensure_general_scan_database_binding(&missing_digest_database, &missing_digest_agent)
                .is_err()
        );

        let mut malformed_digest_database = database.clone();
        malformed_digest_database.package_sha256 = Some("AB".repeat(32));
        let mut malformed_digest_agent = agent.clone();
        malformed_digest_agent.database_package_sha256 = Some("AB".repeat(32));
        assert!(
            ensure_general_scan_database_binding(
                &malformed_digest_database,
                &malformed_digest_agent,
            )
            .is_err()
        );

        let mut wrong_version = agent.clone();
        wrong_version.database_version = Some("fixture-8".to_owned());
        assert!(ensure_general_scan_database_binding(&database, &wrong_version).is_err());

        let mut wrong_sequence = agent.clone();
        wrong_sequence.database_release_sequence = Some(8);
        assert!(ensure_general_scan_database_binding(&database, &wrong_sequence).is_err());

        let mut wrong_digest = agent.clone();
        wrong_digest.database_package_sha256 = Some("cd".repeat(32));
        assert!(ensure_general_scan_database_binding(&database, &wrong_digest).is_err());

        let mut wrong_count = agent.clone();
        wrong_count.signature_count += 1;
        assert!(ensure_general_scan_database_binding(&database, &wrong_count).is_err());
    }

    #[test]
    fn the_development_channel_scans_with_a_ready_engine_only() {
        let mut database = ready_database();
        database.trust_mode = DatabaseTrustModeDto::DevelopmentDemo;
        let mut agent = ready_agent();
        assert!(ensure_general_scan_database_binding(&database, &agent).is_err());

        agent.content_engine = Some(engine(ContentEngineState::Ready));
        assert!(ensure_general_scan_database_binding(&database, &agent).is_ok());
        agent.signature_count += 1;
        assert!(ensure_general_scan_database_binding(&database, &agent).is_err());
    }

    #[test]
    fn a_missing_database_is_accepted_only_in_development_and_when_the_agent_agrees() {
        let mut database = ready_database();
        database.trust_mode = DatabaseTrustModeDto::DevelopmentDemo;
        database.state = DatabaseStateDto::NotInstalled;
        database.version = None;
        database.release_sequence = None;
        database.package_sha256 = None;
        database.signature_count = 0;
        let mut agent = ready_agent();
        agent.content_engine = Some(engine(ContentEngineState::Ready));
        assert!(ensure_general_scan_database_binding(&database, &agent).is_err());

        agent.database_version = None;
        agent.database_release_sequence = None;
        agent.database_package_sha256 = None;
        agent.signature_count = 0;
        assert!(ensure_general_scan_database_binding(&database, &agent).is_ok());

        let mut broken = database.clone();
        broken.state = DatabaseStateDto::Error;
        assert!(ensure_general_scan_database_binding(&broken, &agent).is_err());
        database.trust_mode = DatabaseTrustModeDto::Preview;
        assert!(ensure_general_scan_database_binding(&database, &agent).is_err());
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
