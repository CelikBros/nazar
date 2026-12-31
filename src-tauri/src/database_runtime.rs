use nazar_threat_db::{
    DatabaseReleaseSummary, PackageVerifier, StoreError, ThreatDatabaseStore, VerifiedDatabase,
};
use serde::{Deserialize, Serialize};
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::Read,
    path::{Component, Path, PathBuf},
    sync::Mutex,
};
use tauri::{AppHandle, Manager, async_runtime};
use tauri_plugin_dialog::DialogExt;

const MAX_SELECTED_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;
const DATABASE_PUBLIC_KEY_HEX: &str = env!("NAZAR_DATABASE_PUBLIC_KEY_HEX");
const DATABASE_TRUST_CHANNEL: &str = env!("NAZAR_RELEASE_CHANNEL");
const SMOKE_DATA_ROOT_ENV: &str = "NAZAR_SMOKE_DATA_ROOT";
const DEVELOPMENT_FIXTURE_PACKAGE_SHA256: &str =
    "ca95dd1b0d2bd7778ee44a8b5cb28f6ded8ac7a1cd4be8fe6ca7bff7ee0b312e";

#[derive(Debug, Default)]
pub struct DatabaseRuntime {
    state: Mutex<DatabaseRuntimeState>,
}

#[derive(Debug, Default)]
struct DatabaseRuntimeState {
    last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseStatusDto {
    pub state: DatabaseStateDto,
    pub version: Option<String>,
    pub release_sequence: Option<u64>,
    pub package_sha256: Option<String>,
    pub signature_count: u64,
    pub trust_mode: DatabaseTrustModeDto,
    pub public_key_fingerprint: String,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseStateDto {
    Active,
    NotInstalled,
    Error,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseTrustModeDto {
    DevelopmentDemo,
    Preview,
    Stable,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseActivationResult {
    pub state: DatabaseActivationState,
    pub selected_path: Option<String>,
    pub summary: Option<DatabaseReleaseSummary>,
    pub error: Option<String>,
    pub agent_restart_error: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseActivationState {
    Activated,
    CancelledByUser,
    Rejected,
}

impl DatabaseRuntime {
    pub fn status(&self, app: &AppHandle) -> DatabaseStatusDto {
        let last_error = self
            .state
            .lock()
            .expect("Database runtime lock poisoned")
            .last_error
            .clone();
        let verifier = match package_verifier() {
            Ok(verifier) => verifier,
            Err(error) => {
                return DatabaseStatusDto::error(error);
            }
        };
        let store_root = match database_store_root(app) {
            Ok(root) => root,
            Err(error) => return DatabaseStatusDto::error(error),
        };
        let store = match ThreatDatabaseStore::open(store_root) {
            Ok(store) => store,
            Err(error) => return DatabaseStatusDto::error(error.to_string()),
        };

        match store.load_active(verifier) {
            Ok(active) => {
                if let Err(error) = verify_verified_trust_policy(&active) {
                    return DatabaseStatusDto::error(error.to_string());
                }
                let summary = active.database.summary();
                DatabaseStatusDto {
                    state: DatabaseStateDto::Active,
                    version: summary.version,
                    release_sequence: Some(active.release_sequence),
                    package_sha256: Some(active.package_sha256_hex()),
                    signature_count: summary.signature_count,
                    trust_mode: database_trust_mode(),
                    public_key_fingerprint: public_key_fingerprint(),
                    last_error: None,
                }
            }
            Err(StoreError::NoActivePackage) => DatabaseStatusDto {
                state: DatabaseStateDto::NotInstalled,
                version: None,
                release_sequence: None,
                package_sha256: None,
                signature_count: 0,
                trust_mode: database_trust_mode(),
                public_key_fingerprint: public_key_fingerprint(),
                last_error,
            },
            Err(error) => DatabaseStatusDto::error(error.to_string()),
        }
    }

    pub fn activate_package(
        &self,
        app: &AppHandle,
        selected_path: PathBuf,
    ) -> DatabaseActivationResult {
        let selected_path_text = selected_path.to_string_lossy().into_owned();
        let result = (|| {
            let bytes = read_selected_package(&selected_path)?;
            let store_root = database_store_root(app).map_err(StoreErrorText)?;
            let store = ThreatDatabaseStore::open(store_root)?;
            let verifier = package_verifier().map_err(StoreErrorText)?;
            verify_current_trust_policy(&bytes, verifier)?;
            store.stage(&bytes, verifier)?;
            Ok::<DatabaseReleaseSummary, StoreErrorText>(store.activate(verifier)?)
        })();

        match result {
            Ok(summary) => {
                self.set_last_error(None);
                DatabaseActivationResult {
                    state: DatabaseActivationState::Activated,
                    selected_path: Some(selected_path_text),
                    summary: Some(summary),
                    error: None,
                    agent_restart_error: None,
                }
            }
            Err(error) => {
                let error = error.to_string();
                self.set_last_error(Some(error.clone()));
                DatabaseActivationResult {
                    state: DatabaseActivationState::Rejected,
                    selected_path: Some(selected_path_text),
                    summary: None,
                    error: Some(error),
                    agent_restart_error: None,
                }
            }
        }
    }

    pub fn activate_development_fixture(
        &self,
        app: &AppHandle,
        package_bytes: &[u8],
    ) -> DatabaseActivationResult {
        let source = "embedded://development-sample-1.etdb".to_owned();
        let result = (|| {
            if DATABASE_TRUST_CHANNEL != "development" {
                return Err(StoreErrorText(
                    "the harmless fixture is available only in development builds / zararsız fixture yalnızca geliştirme derlemelerinde kullanılabilir".to_owned(),
                ));
            }

            let verifier = package_verifier().map_err(StoreErrorText)?;
            let fixture = verify_current_trust_policy(package_bytes, verifier)?;
            let store_root = database_store_root(app).map_err(StoreErrorText)?;
            let store = ThreatDatabaseStore::open(store_root)?;
            match store.load_active(verifier) {
                Ok(active) if active.package_sha256 == fixture.package_sha256 => {
                    Ok(verified_release_summary(&active))
                }
                Ok(_) => Err(StoreErrorText(
                    "a different database is already active; the harmless fixture did not replace it / farklı bir veritabanı zaten etkin; zararsız fixture onun yerini almadı".to_owned(),
                )),
                Err(StoreError::NoActivePackage) => {
                    store.stage(package_bytes, verifier)?;
                    Ok(store.activate(verifier)?)
                }
                Err(error) => Err(StoreErrorText::from(error)),
            }
        })();

        match result {
            Ok(summary) => {
                self.set_last_error(None);
                DatabaseActivationResult {
                    state: DatabaseActivationState::Activated,
                    selected_path: Some(source),
                    summary: Some(summary),
                    error: None,
                    agent_restart_error: None,
                }
            }
            Err(error) => {
                let error = error.to_string();
                self.set_last_error(Some(error.clone()));
                DatabaseActivationResult {
                    state: DatabaseActivationState::Rejected,
                    selected_path: Some(source),
                    summary: None,
                    error: Some(error),
                    agent_restart_error: None,
                }
            }
        }
    }

    fn set_last_error(&self, error: Option<String>) {
        let mut state = self.state.lock().expect("Database runtime lock poisoned");
        state.last_error = error;
    }
}

impl DatabaseStatusDto {
    fn error(error: String) -> Self {
        Self {
            state: DatabaseStateDto::Error,
            version: None,
            release_sequence: None,
            package_sha256: None,
            signature_count: 0,
            trust_mode: database_trust_mode(),
            public_key_fingerprint: public_key_fingerprint(),
            last_error: Some(error),
        }
    }
}

#[derive(Debug)]
struct StoreErrorText(String);

impl std::fmt::Display for StoreErrorText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl From<StoreError> for StoreErrorText {
    fn from(error: StoreError) -> Self {
        Self(error.to_string())
    }
}

pub async fn pick_database_package(app: AppHandle) -> Result<Option<PathBuf>, String> {
    let (tx, mut rx) = async_runtime::channel(1);
    app.dialog()
        .file()
        .set_title("Select Nazar threat database / Nazar tehdit veritabanı seçin")
        .add_filter("Nazar Threat Database", &["etdb", "json"])
        .pick_file(move |selection| {
            let _ = tx.blocking_send(selection);
        });

    let selection = rx
        .recv()
        .await
        .ok_or_else(|| "database file dialog closed unexpectedly".to_owned())?;

    selection
        .map(|file_path| {
            file_path
                .into_path()
                .map_err(|error| format!("invalid selected database path: {error}"))
        })
        .transpose()
}

pub fn cancelled_database_activation() -> DatabaseActivationResult {
    DatabaseActivationResult {
        state: DatabaseActivationState::CancelledByUser,
        selected_path: None,
        summary: None,
        error: None,
        agent_restart_error: None,
    }
}

pub fn database_store_root(app: &AppHandle) -> Result<PathBuf, String> {
    let app_data_root = application_data_root(app)?;

    let database_root = app_data_root.join("threat-database");
    ensure_safe_directory(&database_root, "threat database root")?;
    let channel_root = database_root.join(database_store_namespace());
    ensure_safe_directory(&channel_root, "threat database channel")?;
    Ok(channel_root)
}

/// Holds the settings of signature updates and, in `store`, what the Agent keeps. Asked for in
/// builds with signature updates only, because it makes the directories. The signatures are
/// hundreds of megabytes, so they lie in the same part of the profile as the scan history.
pub fn signature_update_root(app: &AppHandle) -> Result<PathBuf, String> {
    let signature_root = local_data_root(app)?.join("signatures");
    ensure_safe_directory(&signature_root, "signature root")?;
    let channel_root = signature_root.join(database_store_namespace());
    ensure_safe_directory(&channel_root, "signature channel")?;
    Ok(channel_root)
}

/// Whether an earlier build left signatures in the roaming part of the profile. They are neither
/// used nor deleted.
pub fn earlier_signature_root_exists(app: &AppHandle) -> bool {
    if !matches!(smoke_data_root(), Ok(None)) {
        return false;
    }
    match (app.path().app_data_dir(), app.path().app_local_data_dir()) {
        (Ok(earlier), Ok(present)) => earlier != present && earlier.join("signatures").is_dir(),
        _ => false,
    }
}

/// Where the content engine of a trial build makes the private directory of each run.
#[cfg(feature = "trial")]
pub fn scan_temp_root(app: &AppHandle) -> Result<PathBuf, String> {
    let temp_root = local_data_root(app)?.join("scan-temp");
    ensure_safe_directory(&temp_root, "scan temp root")?;
    Ok(temp_root)
}

/// Holds the records of past scans and their setting. They name files of this user, so where a
/// directory has its own rights nobody else may enter. On Windows it lies in the part of the
/// user's profile that a company network does not copy to a server.
pub fn scan_history_root(app: &AppHandle) -> Result<PathBuf, String> {
    let history_root = local_data_root(app)?.join("scan-history");
    ensure_safe_directory(&history_root, "scan history root")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&history_root, fs::Permissions::from_mode(0o700))
            .map_err(|error| format!("scan history root could not be made private: {error}"))?;
    }
    let channel_root = history_root.join(database_store_namespace());
    ensure_safe_directory(&channel_root, "scan history channel")?;
    Ok(channel_root)
}

pub fn development_fixture_cache_root(app: &AppHandle) -> Result<PathBuf, String> {
    if let Some(smoke_root) = smoke_data_root()? {
        let cache_root = smoke_root.join("cache");
        ensure_safe_directory(&cache_root, "isolated smoke cache directory")?;
        return Ok(cache_root);
    }

    let cache_root = app
        .path()
        .app_cache_dir()
        .map_err(|error| format!("application cache directory is unavailable: {error}"))?;
    fs::create_dir_all(&cache_root)
        .map_err(|error| format!("application cache directory could not be prepared: {error}"))?;
    ensure_safe_directory(&cache_root, "application cache directory")?;
    Ok(cache_root)
}

fn application_data_root(app: &AppHandle) -> Result<PathBuf, String> {
    data_root(app.path().app_data_dir())
}

fn local_data_root(app: &AppHandle) -> Result<PathBuf, String> {
    data_root(app.path().app_local_data_dir())
}

fn data_root(platform_directory: tauri::Result<PathBuf>) -> Result<PathBuf, String> {
    if let Some(smoke_root) = smoke_data_root()? {
        let data_root = smoke_root.join("data");
        ensure_safe_directory(&data_root, "isolated smoke data directory")?;
        return Ok(data_root);
    }

    let app_data_root = platform_directory
        .map_err(|error| format!("application data directory is unavailable: {error}"))?;
    fs::create_dir_all(&app_data_root)
        .map_err(|error| format!("application data directory could not be prepared: {error}"))?;
    ensure_safe_directory(&app_data_root, "application data directory")?;
    Ok(app_data_root)
}

fn smoke_data_root() -> Result<Option<PathBuf>, String> {
    smoke_data_root_from(env::var_os(SMOKE_DATA_ROOT_ENV))
}

fn smoke_data_root_from(setting: Option<OsString>) -> Result<Option<PathBuf>, String> {
    // A trial build belongs to a person, not to a test: no setting moves its data.
    if cfg!(feature = "trial") {
        return Ok(None);
    }
    let Some(value) = setting else {
        return Ok(None);
    };
    if DATABASE_TRUST_CHANNEL != "development" {
        return Err(format!(
            "{SMOKE_DATA_ROOT_ENV} is allowed only in development builds / {SMOKE_DATA_ROOT_ENV} yalnız geliştirme build'lerinde kullanılabilir"
        ));
    }

    let root = PathBuf::from(value);
    if !smoke_root_path_is_allowed(&root) {
        return Err(format!(
            "{SMOKE_DATA_ROOT_ENV} must be an absolute local path without traversal / {SMOKE_DATA_ROOT_ENV} traversal içermeyen mutlak yerel bir yol olmalıdır"
        ));
    }
    fs::create_dir_all(&root)
        .map_err(|error| format!("isolated smoke root could not be prepared: {error}"))?;
    ensure_safe_directory(&root, "isolated smoke root")?;
    Ok(Some(root))
}

fn smoke_root_path_is_allowed(path: &Path) -> bool {
    is_safe_absolute_smoke_root(path)
        && !path
            .components()
            .any(|component| matches!(component, Component::CurDir | Component::ParentDir))
}

#[cfg(windows)]
fn is_safe_absolute_smoke_root(path: &Path) -> bool {
    use std::path::Prefix;

    let mut components = path.components();
    matches!(
        components.next(),
        Some(Component::Prefix(prefix))
            if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))
    ) && matches!(components.next(), Some(Component::RootDir))
}

#[cfg(not(windows))]
fn is_safe_absolute_smoke_root(path: &Path) -> bool {
    path.is_absolute()
}

pub fn trusted_database_public_key_hex() -> &'static str {
    DATABASE_PUBLIC_KEY_HEX
}

pub fn trusted_database_package_sha256() -> Option<&'static str> {
    (DATABASE_TRUST_CHANNEL == "development").then_some(DEVELOPMENT_FIXTURE_PACKAGE_SHA256)
}

fn package_verifier() -> Result<PackageVerifier, String> {
    let public_key = decode_public_key(DATABASE_PUBLIC_KEY_HEX)?;
    PackageVerifier::new(public_key, 0).map_err(|error| error.to_string())
}

fn decode_public_key(value: &str) -> Result<[u8; 32], String> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err("invalid database public key".to_owned());
    }
    let mut key = [0_u8; 32];
    hex::decode_to_slice(value, &mut key).map_err(|_| "invalid database public key".to_owned())?;
    Ok(key)
}

fn public_key_fingerprint() -> String {
    DATABASE_PUBLIC_KEY_HEX[..16].to_owned()
}

pub fn database_trust_mode() -> DatabaseTrustModeDto {
    match DATABASE_TRUST_CHANNEL {
        "preview" => DatabaseTrustModeDto::Preview,
        "stable" => DatabaseTrustModeDto::Stable,
        _ => DatabaseTrustModeDto::DevelopmentDemo,
    }
}

fn database_store_namespace() -> &'static str {
    match database_trust_mode() {
        DatabaseTrustModeDto::DevelopmentDemo => "demo",
        DatabaseTrustModeDto::Preview => "preview",
        DatabaseTrustModeDto::Stable => "stable",
    }
}

fn ensure_safe_directory(path: &Path, description: &str) -> Result<(), String> {
    match fs::create_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)
                .map_err(|error| format!("{description} metadata is unavailable: {error}"))?;
            if metadata.is_dir() && !is_link_or_reparse_point(&metadata) {
                Ok(())
            } else {
                Err(format!(
                    "{description} is not a safe local directory / {description} güvenli bir yerel dizin değil"
                ))
            }
        }
        Err(error) => Err(format!("{description} could not be created: {error}")),
    }
}

fn verify_current_trust_policy(
    package_bytes: &[u8],
    verifier: PackageVerifier,
) -> Result<VerifiedDatabase, StoreErrorText> {
    let verified = verifier
        .verify_json(package_bytes)
        .map_err(|error| StoreErrorText(error.to_string()))?;
    verify_verified_trust_policy(&verified)?;
    Ok(verified)
}

fn verify_verified_trust_policy(verified: &VerifiedDatabase) -> Result<(), StoreErrorText> {
    if let Some(expected_sha256) = trusted_database_package_sha256()
        && verified.package_sha256_hex() != expected_sha256
    {
        return Err(StoreErrorText(
            "development demo builds accept only the pinned harmless fixture package / geliştirme demo derlemeleri yalnızca sabitlenmiş zararsız fixture paketini kabul eder".to_owned(),
        ));
    }
    Ok(())
}

fn verified_release_summary(verified: &VerifiedDatabase) -> DatabaseReleaseSummary {
    let summary = verified.database.summary();
    DatabaseReleaseSummary {
        version: summary
            .version
            .expect("verified databases always expose a version / doğrulanmış veritabanları her zaman sürüm bildirir"),
        release_sequence: verified.release_sequence,
        signature_count: summary.signature_count,
        package_sha256: verified.package_sha256_hex(),
    }
}

fn read_selected_package(path: &Path) -> Result<Vec<u8>, StoreErrorText> {
    let metadata = fs::symlink_metadata(path).map_err(|error| StoreErrorText(error.to_string()))?;
    if !metadata.is_file() || is_link_or_reparse_point(&metadata) {
        return Err(StoreErrorText(
            "selected database path is not a regular file".to_owned(),
        ));
    }
    if metadata.len() > MAX_SELECTED_PACKAGE_BYTES {
        return Err(StoreErrorText(
            "selected database package is too large".to_owned(),
        ));
    }

    let mut file = File::open(path).map_err(|error| StoreErrorText(error.to_string()))?;
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.by_ref()
        .take(MAX_SELECTED_PACKAGE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| StoreErrorText(error.to_string()))?;
    if bytes.len() as u64 > MAX_SELECTED_PACKAGE_BYTES {
        return Err(StoreErrorText(
            "selected database package is too large".to_owned(),
        ));
    }
    Ok(bytes)
}

#[cfg(windows)]
pub fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
pub fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::{
        DATABASE_PUBLIC_KEY_HEX, DATABASE_TRUST_CHANNEL, DEVELOPMENT_FIXTURE_PACKAGE_SHA256,
        DatabaseActivationState, cancelled_database_activation, decode_public_key,
        package_verifier, smoke_data_root_from, smoke_root_path_is_allowed,
        verify_current_trust_policy, verify_verified_trust_policy,
    };

    const DEVELOPMENT_PACKAGE: &[u8] =
        include_bytes!("../../examples/development/development-sample-1.etdb");

    #[test]
    fn cancelled_activation_has_no_summary() {
        let result = cancelled_database_activation();

        assert_eq!(result.state, DatabaseActivationState::CancelledByUser);
        assert!(result.summary.is_none());
    }

    #[test]
    fn public_key_decoder_is_strict() {
        assert!(
            decode_public_key("ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c")
                .is_ok()
        );
        assert!(decode_public_key("not-a-key").is_err());
    }

    #[test]
    fn smoke_root_requires_an_absolute_local_path_without_traversal() {
        #[cfg(windows)]
        {
            assert!(smoke_root_path_is_allowed(std::path::Path::new(
                r"C:\tmp\nazar-smoke"
            )));
            assert!(!smoke_root_path_is_allowed(std::path::Path::new(
                r"\\server\share\nazar-smoke"
            )));
            assert!(!smoke_root_path_is_allowed(std::path::Path::new(
                r"C:\tmp\..\normal-data"
            )));
        }
        #[cfg(not(windows))]
        {
            assert!(smoke_root_path_is_allowed(std::path::Path::new(
                "/tmp/nazar-smoke"
            )));
            assert!(!smoke_root_path_is_allowed(std::path::Path::new(
                "/tmp/../normal-data"
            )));
        }
        assert!(!smoke_root_path_is_allowed(std::path::Path::new(
            "relative-smoke-root"
        )));
    }

    #[test]
    fn a_trial_build_ignores_the_smoke_data_root() {
        assert_eq!(smoke_data_root_from(None), Ok(None));
        // Refused where the setting counts, not even looked at in a trial build.
        let relative = smoke_data_root_from(Some("relative-smoke-root".into()));
        if cfg!(feature = "trial") {
            assert_eq!(relative, Ok(None));
        } else {
            assert!(relative.is_err());
        }
    }

    #[test]
    fn development_trust_accepts_only_the_pinned_harmless_fixture() {
        let verifier = package_verifier().expect("configured verifier should be valid");
        if DATABASE_TRUST_CHANNEL != "development" {
            assert!(
                verify_current_trust_policy(DEVELOPMENT_PACKAGE, verifier).is_err(),
                "preview and stable keys must reject the development fixture"
            );
            return;
        }

        let verified = verify_current_trust_policy(DEVELOPMENT_PACKAGE, verifier)
            .expect("embedded development fixture should pass the pinned policy");

        assert_eq!(
            verified.package_sha256_hex(),
            DEVELOPMENT_FIXTURE_PACKAGE_SHA256
        );
        assert_eq!(DATABASE_PUBLIC_KEY_HEX.len(), 64);

        let mut directly_injected = verified.clone();
        directly_injected.package_sha256 = [0_u8; 32];
        assert!(
            verify_verified_trust_policy(&directly_injected).is_err(),
            "a different directly injected package identity must fail the demo policy"
        );

        let mut modified = DEVELOPMENT_PACKAGE.to_vec();
        modified.push(b'\n');
        assert!(verify_current_trust_policy(&modified, verifier).is_err());
    }
}
