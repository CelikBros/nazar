use ergenekon_threat_db::{
    DatabaseReleaseSummary, PackageVerifier, StoreError, ThreatDatabaseStore,
};
use serde::Serialize;
use std::{
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};
use tauri::{AppHandle, Manager, async_runtime};
use tauri_plugin_dialog::DialogExt;

const MAX_SELECTED_PACKAGE_BYTES: u64 = 256 * 1024 * 1024;
const DEVELOPMENT_DATABASE_PUBLIC_KEY_HEX: &str =
    "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";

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

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DatabaseTrustModeDto {
    Development,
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
                let summary = active.database.summary();
                DatabaseStatusDto {
                    state: DatabaseStateDto::Active,
                    version: summary.version,
                    release_sequence: Some(active.release_sequence),
                    package_sha256: Some(active.package_sha256_hex()),
                    signature_count: summary.signature_count,
                    trust_mode: DatabaseTrustModeDto::Development,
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
                trust_mode: DatabaseTrustModeDto::Development,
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
            trust_mode: DatabaseTrustModeDto::Development,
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
        .set_title("Select Ergenekon threat database / Ergenekon tehdit veritabanı seçin")
        .add_filter("Ergenekon Threat Database", &["etdb", "json"])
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
    app.path()
        .app_data_dir()
        .map(|root| root.join("threat-database"))
        .map_err(|error| format!("application data directory is unavailable: {error}"))
}

pub fn trusted_database_public_key_hex() -> &'static str {
    DEVELOPMENT_DATABASE_PUBLIC_KEY_HEX
}

fn package_verifier() -> Result<PackageVerifier, String> {
    let public_key = decode_public_key(DEVELOPMENT_DATABASE_PUBLIC_KEY_HEX)?;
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
    DEVELOPMENT_DATABASE_PUBLIC_KEY_HEX[..16].to_owned()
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
fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::{DatabaseActivationState, cancelled_database_activation, decode_public_key};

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
}
