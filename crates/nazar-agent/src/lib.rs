mod batches;
mod content_engine;
mod examination;
#[cfg(windows)]
mod quick;
#[cfg(test)]
mod scan_tests;
mod signatures;
#[cfg(test)]
mod update_tests;

use batches::{BatchPlan, Phases};
use content_engine::ContentEngine;
use examination::{Examination, Progress};
use interprocess::local_socket::{
    GenericNamespaced, Listener, ListenerOptions, Stream, prelude::*,
};
use nazar_core::{CancellationToken, ScanError, ScanLimits, Scanner};
use nazar_protocol::{
    AgentRequest, AgentResponse, CancelScanRequest, CancellationResponse, EngineId, EngineReport,
    EngineStatus, ErrorCode, ErrorResponse, HealthResponse, MAX_PATH_BYTES,
    MAX_QUICK_SCAN_DURATION_MS, MAX_SCAN_DURATION_MS, PROTOCOL_VERSION, ProtocolError,
    RequestEnvelope, ResponseEnvelope, SESSION_TOKEN_HEX_BYTES, ScanPathRequest,
    ScanProgressResponse, ScanQuickRequest, SignatureSourceResponse,
    SignatureUpdateCancellationResponse, StartSignatureUpdateRequest, decode_request, read_frame,
    write_frame,
};
use nazar_threat_db::{
    ExactHashDatabase, PackageVerifier, StoreError, ThreatDatabaseStore, VerifiedDatabase,
};
use std::collections::HashMap;
use std::io::{self, BufReader};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    mpsc::{self, RecvTimeoutError},
};
use std::{
    thread,
    time::{Duration, Instant},
};
use thiserror::Error;

#[cfg(windows)]
use interprocess::os::windows::{
    local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor,
};
#[cfg(windows)]
use widestring::U16CString;

const INVALID_REQUEST_ID: &str = "invalid";
const MAX_ENDPOINT_BYTES: usize = 120;
const MAX_ACTIVE_SCANS: usize = 2;
const PROGRESS_EVENT_INTERVAL: Duration = Duration::from_millis(100);
/// While nothing changes the last progress is repeated, because the content engine is
/// silent while it loads its signatures and the desktop gives up after 10 seconds without news.
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("invalid endpoint name / geçersiz uç nokta adı")]
    InvalidEndpoint,
    #[error("invalid scan configuration / geçersiz tarama yapılandırması")]
    InvalidScanConfiguration,
    #[error("invalid session token / geçersiz oturum anahtarı")]
    InvalidSessionToken,
    #[error("IPC peer identity rejected / IPC eş kimliği reddedildi")]
    UnauthorizedPeer,
    #[error("invalid database public key / geçersiz veritabanı açık anahtarı")]
    InvalidDatabasePublicKey,
    #[error("invalid expected database package digest / geçersiz beklenen veritabanı paket özeti")]
    InvalidDatabasePackageDigest,
    #[error(
        "active database package does not match the trusted identity / etkin veritabanı paketi güvenilen kimlikle eşleşmiyor"
    )]
    UnexpectedDatabasePackage,
    #[error(transparent)]
    ThreatDatabase(#[from] StoreError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

#[derive(Debug, Clone)]
pub struct AgentSession {
    expected_token: String,
    database_identity: DatabaseIdentity,
    scanner: Scanner<Arc<ExactHashDatabase>>,
    max_reported_entries: usize,
    batch_plan: BatchPlan,
    #[cfg(windows)]
    surroundings: Arc<dyn quick::Surroundings>,
    #[cfg(windows)]
    quick_plan: batches::QuickPlan,
    content_engine: ContentEngine,
    active_scans: Arc<Mutex<HashMap<String, CancellationToken>>>,
}

#[derive(Debug, Clone)]
struct DatabaseIdentity {
    version: Option<String>,
    release_sequence: Option<u64>,
    package_sha256: Option<String>,
    signature_count: u64,
}

impl AgentSession {
    pub fn new(expected_token: String) -> Result<Self, AgentError> {
        Self::with_database(expected_token, ExactHashDatabase::empty_for_development())
    }

    pub fn with_database(
        expected_token: String,
        database: ExactHashDatabase,
    ) -> Result<Self, AgentError> {
        Self::with_database_identity(expected_token, database, None, None)
    }

    fn with_verified_database(
        expected_token: String,
        verified: VerifiedDatabase,
    ) -> Result<Self, AgentError> {
        let package_sha256 = verified.package_sha256_hex();
        Self::with_database_identity(
            expected_token,
            verified.database,
            Some(verified.release_sequence),
            Some(package_sha256),
        )
    }

    fn with_database_identity(
        expected_token: String,
        database: ExactHashDatabase,
        database_release_sequence: Option<u64>,
        database_package_sha256: Option<String>,
    ) -> Result<Self, AgentError> {
        if !is_valid_session_token(&expected_token) {
            return Err(AgentError::InvalidSessionToken);
        }
        let summary = database.summary();
        let database_identity = DatabaseIdentity {
            version: (summary.signature_count > 0)
                .then_some(summary.version)
                .flatten(),
            release_sequence: database_release_sequence,
            package_sha256: database_package_sha256,
            signature_count: summary.signature_count,
        };
        let database = Arc::new(database);
        let limits = ScanLimits {
            max_duration_ms: MAX_SCAN_DURATION_MS,
            ..ScanLimits::default()
        };
        let max_reported_entries = limits.max_reported_entries;
        let scanner = Scanner::new(Arc::clone(&database), limits)
            .map_err(|_| AgentError::InvalidScanConfiguration)?;
        Ok(Self {
            expected_token,
            database_identity,
            scanner,
            max_reported_entries,
            batch_plan: BatchPlan::default(),
            #[cfg(windows)]
            surroundings: Arc::new(quick::WindowsSurroundings),
            #[cfg(windows)]
            quick_plan: batches::QuickPlan::default(),
            content_engine: ContentEngine::not_configured(),
            active_scans: Arc::new(Mutex::new(HashMap::new())),
        })
    }

    fn with_content_engine(mut self, content_engine: ContentEngine) -> Self {
        self.content_engine = content_engine;
        self
    }

    pub fn handle(&self, request: RequestEnvelope) -> ResponseEnvelope {
        self.handle_with_progress(request, |_| {})
    }

    pub fn handle_with_progress<F>(
        &self,
        request: RequestEnvelope,
        mut progress: F,
    ) -> ResponseEnvelope
    where
        F: FnMut(ScanProgressResponse),
    {
        let request_id = validated_request_id(&request.request_id)
            .unwrap_or(INVALID_REQUEST_ID)
            .to_owned();

        if !constant_time_eq(
            self.expected_token.as_bytes(),
            request.session_token.as_bytes(),
        ) {
            return error_response(request_id, ErrorCode::Unauthorized);
        }

        if request.protocol_version != PROTOCOL_VERSION {
            return error_response(request_id, ErrorCode::UnsupportedProtocol);
        }

        match request.request {
            AgentRequest::Health => ResponseEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                response: AgentResponse::Health(HealthResponse {
                    agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                    protocol_version: PROTOCOL_VERSION,
                    platform: std::env::consts::OS.to_owned(),
                    database_version: self.database_identity.version.clone(),
                    database_release_sequence: self.database_identity.release_sequence,
                    database_package_sha256: self.database_identity.package_sha256.clone(),
                    signature_count: self.database_identity.signature_count,
                    content_engine: self.content_engine.health(),
                    signatures: self.content_engine.signature_health(),
                }),
            },
            AgentRequest::ScanPath(scan) => self.scan_path(request_id, scan, &mut progress),
            AgentRequest::ScanQuick(scan) => self.scan_quick(request_id, scan, &mut progress),
            AgentRequest::CancelScan(cancel) => self.cancel_scan(request_id, cancel),
            AgentRequest::StartSignatureUpdate(start) => {
                match self.start_signature_update(&start) {
                    Ok(response) => ResponseEnvelope {
                        protocol_version: PROTOCOL_VERSION,
                        request_id,
                        response,
                    },
                    Err(code) => error_response(request_id, code),
                }
            }
            AgentRequest::CancelSignatureUpdate => ResponseEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id,
                response: AgentResponse::SignatureUpdateCancellation(
                    SignatureUpdateCancellationResponse {
                        was_active: self.content_engine.cancel_update(),
                    },
                ),
            },
        }
    }

    /// The person's consent comes before every other question.
    fn start_signature_update(
        &self,
        start: &StartSignatureUpdateRequest,
    ) -> Result<AgentResponse, ErrorCode> {
        if !start.agreed {
            return Err(ErrorCode::SignatureUpdateNotAgreed);
        }
        self.content_engine
            .start_update()
            .map(AgentResponse::SignatureUpdateStarted)
    }

    fn scan_path<F>(
        &self,
        request_id: String,
        scan: ScanPathRequest,
        progress: &mut F,
    ) -> ResponseEnvelope
    where
        F: FnMut(ScanProgressResponse),
    {
        if validated_request_id(&scan.scan_id).is_none() || !is_valid_path(&scan.path) {
            return error_response(request_id, ErrorCode::InvalidPath);
        }
        if scan.max_duration_ms == 0 || scan.max_duration_ms > MAX_SCAN_DURATION_MS {
            return error_response(request_id, ErrorCode::InvalidRequest);
        }
        self.scan(request_id, &scan, |examination| examination.run(), progress)
    }

    /// The person's request names no place, and none is taken from it.
    #[cfg(windows)]
    fn scan_quick<F>(
        &self,
        request_id: String,
        scan: ScanQuickRequest,
        progress: &mut F,
    ) -> ResponseEnvelope
    where
        F: FnMut(ScanProgressResponse),
    {
        if validated_request_id(&scan.scan_id).is_none()
            || scan.max_duration_ms == 0
            || scan.max_duration_ms > MAX_QUICK_SCAN_DURATION_MS
        {
            return error_response(request_id, ErrorCode::InvalidRequest);
        }
        let scan = ScanPathRequest {
            scan_id: scan.scan_id,
            path: String::new(),
            max_duration_ms: scan.max_duration_ms,
            expected_signature_generation: scan.expected_signature_generation,
        };
        let run = |examination: &Examination<'_, _>| {
            examination.run_quick(self.surroundings.as_ref(), &self.quick_plan)
        };
        self.scan(request_id, &scan, run, progress)
    }

    #[cfg(not(windows))]
    fn scan_quick<F>(
        &self,
        request_id: String,
        scan: ScanQuickRequest,
        _progress: &mut F,
    ) -> ResponseEnvelope
    where
        F: FnMut(ScanProgressResponse),
    {
        let is_valid = validated_request_id(&scan.scan_id).is_some()
            && (1..=MAX_QUICK_SCAN_DURATION_MS).contains(&scan.max_duration_ms);
        error_response(
            request_id,
            if is_valid {
                ErrorCode::QuickScanUnavailable
            } else {
                ErrorCode::InvalidRequest
            },
        )
    }

    /// What every scan has around its examination. The path is empty in a quick one.
    fn scan<F>(
        &self,
        request_id: String,
        scan: &ScanPathRequest,
        run: impl FnOnce(
            &Examination<'_, Arc<ExactHashDatabase>>,
        ) -> Result<ResponseEnvelope, ErrorCode>
        + Send,
        progress: &mut F,
    ) -> ResponseEnvelope
    where
        F: FnMut(ScanProgressResponse),
    {
        let phases = Phases::new(Instant::now(), Duration::from_millis(scan.max_duration_ms));

        let cancellation = match self.register_scan(&scan.scan_id) {
            Ok(cancellation) => cancellation,
            Err(code) => return error_response(request_id, code),
        };
        let hold = match self.content_engine.hold(scan.expected_signature_generation) {
            Ok(hold) => hold,
            Err(code) => {
                self.unregister_scan(&scan.scan_id);
                return error_response(request_id, code);
            }
        };

        let state = Progress::new(ScanProgressResponse {
            scan_id: scan.scan_id.clone(),
            target: display_path(Path::new(&scan.path)),
            place: None,
            current_path: None,
            files_seen: 0,
            files_scanned: 0,
            bytes_scanned: 0,
        });
        progress(state.now());
        let examination = Examination {
            request_id: &request_id,
            target: Path::new(&scan.path),
            scanner: &self.scanner,
            database: &self.database_identity,
            content_engine: &self.content_engine,
            hold: &hold,
            cancellation: &cancellation,
            phases,
            plan: self.batch_plan,
            max_reported_entries: self.max_reported_entries,
            progress: &state,
        };
        let result = run_with_progress(|| run(&examination), &state, progress)
            .and_then(|result| result)
            .and_then(|response| {
                if cancellation.is_cancelled() {
                    Err(ErrorCode::ScanCancelled)
                } else {
                    Ok(response)
                }
            });
        self.unregister_scan(&scan.scan_id);

        result.unwrap_or_else(|code| error_response(request_id, code))
    }

    fn cancel_scan(&self, request_id: String, cancel: CancelScanRequest) -> ResponseEnvelope {
        if validated_request_id(&cancel.scan_id).is_none() {
            return error_response(request_id, ErrorCode::InvalidRequest);
        }

        let was_active = match self.active_scans.lock() {
            Ok(scans) => scans.get(&cancel.scan_id).is_some_and(|token| {
                token.cancel();
                true
            }),
            Err(_) => return error_response(request_id, ErrorCode::ScanFailed),
        };
        ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id,
            response: AgentResponse::CancellationRequested(CancellationResponse {
                scan_id: cancel.scan_id,
                was_active,
            }),
        }
    }

    fn register_scan(&self, scan_id: &str) -> Result<CancellationToken, ErrorCode> {
        let mut scans = self
            .active_scans
            .lock()
            .map_err(|_| ErrorCode::ScanFailed)?;
        if scans.len() >= MAX_ACTIVE_SCANS {
            return Err(ErrorCode::AgentBusy);
        }
        if scans.contains_key(scan_id) {
            return Err(ErrorCode::InvalidRequest);
        }

        let cancellation = CancellationToken::default();
        scans.insert(scan_id.to_owned(), cancellation.clone());
        Ok(cancellation)
    }

    fn unregister_scan(&self, scan_id: &str) {
        if let Ok(mut scans) = self.active_scans.lock() {
            scans.remove(scan_id);
        }
    }
}

/// Runs `work` on its own thread. Until it ends this one passes on every change of its progress, or
/// repeats the last one.
fn run_with_progress<T: Send>(
    work: impl FnOnce() -> T + Send,
    state: &Progress,
    send: &mut impl FnMut(ScanProgressResponse),
) -> Result<T, ErrorCode> {
    thread::scope(|scope| {
        let (running, ended) = mpsc::channel::<()>();
        let worker = thread::Builder::new()
            .name("nazar-examination".to_owned())
            .spawn_scoped(scope, move || {
                // Dropped at the end of the work, also by a panic.
                let _running = running;
                work()
            })
            .map_err(|_| ErrorCode::ScanFailed)?;
        let mut last = None;
        let mut sent_at = Instant::now();
        loop {
            let is_running = matches!(
                ended.recv_timeout(PROGRESS_EVENT_INTERVAL),
                Err(RecvTimeoutError::Timeout)
            );
            let now = state.now();
            let is_new = last.as_ref() != Some(&now);
            if is_new || (is_running && sent_at.elapsed() >= HEARTBEAT_INTERVAL) {
                last = Some(now.clone());
                sent_at = Instant::now();
                send(now);
            }
            if !is_running {
                break;
            }
        }
        worker.join().map_err(|_| ErrorCode::ScanFailed)
    })
}

/// Ends this process, with a running scanner or updater, when nobody holds the other end of its
/// standard input any more. The system closes that end however its holder ends; no process number
/// is needed, which could belong to another program by then.
pub fn end_with_input() -> io::Result<()> {
    thread::Builder::new()
        .name("nazar-desktop-watch".to_owned())
        .spawn(|| {
            let _ = io::copy(&mut io::stdin(), &mut io::sink());
            nazar_engine::clamav::end_all_programs();
            std::process::exit(0);
        })?;
    Ok(())
}

pub fn serve(endpoint: &str, session_token: String) -> Result<(), AgentError> {
    serve_session(endpoint, AgentSession::new(session_token)?)
}

pub fn serve_with_database_store(
    endpoint: &str,
    session_token: String,
    database_root: impl Into<PathBuf>,
    public_key_hex: &str,
    expected_package_sha256: Option<&str>,
) -> Result<(), AgentError> {
    let database = load_active_database(
        database_root.into(),
        public_key_hex,
        expected_package_sha256,
    )?;
    let session = match database {
        Some(verified) => AgentSession::with_verified_database(session_token, verified)?,
        None => AgentSession::new(session_token)?,
    };
    serve_session(endpoint, session)
}

fn serve_session(endpoint: &str, session: AgentSession) -> Result<(), AgentError> {
    serve_with_engine(endpoint, session, ContentEngine::from_environment)
}

fn serve_with_engine(
    endpoint: &str,
    session: AgentSession,
    content_engine: impl FnOnce() -> ContentEngine,
) -> Result<(), AgentError> {
    let listener = create_listener(endpoint)?;
    // The check of the engine goes on in the background, so health is answered at once.
    let session = Arc::new(session.with_content_engine(content_engine()));

    loop {
        let stream = listener.accept()?;
        if let Err(error) = validate_peer(&stream) {
            eprintln!("Rejected Agent IPC peer / Agent IPC eşi reddedildi: {error}");
            continue;
        }
        let session = Arc::clone(&session);
        if let Err(error) = thread::Builder::new()
            .name("nazar-ipc".to_owned())
            .spawn(move || {
                if let Err(error) = handle_connection(stream, &session) {
                    eprintln!("Agent IPC error / Agent IPC hatası: {error}");
                }
            })
        {
            eprintln!(
                "Agent IPC worker start error / Agent IPC iş parçacığı başlatma hatası: {error}"
            );
        }
    }
}

fn load_active_database(
    database_root: PathBuf,
    public_key_hex: &str,
    expected_package_sha256: Option<&str>,
) -> Result<Option<VerifiedDatabase>, AgentError> {
    let public_key = decode_public_key(public_key_hex)?;
    let expected_package_sha256 = expected_package_sha256
        .map(decode_package_sha256)
        .transpose()?;
    let verifier =
        PackageVerifier::new(public_key, 0).map_err(|_| AgentError::InvalidDatabasePublicKey)?;
    let store = ThreatDatabaseStore::open(database_root)?;
    match store.load_active(verifier) {
        Ok(verified)
            if expected_package_sha256
                .is_some_and(|expected| verified.package_sha256 != expected) =>
        {
            Err(AgentError::UnexpectedDatabasePackage)
        }
        Ok(verified) => Ok(Some(verified)),
        Err(StoreError::NoActivePackage) => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn decode_package_sha256(package_sha256_hex: &str) -> Result<[u8; 32], AgentError> {
    if package_sha256_hex.len() != 64
        || !package_sha256_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AgentError::InvalidDatabasePackageDigest);
    }

    let mut package_sha256 = [0_u8; 32];
    hex::decode_to_slice(package_sha256_hex, &mut package_sha256)
        .map_err(|_| AgentError::InvalidDatabasePackageDigest)?;
    Ok(package_sha256)
}

fn decode_public_key(public_key_hex: &str) -> Result<[u8; 32], AgentError> {
    if public_key_hex.len() != 64
        || !public_key_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AgentError::InvalidDatabasePublicKey);
    }
    let mut key = [0_u8; 32];
    hex::decode_to_slice(public_key_hex, &mut key)
        .map_err(|_| AgentError::InvalidDatabasePublicKey)?;
    Ok(key)
}

fn create_listener(endpoint: &str) -> Result<Listener, AgentError> {
    validate_endpoint(endpoint)?;
    let name = endpoint.to_ns_name::<GenericNamespaced>()?;
    let options = ListenerOptions::new().name(name);
    #[cfg(windows)]
    let options = options.security_descriptor(current_owner_security_descriptor()?);
    Ok(options.create_sync()?)
}

#[cfg(windows)]
fn current_owner_security_descriptor() -> Result<SecurityDescriptor, AgentError> {
    const SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)";
    let value = U16CString::from_str(SDDL).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("invalid built-in SDDL / geçersiz yerleşik SDDL: {error}"),
        )
    })?;
    Ok(SecurityDescriptor::deserialize(&value)?)
}

#[cfg(windows)]
fn validate_peer(stream: &Stream) -> Result<(), AgentError> {
    let peer_pid = stream
        .peer_creds()?
        .pid()
        .ok_or(AgentError::UnauthorizedPeer)?;
    if windows_peer_has_same_user(peer_pid)? {
        Ok(())
    } else {
        Err(AgentError::UnauthorizedPeer)
    }
}

#[cfg(unix)]
fn validate_peer(stream: &Stream) -> Result<(), AgentError> {
    let peer_user = stream
        .peer_creds()?
        .euid()
        .ok_or(AgentError::UnauthorizedPeer)?;
    // SAFETY: geteuid has no pointer arguments or caller preconditions. / GÜVENLİK: geteuid işaretçi argümanı veya önkoşul taşımaz.
    let current_user = unsafe { libc::geteuid() };
    if peer_user == current_user {
        Ok(())
    } else {
        Err(AgentError::UnauthorizedPeer)
    }
}

#[cfg(not(any(windows, unix)))]
fn validate_peer(_stream: &Stream) -> Result<(), AgentError> {
    Err(AgentError::UnauthorizedPeer)
}

#[cfg(windows)]
fn windows_peer_has_same_user(peer_pid: u32) -> Result<bool, AgentError> {
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    // SAFETY: OpenProcess receives a PID reported by the connected named pipe and no raw pointers. / GÜVENLİK: OpenProcess bağlı named pipe tarafından bildirilen PID'yi alır ve ham işaretçi kullanmaz.
    let peer_process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, peer_pid) };
    if peer_process.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    let peer_process = WindowsHandle(peer_process);

    // SAFETY: GetCurrentProcess returns a process pseudo-handle valid for token queries. / GÜVENLİK: GetCurrentProcess token sorguları için geçerli bir süreç sözde tutamacı döndürür.
    let current_user = process_user_token(unsafe { GetCurrentProcess() })?;
    let peer_user = process_user_token(peer_process.0)?;
    let current_sid = token_user_sid(&current_user)?;
    let peer_sid = token_user_sid(&peer_user)?;

    // SAFETY: both SID pointers refer to TOKEN_USER buffers that stay alive for this call. / GÜVENLİK: iki SID işaretçisi de bu çağrı boyunca yaşayan TOKEN_USER tamponlarına aittir.
    Ok(unsafe { windows_sys::Win32::Security::EqualSid(current_sid, peer_sid) } != 0)
}

#[cfg(windows)]
struct WindowsHandle(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for WindowsHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: this wrapper uniquely owns the non-null Windows handle. / GÜVENLİK: bu sarmalayıcı null olmayan Windows tutamacını tekil olarak sahiplenir.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn process_user_token(
    process: windows_sys::Win32::Foundation::HANDLE,
) -> Result<Vec<usize>, AgentError> {
    use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_QUERY, TokenUser};
    use windows_sys::Win32::System::Threading::OpenProcessToken;

    let mut token = std::ptr::null_mut();
    // SAFETY: token is a valid out pointer and process is a live process handle or pseudo-handle. / GÜVENLİK: token geçerli bir çıkış işaretçisidir; process canlı süreç tutamacı veya sözde tutamaçtır.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    let token = WindowsHandle(token);
    let mut required = 0_u32;
    // SAFETY: the first query intentionally supplies a null buffer to obtain the required size. / GÜVENLİK: ilk sorgu gerekli boyutu almak için bilerek null tampon verir.
    unsafe {
        GetTokenInformation(token.0, TokenUser, std::ptr::null_mut(), 0, &mut required);
    }
    if required == 0 {
        return Err(io::Error::last_os_error().into());
    }

    let word_size = std::mem::size_of::<usize>();
    let word_count = (required as usize).div_ceil(word_size);
    let mut buffer = vec![0_usize; word_count];
    // SAFETY: buffer is aligned and has at least the byte length returned by the size query. / GÜVENLİK: tampon hizalıdır ve boyut sorgusunun döndürdüğü bayt uzunluğuna sahiptir.
    if unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            required,
            &mut required,
        )
    } == 0
    {
        return Err(io::Error::last_os_error().into());
    }
    Ok(buffer)
}

#[cfg(windows)]
fn token_user_sid(buffer: &[usize]) -> Result<*mut core::ffi::c_void, AgentError> {
    use windows_sys::Win32::Security::{IsValidSid, TOKEN_USER};

    if buffer.is_empty() {
        return Err(AgentError::UnauthorizedPeer);
    }
    // SAFETY: process_user_token creates an aligned buffer containing a successful TOKEN_USER query. / GÜVENLİK: process_user_token başarılı TOKEN_USER sorgusunu içeren hizalı bir tampon oluşturur.
    let sid = unsafe { (*(buffer.as_ptr().cast::<TOKEN_USER>())).User.Sid };
    // SAFETY: SID points inside the live TOKEN_USER buffer. / GÜVENLİK: SID yaşayan TOKEN_USER tamponunun içini gösterir.
    if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
        Err(AgentError::UnauthorizedPeer)
    } else {
        Ok(sid)
    }
}

#[cfg(test)]
fn serve_once(endpoint: &str, session_token: String) -> Result<(), AgentError> {
    let session = AgentSession::new(session_token)?;
    let listener = create_listener(endpoint)?;
    let stream = listener.accept()?;
    validate_peer(&stream)?;
    handle_connection(stream, &session)
}

fn handle_connection(stream: Stream, session: &AgentSession) -> Result<(), AgentError> {
    let mut connection = BufReader::new(stream);

    loop {
        let frame = match read_frame(&mut connection) {
            Ok(Some(frame)) => frame,
            Ok(None) => return Ok(()),
            Err(ProtocolError::FrameTooLarge) => {
                let response =
                    error_response(INVALID_REQUEST_ID.to_owned(), ErrorCode::FrameTooLarge);
                write_frame(connection.get_mut(), &response)?;
                return Ok(());
            }
            Err(error) => return Err(error.into()),
        };

        let response = match decode_request(&frame) {
            Ok(request) => {
                let request_id = validated_request_id(&request.request_id)
                    .unwrap_or(INVALID_REQUEST_ID)
                    .to_owned();
                let mut progress_write_error = None;
                let response = session.handle_with_progress(request, |progress| {
                    if progress_write_error.is_none() {
                        let update = ResponseEnvelope {
                            protocol_version: PROTOCOL_VERSION,
                            request_id: request_id.clone(),
                            response: AgentResponse::ScanProgress(progress),
                        };
                        if let Err(error) = write_frame(connection.get_mut(), &update) {
                            progress_write_error = Some(error);
                        }
                    }
                });
                if let Some(error) = progress_write_error {
                    return Err(error.into());
                }
                response
            }
            Err(_) => error_response(INVALID_REQUEST_ID.to_owned(), ErrorCode::InvalidRequest),
        };
        write_frame(connection.get_mut(), &response)?;
    }
}

fn error_response(request_id: String, code: ErrorCode) -> ResponseEnvelope {
    ResponseEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        response: AgentResponse::Error(ErrorResponse { code }),
    }
}

fn scan_error_code(error: &ScanError) -> ErrorCode {
    match error {
        ScanError::Cancelled => ErrorCode::ScanCancelled,
        ScanError::TimedOut => ErrorCode::ScanTimedOut,
        ScanError::FileTooLarge { .. } => ErrorCode::ScanLimitExceeded,
        ScanError::RootLinkOrReparsePoint
        | ScanError::UnsupportedRootPath
        | ScanError::UnsupportedRootType => ErrorCode::InvalidPath,
        ScanError::CloudOnly
        | ScanError::FileChanged
        | ScanError::InvalidLimits
        | ScanError::Io { .. } => ErrorCode::ScanFailed,
    }
}

/// The exact-hash engine always runs; the walker reads and looks up every file.
fn hash_engine_report(database_identity: &DatabaseIdentity) -> EngineReport {
    EngineReport {
        id: EngineId::NazarHash,
        program_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
        signature_sources: database_identity
            .package_sha256
            .iter()
            .map(|digest| SignatureSourceResponse {
                name: "etdb".to_owned(),
                identity: format!("sha256:{digest}"),
            })
            .collect(),
        signature_generation: None,
        signatures_built_at: None,
        status: EngineStatus::Ran,
    }
}

fn display_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn validate_endpoint(endpoint: &str) -> Result<(), AgentError> {
    let valid = endpoint.starts_with("nazar-")
        && endpoint.len() <= MAX_ENDPOINT_BYTES
        && endpoint
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');

    if valid {
        Ok(())
    } else {
        Err(AgentError::InvalidEndpoint)
    }
}

fn is_valid_session_token(token: &str) -> bool {
    token.len() == SESSION_TOKEN_HEX_BYTES
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_valid_path(path: &str) -> bool {
    !path.is_empty() && path.len() <= MAX_PATH_BYTES && !path.contains('\0')
}

fn validated_request_id(request_id: &str) -> Option<&str> {
    let valid = !request_id.is_empty()
        && request_id.len() <= nazar_protocol::MAX_REQUEST_ID_BYTES
        && request_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    valid.then_some(request_id)
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }

    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        })
        == 0
}

#[cfg(test)]
mod tests {
    use super::{AgentSession, serve_once, validate_endpoint};
    use nazar_ipc_client::AgentClient;
    use nazar_protocol::{
        AgentRequest, AgentResponse, CancelScanRequest, ErrorCode, MAX_SCAN_DURATION_MS,
        PROTOCOL_VERSION, RequestEnvelope, ScanPathRequest,
    };
    use nazar_threat_db::{
        ExactHashDatabase, ExactHashRecord, PackageVerifier, SourceReference, ThreatDatabaseStore,
    };
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;
    use tempfile::tempdir;

    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DEVELOPMENT_PUBLIC_KEY_HEX: &str =
        "ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c";
    const DEVELOPMENT_PACKAGE_SHA256: &str =
        "ca95dd1b0d2bd7778ee44a8b5cb28f6ded8ac7a1cd4be8fe6ca7bff7ee0b312e";
    const DEVELOPMENT_PACKAGE: &[u8] =
        include_bytes!("../../../examples/development/development-sample-1.etdb");
    const DEVELOPMENT_SAMPLE_FILE: &[u8] =
        include_bytes!("../../../examples/development/sample-scan-file.txt");
    static ENDPOINT_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn request(token: &str, protocol_version: u16) -> RequestEnvelope {
        RequestEnvelope {
            protocol_version,
            request_id: "test-request".to_owned(),
            session_token: token.to_owned(),
            request: AgentRequest::Health,
        }
    }

    #[test]
    fn authenticated_health_request_returns_agent_status() {
        let session = AgentSession::new(TOKEN.to_owned()).expect("token should be valid");
        let response = session.handle(request(TOKEN, PROTOCOL_VERSION));

        assert!(matches!(response.response, AgentResponse::Health(_)));
    }

    #[test]
    fn incorrect_token_is_rejected() {
        let session = AgentSession::new(TOKEN.to_owned()).expect("token should be valid");
        let response = session.handle(request(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            PROTOCOL_VERSION,
        ));

        assert!(matches!(
            response.response,
            AgentResponse::Error(error) if error.code == ErrorCode::Unauthorized
        ));
    }

    #[test]
    fn unsupported_protocol_is_rejected() {
        let session = AgentSession::new(TOKEN.to_owned()).expect("token should be valid");
        for version in [PROTOCOL_VERSION - 1, PROTOCOL_VERSION + 1] {
            let response = session.handle(request(TOKEN, version));
            assert!(matches!(
                response.response,
                AgentResponse::Error(error) if error.code == ErrorCode::UnsupportedProtocol
            ));
        }
    }

    #[test]
    fn endpoint_names_are_narrowly_validated() {
        assert!(validate_endpoint("nazar-agent-123").is_ok());
        assert!(validate_endpoint("other-agent").is_err());
        assert!(validate_endpoint("nazar-agent/../../bad").is_err());
    }

    #[cfg(windows)]
    #[test]
    fn windows_pipe_descriptor_has_no_everyone_access() {
        use interprocess::os::windows::security_descriptor::AsSecurityDescriptorExt;
        use windows_sys::Win32::Security::DACL_SECURITY_INFORMATION;

        let descriptor = super::current_owner_security_descriptor()
            .expect("security descriptor should be created");
        let sddl = descriptor
            .serialize(DACL_SECURITY_INFORMATION, |value| value.to_string_lossy())
            .expect("security descriptor should serialize");

        assert!(sddl.contains("OW"));
        assert!(!sddl.contains("WD"));
    }

    #[test]
    fn local_ipc_health_round_trip_works() {
        let endpoint = format!(
            "nazar-agent-test-{}-{}",
            std::process::id(),
            ENDPOINT_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let server_endpoint = endpoint.clone();
        let server = thread::spawn(move || serve_once(&server_endpoint, TOKEN.to_owned()));

        let mut response = None;
        for _ in 0..50 {
            let client = AgentClient::new(endpoint.clone(), TOKEN.to_owned(), None)
                .expect("client should be valid");
            match client.health() {
                Ok(value) => {
                    response = Some(value);
                    break;
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }

        assert!(matches!(
            response
                .expect("Agent should answer within the retry window")
                .response,
            AgentResponse::Health(_)
        ));
        server
            .join()
            .expect("Agent thread should not panic")
            .expect("Agent should serve one connection");
    }

    #[test]
    fn local_ipc_scan_streams_progress_before_completion() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("progress.bin");
        fs::write(&path, vec![3_u8; 256 * 1024]).expect("fixture should be written");
        let endpoint = format!(
            "nazar-agent-test-{}-{}",
            std::process::id(),
            ENDPOINT_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let server_endpoint = endpoint.clone();
        let server = thread::spawn(move || serve_once(&server_endpoint, TOKEN.to_owned()));

        let mut response = None;
        let mut progress = Vec::new();
        for _ in 0..50 {
            let client = AgentClient::new(endpoint.clone(), TOKEN.to_owned(), None)
                .expect("client should be valid");
            match client.scan_path_with_progress(
                "progress-scan".to_owned(),
                path.to_string_lossy().into_owned(),
                |update| progress.push(update),
            ) {
                Ok(value) => {
                    response = Some(value);
                    break;
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }

        assert!(matches!(
            response
                .expect("Agent should answer within the retry window")
                .response,
            AgentResponse::ScanCompleted(_)
        ));
        let last = progress.last().expect("Agent should stream progress");
        let registration = progress
            .first()
            .expect("Agent should acknowledge scan registration");
        assert!(progress.len() >= 2);
        assert!(registration.current_path.is_none());
        assert_eq!(registration.files_seen, 0);
        assert_eq!(registration.files_scanned, 0);
        assert_eq!(registration.bytes_scanned, 0);
        assert_eq!(last.scan_id, "progress-scan");
        assert_eq!(last.files_scanned, 1);
        assert_eq!(last.bytes_scanned, 256 * 1024);
        server
            .join()
            .expect("Agent thread should not panic")
            .expect("Agent should serve one connection");
    }

    #[test]
    fn scan_request_uses_the_agent_threat_database() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("synthetic.bin");
        fs::write(&path, b"a").expect("fixture should be written");
        let database = ExactHashDatabase::from_records(
            "test-1",
            [ExactHashRecord {
                sha256: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"
                    .to_owned(),
                signature_id: "test.synthetic.1".to_owned(),
                threat_name: "Synthetic.Test.Detection".to_owned(),
                source: SourceReference {
                    source_id: "test-fixture".to_owned(),
                    source_record_id: "synthetic-a".to_owned(),
                },
            }],
        )
        .expect("database should be valid");
        let session = AgentSession::with_database(TOKEN.to_owned(), database)
            .expect("session should be created");
        let response = session.handle(RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "scan-test".to_owned(),
            session_token: TOKEN.to_owned(),
            request: AgentRequest::ScanPath(ScanPathRequest {
                scan_id: "scan-test".to_owned(),
                path: path.to_string_lossy().into_owned(),
                max_duration_ms: MAX_SCAN_DURATION_MS,
                expected_signature_generation: None,
            }),
        });

        assert!(matches!(
            response.response,
            AgentResponse::ScanCompleted(report) if report.findings.len() == 1
        ));
    }

    #[test]
    fn agent_loads_and_scans_with_the_development_fixture() {
        let directory = tempdir().expect("temporary directory should be created");
        let store = ThreatDatabaseStore::open(directory.path().join("database"))
            .expect("database store should open");
        let mut public_key = [0_u8; 32];
        hex::decode_to_slice(DEVELOPMENT_PUBLIC_KEY_HEX, &mut public_key)
            .expect("development public key should decode");
        let verifier = PackageVerifier::new(public_key, 0).expect("verifier should be created");
        store
            .stage(DEVELOPMENT_PACKAGE, verifier)
            .expect("package should stage");
        store.activate(verifier).expect("package should activate");

        assert!(matches!(
            super::load_active_database(
                directory.path().join("database"),
                DEVELOPMENT_PUBLIC_KEY_HEX,
                Some("0000000000000000000000000000000000000000000000000000000000000000"),
            ),
            Err(super::AgentError::UnexpectedDatabasePackage)
        ));

        let database = super::load_active_database(
            directory.path().join("database"),
            DEVELOPMENT_PUBLIC_KEY_HEX,
            Some(DEVELOPMENT_PACKAGE_SHA256),
        )
        .expect("active database should load")
        .expect("active database should be present");
        let expected_release_sequence = database.release_sequence;
        let expected_package_sha256 = database.package_sha256_hex();
        let path = directory.path().join("sample-scan-file.txt");
        fs::write(&path, DEVELOPMENT_SAMPLE_FILE).expect("fixture should be written");
        let session = AgentSession::with_verified_database(TOKEN.to_owned(), database)
            .expect("session should be created");

        let health = session.handle(request(TOKEN, PROTOCOL_VERSION));
        assert!(matches!(
            health.response,
            AgentResponse::Health(health)
                if health.database_release_sequence == Some(expected_release_sequence)
                    && health.database_package_sha256.as_deref()
                        == Some(expected_package_sha256.as_str())
        ));

        let response = session.handle(RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "development-fixture".to_owned(),
            session_token: TOKEN.to_owned(),
            request: AgentRequest::ScanPath(ScanPathRequest {
                scan_id: "development-fixture".to_owned(),
                path: path.to_string_lossy().into_owned(),
                max_duration_ms: MAX_SCAN_DURATION_MS,
                expected_signature_generation: None,
            }),
        });

        assert!(matches!(
            response.response,
            AgentResponse::ScanCompleted(report)
                if report.findings.len() == 1
                    && report.findings[0].rule_name == "Development.Sample.Detection"
                    && report.database_version.as_deref() == Some("development-sample-1")
                    && report.database_release_sequence == Some(expected_release_sequence)
                    && report.database_package_sha256.as_deref()
                        == Some(expected_package_sha256.as_str())
                    && report.signature_count == 1
        ));
    }

    #[test]
    fn scan_duration_limit_produces_an_explicit_timeout_error() {
        let session = AgentSession::new(TOKEN.to_owned()).expect("session should be created");
        let response = session.handle_with_progress(
            RequestEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id: "timeout-test".to_owned(),
                session_token: TOKEN.to_owned(),
                request: AgentRequest::ScanPath(ScanPathRequest {
                    scan_id: "timeout-test".to_owned(),
                    path: "does-not-need-to-exist".to_owned(),
                    max_duration_ms: 1,
                    expected_signature_generation: None,
                }),
            },
            |_| thread::sleep(Duration::from_millis(10)),
        );

        assert!(matches!(
            response.response,
            AgentResponse::Error(error) if error.code == ErrorCode::ScanTimedOut
        ));
    }

    #[test]
    fn invalid_scan_duration_is_rejected_before_registration() {
        let session = AgentSession::new(TOKEN.to_owned()).expect("session should be created");
        let response = session.handle(RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "invalid-duration".to_owned(),
            session_token: TOKEN.to_owned(),
            request: AgentRequest::ScanPath(ScanPathRequest {
                scan_id: "invalid-duration".to_owned(),
                path: "fixture.bin".to_owned(),
                max_duration_ms: 0,
                expected_signature_generation: None,
            }),
        });

        assert!(matches!(
            response.response,
            AgentResponse::Error(error) if error.code == ErrorCode::InvalidRequest
        ));
        assert!(
            session
                .active_scans
                .lock()
                .expect("active scan map should be available")
                .is_empty()
        );
    }

    #[test]
    fn cancellation_request_reaches_an_active_scan_token() {
        let session = AgentSession::new(TOKEN.to_owned()).expect("session should be created");
        let token = session
            .register_scan("active-scan")
            .expect("scan should be registered");
        let response = session.handle(RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "cancel-test".to_owned(),
            session_token: TOKEN.to_owned(),
            request: AgentRequest::CancelScan(CancelScanRequest {
                scan_id: "active-scan".to_owned(),
            }),
        });

        assert!(token.is_cancelled());
        assert!(matches!(
            response.response,
            AgentResponse::CancellationRequested(cancelled) if cancelled.was_active
        ));
    }
}
