use interprocess::{
    ConnectWaitMode,
    local_socket::{ConnectOptions, GenericNamespaced, Stream, prelude::*},
};
use nazar_protocol::{
    AgentRequest, AgentResponse, CancelScanRequest, MAX_FRAME_BYTES, MAX_PATH_BYTES,
    MAX_QUICK_SCAN_DURATION_MS, MAX_REQUEST_ID_BYTES, MAX_SCAN_DURATION_MS,
    MAX_SIGNATURE_DATABASES, PROTOCOL_VERSION, ProtocolError, RequestEnvelope, ResponseEnvelope,
    SESSION_TOKEN_HEX_BYTES, ScanPathRequest, ScanProgressResponse, ScanQuickRequest,
    StartSignatureUpdateRequest,
};
#[cfg(any(unix, test))]
use std::io::Write;
use std::io::{self, Read};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use thiserror::Error;

const MAX_ENDPOINT_BYTES: usize = 120;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(250);
const WRITE_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum silence between Agent response frames, in milliseconds.
/// Agent yanıt çerçeveleri arasındaki en uzun sessizlik süresi, milisaniye cinsinden.
pub const RESPONSE_IDLE_TIMEOUT_MS: u64 = 10_000;
const RESPONSE_IDLE_TIMEOUT: Duration = Duration::from_millis(RESPONSE_IDLE_TIMEOUT_MS);
const CONTROL_OPERATION_TIMEOUT: Duration = Duration::from_secs(3);
/// How long after the limit of a scan its report still counts. The Agent ends the work earlier and
/// writes the report in time; this is for a disk or a network that keeps it waiting.
/// Tarama sınırından sonra raporun ne kadar süre daha geçerli sayılacağı, milisaniye cinsinden.
pub const SCAN_REPORT_GRACE_MS: u64 = 25_000;
const SCAN_TRANSPORT_GRACE_MS: u64 = SCAN_REPORT_GRACE_MS + 5_000;
/// Default full-scan transport deadline, in milliseconds.
/// Varsayılan tam tarama taşıma süre sınırı, milisaniye cinsinden.
pub const SCAN_OPERATION_TIMEOUT_MS: u64 = MAX_SCAN_DURATION_MS + SCAN_TRANSPORT_GRACE_MS;
const SCAN_TRANSPORT_GRACE: Duration = Duration::from_millis(SCAN_TRANSPORT_GRACE_MS);
const IO_RETRY_WAIT: Duration = Duration::from_millis(2);
static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct AgentClient {
    endpoint: String,
    session_token: String,
    expected_server_pid: Option<u32>,
    timeouts: ClientTimeouts,
}

#[derive(Debug, Clone, Copy)]
struct ClientTimeouts {
    connect: Duration,
    write: Duration,
    response_idle: Duration,
    control_operation: Duration,
    scan_transport_grace: Duration,
    retry_wait: Duration,
}

impl Default for ClientTimeouts {
    fn default() -> Self {
        Self {
            connect: CONNECT_TIMEOUT,
            write: WRITE_TIMEOUT,
            response_idle: RESPONSE_IDLE_TIMEOUT,
            control_operation: CONTROL_OPERATION_TIMEOUT,
            scan_transport_grace: SCAN_TRANSPORT_GRACE,
            retry_wait: IO_RETRY_WAIT,
        }
    }
}

impl ClientTimeouts {
    fn operation_timeout(self, request: &AgentRequest) -> Duration {
        match request {
            AgentRequest::ScanPath(ScanPathRequest {
                max_duration_ms, ..
            })
            | AgentRequest::ScanQuick(ScanQuickRequest {
                max_duration_ms, ..
            }) => Duration::from_millis(*max_duration_ms).saturating_add(self.scan_transport_grace),
            AgentRequest::Health
            | AgentRequest::CancelScan(_)
            | AgentRequest::StartSignatureUpdate(_)
            | AgentRequest::CancelSignatureUpdate => self.control_operation,
        }
    }
}

impl AgentClient {
    pub fn new(
        endpoint: String,
        session_token: String,
        expected_server_pid: Option<u32>,
    ) -> Result<Self, ClientError> {
        Self::new_with_timeouts(
            endpoint,
            session_token,
            expected_server_pid,
            ClientTimeouts::default(),
        )
    }

    fn new_with_timeouts(
        endpoint: String,
        session_token: String,
        expected_server_pid: Option<u32>,
        timeouts: ClientTimeouts,
    ) -> Result<Self, ClientError> {
        validate_endpoint(&endpoint)?;
        validate_session_token(&session_token)?;
        Ok(Self {
            endpoint,
            session_token,
            expected_server_pid,
            timeouts,
        })
    }

    pub fn health(&self) -> Result<ResponseEnvelope, ClientError> {
        self.request("health", AgentRequest::Health)
    }

    /// Returns the Agent PID bound to this client, when identity binding is enabled.
    /// Kimlik bağlama etkinse bu istemciye bağlanan Agent PID değerini döndürür.
    pub fn expected_server_pid(&self) -> Option<u32> {
        self.expected_server_pid
    }

    pub fn scan_path(
        &self,
        scan_id: String,
        path: String,
    ) -> Result<ResponseEnvelope, ClientError> {
        self.scan_path_for(scan_id, path, MAX_SCAN_DURATION_MS)
    }

    /// Scans a path with a caller-supplied Agent execution budget in milliseconds.
    /// Bir yolu çağıranın belirlediği milisaniye cinsinden Agent çalışma bütçesiyle tarar.
    pub fn scan_path_for(
        &self,
        scan_id: String,
        path: String,
        max_duration_ms: u64,
    ) -> Result<ResponseEnvelope, ClientError> {
        self.scan_path_with_progress_for(scan_id, path, max_duration_ms, None, |_| {})
    }

    pub fn scan_path_with_progress<F>(
        &self,
        scan_id: String,
        path: String,
        progress: F,
    ) -> Result<ResponseEnvelope, ClientError>
    where
        F: FnMut(ScanProgressResponse),
    {
        self.scan_path_with_progress_for(scan_id, path, MAX_SCAN_DURATION_MS, None, progress)
    }

    /// Scans with a caller-supplied budget and streams validated progress updates.
    /// Çağıranın belirlediği bütçeyle tarar ve doğrulanmış ilerleme güncellemelerini iletir.
    /// With `expected_signature_generation` the Agent uses exactly that generation or none.
    pub fn scan_path_with_progress_for<F>(
        &self,
        scan_id: String,
        path: String,
        max_duration_ms: u64,
        expected_signature_generation: Option<u64>,
        progress: F,
    ) -> Result<ResponseEnvelope, ClientError>
    where
        F: FnMut(ScanProgressResponse),
    {
        validate_identifier(&scan_id)?;
        if path.is_empty() || path.len() > MAX_PATH_BYTES || path.contains('\0') {
            return Err(ClientError::InvalidPath);
        }
        if max_duration_ms == 0 || max_duration_ms > MAX_SCAN_DURATION_MS {
            return Err(ClientError::InvalidScanDuration);
        }
        self.request_with_progress(
            "scan",
            AgentRequest::ScanPath(ScanPathRequest {
                scan_id,
                path,
                max_duration_ms,
                expected_signature_generation,
            }),
            progress,
        )
    }

    /// Has the Agent look at the places it knows itself. The rest is as in
    /// [`Self::scan_path_with_progress_for`].
    pub fn scan_quick_with_progress_for<F>(
        &self,
        scan_id: String,
        max_duration_ms: u64,
        expected_signature_generation: Option<u64>,
        progress: F,
    ) -> Result<ResponseEnvelope, ClientError>
    where
        F: FnMut(ScanProgressResponse),
    {
        validate_identifier(&scan_id)?;
        if max_duration_ms == 0 || max_duration_ms > MAX_QUICK_SCAN_DURATION_MS {
            return Err(ClientError::InvalidScanDuration);
        }
        self.request_with_progress(
            "scan",
            AgentRequest::ScanQuick(ScanQuickRequest {
                scan_id,
                max_duration_ms,
                expected_signature_generation,
            }),
            progress,
        )
    }

    pub fn cancel_scan(&self, scan_id: String) -> Result<ResponseEnvelope, ClientError> {
        validate_identifier(&scan_id)?;
        self.request(
            "cancel",
            AgentRequest::CancelScan(CancelScanRequest { scan_id }),
        )
    }

    /// `agreed` says that the person agreed to contact the update server; the Agent refuses the
    /// start without it. The answer comes at once, health tells the rest.
    pub fn start_signature_update(&self, agreed: bool) -> Result<ResponseEnvelope, ClientError> {
        self.request(
            "update",
            AgentRequest::StartSignatureUpdate(StartSignatureUpdateRequest { agreed }),
        )
    }

    pub fn cancel_signature_update(&self) -> Result<ResponseEnvelope, ClientError> {
        self.request("cancel-update", AgentRequest::CancelSignatureUpdate)
    }

    fn request(
        &self,
        request_kind: &str,
        request: AgentRequest,
    ) -> Result<ResponseEnvelope, ClientError> {
        self.request_with_progress(request_kind, request, |_| {})
    }

    fn request_with_progress<F>(
        &self,
        request_kind: &str,
        request: AgentRequest,
        mut progress: F,
    ) -> Result<ResponseEnvelope, ClientError>
    where
        F: FnMut(ScanProgressResponse),
    {
        let operation_deadline = Deadline::after(self.timeouts.operation_timeout(&request));
        let expected_response = ExpectedResponse::from_request(&request);
        let request_id = format!(
            "{request_kind}-{}",
            REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let name = self.endpoint.as_str().to_ns_name::<GenericNamespaced>()?;
        let connect_deadline = operation_deadline.limited(self.timeouts.connect);
        let connect_timeout = connect_deadline
            .remaining()
            .ok_or(ClientError::ConnectTimedOut)?;
        let mut stream = ConnectOptions::new()
            .name(name)
            .wait_mode(ConnectWaitMode::Timeout(connect_timeout))
            .connect_sync()
            .map_err(|error| {
                if error.kind() == io::ErrorKind::TimedOut || connect_deadline.is_expired() {
                    ClientError::ConnectTimedOut
                } else {
                    ClientError::Io(error)
                }
            })?;
        if connect_deadline.is_expired() {
            return Err(ClientError::ConnectTimedOut);
        }
        validate_server_peer(&stream, self.expected_server_pid)?;
        if operation_deadline.is_expired() {
            return Err(ClientError::OperationTimedOut);
        }
        configure_deadline_stream(&stream)?;
        let request = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.clone(),
            session_token: self.session_token.clone(),
            request,
        };

        let frame = encode_request_frame(&request)?;
        write_stream_frame(
            &mut stream,
            &frame,
            operation_deadline.limited(self.timeouts.write),
            self.timeouts.retry_wait,
        )?;
        let mut reader = FrameReader::default();
        loop {
            let frame = read_stream_frame(
                &mut reader,
                &mut stream,
                operation_deadline.limited(self.timeouts.response_idle),
                self.timeouts.retry_wait,
            )?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "Agent closed the IPC channel")
            })?;
            let response: ResponseEnvelope =
                serde_json::from_slice(&frame).map_err(ProtocolError::from)?;
            validate_response(&response, &request_id, &expected_response)?;
            if operation_deadline.is_expired() {
                return Err(ClientError::OperationTimedOut);
            }
            if let AgentResponse::ScanProgress(update) = &response.response {
                progress(update.clone());
                continue;
            }
            if operation_deadline.is_expired() {
                return Err(ClientError::OperationTimedOut);
            }
            return Ok(response);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Deadline {
    expires_at: Instant,
}

impl Deadline {
    fn after(timeout: Duration) -> Self {
        Self {
            expires_at: Instant::now() + timeout,
        }
    }

    fn limited(self, timeout: Duration) -> Self {
        let phase_deadline = Instant::now() + timeout;
        Self {
            expires_at: self.expires_at.min(phase_deadline),
        }
    }

    fn remaining(self) -> Option<Duration> {
        self.expires_at.checked_duration_since(Instant::now())
    }

    fn is_expired(self) -> bool {
        self.remaining().is_none_or(|remaining| remaining.is_zero())
    }

    fn wait_for_retry(self, retry_wait: Duration) -> bool {
        let Some(remaining) = self.remaining() else {
            return false;
        };
        if remaining.is_zero() {
            return false;
        }
        thread::sleep(retry_wait.min(remaining));
        !self.is_expired()
    }

    #[cfg(windows)]
    fn wait_millis(self) -> Option<u32> {
        let remaining = self.remaining()?;
        if remaining.is_zero() {
            return None;
        }
        let whole_millis = remaining.as_millis();
        let rounded_millis = if remaining.subsec_nanos() % 1_000_000 == 0 {
            whole_millis
        } else {
            whole_millis.saturating_add(1)
        };
        Some(u32::try_from(rounded_millis.max(1)).unwrap_or(u32::MAX))
    }
}

fn encode_request_frame(request: &RequestEnvelope) -> Result<Vec<u8>, ClientError> {
    let mut payload = serde_json::to_vec(request).map_err(ProtocolError::from)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge.into());
    }
    payload.push(b'\n');
    Ok(payload)
}

#[cfg(unix)]
fn write_stream_frame(
    stream: &mut Stream,
    frame: &[u8],
    deadline: Deadline,
    retry_wait: Duration,
) -> Result<(), ClientError> {
    write_all_until(stream, frame, deadline, retry_wait)
}

#[cfg(any(unix, test))]
fn write_all_until<W: Write>(
    writer: &mut W,
    frame: &[u8],
    deadline: Deadline,
    retry_wait: Duration,
) -> Result<(), ClientError> {
    let mut written = 0;
    while written < frame.len() {
        if deadline.is_expired() {
            return Err(ClientError::WriteTimedOut);
        }
        match writer.write(&frame[written..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Agent IPC channel accepted no request bytes",
                )
                .into());
            }
            Ok(count) => {
                written += count;
                if deadline.is_expired() {
                    return Err(ClientError::WriteTimedOut);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !deadline.wait_for_retry(retry_wait) {
                    return Err(ClientError::WriteTimedOut);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }

    loop {
        if deadline.is_expired() {
            return Err(ClientError::WriteTimedOut);
        }
        match writer.flush() {
            Ok(()) if deadline.is_expired() => return Err(ClientError::WriteTimedOut),
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                if !deadline.wait_for_retry(retry_wait) {
                    return Err(ClientError::WriteTimedOut);
                }
            }
            Err(error) => return Err(error.into()),
        }
    }
}

#[derive(Debug, Default)]
struct FrameReader {
    buffered: Vec<u8>,
}

impl FrameReader {
    fn read_next<R: Read>(
        &mut self,
        reader: &mut R,
        deadline: Deadline,
        retry_wait: Duration,
    ) -> Result<Option<Vec<u8>>, ClientError> {
        let mut chunk = [0_u8; 4 * 1024];
        loop {
            if deadline.is_expired() {
                return Err(ClientError::OperationTimedOut);
            }
            if let Some(newline) = self.buffered.iter().position(|byte| *byte == b'\n') {
                if newline > MAX_FRAME_BYTES {
                    return Err(ProtocolError::FrameTooLarge.into());
                }
                let remaining = self.buffered.split_off(newline + 1);
                let mut frame = std::mem::replace(&mut self.buffered, remaining);
                frame.truncate(newline);
                if deadline.is_expired() {
                    return Err(ClientError::OperationTimedOut);
                }
                return Ok(Some(frame));
            }
            if self.buffered.len() > MAX_FRAME_BYTES {
                return Err(ProtocolError::FrameTooLarge.into());
            }

            let capacity = (MAX_FRAME_BYTES + 1 - self.buffered.len()).min(chunk.len());
            match reader.read(&mut chunk[..capacity]) {
                Ok(0) if deadline.is_expired() => {
                    return Err(ClientError::OperationTimedOut);
                }
                Ok(0) if self.buffered.is_empty() => return Ok(None),
                Ok(0) => return Ok(Some(std::mem::take(&mut self.buffered))),
                Ok(count) => {
                    if deadline.is_expired() {
                        return Err(ClientError::OperationTimedOut);
                    }
                    self.buffered.extend_from_slice(&chunk[..count]);
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) if is_retryable_read_error(&error) => {
                    if !deadline.wait_for_retry(retry_wait) {
                        return Err(ClientError::OperationTimedOut);
                    }
                }
                Err(error) => return Err(error.into()),
            }
        }
    }
}

fn is_retryable_read_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

#[cfg(unix)]
fn configure_deadline_stream(stream: &Stream) -> Result<(), ClientError> {
    stream.set_nonblocking(true)?;
    Ok(())
}

#[cfg(windows)]
fn configure_deadline_stream(_stream: &Stream) -> Result<(), ClientError> {
    Ok(())
}

#[cfg(windows)]
fn write_stream_frame(
    stream: &mut Stream,
    frame: &[u8],
    deadline: Deadline,
    _retry_wait: Duration,
) -> Result<(), ClientError> {
    let mut written = 0;
    while written < frame.len() {
        if deadline.is_expired() {
            return Err(ClientError::WriteTimedOut);
        }
        match windows_overlapped_write(stream, &frame[written..], deadline) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Agent IPC channel accepted no request bytes",
                )
                .into());
            }
            Ok(count) => {
                written += count;
                if deadline.is_expired() {
                    return Err(ClientError::WriteTimedOut);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                return Err(ClientError::WriteTimedOut);
            }
            Err(error) => return Err(error.into()),
        }
    }
    if deadline.is_expired() {
        Err(ClientError::WriteTimedOut)
    } else {
        Ok(())
    }
}

#[cfg(unix)]
fn read_stream_frame(
    frame_reader: &mut FrameReader,
    stream: &mut Stream,
    deadline: Deadline,
    retry_wait: Duration,
) -> Result<Option<Vec<u8>>, ClientError> {
    frame_reader.read_next(stream, deadline, retry_wait)
}

#[cfg(windows)]
fn read_stream_frame(
    frame_reader: &mut FrameReader,
    stream: &mut Stream,
    deadline: Deadline,
    retry_wait: Duration,
) -> Result<Option<Vec<u8>>, ClientError> {
    let mut reader = WindowsDeadlineReader { stream, deadline };
    frame_reader.read_next(&mut reader, deadline, retry_wait)
}

#[cfg(windows)]
struct WindowsDeadlineReader<'a> {
    stream: &'a mut Stream,
    deadline: Deadline,
}

#[cfg(windows)]
impl Read for WindowsDeadlineReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.deadline.is_expired() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        windows_overlapped_read(self.stream, buffer, self.deadline)
    }
}

#[cfg(windows)]
fn windows_stream_handle(stream: &Stream) -> windows_sys::Win32::Foundation::HANDLE {
    use std::os::windows::io::{AsHandle, AsRawHandle};

    let Stream::NamedPipe(pipe) = stream;
    pipe.as_handle().as_raw_handle()
}

#[cfg(windows)]
fn windows_overlapped_read(
    stream: &Stream,
    buffer: &mut [u8],
    deadline: Deadline,
) -> io::Result<usize> {
    use std::ptr;
    use windows_sys::Win32::{Foundation::ERROR_IO_PENDING, Storage::FileSystem::ReadFile};

    if deadline.is_expired() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if buffer.is_empty() {
        return Ok(0);
    }
    let length = u32::try_from(buffer.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "IPC read buffer is too large"))?;
    let handle = windows_stream_handle(stream);
    let (_event, mut overlapped) = windows_overlapped_state()?;
    let started = unsafe {
        // SAFETY: the Stream owns a live FILE_FLAG_OVERLAPPED pipe handle. The mutable buffer,
        // OVERLAPPED, and event all remain alive until completion or cancellation is drained.
        // GÜVENLİK: Stream canlı bir FILE_FLAG_OVERLAPPED pipe tutamacına sahiptir. Değiştirilebilir
        // tampon, OVERLAPPED ve event tamamlanma ya da iptal sonucu alınana kadar yaşamayı sürdürür.
        ReadFile(
            handle,
            buffer.as_mut_ptr(),
            length,
            ptr::null_mut(),
            &mut overlapped,
        )
    };
    if started == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return Err(error);
        }
    }
    windows_finish_overlapped(handle, &mut overlapped, deadline)
}

#[cfg(windows)]
fn windows_overlapped_write(
    stream: &Stream,
    buffer: &[u8],
    deadline: Deadline,
) -> io::Result<usize> {
    use std::ptr;
    use windows_sys::Win32::{Foundation::ERROR_IO_PENDING, Storage::FileSystem::WriteFile};

    if deadline.is_expired() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if buffer.is_empty() {
        return Ok(0);
    }
    let length = u32::try_from(buffer.len()).map_err(|_| {
        io::Error::new(io::ErrorKind::InvalidInput, "IPC write buffer is too large")
    })?;
    let handle = windows_stream_handle(stream);
    let (_event, mut overlapped) = windows_overlapped_state()?;
    let started = unsafe {
        // SAFETY: the Stream owns a live FILE_FLAG_OVERLAPPED pipe handle. The immutable buffer,
        // OVERLAPPED, and event all remain alive until completion or cancellation is drained.
        // GÜVENLİK: Stream canlı bir FILE_FLAG_OVERLAPPED pipe tutamacına sahiptir. Değiştirilemez
        // tampon, OVERLAPPED ve event tamamlanma ya da iptal sonucu alınana kadar yaşamayı sürdürür.
        WriteFile(
            handle,
            buffer.as_ptr(),
            length,
            ptr::null_mut(),
            &mut overlapped,
        )
    };
    if started == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            return Err(error);
        }
    }
    windows_finish_overlapped(handle, &mut overlapped, deadline)
}

#[cfg(windows)]
fn windows_overlapped_state() -> io::Result<(
    std::os::windows::io::OwnedHandle,
    windows_sys::Win32::System::IO::OVERLAPPED,
)> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::{FALSE, TRUE},
        System::{IO::OVERLAPPED, Threading::CreateEventW},
    };

    let raw_event = unsafe {
        // SAFETY: null security/name pointers request an unnamed process-local event.
        // GÜVENLİK: null security/ad işaretçileri adsız ve sürece yerel bir event ister.
        CreateEventW(ptr::null(), TRUE, FALSE, ptr::null())
    };
    if raw_event.is_null() {
        return Err(io::Error::last_os_error());
    }
    let event = unsafe {
        // SAFETY: CreateEventW returned a fresh owned non-null handle transferred exactly once.
        // GÜVENLİK: CreateEventW tam bir kez devredilen yeni ve null olmayan sahipli tutamaç döndürdü.
        OwnedHandle::from_raw_handle(raw_event)
    };
    let overlapped = OVERLAPPED {
        hEvent: event.as_raw_handle(),
        ..OVERLAPPED::default()
    };
    Ok((event, overlapped))
}

#[cfg(windows)]
fn windows_finish_overlapped(
    handle: windows_sys::Win32::Foundation::HANDLE,
    overlapped: &mut windows_sys::Win32::System::IO::OVERLAPPED,
    deadline: Deadline,
) -> io::Result<usize> {
    use windows_sys::Win32::{
        Foundation::{FALSE, WAIT_TIMEOUT},
        System::IO::GetOverlappedResultEx,
    };

    let Some(wait_millis) = deadline.wait_millis() else {
        windows_cancel_and_drain(handle, overlapped);
        return Err(io::ErrorKind::TimedOut.into());
    };
    let mut transferred = 0_u32;
    let completed = unsafe {
        // SAFETY: handle, OVERLAPPED, and its event stay live; transferred is valid output storage.
        // GÜVENLİK: tutamaç, OVERLAPPED ve eventi canlı kalır; transferred geçerli çıktı alanıdır.
        GetOverlappedResultEx(handle, overlapped, &mut transferred, wait_millis, FALSE)
    };
    if completed != 0 {
        return if deadline.is_expired() {
            Err(io::ErrorKind::TimedOut.into())
        } else {
            Ok(transferred as usize)
        };
    }

    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(WAIT_TIMEOUT as i32) || deadline.is_expired() {
        windows_cancel_and_drain(handle, overlapped);
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Err(error)
    }
}

#[cfg(windows)]
fn windows_cancel_and_drain(
    handle: windows_sys::Win32::Foundation::HANDLE,
    overlapped: &mut windows_sys::Win32::System::IO::OVERLAPPED,
) {
    use windows_sys::Win32::{
        Foundation::TRUE,
        System::IO::{CancelIoEx, GetOverlappedResult},
    };

    unsafe {
        // SAFETY: this exact OVERLAPPED belongs to the pending operation on handle. Waiting for its
        // terminal completion after cancellation keeps its event and caller buffer alive.
        // GÜVENLİK: bu OVERLAPPED, tutamaçtaki bekleyen işleme aittir. İptalden sonra sonlanmasını
        // beklemek eventi ve çağıran tamponunu canlı tutar.
        let _ = CancelIoEx(handle, overlapped);
        let mut ignored = 0_u32;
        let _ = GetOverlappedResult(handle, overlapped, &mut ignored, TRUE);
    }
}

#[derive(Debug)]
enum ExpectedResponse {
    Health,
    Scan(String),
    Cancellation(String),
    UpdateStart,
    UpdateCancellation,
}

impl ExpectedResponse {
    fn from_request(request: &AgentRequest) -> Self {
        match request {
            AgentRequest::Health => Self::Health,
            AgentRequest::ScanPath(ScanPathRequest { scan_id, .. })
            | AgentRequest::ScanQuick(ScanQuickRequest { scan_id, .. }) => {
                Self::Scan(scan_id.clone())
            }
            AgentRequest::CancelScan(cancel) => Self::Cancellation(cancel.scan_id.clone()),
            AgentRequest::StartSignatureUpdate(_) => Self::UpdateStart,
            AgentRequest::CancelSignatureUpdate => Self::UpdateCancellation,
        }
    }
}

fn validate_response(
    response: &ResponseEnvelope,
    expected_request_id: &str,
    expected: &ExpectedResponse,
) -> Result<(), ClientError> {
    if response.protocol_version != PROTOCOL_VERSION {
        return Err(ClientError::ResponseProtocolMismatch);
    }
    if response.request_id != expected_request_id {
        return Err(ClientError::ResponseRequestIdMismatch);
    }

    let valid_type = match (expected, &response.response) {
        (_, AgentResponse::Error(_)) => true,
        (ExpectedResponse::Health, AgentResponse::Health(health)) => {
            if health.protocol_version != PROTOCOL_VERSION {
                return Err(ClientError::ResponseProtocolMismatch);
            }
            health.signatures.databases.len() <= MAX_SIGNATURE_DATABASES
        }
        (ExpectedResponse::Scan(expected_scan_id), AgentResponse::ScanProgress(progress)) => {
            if progress.scan_id.as_str() != expected_scan_id.as_str() {
                return Err(ClientError::ResponseScanIdMismatch);
            }
            true
        }
        (ExpectedResponse::Scan(_), AgentResponse::ScanCompleted(_))
        | (ExpectedResponse::UpdateStart, AgentResponse::SignatureUpdateStarted(_))
        | (ExpectedResponse::UpdateCancellation, AgentResponse::SignatureUpdateCancellation(_)) => {
            true
        }
        (
            ExpectedResponse::Cancellation(expected_scan_id),
            AgentResponse::CancellationRequested(cancellation),
        ) => {
            if cancellation.scan_id.as_str() != expected_scan_id.as_str() {
                return Err(ClientError::ResponseScanIdMismatch);
            }
            true
        }
        _ => false,
    };

    valid_type
        .then_some(())
        .ok_or(ClientError::ResponseTypeMismatch)
}

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("invalid Agent endpoint / geçersiz Agent uç noktası")]
    InvalidEndpoint,
    #[error("invalid identifier / geçersiz kimlik")]
    InvalidIdentifier,
    #[error("invalid scan path / geçersiz tarama yolu")]
    InvalidPath,
    #[error("invalid scan duration / geçersiz tarama süresi")]
    InvalidScanDuration,
    #[error("invalid session token / geçersiz oturum anahtarı")]
    InvalidSessionToken,
    #[error("Agent process identity mismatch / Agent süreç kimliği eşleşmiyor")]
    ServerIdentityMismatch,
    #[error("Agent response protocol mismatch / Agent yanıt protokolü eşleşmiyor")]
    ResponseProtocolMismatch,
    #[error("Agent response request identity mismatch / Agent yanıt istek kimliği eşleşmiyor")]
    ResponseRequestIdMismatch,
    #[error("Agent response scan identity mismatch / Agent yanıt tarama kimliği eşleşmiyor")]
    ResponseScanIdMismatch,
    #[error("unexpected Agent response type / beklenmeyen Agent yanıt türü")]
    ResponseTypeMismatch,
    #[error("Agent connection deadline exceeded / Agent bağlantı süre sınırı aşıldı")]
    ConnectTimedOut,
    #[error("Agent request write deadline exceeded / Agent istek yazma süre sınırı aşıldı")]
    WriteTimedOut,
    #[error("Agent operation deadline exceeded / Agent işlem süre sınırı aşıldı")]
    OperationTimedOut,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

fn validate_endpoint(endpoint: &str) -> Result<(), ClientError> {
    let valid = endpoint.starts_with("nazar-")
        && endpoint.len() <= MAX_ENDPOINT_BYTES
        && endpoint
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    valid.then_some(()).ok_or(ClientError::InvalidEndpoint)
}

fn validate_session_token(token: &str) -> Result<(), ClientError> {
    let valid = token.len() == SESSION_TOKEN_HEX_BYTES
        && token
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    valid.then_some(()).ok_or(ClientError::InvalidSessionToken)
}

fn validate_identifier(identifier: &str) -> Result<(), ClientError> {
    let valid = !identifier.is_empty()
        && identifier.len() <= MAX_REQUEST_ID_BYTES
        && identifier
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    valid.then_some(()).ok_or(ClientError::InvalidIdentifier)
}

fn validate_server_peer(
    stream: &Stream,
    expected_server_pid: Option<u32>,
) -> Result<(), ClientError> {
    if let Some(expected) = expected_server_pid {
        let actual = stream
            .peer_creds()?
            .pid()
            .ok_or(ClientError::ServerIdentityMismatch)?;
        if !peer_pid_matches(actual, expected) {
            return Err(ClientError::ServerIdentityMismatch);
        }
    }
    Ok(())
}

#[cfg(windows)]
fn peer_pid_matches(actual: u32, expected: u32) -> bool {
    actual == expected
}

#[cfg(unix)]
fn peer_pid_matches(actual: i32, expected: u32) -> bool {
    u32::try_from(actual).ok() == Some(expected)
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::write_stream_frame;
    use super::{
        AgentClient, ClientError, ClientTimeouts, Deadline, ExpectedResponse, FrameReader,
        validate_response, write_all_until,
    };
    use interprocess::local_socket::{
        GenericNamespaced, ListenerOptions, Stream as LocalStream, prelude::*,
    };
    use nazar_protocol::{
        AgentRequest, AgentResponse, ContentEngineHealth, ContentEngineState, ErrorCode,
        ErrorResponse, HealthResponse, MAX_QUICK_SCAN_DURATION_MS, MAX_SCAN_DURATION_MS,
        MAX_SIGNATURE_DATABASES, PROTOCOL_VERSION, ResponseEnvelope, ScanPathRequest,
        ScanProgressResponse, ScanQuickRequest, SignatureDatabaseName, SignatureDatabaseResponse,
        SignatureHealth, SignatureUpdateStartedResponse, SignatureUpdates, decode_request,
        read_frame, write_frame,
    };
    use std::collections::VecDeque;
    use std::io::{self, BufReader, Read, Write};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    static ENDPOINT_COUNTER: AtomicU64 = AtomicU64::new(1);

    enum ReadStep {
        Bytes(Vec<u8>),
        WouldBlock,
    }

    struct FragmentedReader {
        steps: VecDeque<ReadStep>,
    }

    impl Read for FragmentedReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.steps.pop_front() {
                Some(ReadStep::Bytes(mut bytes)) => {
                    let count = bytes.len().min(buffer.len());
                    buffer[..count].copy_from_slice(&bytes[..count]);
                    if count < bytes.len() {
                        bytes.drain(..count);
                        self.steps.push_front(ReadStep::Bytes(bytes));
                    }
                    Ok(count)
                }
                Some(ReadStep::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
                None => Ok(0),
            }
        }
    }

    struct WouldBlockReader;

    impl Read for WouldBlockReader {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::WouldBlock.into())
        }
    }

    struct SlowSuccessReader;

    impl Read for SlowSuccessReader {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(25));
            let frame = b"frame\n";
            let count = frame.len().min(buffer.len());
            buffer[..count].copy_from_slice(&frame[..count]);
            Ok(count)
        }
    }

    struct SlowInterruptedReader;

    impl Read for SlowInterruptedReader {
        fn read(&mut self, _buffer: &mut [u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(25));
            Err(io::ErrorKind::Interrupted.into())
        }
    }

    #[derive(Default)]
    struct PartialWriter {
        bytes: Vec<u8>,
        calls: usize,
    }

    impl Write for PartialWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.calls == 2 {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            let count = buffer.len().min(3);
            self.bytes.extend_from_slice(&buffer[..count]);
            Ok(count)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct SlowSuccessWriter;

    impl Write for SlowSuccessWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(25));
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct SlowInterruptedWriter;

    impl Write for SlowInterruptedWriter {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            thread::sleep(Duration::from_millis(25));
            Err(io::ErrorKind::Interrupted.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    struct SlowFlushWriter;

    impl Write for SlowFlushWriter {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            thread::sleep(Duration::from_millis(25));
            Ok(())
        }
    }

    #[test]
    fn client_configuration_is_narrowly_validated() {
        let client = AgentClient::new("nazar-test-1".to_owned(), TOKEN.to_owned(), Some(42))
            .expect("client should be valid");
        assert_eq!(client.expected_server_pid(), Some(42));
        assert!(matches!(
            AgentClient::new("other-test".to_owned(), TOKEN.to_owned(), None),
            Err(ClientError::InvalidEndpoint)
        ));
        assert!(matches!(
            AgentClient::new("nazar-test-1".to_owned(), "short".to_owned(), None),
            Err(ClientError::InvalidSessionToken)
        ));
    }

    #[test]
    fn local_ipc_health_round_trip_uses_the_deadline_transport() {
        let endpoint = format!(
            "nazar-client-test-{}-{}",
            std::process::id(),
            ENDPOINT_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let name = endpoint
            .as_str()
            .to_ns_name::<GenericNamespaced>()
            .expect("endpoint should be a valid local socket name");
        let listener = ListenerOptions::new()
            .name(name)
            .create_sync()
            .expect("listener should be created");
        let server = thread::spawn(move || {
            let stream: LocalStream = listener.accept().expect("client should connect");
            let mut connection = BufReader::new(stream);
            let frame = read_frame(&mut connection)
                .expect("request frame should be read")
                .expect("request frame should exist");
            let request = decode_request(&frame).expect("request should decode");
            write_frame(connection.get_mut(), &health_response(&request.request_id))
                .expect("health response should be written");
        });
        let client = AgentClient::new(endpoint, TOKEN.to_owned(), None)
            .expect("client should be configured");

        let response = client
            .health()
            .unwrap_or_else(|error| panic!("live health request failed: {error:?}"));
        assert!(matches!(response.response, AgentResponse::Health(_)));
        server.join().expect("server should not panic");
    }

    #[test]
    fn scan_identifiers_and_paths_are_validated_before_connecting() {
        let client = AgentClient::new("nazar-test-1".to_owned(), TOKEN.to_owned(), None)
            .expect("client should be valid");

        assert!(matches!(
            client.scan_path("bad/id".to_owned(), "file.bin".to_owned()),
            Err(ClientError::InvalidIdentifier)
        ));
        assert!(matches!(
            client.scan_path("scan-1".to_owned(), String::new()),
            Err(ClientError::InvalidPath)
        ));
        assert!(matches!(
            client.scan_path_for("scan-1".to_owned(), "file.bin".to_owned(), 0),
            Err(ClientError::InvalidScanDuration)
        ));
        assert!(matches!(
            client.scan_path_for(
                "scan-1".to_owned(),
                "file.bin".to_owned(),
                MAX_SCAN_DURATION_MS + 1
            ),
            Err(ClientError::InvalidScanDuration)
        ));
    }

    #[test]
    fn scan_operation_deadline_uses_the_requested_budget_plus_transport_grace() {
        let request = AgentRequest::ScanPath(ScanPathRequest {
            scan_id: "scan-1".to_owned(),
            path: "file.bin".to_owned(),
            max_duration_ms: 1_234,
            expected_signature_generation: None,
        });

        assert_eq!(
            ClientTimeouts::default().operation_timeout(&request),
            Duration::from_millis(31_234)
        );
    }

    #[test]
    fn a_quick_scan_has_a_shorter_limit_and_the_same_transport_grace() {
        let client = AgentClient::new("nazar-test-1".to_owned(), TOKEN.to_owned(), None)
            .expect("client should be valid");
        for too_much in [0, MAX_QUICK_SCAN_DURATION_MS + 1, MAX_SCAN_DURATION_MS] {
            assert!(matches!(
                client.scan_quick_with_progress_for("scan-1".to_owned(), too_much, None, |_| {}),
                Err(ClientError::InvalidScanDuration)
            ));
        }
        assert!(matches!(
            client.scan_quick_with_progress_for("bad/id".to_owned(), 1_000, None, |_| {}),
            Err(ClientError::InvalidIdentifier)
        ));

        let request = AgentRequest::ScanQuick(ScanQuickRequest {
            scan_id: "scan-1".to_owned(),
            max_duration_ms: MAX_QUICK_SCAN_DURATION_MS,
            expected_signature_generation: None,
        });
        assert_eq!(
            ClientTimeouts::default().operation_timeout(&request),
            Duration::from_secs(630)
        );
    }

    #[test]
    fn local_ipc_scan_forwards_the_requested_duration_budget() {
        let endpoint = format!(
            "nazar-client-test-{}-{}",
            std::process::id(),
            ENDPOINT_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let name = endpoint
            .as_str()
            .to_ns_name::<GenericNamespaced>()
            .expect("endpoint should be a valid local socket name");
        let listener = ListenerOptions::new()
            .name(name)
            .create_sync()
            .expect("listener should be created");
        let server = thread::spawn(move || {
            let stream: LocalStream = listener.accept().expect("client should connect");
            let mut connection = BufReader::new(stream);
            let frame = read_frame(&mut connection)
                .expect("request frame should be read")
                .expect("request frame should exist");
            let request = decode_request(&frame).expect("request should decode");
            let AgentRequest::ScanPath(scan) = &request.request else {
                panic!("scan request should be sent");
            };
            assert_eq!(scan.max_duration_ms, 1_234);
            let response = ResponseEnvelope {
                protocol_version: PROTOCOL_VERSION,
                request_id: request.request_id,
                response: AgentResponse::Error(ErrorResponse {
                    code: ErrorCode::AgentBusy,
                }),
            };
            write_frame(connection.get_mut(), &response).expect("response should be written");
        });
        let client = AgentClient::new(endpoint, TOKEN.to_owned(), None)
            .expect("client should be configured");

        let response = client
            .scan_path_for("scan-1".to_owned(), "file.bin".to_owned(), 1_234)
            .expect("budgeted scan request should complete");
        assert!(matches!(response.response, AgentResponse::Error(_)));
        server.join().expect("server should not panic");
    }

    fn health_response(request_id: &str) -> ResponseEnvelope {
        ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.to_owned(),
            response: AgentResponse::Health(HealthResponse {
                agent_version: "0.1.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
                platform: "test".to_owned(),
                database_version: None,
                database_release_sequence: None,
                database_package_sha256: None,
                signature_count: 0,
                content_engine: ContentEngineHealth {
                    state: ContentEngineState::NotConfigured,
                    identity: None,
                },
                signatures: SignatureHealth::without_store(SignatureUpdates::EngineNotConfigured),
            }),
        }
    }

    #[test]
    fn response_protocol_and_request_identity_are_bound() {
        let mut response = health_response("health-1");
        assert!(validate_response(&response, "health-1", &ExpectedResponse::Health).is_ok());

        response.protocol_version += 1;
        assert!(matches!(
            validate_response(&response, "health-1", &ExpectedResponse::Health),
            Err(ClientError::ResponseProtocolMismatch)
        ));

        let response = health_response("other-request");
        assert!(matches!(
            validate_response(&response, "health-1", &ExpectedResponse::Health),
            Err(ClientError::ResponseRequestIdMismatch)
        ));
    }

    #[test]
    fn progress_response_is_bound_to_the_requested_scan() {
        let response = ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "scan-request-1".to_owned(),
            response: AgentResponse::ScanProgress(ScanProgressResponse {
                scan_id: "other-scan".to_owned(),
                target: "fixture.bin".to_owned(),
                place: None,
                current_path: Some("fixture.bin".to_owned()),
                files_seen: 1,
                files_scanned: 0,
                bytes_scanned: 0,
            }),
        };

        assert!(matches!(
            validate_response(
                &response,
                "scan-request-1",
                &ExpectedResponse::Scan("scan-1".to_owned())
            ),
            Err(ClientError::ResponseScanIdMismatch)
        ));
    }

    #[test]
    fn update_answers_are_bound_to_their_request_and_health_is_bounded() {
        let mut response = health_response("a");
        let AgentResponse::Health(health) = &mut response.response else {
            unreachable!();
        };
        let database = SignatureDatabaseResponse {
            name: SignatureDatabaseName::Daily,
            version: 1,
            built_at: 1,
        };
        health.signatures.databases = vec![database; MAX_SIGNATURE_DATABASES + 1];
        assert!(validate_response(&response, "a", &ExpectedResponse::Health).is_err());

        response.response = AgentResponse::SignatureUpdateStarted(SignatureUpdateStartedResponse {
            run: 1,
            already_running: false,
        });
        assert!(validate_response(&response, "a", &ExpectedResponse::UpdateStart).is_ok());
        for other in [
            ExpectedResponse::UpdateCancellation,
            ExpectedResponse::Health,
            ExpectedResponse::Scan("a".to_owned()),
        ] {
            assert!(matches!(
                validate_response(&response, "a", &other),
                Err(ClientError::ResponseTypeMismatch)
            ));
        }
    }

    #[test]
    fn response_type_must_match_the_request() {
        let response = health_response("scan-request-1");

        assert!(matches!(
            validate_response(
                &response,
                "scan-request-1",
                &ExpectedResponse::Scan("scan-1".to_owned())
            ),
            Err(ClientError::ResponseTypeMismatch)
        ));
    }

    #[test]
    fn fragmented_frames_survive_would_block_and_buffered_follow_up_data() {
        let mut source = FragmentedReader {
            steps: VecDeque::from([
                ReadStep::Bytes(b"first-".to_vec()),
                ReadStep::WouldBlock,
                ReadStep::Bytes(b"frame\nsecond-frame\n".to_vec()),
            ]),
        };
        let mut reader = FrameReader::default();
        let deadline = Deadline::after(Duration::from_millis(250));

        assert_eq!(
            reader
                .read_next(&mut source, deadline, Duration::from_millis(1))
                .expect("first frame should be read"),
            Some(b"first-frame".to_vec())
        );
        assert_eq!(
            reader
                .read_next(&mut source, deadline, Duration::from_millis(1))
                .expect("buffered second frame should be read"),
            Some(b"second-frame".to_vec())
        );
    }

    #[test]
    fn partial_writes_resume_at_the_exact_unwritten_offset() {
        let frame = b"request-frame\n";
        let mut writer = PartialWriter::default();

        write_all_until(
            &mut writer,
            frame,
            Deadline::after(Duration::from_millis(250)),
            Duration::from_millis(1),
        )
        .expect("partial request writes should complete");

        assert_eq!(writer.bytes, frame);
    }

    #[test]
    fn operation_deadline_terminates_a_permanently_blocked_read() {
        let mut source = WouldBlockReader;
        let mut reader = FrameReader::default();
        let started = Instant::now();

        assert!(matches!(
            reader.read_next(
                &mut source,
                Deadline::after(Duration::from_millis(25)),
                Duration::from_millis(1)
            ),
            Err(ClientError::OperationTimedOut)
        ));
        assert!(started.elapsed() < Duration::from_millis(500));
    }

    #[test]
    fn slow_successful_read_cannot_cross_the_deadline() {
        let mut source = SlowSuccessReader;
        let mut reader = FrameReader::default();

        assert!(matches!(
            reader.read_next(
                &mut source,
                Deadline::after(Duration::from_millis(5)),
                Duration::from_millis(1)
            ),
            Err(ClientError::OperationTimedOut)
        ));
    }

    #[test]
    fn interrupted_read_rechecks_the_deadline() {
        let mut source = SlowInterruptedReader;
        let mut reader = FrameReader::default();

        assert!(matches!(
            reader.read_next(
                &mut source,
                Deadline::after(Duration::from_millis(5)),
                Duration::from_millis(1)
            ),
            Err(ClientError::OperationTimedOut)
        ));
    }

    #[test]
    fn buffered_frame_is_not_accepted_after_the_deadline() {
        let mut source = WouldBlockReader;
        let mut reader = FrameReader {
            buffered: b"buffered-frame\n".to_vec(),
        };
        let deadline = Deadline::after(Duration::from_millis(5));
        thread::sleep(Duration::from_millis(25));

        assert!(matches!(
            reader.read_next(&mut source, deadline, Duration::from_millis(1)),
            Err(ClientError::OperationTimedOut)
        ));
    }

    #[test]
    fn slow_successful_write_cannot_cross_the_deadline() {
        let mut writer = SlowSuccessWriter;

        assert!(matches!(
            write_all_until(
                &mut writer,
                b"request\n",
                Deadline::after(Duration::from_millis(5)),
                Duration::from_millis(1)
            ),
            Err(ClientError::WriteTimedOut)
        ));
    }

    #[test]
    fn interrupted_write_rechecks_the_deadline() {
        let mut writer = SlowInterruptedWriter;

        assert!(matches!(
            write_all_until(
                &mut writer,
                b"request\n",
                Deadline::after(Duration::from_millis(5)),
                Duration::from_millis(1)
            ),
            Err(ClientError::WriteTimedOut)
        ));
    }

    #[test]
    fn slow_successful_flush_cannot_cross_the_deadline() {
        let mut writer = SlowFlushWriter;

        assert!(matches!(
            write_all_until(
                &mut writer,
                b"request\n",
                Deadline::after(Duration::from_millis(5)),
                Duration::from_millis(1)
            ),
            Err(ClientError::WriteTimedOut)
        ));
    }

    #[cfg(windows)]
    #[test]
    fn windows_overlapped_read_is_cancelled_at_the_operation_deadline() {
        let endpoint = format!(
            "nazar-client-test-{}-{}",
            std::process::id(),
            ENDPOINT_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let name = endpoint
            .as_str()
            .to_ns_name::<GenericNamespaced>()
            .expect("endpoint should be a valid local socket name");
        let listener = ListenerOptions::new()
            .name(name)
            .create_sync()
            .expect("listener should be created");
        let server = thread::spawn(move || {
            let stream: LocalStream = listener.accept().expect("client should connect");
            let mut connection = BufReader::new(stream);
            let _ = read_frame(&mut connection).expect("request frame should be read");
            thread::sleep(Duration::from_millis(150));
        });
        let timeouts = ClientTimeouts {
            control_operation: Duration::from_millis(40),
            response_idle: Duration::from_millis(40),
            ..ClientTimeouts::default()
        };
        let client = AgentClient::new_with_timeouts(
            endpoint,
            TOKEN.to_owned(),
            Some(std::process::id()),
            timeouts,
        )
        .expect("client should be configured");
        let started = Instant::now();

        assert!(matches!(
            client.health(),
            Err(ClientError::OperationTimedOut)
        ));
        assert!(started.elapsed() < Duration::from_millis(500));
        server.join().expect("server should not panic");
    }

    #[cfg(windows)]
    #[test]
    fn windows_overlapped_write_is_cancelled_at_the_write_deadline() {
        let endpoint = format!(
            "nazar-client-test-{}-{}",
            std::process::id(),
            ENDPOINT_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let server_name = endpoint
            .as_str()
            .to_ns_name::<GenericNamespaced>()
            .expect("endpoint should be a valid local socket name");
        let listener = ListenerOptions::new()
            .name(server_name)
            .create_sync()
            .expect("listener should be created");
        let server = thread::spawn(move || {
            let _stream: LocalStream = listener.accept().expect("client should connect");
            thread::sleep(Duration::from_millis(150));
        });
        let client_name = endpoint
            .as_str()
            .to_ns_name::<GenericNamespaced>()
            .expect("endpoint should be a valid local socket name");
        let mut stream = LocalStream::connect(client_name).expect("client should connect");
        let frame = vec![7_u8; 16 * 1024 * 1024];
        let started = Instant::now();

        assert!(matches!(
            write_stream_frame(
                &mut stream,
                &frame,
                Deadline::after(Duration::from_millis(40)),
                Duration::from_millis(1)
            ),
            Err(ClientError::WriteTimedOut)
        ));
        assert!(started.elapsed() < Duration::from_millis(500));
        server.join().expect("server should not panic");
    }
}
