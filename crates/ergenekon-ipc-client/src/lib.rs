use ergenekon_protocol::{
    AgentRequest, AgentResponse, CancelScanRequest, MAX_PATH_BYTES, MAX_REQUEST_ID_BYTES,
    PROTOCOL_VERSION, ProtocolError, RequestEnvelope, ResponseEnvelope, SESSION_TOKEN_HEX_BYTES,
    ScanPathRequest, ScanProgressResponse, read_frame, write_frame,
};
use interprocess::local_socket::{GenericNamespaced, Stream, prelude::*};
use std::io::{self, BufReader};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

const MAX_ENDPOINT_BYTES: usize = 120;
static REQUEST_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone)]
pub struct AgentClient {
    endpoint: String,
    session_token: String,
    expected_server_pid: Option<u32>,
}

impl AgentClient {
    pub fn new(
        endpoint: String,
        session_token: String,
        expected_server_pid: Option<u32>,
    ) -> Result<Self, ClientError> {
        validate_endpoint(&endpoint)?;
        validate_session_token(&session_token)?;
        Ok(Self {
            endpoint,
            session_token,
            expected_server_pid,
        })
    }

    pub fn health(&self) -> Result<ResponseEnvelope, ClientError> {
        self.request("health", AgentRequest::Health)
    }

    pub fn scan_path(
        &self,
        scan_id: String,
        path: String,
    ) -> Result<ResponseEnvelope, ClientError> {
        self.scan_path_with_progress(scan_id, path, |_| {})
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
        validate_identifier(&scan_id)?;
        if path.is_empty() || path.len() > MAX_PATH_BYTES || path.contains('\0') {
            return Err(ClientError::InvalidPath);
        }
        self.request_with_progress(
            "scan",
            AgentRequest::ScanPath(ScanPathRequest { scan_id, path }),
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
        let expected_response = ExpectedResponse::from_request(&request);
        let request_id = format!(
            "{request_kind}-{}",
            REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let name = self.endpoint.as_str().to_ns_name::<GenericNamespaced>()?;
        let stream = Stream::connect(name)?;
        validate_server_peer(&stream, self.expected_server_pid)?;
        let mut connection = BufReader::new(stream);
        let request = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.clone(),
            session_token: self.session_token.clone(),
            request,
        };

        write_frame(connection.get_mut(), &request)?;
        loop {
            let frame = read_frame(&mut connection)?.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "Agent closed the IPC channel")
            })?;
            let response: ResponseEnvelope =
                serde_json::from_slice(&frame).map_err(ProtocolError::from)?;
            validate_response(&response, &request_id, &expected_response)?;
            if let AgentResponse::ScanProgress(update) = &response.response {
                progress(update.clone());
                continue;
            }
            return Ok(response);
        }
    }
}

#[derive(Debug)]
enum ExpectedResponse {
    Health,
    Scan(String),
    Cancellation(String),
}

impl ExpectedResponse {
    fn from_request(request: &AgentRequest) -> Self {
        match request {
            AgentRequest::Health => Self::Health,
            AgentRequest::ScanPath(scan) => Self::Scan(scan.scan_id.clone()),
            AgentRequest::CancelScan(cancel) => Self::Cancellation(cancel.scan_id.clone()),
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
            true
        }
        (ExpectedResponse::Scan(expected_scan_id), AgentResponse::ScanProgress(progress)) => {
            if progress.scan_id.as_str() != expected_scan_id.as_str() {
                return Err(ClientError::ResponseScanIdMismatch);
            }
            true
        }
        (ExpectedResponse::Scan(_), AgentResponse::ScanCompleted(_)) => true,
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
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

fn validate_endpoint(endpoint: &str) -> Result<(), ClientError> {
    let valid = endpoint.starts_with("ergenekon-")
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
    use super::{AgentClient, ClientError, ExpectedResponse, validate_response};
    use ergenekon_protocol::{
        AgentResponse, HealthResponse, PROTOCOL_VERSION, ResponseEnvelope, ScanProgressResponse,
    };

    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn client_configuration_is_narrowly_validated() {
        assert!(AgentClient::new("ergenekon-test-1".to_owned(), TOKEN.to_owned(), None).is_ok());
        assert!(matches!(
            AgentClient::new("other-test".to_owned(), TOKEN.to_owned(), None),
            Err(ClientError::InvalidEndpoint)
        ));
        assert!(matches!(
            AgentClient::new("ergenekon-test-1".to_owned(), "short".to_owned(), None),
            Err(ClientError::InvalidSessionToken)
        ));
    }

    #[test]
    fn scan_identifiers_and_paths_are_validated_before_connecting() {
        let client = AgentClient::new("ergenekon-test-1".to_owned(), TOKEN.to_owned(), None)
            .expect("client should be valid");

        assert!(matches!(
            client.scan_path("bad/id".to_owned(), "file.bin".to_owned()),
            Err(ClientError::InvalidIdentifier)
        ));
        assert!(matches!(
            client.scan_path("scan-1".to_owned(), String::new()),
            Err(ClientError::InvalidPath)
        ));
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
}
