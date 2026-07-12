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
        let name = self.endpoint.as_str().to_ns_name::<GenericNamespaced>()?;
        let stream = Stream::connect(name)?;
        validate_server_peer(&stream, self.expected_server_pid)?;
        let mut connection = BufReader::new(stream);
        let request = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: format!(
                "{request_kind}-{}",
                REQUEST_COUNTER.fetch_add(1, Ordering::Relaxed)
            ),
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
            if let AgentResponse::ScanProgress(update) = &response.response {
                progress(update.clone());
                continue;
            }
            return Ok(response);
        }
    }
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
        if actual != expected {
            return Err(ClientError::ServerIdentityMismatch);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{AgentClient, ClientError};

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
}
