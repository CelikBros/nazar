use ergenekon_protocol::{
    AgentRequest, AgentResponse, ErrorCode, ErrorResponse, HealthResponse, PROTOCOL_VERSION,
    ProtocolError, RequestEnvelope, ResponseEnvelope, SESSION_TOKEN_HEX_BYTES, decode_request,
    read_frame, write_frame,
};
use interprocess::local_socket::{
    GenericNamespaced, Listener, ListenerOptions, Stream, prelude::*,
};
use std::io::{self, BufReader};
use thiserror::Error;

const INVALID_REQUEST_ID: &str = "invalid";
const MAX_ENDPOINT_BYTES: usize = 120;

#[derive(Debug, Error)]
pub enum AgentError {
    #[error("invalid endpoint name / geçersiz uç nokta adı")]
    InvalidEndpoint,
    #[error("invalid session token / geçersiz oturum anahtarı")]
    InvalidSessionToken,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
}

#[derive(Debug, Clone)]
pub struct AgentSession {
    expected_token: String,
}

impl AgentSession {
    pub fn new(expected_token: String) -> Result<Self, AgentError> {
        if !is_valid_session_token(&expected_token) {
            return Err(AgentError::InvalidSessionToken);
        }
        Ok(Self { expected_token })
    }

    pub fn handle(&self, request: RequestEnvelope) -> ResponseEnvelope {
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
                }),
            },
        }
    }
}

pub fn serve(endpoint: &str, session_token: String) -> Result<(), AgentError> {
    let session = AgentSession::new(session_token)?;
    let listener = create_listener(endpoint)?;

    loop {
        let stream = listener.accept()?;
        handle_connection(stream, &session)?;
    }
}

fn create_listener(endpoint: &str) -> Result<Listener, AgentError> {
    validate_endpoint(endpoint)?;
    let name = endpoint.to_ns_name::<GenericNamespaced>()?;
    Ok(ListenerOptions::new().name(name).create_sync()?)
}

#[cfg(test)]
fn serve_once(endpoint: &str, session_token: String) -> Result<(), AgentError> {
    let session = AgentSession::new(session_token)?;
    let listener = create_listener(endpoint)?;
    let stream = listener.accept()?;
    handle_connection(stream, &session)
}

pub fn request_health(
    endpoint: &str,
    session_token: String,
) -> Result<ResponseEnvelope, AgentError> {
    validate_endpoint(endpoint)?;
    AgentSession::new(session_token.clone())?;
    let name = endpoint.to_ns_name::<GenericNamespaced>()?;
    let stream = Stream::connect(name)?;
    let mut connection = BufReader::new(stream);
    let request = RequestEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id: "health-1".to_owned(),
        session_token,
        request: AgentRequest::Health,
    };

    write_frame(connection.get_mut(), &request)?;
    let frame = read_frame(&mut connection)?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::UnexpectedEof, "Agent closed the IPC channel")
    })?;
    Ok(serde_json::from_slice(&frame).map_err(ProtocolError::from)?)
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
            Ok(request) => session.handle(request),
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

fn validate_endpoint(endpoint: &str) -> Result<(), AgentError> {
    let valid = endpoint.starts_with("ergenekon-")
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

fn validated_request_id(request_id: &str) -> Option<&str> {
    let valid = !request_id.is_empty()
        && request_id.len() <= ergenekon_protocol::MAX_REQUEST_ID_BYTES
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
    use super::{AgentSession, request_health, serve_once, validate_endpoint};
    use ergenekon_protocol::{
        AgentRequest, AgentResponse, ErrorCode, PROTOCOL_VERSION, RequestEnvelope,
    };
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;

    const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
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
        let response = session.handle(request(TOKEN, PROTOCOL_VERSION + 1));

        assert!(matches!(
            response.response,
            AgentResponse::Error(error) if error.code == ErrorCode::UnsupportedProtocol
        ));
    }

    #[test]
    fn endpoint_names_are_narrowly_validated() {
        assert!(validate_endpoint("ergenekon-agent-123").is_ok());
        assert!(validate_endpoint("other-agent").is_err());
        assert!(validate_endpoint("ergenekon-agent/../../bad").is_err());
    }

    #[test]
    fn local_ipc_health_round_trip_works() {
        let endpoint = format!(
            "ergenekon-agent-test-{}-{}",
            std::process::id(),
            ENDPOINT_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let server_endpoint = endpoint.clone();
        let server = thread::spawn(move || serve_once(&server_endpoint, TOKEN.to_owned()));

        let mut response = None;
        for _ in 0..50 {
            match request_health(&endpoint, TOKEN.to_owned()) {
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
}
