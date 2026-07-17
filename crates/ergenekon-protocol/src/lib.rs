use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 5;
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_REQUEST_ID_BYTES: usize = 64;
pub const SESSION_TOKEN_HEX_BYTES: usize = 64;
pub const MAX_PATH_BYTES: usize = 32_768;
pub const MAX_SCAN_DURATION_MS: u64 = 15 * 60 * 1_000;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct RequestEnvelope {
    pub protocol_version: u16,
    pub request_id: String,
    pub session_token: String,
    pub request: AgentRequest,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum AgentRequest {
    Health,
    ScanPath(ScanPathRequest),
    CancelScan(CancelScanRequest),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanPathRequest {
    pub scan_id: String,
    pub path: String,
    pub max_duration_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CancelScanRequest {
    pub scan_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ResponseEnvelope {
    pub protocol_version: u16,
    pub request_id: String,
    pub response: AgentResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", content = "payload", rename_all = "snake_case")]
pub enum AgentResponse {
    Health(HealthResponse),
    ScanProgress(ScanProgressResponse),
    ScanCompleted(ScanReportResponse),
    CancellationRequested(CancellationResponse),
    Error(ErrorResponse),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressResponse {
    pub scan_id: String,
    pub target: String,
    pub current_path: Option<String>,
    pub files_seen: u64,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CancellationResponse {
    pub scan_id: String,
    pub was_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct HealthResponse {
    pub agent_version: String,
    pub protocol_version: u16,
    pub platform: String,
    pub database_version: Option<String>,
    pub database_release_sequence: Option<u64>,
    pub database_package_sha256: Option<String>,
    pub signature_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanReportResponse {
    pub target: String,
    pub database_version: Option<String>,
    pub database_release_sequence: Option<u64>,
    pub database_package_sha256: Option<String>,
    pub signature_count: u64,
    pub files_seen: u64,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub detections: Vec<DetectionResponse>,
    pub issues: Vec<ScanIssueResponse>,
    pub report_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DetectionResponse {
    pub path: String,
    pub sha256: String,
    pub signature_id: String,
    pub threat_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanIssueResponse {
    pub path: String,
    pub code: ScanIssueCode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanIssueCode {
    DepthLimitReached,
    EntryUnavailable,
    FileChanged,
    FileTooLarge,
    FileUnavailable,
    LinkOrReparsePointSkipped,
    MetadataUnavailable,
    UnsupportedFileType,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ErrorResponse {
    pub code: ErrorCode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    AgentBusy,
    Unauthorized,
    UnsupportedProtocol,
    InvalidRequest,
    InvalidPath,
    FrameTooLarge,
    ScanCancelled,
    ScanFailed,
    ScanLimitExceeded,
    ScanTimedOut,
}

#[derive(Debug, Error)]
pub enum ProtocolError {
    #[error("I/O error / G/Ç hatası: {0}")]
    Io(#[from] io::Error),
    #[error("IPC frame exceeds the configured limit / IPC çerçevesi yapılandırılan sınırı aşıyor")]
    FrameTooLarge,
    #[error("invalid JSON message / geçersiz JSON mesajı: {0}")]
    InvalidJson(#[from] serde_json::Error),
}

pub fn read_frame<R: BufRead>(reader: &mut R) -> Result<Option<Vec<u8>>, ProtocolError> {
    let mut frame = Vec::with_capacity(1024);

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return if frame.is_empty() {
                Ok(None)
            } else {
                Ok(Some(frame))
            };
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |position| position + 1);
        let payload_len = newline.unwrap_or(available.len());

        if frame.len().saturating_add(payload_len) > MAX_FRAME_BYTES {
            reader.consume(consumed);
            discard_until_newline(reader, newline.is_some())?;
            return Err(ProtocolError::FrameTooLarge);
        }

        frame.extend_from_slice(&available[..payload_len]);
        reader.consume(consumed);

        if newline.is_some() {
            return Ok(Some(frame));
        }
    }
}

pub fn write_frame<W: Write, T: Serialize>(
    writer: &mut W,
    message: &T,
) -> Result<(), ProtocolError> {
    let payload = serde_json::to_vec(message)?;
    if payload.len() > MAX_FRAME_BYTES {
        return Err(ProtocolError::FrameTooLarge);
    }

    writer.write_all(&payload)?;
    writer.write_all(b"\n")?;
    writer.flush()?;
    Ok(())
}

pub fn decode_request(frame: &[u8]) -> Result<RequestEnvelope, ProtocolError> {
    Ok(serde_json::from_slice(frame)?)
}

fn discard_until_newline<R: BufRead>(
    reader: &mut R,
    newline_already_consumed: bool,
) -> Result<(), io::Error> {
    if newline_already_consumed {
        return Ok(());
    }

    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(());
        }

        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            reader.consume(position + 1);
            return Ok(());
        }

        let consumed = available.len();
        reader.consume(consumed);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AgentRequest, AgentResponse, ErrorCode, ErrorResponse, MAX_FRAME_BYTES,
        MAX_SCAN_DURATION_MS, PROTOCOL_VERSION, ProtocolError, RequestEnvelope, ResponseEnvelope,
        ScanPathRequest, ScanProgressResponse, ScanReportResponse, decode_request, read_frame,
        write_frame,
    };
    use std::io::{BufReader, Cursor};

    fn health_request() -> RequestEnvelope {
        RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "request-1".to_owned(),
            session_token: "a".repeat(64),
            request: AgentRequest::Health,
        }
    }

    #[test]
    fn frame_round_trip_preserves_a_request() {
        let request = health_request();
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &request).expect("request should serialize");

        let mut reader = BufReader::new(Cursor::new(bytes));
        let frame = read_frame(&mut reader)
            .expect("frame should be readable")
            .expect("frame should exist");

        assert_eq!(
            decode_request(&frame).expect("request should decode"),
            request
        );
    }

    #[test]
    fn scan_request_preserves_its_duration_budget() {
        let request = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "scan-request-1".to_owned(),
            session_token: "a".repeat(64),
            request: AgentRequest::ScanPath(ScanPathRequest {
                scan_id: "scan-1".to_owned(),
                path: "fixture.bin".to_owned(),
                max_duration_ms: MAX_SCAN_DURATION_MS,
            }),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &request).expect("scan request should serialize");
        let json = std::str::from_utf8(&bytes).expect("request should be UTF-8");
        assert!(json.contains(r#""maxDurationMs":900000"#));

        let decoded = decode_request(&bytes).expect("scan request should decode");
        assert_eq!(decoded, request);
    }

    #[test]
    fn timeout_is_a_distinct_protocol_error() {
        let response = ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "scan-request-1".to_owned(),
            response: AgentResponse::Error(ErrorResponse {
                code: ErrorCode::ScanTimedOut,
            }),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &response).expect("timeout response should serialize");
        let json = std::str::from_utf8(&bytes).expect("response should be UTF-8");
        assert!(json.contains(r#""scan_timed_out""#));
    }

    #[test]
    fn oversized_frame_is_rejected_without_allocating_the_entire_input() {
        let mut bytes = vec![b'x'; MAX_FRAME_BYTES + 1];
        bytes.push(b'\n');
        let mut reader = BufReader::with_capacity(256, Cursor::new(bytes));

        assert!(matches!(
            read_frame(&mut reader),
            Err(ProtocolError::FrameTooLarge)
        ));
    }

    #[test]
    fn malformed_json_is_rejected() {
        assert!(matches!(
            decode_request(br#"{"protocolVersion":1,"request":}"#),
            Err(ProtocolError::InvalidJson(_))
        ));
    }

    #[test]
    fn progress_and_completed_responses_preserve_the_v5_scan_contract() {
        let response = ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "scan-1".to_owned(),
            response: AgentResponse::ScanProgress(ScanProgressResponse {
                scan_id: "scan-1".to_owned(),
                target: "C:\\fixture".to_owned(),
                current_path: Some("C:\\fixture\\file.bin".to_owned()),
                files_seen: 4,
                files_scanned: 3,
                bytes_scanned: 262_144,
            }),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &response).expect("response should serialize");
        let mut reader = BufReader::new(Cursor::new(bytes));
        let frame = read_frame(&mut reader)
            .expect("frame should be readable")
            .expect("frame should exist");

        let decoded: ResponseEnvelope =
            serde_json::from_slice(&frame).expect("response should decode");
        assert_eq!(decoded, response);

        let completed = ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "scan-1".to_owned(),
            response: AgentResponse::ScanCompleted(ScanReportResponse {
                target: "C:\\fixture".to_owned(),
                database_version: Some("fixture-1".to_owned()),
                database_release_sequence: Some(7),
                database_package_sha256: Some("ab".repeat(32)),
                signature_count: 42,
                files_seen: 1,
                files_scanned: 1,
                bytes_scanned: 128,
                detections: Vec::new(),
                issues: Vec::new(),
                report_truncated: false,
            }),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &completed).expect("completed response should serialize");
        let json = std::str::from_utf8(&bytes).expect("response should be UTF-8");
        assert!(json.contains(r#""databasePackageSha256""#));
        assert!(json.contains(r#""databaseReleaseSequence""#));
        let decoded: ResponseEnvelope =
            serde_json::from_slice(&bytes).expect("completed response should decode");
        assert_eq!(decoded, completed);
    }
}
