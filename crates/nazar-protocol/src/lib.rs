use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 6;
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
    pub content_engine: ContentEngineHealth,
}

/// The engine that examines file content, next to the exact-hash engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContentEngineHealth {
    pub state: ContentEngineState,
    /// Present only in state `ready`.
    pub identity: Option<ContentEngineIdentity>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ContentEngineState {
    NotConfigured,
    Checking,
    Ready,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContentEngineIdentity {
    pub id: EngineId,
    pub program_version: String,
    pub signature_sources: Vec<SignatureSourceResponse>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum EngineId {
    NazarHash,
    Clamav,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureSourceResponse {
    pub name: String,
    /// `version:N` or `sha256:HEX`.
    pub identity: String,
}

/// Coverage, finding and action are separate: none of them says anything about the others.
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
    pub engines: Vec<EngineReport>,
    pub coverage_counts: CoverageCounts,
    pub overall_coverage: OverallCoverage,
    pub findings: Vec<FindingResponse>,
    pub coverage_issues: Vec<CoverageIssueResponse>,
    /// Always empty while `action_policy` is `report_only`.
    pub actions: Vec<ActionResponse>,
    pub action_policy: ActionPolicy,
    /// Entries are missing from `findings` or `coverage_issues`; the counts are still exact.
    pub report_truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct EngineReport {
    pub id: EngineId,
    /// Absent when the engine did not prove which version it is.
    pub program_version: Option<String>,
    pub signature_sources: Vec<SignatureSourceResponse>,
    pub status: EngineStatus,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EngineStatus {
    Ran,
    NotConfigured,
    Unavailable,
    Failed,
    TimedOut,
}

/// Files per coverage class. The sum equals `files_seen`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CoverageCounts {
    pub examined: u64,
    /// The structure of the archive hides nothing from the engine; its content was not proven.
    pub structure_verified: u64,
    pub coverage_unverified: u64,
    pub partially_examined: u64,
    pub not_examined: u64,
}

/// The Agent's judgement of the whole scan. A client shows it and never computes a better one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OverallCoverage {
    NoKnownGap,
    Unverified,
    Incomplete,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FindingResponse {
    pub path: String,
    pub sha256: String,
    pub engine_id: EngineId,
    pub rule_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct CoverageIssueResponse {
    pub path: String,
    pub source: CoverageSource,
    pub code: CoverageIssueCode,
}

/// Who noticed the gap: Nazar itself or an engine.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum CoverageSource {
    Nazar,
    Clamav,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CoverageIssueCode {
    // Selection of files.
    /// Data streams of a file or folder that neither Nazar nor an engine reads.
    AdditionalStreams,
    DepthLimitReached,
    EntryUnavailable,
    FileChanged,
    FileTooLarge,
    FileUnavailable,
    LinkOrReparsePointSkipped,
    MetadataUnavailable,
    UnsupportedFileType,
    // Structure of containers.
    DamagedArchive,
    /// An archive lies inside a file of another kind; it is not known whether the engine looked.
    EmbeddedArchive,
    EncryptedContent,
    /// Header fields contradict each other, so programs may disagree about the content.
    InconsistentArchive,
    /// The structure could not be inspected; nothing is known to be missing.
    InspectionFailed,
    LimitExceeded,
    UnsupportedCompression,
    UnsupportedContainer,
    Zip64Entry,
    // Examination.
    ChangedDuringScan,
    EngineError,
    EngineInterrupted,
    EngineNoResult,
    EngineSkipped,
    Unreadable,
    UnsupportedPath,
}

/// No action exists yet, so a report cannot claim one.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum ActionResponse {}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ActionPolicy {
    ReportOnly,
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
        ActionPolicy, AgentRequest, AgentResponse, ContentEngineHealth, ContentEngineIdentity,
        ContentEngineState, CoverageCounts, CoverageIssueCode, CoverageIssueResponse,
        CoverageSource, EngineId, EngineReport, EngineStatus, ErrorCode, ErrorResponse,
        FindingResponse, HealthResponse, MAX_FRAME_BYTES, MAX_SCAN_DURATION_MS, OverallCoverage,
        PROTOCOL_VERSION, ProtocolError, RequestEnvelope, ResponseEnvelope, ScanPathRequest,
        ScanProgressResponse, ScanReportResponse, SignatureSourceResponse, decode_request,
        read_frame, write_frame,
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
    fn progress_and_completed_responses_preserve_the_v6_scan_contract() {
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

        let completed = completed_response(1);
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &completed).expect("completed response should serialize");
        let json = std::str::from_utf8(&bytes).expect("response should be UTF-8");
        for expected in [
            r#""databasePackageSha256""#,
            r#""databaseReleaseSequence""#,
            r#""id":"nazar-hash""#,
            r#""engineId":"clamav""#,
            r#""source":"nazar","code":"zip64_entry""#,
            r#""coverageCounts":{"examined":1,"structureVerified":0,"#,
            r#""overallCoverage":"incomplete""#,
            r#""actions":[],"actionPolicy":"report_only""#,
        ] {
            assert!(json.contains(expected), "{expected} is missing in {json}");
        }
        let decoded: ResponseEnvelope =
            serde_json::from_slice(&bytes).expect("completed response should decode");
        assert_eq!(decoded, completed);
    }

    #[test]
    fn health_carries_the_content_engine() {
        let response = ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "health-1".to_owned(),
            response: AgentResponse::Health(HealthResponse {
                agent_version: "0.1.0".to_owned(),
                protocol_version: PROTOCOL_VERSION,
                platform: "test".to_owned(),
                database_version: None,
                database_release_sequence: None,
                database_package_sha256: None,
                signature_count: 0,
                content_engine: ContentEngineHealth {
                    state: ContentEngineState::Ready,
                    identity: Some(ContentEngineIdentity {
                        id: EngineId::Clamav,
                        program_version: "1.5.5".to_owned(),
                        signature_sources: vec![signature_source()],
                    }),
                },
            }),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &response).expect("health should serialize");
        let json = std::str::from_utf8(&bytes).expect("response should be UTF-8");
        assert!(json.contains(r#""contentEngine":{"state":"ready","identity":{"id":"clamav""#));
        let decoded: ResponseEnvelope = serde_json::from_slice(&bytes).expect("should decode");
        assert_eq!(decoded, response);
    }

    #[test]
    fn a_report_above_the_frame_limit_is_refused_by_the_writer() {
        let mut bytes = Vec::new();
        assert!(matches!(
            write_frame(&mut bytes, &completed_response(4_096)),
            Err(ProtocolError::FrameTooLarge)
        ));
        assert!(bytes.is_empty());
    }

    fn signature_source() -> SignatureSourceResponse {
        SignatureSourceResponse {
            name: "daily.cvd".to_owned(),
            identity: "version:28226".to_owned(),
        }
    }

    fn completed_response(findings: usize) -> ResponseEnvelope {
        let finding = FindingResponse {
            path: "C:\\fixture\\ş.bin".to_owned(),
            sha256: "cd".repeat(32),
            engine_id: EngineId::Clamav,
            rule_name: "Test.Rule".to_owned(),
        };
        ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "scan-1".to_owned(),
            response: AgentResponse::ScanCompleted(ScanReportResponse {
                target: "C:\\fixture".to_owned(),
                database_version: Some("fixture-1".to_owned()),
                database_release_sequence: Some(7),
                database_package_sha256: Some("ab".repeat(32)),
                signature_count: 42,
                files_seen: 2,
                files_scanned: 2,
                bytes_scanned: 128,
                engines: vec![
                    EngineReport {
                        id: EngineId::NazarHash,
                        program_version: Some("0.1.0".to_owned()),
                        signature_sources: Vec::new(),
                        status: EngineStatus::Ran,
                    },
                    EngineReport {
                        id: EngineId::Clamav,
                        program_version: Some("1.5.5".to_owned()),
                        signature_sources: vec![signature_source()],
                        status: EngineStatus::Ran,
                    },
                ],
                coverage_counts: CoverageCounts {
                    examined: 1,
                    partially_examined: 1,
                    ..CoverageCounts::default()
                },
                overall_coverage: OverallCoverage::Incomplete,
                findings: vec![finding; findings],
                coverage_issues: vec![CoverageIssueResponse {
                    path: "C:\\fixture\\a.zip".to_owned(),
                    source: CoverageSource::Nazar,
                    code: CoverageIssueCode::Zip64Entry,
                }],
                actions: Vec::new(),
                action_policy: ActionPolicy::ReportOnly,
                report_truncated: false,
            }),
        }
    }
}
