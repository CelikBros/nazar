use serde::{Deserialize, Serialize};
use std::io::{self, BufRead, Write};
use thiserror::Error;

pub const PROTOCOL_VERSION: u16 = 8;
/// First argument of an Agent that ends as soon as its standard input does. The desktop alone
/// holds the other end, so this happens when the desktop ends in any way.
pub const END_WITH_INPUT_ARGUMENT: &str = "--end-with-input";
pub const MAX_FRAME_BYTES: usize = 64 * 1024;
pub const MAX_REQUEST_ID_BYTES: usize = 64;
pub const SESSION_TOKEN_HEX_BYTES: usize = 64;
pub const MAX_PATH_BYTES: usize = 32_768;
pub const MAX_SCAN_DURATION_MS: u64 = 15 * 60 * 1_000;
pub const MAX_QUICK_SCAN_DURATION_MS: u64 = 10 * 60 * 1_000;
/// `main`, `daily` and `bytecode`.
pub const MAX_SIGNATURE_DATABASES: usize = 3;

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
    /// Names no place: the Agent alone decides where a quick scan looks.
    ScanQuick(ScanQuickRequest),
    CancelScan(CancelScanRequest),
    StartSignatureUpdate(StartSignatureUpdateRequest),
    CancelSignatureUpdate,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanPathRequest {
    pub scan_id: String,
    pub path: String,
    pub max_duration_ms: u64,
    /// The signature generation that health named. The Agent uses exactly this one or answers
    /// `signature_generation_gone`. Without it the scan takes what is active at its start.
    pub expected_signature_generation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanQuickRequest {
    pub scan_id: String,
    /// At most [`MAX_QUICK_SCAN_DURATION_MS`].
    pub max_duration_ms: u64,
    /// As in [`ScanPathRequest`].
    pub expected_signature_generation: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct StartSignatureUpdateRequest {
    /// The person has agreed that the update server is contacted. The Agent refuses `false`.
    pub agreed: bool,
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
    SignatureUpdateStarted(SignatureUpdateStartedResponse),
    SignatureUpdateCancellation(SignatureUpdateCancellationResponse),
    Error(ErrorResponse),
}

/// The update goes on after this answer; health tells its phase and its result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureUpdateStartedResponse {
    /// Number of the update in this Agent session, see [`SignatureUpdateResult::run`].
    pub run: u64,
    /// The update with this number was running before; no other one was started.
    pub already_running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureUpdateCancellationResponse {
    pub was_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgressResponse {
    pub scan_id: String,
    /// Empty in a quick scan.
    pub target: String,
    /// Where a quick scan is at the moment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub place: Option<QuickPlace>,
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
    pub signatures: SignatureHealth,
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
    /// The program files are in order, but there are no signatures yet.
    NoSignatures,
    Unavailable,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ContentEngineIdentity {
    pub id: EngineId,
    pub program_version: String,
    pub signature_sources: Vec<SignatureSourceResponse>,
    /// Absent when the signatures come from a developer's own folder.
    pub signature_generation: Option<u64>,
    /// When the newest database of the generation was built, in seconds since 1970.
    pub signatures_built_at: Option<u64>,
}

/// Signatures that updates bring. Every time is in seconds since 1970, every reason is a code.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureHealth {
    pub updates: SignatureUpdates,
    pub activity: SignatureActivity,
    /// The active generation; the content engine takes it into use right after an update.
    pub generation: Option<u64>,
    /// At most [`MAX_SIGNATURE_DATABASES`].
    pub databases: Vec<SignatureDatabaseResponse>,
    /// When it was last proved that nothing newer was offered.
    pub last_proven_check: Option<u64>,
    /// When an update last brought a new generation.
    pub last_success: Option<u64>,
    pub last_failure: Option<SignatureFailureResponse>,
    /// The update server is not asked before this time.
    pub wait_until: Option<u64>,
    pub clock_problem: Option<SignatureClockProblem>,
    pub notices: Vec<SignatureStoreNotice>,
    /// The last update that ended in this Agent session.
    pub last_result: Option<SignatureUpdateResult>,
    /// A scan of this Agent session could not load the generation; this came of it.
    pub went_back: Option<SignatureWayBack>,
}

impl SignatureHealth {
    /// Nothing is known about signatures but why they cannot be updated.
    pub fn without_store(updates: SignatureUpdates) -> Self {
        Self {
            updates,
            activity: SignatureActivity::Idle,
            generation: None,
            databases: Vec::new(),
            last_proven_check: None,
            last_success: None,
            last_failure: None,
            wait_until: None,
            clock_problem: None,
            notices: Vec::new(),
            last_result: None,
            went_back: None,
        }
    }
}

/// Whether updates are possible, or why not.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureUpdates {
    Available,
    /// The store and the program files are still being checked.
    Checking,
    EngineNotConfigured,
    EngineUnavailable,
    /// The signatures come from a folder of the developer's own.
    DeveloperFolder,
    /// The files of the updater are missing or altered; scans work without them.
    UpdaterMissing,
    StoreUnavailable,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureActivity {
    Idle,
    Checking,
    Downloading,
    WaitingForScan,
    Verifying,
    Activating,
    GoingBack,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureDatabaseName {
    Main,
    Daily,
    Bytecode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureDatabaseResponse {
    pub name: SignatureDatabaseName,
    pub version: u32,
    pub built_at: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureFailureResponse {
    pub code: SignatureFailureCode,
    pub at: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureFailureCode {
    Offline,
    ConnectionFailed,
    ServerRefused,
    ServerError,
    PatchUnavailable,
    DamagedData,
    LowerVersion,
    RefusedGeneration,
    NotEnoughSpace,
    Cancelled,
    TimedOut,
    UpdaterNotTrusted,
    ScannerFailed,
    Busy,
    StoreFailed,
    Unknown,
}

/// Times and ages are not to be trusted.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureClockProblem {
    BeforeBuildDate,
    RanBackwards,
}

/// What the store had to repair or could not do in this Agent session.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureStoreNotice {
    FellBack,
    StateLost,
    StateNotSaved,
    LeftoversRemain,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureUpdateResult {
    /// The number the start was answered with.
    pub run: u64,
    pub outcome: SignatureUpdateOutcome,
    /// Present only with outcome `failed`.
    pub failure: Option<SignatureFailureCode>,
    pub at: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureUpdateOutcome {
    Updated,
    /// Updated, but the server had announced a still newer version than it delivered.
    UpdatedNotNewest,
    AlreadyCurrent,
    /// Nothing was asked, see [`SignatureHealth::wait_until`].
    Waiting,
    Failed,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureWayBack {
    pub outcome: SignatureWayBackOutcome,
    pub at: u64,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureWayBackOutcome {
    /// The previous generation was proved and is used again; the failed one is refused.
    Previous,
    /// The failed generation is refused and there is no other one.
    NoneLeft,
    /// There is no other generation and the scanner can use this one after all.
    Kept,
    /// Nothing could be proved, so nothing was changed.
    Failed,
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
    /// Empty in a quick scan.
    pub target: String,
    /// A client that shows a quick scan has to say so.
    #[serde(default, skip_serializing_if = "ScanScope::is_place")]
    pub scope: ScanScope,
    /// What a quick scan did in each of its places, in their order. Their classes add up to
    /// `coverage_counts`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub places: Vec<QuickPlaceReport>,
    /// The names of the entries that are counted as `without_effect`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries_without_effect: Vec<String>,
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
    /// What is true of the whole scan and of no single path; every code at most once. A client that
    /// does not know a code must not show the scan as better than `incomplete`.
    #[serde(default)]
    pub scan_notes: Vec<ScanNoteResponse>,
    /// Whether every local file of the target is in `files_seen`. A list that a limit ended early
    /// says nothing about how many more there are.
    #[serde(default = "complete")]
    pub file_list_complete: bool,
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
    /// As in [`ContentEngineIdentity`]; absent with an engine that has no generations.
    pub signature_generation: Option<u64>,
    pub signatures_built_at: Option<u64>,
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
    /// By a content engine. Comparing hashes alone is no examination.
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

fn is_zero(count: &u64) -> bool {
    *count == 0
}

fn complete() -> bool {
    true
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanScope {
    /// The file or folder that a person chose, with everything in it.
    #[default]
    Place,
    /// Where harmful programs usually arrive or start, and of that only what the report says. Never
    /// `no_known_gap`. Services, scheduled tasks, memory and loaded libraries have no part in it.
    Quick,
}

impl ScanScope {
    fn is_place(&self) -> bool {
        *self == Self::Place
    }
}

/// In the order of the examination. A file that belongs to two of them counts in the first.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum QuickPlace {
    Downloads,
    /// What starts with the system.
    Startup,
    Desktop,
    /// The person's folder for temporary files.
    Temporary,
    /// The files of the programs that are running.
    Programs,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct QuickPlaceReport {
    pub place: QuickPlace,
    /// The files here that the scan meant to examine, per class.
    pub counts: CoverageCounts,
    /// Of `counts.not_examined`: the time was not enough for them.
    pub not_reached: u64,
    /// Of `counts.not_examined`: too large for a quick scan.
    pub too_large: u64,
    /// Beside `counts`: left alone because they are of a kind that carries or starts nothing.
    pub other_kind: u64,
    /// Beside `counts`: left alone because they lie only at a cloud provider.
    pub cloud_only: u64,
    /// Entries of the startup that start nothing: they are empty, or the file that they name does not
    /// exist. No gap, because there is nothing to examine.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub without_effect: u64,
    /// `false` when the place, or a part of it, could not be looked through. There can be more
    /// files than are counted here.
    pub complete: bool,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanNoteResponse {
    pub code: ScanNoteCode,
    pub count: u64,
}

/// The cloud codes, `other_kind` and `unseen_programs` make a scan `unverified` at best, every
/// other one makes it `incomplete`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanNoteCode {
    /// Files whose content lies only at a cloud provider. They were left alone, so that nothing is
    /// downloaded, and are not in `files_seen`.
    CloudOnlyFiles,
    /// The same for folders; nobody knows how many files they hold.
    CloudOnlyFolders,
    /// The time ran out. Counts the files in `files_seen` that were not examined because of it.
    TimeLimit,
    /// The list of files reached its limit. Counts the files that were listed by then.
    FileLimit,
    /// The content engine failed and was given up. Counts the files it did not get any more.
    EngineStopped,
    /// The signatures were not the same during the whole scan. Counts the files whose examination
    /// is not accepted because of it.
    SignaturesChanged,
    /// Files that a quick scan left out because of their kind. They are not in `files_seen`.
    OtherKind,
    /// Files that a quick scan left out because of their size.
    TooLarge,
    /// Running programs whose file the system did not show.
    UnseenPrograms,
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
    /// It lies on a network or cloud drive, which a quick scan does not open.
    NetworkPlace,
    /// Something that starts with the system leads to no file. The path names the entry.
    StartupEntryWithoutFile,
    /// The same, but it cannot be told what it starts.
    StartupEntryUnclear,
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
    /// There is no quick scan on this operating system.
    QuickScanUnavailable,
    /// The expected signature generation is not there any more; health names the present one.
    SignatureGenerationGone,
    SignatureUpdateNotAgreed,
    SignatureUpdateUnavailable,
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
        PROTOCOL_VERSION, ProtocolError, QuickPlace, QuickPlaceReport, RequestEnvelope,
        ResponseEnvelope, ScanNoteCode, ScanNoteResponse, ScanPathRequest, ScanProgressResponse,
        ScanQuickRequest, ScanReportResponse, ScanScope, SignatureActivity, SignatureDatabaseName,
        SignatureDatabaseResponse, SignatureFailureCode, SignatureFailureResponse, SignatureHealth,
        SignatureSourceResponse, SignatureUpdates, decode_request, read_frame, write_frame,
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
                expected_signature_generation: Some(7),
            }),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &request).expect("scan request should serialize");
        let json = std::str::from_utf8(&bytes).expect("request should be UTF-8");
        assert!(json.contains(r#""maxDurationMs":900000,"expectedSignatureGeneration":7"#));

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
    fn progress_and_completed_responses_preserve_the_v8_scan_contract() {
        let response = ResponseEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "scan-1".to_owned(),
            response: AgentResponse::ScanProgress(ScanProgressResponse {
                scan_id: "scan-1".to_owned(),
                target: "C:\\fixture".to_owned(),
                place: None,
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
            r#""scanNotes":[{"code":"time_limit","count":3}],"fileListComplete":false"#,
            r#""actions":[],"actionPolicy":"report_only""#,
        ] {
            assert!(json.contains(expected), "{expected} is missing in {json}");
        }
        let decoded: ResponseEnvelope =
            serde_json::from_slice(&bytes).expect("completed response should decode");
        assert_eq!(decoded, completed);

        // Reports that were stored before these fields existed.
        let older = json.replace(
            r#""scanNotes":[{"code":"time_limit","count":3}],"fileListComplete":false,"#,
            "",
        );
        assert_ne!(older, json);
        let decoded: ResponseEnvelope = serde_json::from_str(&older).expect("should decode");
        assert!(matches!(
            decoded.response,
            AgentResponse::ScanCompleted(report)
                if report.scan_notes.is_empty() && report.file_list_complete
        ));
    }

    #[test]
    fn a_quick_scan_names_no_place_in_its_request_and_all_of_them_in_its_report() {
        let request = RequestEnvelope {
            request: AgentRequest::ScanQuick(ScanQuickRequest {
                scan_id: "scan-1".to_owned(),
                max_duration_ms: 600_000,
                expected_signature_generation: None,
            }),
            ..health_request()
        };
        let json = serde_json::to_string(&request).expect("should serialize");
        assert!(json.contains(
            r#""request":{"type":"scan_quick","payload":{"scanId":"scan-1","maxDurationMs":600000,"expectedSignatureGeneration":null}}"#
        ));
        assert_eq!(decode_request(json.as_bytes()).expect("decode"), request);

        let mut response = completed_response(0);
        let json = serde_json::to_string(&response).expect("should serialize");
        // A report without these fields is about a place that a person chose.
        assert!(!json.contains("scope") && !json.contains("places"));

        let AgentResponse::ScanCompleted(report) = &mut response.response else {
            unreachable!()
        };
        report.scope = ScanScope::Quick;
        report.places = vec![QuickPlaceReport {
            place: QuickPlace::Startup,
            counts: report.coverage_counts,
            not_reached: 1,
            too_large: 0,
            other_kind: 4,
            cloud_only: 2,
            without_effect: 0,
            complete: false,
        }];
        let json = serde_json::to_string(&response).expect("should serialize");
        for expected in [
            r#""scope":"quick","places":[{"place":"startup","counts":{"examined":1,"#,
            r#""notReached":1,"tooLarge":0,"otherKind":4,"cloudOnly":2,"complete":false}]"#,
        ] {
            assert!(json.contains(expected), "{expected} is missing in {json}");
        }
        let decoded: ResponseEnvelope = serde_json::from_str(&json).expect("should decode");
        assert_eq!(decoded, response);

        let AgentResponse::ScanCompleted(report) = &mut response.response else {
            unreachable!()
        };
        report.places[0].without_effect = 1;
        report.entries_without_effect = vec![r"HKCU\Run\a".to_owned()];
        let json = serde_json::to_string(&response).expect("should serialize");
        assert!(json.contains(r#""cloudOnly":2,"withoutEffect":1,"complete":false}],"entriesWithoutEffect":["HKCU\\Run\\a"]"#));
        let decoded: ResponseEnvelope = serde_json::from_str(&json).expect("should decode");
        assert_eq!(decoded, response);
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
                        signature_generation: Some(7),
                        signatures_built_at: Some(1_798_611_904),
                    }),
                },
                signatures: SignatureHealth {
                    activity: SignatureActivity::WaitingForScan,
                    generation: Some(7),
                    databases: vec![SignatureDatabaseResponse {
                        name: SignatureDatabaseName::Daily,
                        version: 28_226,
                        built_at: 1_798_611_904,
                    }],
                    last_failure: Some(SignatureFailureResponse {
                        code: SignatureFailureCode::NotEnoughSpace,
                        at: 1_798_611_905,
                    }),
                    ..SignatureHealth::without_store(SignatureUpdates::Available)
                },
            }),
        };
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &response).expect("health should serialize");
        let json = std::str::from_utf8(&bytes).expect("response should be UTF-8");
        for expected in [
            r#""contentEngine":{"state":"ready","identity":{"id":"clamav""#,
            r#""signatures":{"updates":"available","activity":"waiting_for_scan","generation":7"#,
            r#""databases":[{"name":"daily","version":28226,"builtAt":1798611904}]"#,
            r#""lastFailure":{"code":"not_enough_space","at":1798611905}"#,
        ] {
            assert!(json.contains(expected), "{expected} is missing in {json}");
        }
        let decoded: ResponseEnvelope = serde_json::from_slice(&bytes).expect("should decode");
        assert_eq!(decoded, response);
    }

    #[test]
    fn an_update_request_must_say_whether_the_person_agreed() {
        let decode = |request: &str| {
            decode_request(
                format!(
                    r#"{{"protocolVersion":8,"requestId":"a","sessionToken":"b","request":{request}}}"#
                )
                .as_bytes(),
            )
        };
        let start = r#"{"type":"start_signature_update","payload":{"agreed":true}}"#;
        assert!(matches!(
            decode(start).expect("should decode").request,
            AgentRequest::StartSignatureUpdate(request) if request.agreed
        ));
        for refused in [
            r#"{"type":"start_signature_update"}"#,
            r#"{"type":"start_signature_update","payload":{}}"#,
            r#"{"type":"start_signature_update","payload":{"agreed":"yes"}}"#,
        ] {
            assert!(decode(refused).is_err(), "{refused}");
        }
        assert!(decode(r#"{"type":"cancel_signature_update"}"#).is_ok());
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
                scope: ScanScope::Place,
                places: Vec::new(),
                entries_without_effect: Vec::new(),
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
                        signature_generation: None,
                        signatures_built_at: None,
                        status: EngineStatus::Ran,
                    },
                    EngineReport {
                        id: EngineId::Clamav,
                        program_version: Some("1.5.5".to_owned()),
                        signature_sources: vec![signature_source()],
                        signature_generation: Some(7),
                        signatures_built_at: Some(1_798_611_904),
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
                scan_notes: vec![ScanNoteResponse {
                    code: ScanNoteCode::TimeLimit,
                    count: 3,
                }],
                file_list_complete: false,
                actions: Vec::new(),
                action_policy: ActionPolicy::ReportOnly,
                report_truncated: false,
            }),
        }
    }
}
