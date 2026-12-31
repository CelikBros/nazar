//! Boundary between Nazar and an external scan engine.
//! Nazar ile harici tarama motoru arasındaki sınır.
//!
//! The types here know nothing about a particular engine. A caller hands over an explicit list of
//! files and receives exactly one [`FileResult`] per listed file plus one [`RunReport`]. An
//! engine that could not examine something says so; it never reports it as clean.

pub mod clamav;

use nazar_core::CancellationToken;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use thiserror::Error;

/// An engine that examines an explicit list of files.
pub trait ScanEngine: Send + Sync {
    /// Removes what runs of an earlier Agent left behind because it was killed; the Agent calls it
    /// once when it starts. `false` when something of that could not be removed.
    fn remove_leftovers(&self) -> bool {
        true
    }

    /// Verifies that the engine is usable now and returns what would run.
    fn identity(&self) -> Result<EngineIdentity, IncompleteReason>;

    /// Examines the listed files. `on_result` is called exactly once for every entry of
    /// `request.files`, as results arrive, including entries that got no result.
    fn scan(&self, request: &ScanRequest, on_result: &mut dyn FnMut(FileResult)) -> RunReport;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineIdentity {
    pub engine_id: String,
    pub program_version: String,
    /// The signature files that are loaded, sorted by name.
    pub signatures: Vec<SignatureSource>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignatureSource {
    pub name: String,
    /// `version:N` for an official database, `sha256:HEX` for any other file.
    pub identity: String,
}

#[derive(Debug, Clone)]
pub struct ScanRequest {
    /// Absolute paths of regular files; never directories.
    pub files: Vec<PathBuf>,
    pub deadline: Instant,
    pub cancellation: CancellationToken,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileResult {
    /// Position in [`ScanRequest::files`].
    pub index: usize,
    /// Never empty. More than one entry only when a file has several findings, or a finding and
    /// a coverage issue together; neither hides the other.
    pub outcomes: Vec<FileOutcome>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileOutcome {
    /// The engine reported nothing. This is not proof that every part was examined.
    Clean,
    Finding {
        rule_name: String,
        inner_path: Option<String>,
    },
    Coverage(CoverageCode),
    Error(FileErrorCode),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoverageCode {
    /// Encrypted content that was not examined; `kind` is the engine's own word, such as `Zip`.
    EncryptedContent { kind: String },
    /// An engine limit was reached; `which` is the engine's own word, such as `MaxFiles`.
    LimitExceeded { which: String },
    /// The engine stopped while this file was open; there may be more to report.
    Interrupted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileErrorCode {
    /// The run ended without a result for this file.
    NoResult,
    /// The file could not be opened or has vanished.
    Unreadable,
    /// Not a regular file; it was not handed to the engine.
    NotARegularFile,
    /// The path cannot be handed over safely (relative, too long, line break, not Unicode).
    UnsupportedPath,
    /// The same path is listed earlier in the request.
    DuplicatePath,
    /// The engine skipped the file.
    Skipped,
    /// The engine reported a failure for this file.
    EngineError,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunReport {
    /// `None` when the engine did not get as far as proving what it is.
    pub identity: Option<EngineIdentity>,
    pub status: RunStatus,
    pub files_requested: usize,
    /// Files that ended as [`FileErrorCode::NoResult`].
    pub files_without_result: usize,
    pub unrecognised_lines: u64,
    /// A file had more findings than are kept; the results hold only the first ones.
    pub findings_cut: bool,
    pub duration: Duration,
    /// The private temporary directory of the run could not be removed.
    pub temp_cleanup_failed: bool,
}

/// `Complete` means that the engine did its whole job and every file has a result. Single files
/// can still carry a coverage issue or an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunStatus {
    Complete,
    Incomplete(IncompleteReason),
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum IncompleteReason {
    #[error("scan engine is unavailable ({0}) / tarama motoru kullanılamıyor ({0})")]
    EngineUnavailable(UnavailableCause),
    #[error(
        "engine files do not match the pinned manifest / motor dosyaları sabitlenmiş listeyle eşleşmiyor"
    )]
    EngineFilesNotTrusted,
    #[error(
        "engine version differs from the pinned version / motor sürümü sabitlenmiş sürümden farklı"
    )]
    VersionMismatch,
    #[error(
        "engine or signature files changed during the run / motor veya imza dosyaları çalışma sırasında değişti"
    )]
    EngineFilesChanged,
    #[error("scan engine failed ({0}) / tarama motoru başarısız oldu ({0})")]
    EngineFailed(EngineFailure),
    #[error("scan engine timed out / tarama motoru süre sınırını aştı")]
    TimedOut,
    #[error("scan cancelled / tarama iptal edildi")]
    Cancelled,
    #[error("no engine result for {files} files / {files} dosya için motor sonucu yok")]
    NoResult { files: usize },
}

impl IncompleteReason {
    /// The signatures themselves are to blame. Everything that can have another reason, such as a
    /// crash, a memory limit or a file that could not be read at this moment, is not counted.
    pub fn signatures_unusable(&self) -> bool {
        matches!(
            self,
            Self::EngineFailed(EngineFailure::SignaturesNotLoaded | EngineFailure::NoSignatures)
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum UnavailableCause {
    #[error("engine directory / motor dizini")]
    EngineDirectory,
    #[error("signature directory / imza dizini")]
    SignatureDirectory,
    #[error("temporary directory / geçici dizin")]
    TempDirectory,
    #[error("program could not be started / program başlatılamadı")]
    StartFailed,
    #[error("no version answer / sürüm yanıtı yok")]
    NoVersionAnswer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum EngineFailure {
    #[error("exit code {0} / çıkış kodu {0}")]
    ExitCode(i32),
    #[error("ended by a signal / sinyalle sonlandı")]
    Signalled,
    #[error("process could not be followed / süreç izlenemedi")]
    ProcessLost,
    #[error("end summary missing / bitiş özeti yok")]
    SummaryMissing,
    /// The engine said that a signature file is damaged and examined nothing.
    #[error("signatures cannot be loaded / imzalar yüklenemiyor")]
    SignaturesNotLoaded,
    /// The engine answers "OK" for everything when it has loaded no signature.
    #[error("no signature loaded / hiç imza yüklenmedi")]
    NoSignatures,
    #[error("unrecognised output / tanınmayan çıktı")]
    MalformedOutput,
    #[error("exit code contradicts the results / çıkış kodu sonuçlarla çelişiyor")]
    ExitCodeContradiction,
    /// The engine finished properly but its exit code says that errors occurred (for ClamAV: a
    /// locked file, a vanished file or a file above the size limit).
    #[error("engine reported errors / motor hata bildirdi")]
    ReportedErrors,
}
