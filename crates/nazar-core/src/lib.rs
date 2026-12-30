use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::ffi::OsStr;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use thiserror::Error;

mod stamp;
mod streams;

pub use stamp::{FileIdentity, FileStamp};
pub use streams::ExtraStreams;

const DEFAULT_MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;
const DEFAULT_MAX_FILES: u64 = 100_000;
const DEFAULT_MAX_DEPTH: u32 = 64;
const DEFAULT_MAX_REPORTED_ENTRIES: usize = 4_096;
pub const DEFAULT_MAX_SCAN_DURATION_MS: u64 = 15 * 60 * 1_000;
const READ_BUFFER_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanLimits {
    pub max_file_size: u64,
    pub max_files: u64,
    pub max_depth: u32,
    pub max_reported_entries: usize,
    pub max_duration_ms: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            max_files: DEFAULT_MAX_FILES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_reported_entries: DEFAULT_MAX_REPORTED_ENTRIES,
            max_duration_ms: DEFAULT_MAX_SCAN_DURATION_MS,
        }
    }
}

impl ScanLimits {
    pub fn validate(&self) -> Result<(), ScanError> {
        if self.max_file_size == 0
            || self.max_files == 0
            || self.max_reported_entries == 0
            || self.max_duration_ms == 0
        {
            return Err(ScanError::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ThreatMatch {
    pub signature_id: String,
    pub threat_name: String,
}

pub trait ThreatLookup: Send + Sync {
    fn lookup_sha256(&self, digest: &[u8; 32]) -> Option<ThreatMatch>;
}

impl<T: ThreatLookup + ?Sized> ThreatLookup for Arc<T> {
    fn lookup_sha256(&self, digest: &[u8; 32]) -> Option<ThreatMatch> {
        self.as_ref().lookup_sha256(digest)
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EmptyThreatLookup;

impl ThreatLookup for EmptyThreatLookup {
    fn lookup_sha256(&self, _digest: &[u8; 32]) -> Option<ThreatMatch> {
        None
    }
}

#[derive(Debug, Clone)]
pub struct Scanner<L> {
    lookup: L,
    limits: ScanLimits,
}

impl<L: ThreatLookup> Scanner<L> {
    pub fn new(lookup: L, limits: ScanLimits) -> Result<Self, ScanError> {
        limits.validate()?;
        Ok(Self { lookup, limits })
    }

    pub fn scan_path(
        &self,
        target: impl AsRef<Path>,
        cancellation: &CancellationToken,
    ) -> Result<ScanReport, ScanError> {
        self.scan_path_with_progress(target, cancellation, |_| {})
    }

    pub fn scan_path_with_progress<F>(
        &self,
        target: impl AsRef<Path>,
        cancellation: &CancellationToken,
        progress: F,
    ) -> Result<ScanReport, ScanError>
    where
        F: FnMut(ScanProgress),
    {
        self.scan_path_with_progress_for(
            target,
            cancellation,
            Duration::from_millis(self.limits.max_duration_ms),
            progress,
        )
    }

    pub fn scan_path_with_progress_for<F>(
        &self,
        target: impl AsRef<Path>,
        cancellation: &CancellationToken,
        duration_limit: Duration,
        mut progress: F,
    ) -> Result<ScanReport, ScanError>
    where
        F: FnMut(ScanProgress),
    {
        let configured_limit = Duration::from_millis(self.limits.max_duration_ms);
        let effective_limit = duration_limit.min(configured_limit);
        let deadline = Instant::now()
            .checked_add(effective_limit)
            .ok_or(ScanError::InvalidLimits)?;

        check_scan_control(cancellation, deadline)?;
        let target = target.as_ref();
        if !target.components().all(|component| match component {
            Component::Normal(name) => names_itself(name),
            _ => true,
        }) {
            return Err(ScanError::UnsupportedRootPath);
        }
        let metadata = fs::symlink_metadata(target);
        check_scan_control(cancellation, deadline)?;
        let metadata = metadata.map_err(|source| ScanError::Io {
            operation: IoOperation::ReadMetadata,
            source,
        })?;

        if is_link_or_reparse_point(&metadata) {
            return Err(ScanError::RootLinkOrReparsePoint);
        }

        let mut report = ScanReport::new(target.to_path_buf());
        emit_progress(&report, Some(target), 0, &mut progress);
        check_scan_control(cancellation, deadline)?;
        if metadata.is_file() {
            report.files_seen = 1;
            emit_progress(&report, Some(target), 0, &mut progress);
            check_scan_control(cancellation, deadline)?;
            let result = self.scan_file(
                target,
                &metadata,
                cancellation,
                deadline,
                &report,
                &mut progress,
            )?;
            report.record_file(result, self.limits.max_reported_entries);
            emit_progress(&report, Some(target), 0, &mut progress);
            check_scan_control(cancellation, deadline)?;
            return Ok(report);
        }

        if !metadata.is_dir() {
            return Err(ScanError::UnsupportedRootType);
        }

        self.scan_directory(target, cancellation, deadline, &mut report, &mut progress)?;
        check_scan_control(cancellation, deadline)?;
        Ok(report)
    }

    fn scan_directory<F>(
        &self,
        root: &Path,
        cancellation: &CancellationToken,
        deadline: Instant,
        report: &mut ScanReport,
        progress: &mut F,
    ) -> Result<(), ScanError>
    where
        F: FnMut(ScanProgress),
    {
        let mut directories = VecDeque::from([(root.to_path_buf(), 0_u32)]);

        while let Some((directory, depth)) = directories.pop_front() {
            check_scan_control(cancellation, deadline)?;
            emit_progress(report, Some(&directory), 0, progress);
            check_scan_control(cancellation, deadline)?;
            let entries = fs::read_dir(&directory);
            check_scan_control(cancellation, deadline)?;
            let entries = match entries {
                Ok(entries) => entries,
                // Only the chosen folder itself is worth giving up for.
                Err(source) if depth == 0 => {
                    return Err(ScanError::Io {
                        operation: IoOperation::ReadDirectory,
                        source,
                    });
                }
                Err(_) => {
                    report.record_issue(
                        directory,
                        ScanIssueCode::EntryUnavailable,
                        self.limits.max_reported_entries,
                    );
                    continue;
                }
            };
            let streams_issue = match streams::of_directory(&directory) {
                ExtraStreams::None => None,
                ExtraStreams::Present => Some(ScanIssueCode::AdditionalStreams),
                ExtraStreams::Unknown => Some(ScanIssueCode::EntryUnavailable),
            };
            if let Some(code) = streams_issue {
                report.record_issue(directory.clone(), code, self.limits.max_reported_entries);
            }

            for entry in entries {
                check_scan_control(cancellation, deadline)?;
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(_) => {
                        report.record_issue(
                            directory.clone(),
                            ScanIssueCode::EntryUnavailable,
                            self.limits.max_reported_entries,
                        );
                        emit_progress(report, Some(&directory), 0, progress);
                        check_scan_control(cancellation, deadline)?;
                        continue;
                    }
                };
                let path = entry.path();
                if !names_itself(&entry.file_name()) {
                    // The type comes from the listing; the path would lead to another entry.
                    if entry.file_type().is_ok_and(|kind| kind.is_file()) {
                        self.count_file(report)?;
                    }
                    report.record_issue(
                        path.clone(),
                        ScanIssueCode::UnsupportedName,
                        self.limits.max_reported_entries,
                    );
                    emit_progress(report, Some(&path), 0, progress);
                    continue;
                }
                let metadata = fs::symlink_metadata(&path);
                check_scan_control(cancellation, deadline)?;
                let metadata = match metadata {
                    Ok(metadata) => metadata,
                    Err(_) => {
                        report.record_issue(
                            path.clone(),
                            ScanIssueCode::MetadataUnavailable,
                            self.limits.max_reported_entries,
                        );
                        emit_progress(report, Some(&path), 0, progress);
                        check_scan_control(cancellation, deadline)?;
                        continue;
                    }
                };

                if is_link_or_reparse_point(&metadata) {
                    report.record_issue(
                        path.clone(),
                        ScanIssueCode::LinkOrReparsePointSkipped,
                        self.limits.max_reported_entries,
                    );
                    emit_progress(report, Some(&path), 0, progress);
                    check_scan_control(cancellation, deadline)?;
                    continue;
                }

                if metadata.is_dir() {
                    if depth >= self.limits.max_depth {
                        report.record_issue(
                            path.clone(),
                            ScanIssueCode::DepthLimitReached,
                            self.limits.max_reported_entries,
                        );
                        emit_progress(report, Some(&path), 0, progress);
                        check_scan_control(cancellation, deadline)?;
                    } else {
                        directories.push_back((path, depth + 1));
                    }
                    continue;
                }

                if !metadata.is_file() {
                    report.record_issue(
                        path.clone(),
                        ScanIssueCode::UnsupportedFileType,
                        self.limits.max_reported_entries,
                    );
                    emit_progress(report, Some(&path), 0, progress);
                    check_scan_control(cancellation, deadline)?;
                    continue;
                }

                self.count_file(report)?;
                emit_progress(report, Some(&path), 0, progress);
                check_scan_control(cancellation, deadline)?;

                match self.scan_file(&path, &metadata, cancellation, deadline, report, progress) {
                    Ok(result) => {
                        report.record_file(result, self.limits.max_reported_entries);
                        emit_progress(report, Some(&path), 0, progress);
                        check_scan_control(cancellation, deadline)?;
                    }
                    Err(ScanError::Cancelled) => return Err(ScanError::Cancelled),
                    Err(ScanError::TimedOut) => return Err(ScanError::TimedOut),
                    Err(ScanError::FileTooLarge { .. }) => report.record_issue(
                        path.clone(),
                        ScanIssueCode::FileTooLarge,
                        self.limits.max_reported_entries,
                    ),
                    Err(ScanError::FileChanged) => report.record_issue(
                        path.clone(),
                        ScanIssueCode::FileChanged,
                        self.limits.max_reported_entries,
                    ),
                    Err(ScanError::Io { .. }) => report.record_issue(
                        path.clone(),
                        ScanIssueCode::FileUnavailable,
                        self.limits.max_reported_entries,
                    ),
                    Err(error) => return Err(error),
                }
                emit_progress(report, Some(&path), 0, progress);
                check_scan_control(cancellation, deadline)?;
            }
        }

        check_scan_control(cancellation, deadline)?;
        Ok(())
    }

    fn count_file(&self, report: &mut ScanReport) -> Result<(), ScanError> {
        report.files_seen = report.files_seen.saturating_add(1);
        if report.files_seen > self.limits.max_files {
            return Err(ScanError::FileLimitExceeded {
                limit: self.limits.max_files,
            });
        }
        Ok(())
    }

    fn scan_file<F>(
        &self,
        path: &Path,
        initial_metadata: &Metadata,
        cancellation: &CancellationToken,
        deadline: Instant,
        report: &ScanReport,
        progress: &mut F,
    ) -> Result<FileScanResult, ScanError>
    where
        F: FnMut(ScanProgress),
    {
        if initial_metadata.len() > self.limits.max_file_size {
            return Err(ScanError::FileTooLarge {
                size: initial_metadata.len(),
                limit: self.limits.max_file_size,
            });
        }

        let file = File::open(path);
        check_scan_control(cancellation, deadline)?;
        let mut file = file.map_err(|source| ScanError::Io {
            operation: IoOperation::OpenFile,
            source,
        })?;
        let stamp = |file: &File| {
            file.metadata()
                .map(|metadata| FileStamp::new(file, &metadata))
                .map_err(|source| ScanError::Io {
                    operation: IoOperation::ReadMetadata,
                    source,
                })
        };
        let initial_stamp = stamp(&file)?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; READ_BUFFER_BYTES];
        let mut bytes_scanned = 0_u64;

        loop {
            check_scan_control(cancellation, deadline)?;
            let bytes_read = file.read(&mut buffer);
            check_scan_control(cancellation, deadline)?;
            let bytes_read = bytes_read.map_err(|source| ScanError::Io {
                operation: IoOperation::ReadFile,
                source,
            })?;
            if bytes_read == 0 {
                break;
            }

            bytes_scanned = bytes_scanned.saturating_add(bytes_read as u64);
            if bytes_scanned > self.limits.max_file_size {
                return Err(ScanError::FileTooLarge {
                    size: bytes_scanned,
                    limit: self.limits.max_file_size,
                });
            }
            hasher.update(&buffer[..bytes_read]);
            emit_progress(report, Some(path), bytes_scanned, progress);
            check_scan_control(cancellation, deadline)?;
        }

        let final_stamp = stamp(&file)?;
        check_scan_control(cancellation, deadline)?;
        if final_stamp != initial_stamp
            || final_stamp.size != initial_metadata.len()
            || final_stamp.modified != initial_metadata.modified().ok()
        {
            return Err(ScanError::FileChanged);
        }

        let digest: [u8; 32] = hasher.finalize().into();
        check_scan_control(cancellation, deadline)?;
        let threat = self.lookup.lookup_sha256(&digest);
        check_scan_control(cancellation, deadline)?;
        Ok(FileScanResult {
            bytes_scanned,
            file: ScannedFile {
                path: path.to_path_buf(),
                sha256: digest_to_hex(&digest),
                threat,
                stamp: final_stamp,
                extra_streams: streams::of_file(&file),
            },
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanReport {
    pub target: PathBuf,
    pub files_seen: u64,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
    pub detections: Vec<Detection>,
    pub issues: Vec<ScanIssue>,
    pub report_truncated: bool,
    /// Every file that was read completely; bounded by `max_files`, not by `max_reported_entries`.
    #[serde(skip)]
    pub files: Vec<ScannedFile>,
}

/// A file whose whole content was read and hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedFile {
    pub path: PathBuf,
    pub sha256: String,
    pub threat: Option<ThreatMatch>,
    /// State right after the last byte was read; compare with [`FileStamp::read`] to notice a
    /// later change.
    pub stamp: FileStamp,
    pub extra_streams: ExtraStreams,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanProgress {
    pub target: PathBuf,
    pub current_path: Option<PathBuf>,
    pub files_seen: u64,
    pub files_scanned: u64,
    pub bytes_scanned: u64,
}

fn emit_progress<F>(
    report: &ScanReport,
    current_path: Option<&Path>,
    current_file_bytes: u64,
    progress: &mut F,
) where
    F: FnMut(ScanProgress),
{
    progress(ScanProgress {
        target: report.target.clone(),
        current_path: current_path.map(Path::to_path_buf),
        files_seen: report.files_seen,
        files_scanned: report.files_scanned,
        bytes_scanned: report.bytes_scanned.saturating_add(current_file_bytes),
    });
}

impl ScanReport {
    fn new(target: PathBuf) -> Self {
        Self {
            target,
            files_seen: 0,
            files_scanned: 0,
            bytes_scanned: 0,
            detections: Vec::new(),
            issues: Vec::new(),
            report_truncated: false,
            files: Vec::new(),
        }
    }

    fn record_file(&mut self, result: FileScanResult, max_reported_entries: usize) {
        self.files_scanned = self.files_scanned.saturating_add(1);
        self.bytes_scanned = self.bytes_scanned.saturating_add(result.bytes_scanned);
        if let Some(threat) = &result.file.threat {
            if self.detections.len().saturating_add(self.issues.len()) < max_reported_entries {
                self.detections.push(Detection {
                    path: result.file.path.clone(),
                    sha256: result.file.sha256.clone(),
                    threat: threat.clone(),
                });
            } else {
                self.report_truncated = true;
            }
        }
        self.files.push(result.file);
    }

    fn record_issue(&mut self, path: PathBuf, code: ScanIssueCode, max_reported_entries: usize) {
        if self.detections.len().saturating_add(self.issues.len()) < max_reported_entries {
            self.issues.push(ScanIssue { path, code });
        } else {
            self.report_truncated = true;
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Detection {
    pub path: PathBuf,
    pub sha256: String,
    pub threat: ThreatMatch,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanIssue {
    pub path: PathBuf,
    pub code: ScanIssueCode,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanIssueCode {
    /// A folder carries data streams that nobody reads.
    AdditionalStreams,
    DepthLimitReached,
    EntryUnavailable,
    FileChanged,
    FileTooLarge,
    FileUnavailable,
    LinkOrReparsePointSkipped,
    MetadataUnavailable,
    UnsupportedFileType,
    /// An ordinary path with this name leads to another entry or to a device.
    UnsupportedName,
}

#[derive(Debug)]
struct FileScanResult {
    bytes_scanned: u64,
    file: ScannedFile,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoOperation {
    OpenFile,
    ReadDirectory,
    ReadFile,
    ReadMetadata,
}

#[derive(Debug, Error)]
pub enum ScanError {
    #[error("scan cancelled / tarama iptal edildi")]
    Cancelled,
    #[error("scan duration limit exceeded / tarama süre sınırı aşıldı")]
    TimedOut,
    #[error("file changed while being scanned / dosya taranırken değişti")]
    FileChanged,
    #[error("file count exceeds limit {limit} / dosya sayısı {limit} sınırını aşıyor")]
    FileLimitExceeded { limit: u64 },
    #[error("file size {size} exceeds limit {limit} / {size} dosya boyutu {limit} sınırını aşıyor")]
    FileTooLarge { size: u64, limit: u64 },
    #[error("invalid scan limits / geçersiz tarama sınırları")]
    InvalidLimits,
    #[error("I/O failure during {operation:?} / {operation:?} sırasında G/Ç hatası")]
    Io {
        operation: IoOperation,
        #[source]
        source: io::Error,
    },
    #[error("root target is a link or reparse point / kök hedef link veya reparse noktası")]
    RootLinkOrReparsePoint,
    #[error(
        "root target has a name the system would change / kök hedefin adını sistem değiştirirdi"
    )]
    UnsupportedRootPath,
    #[error("unsupported root target type / desteklenmeyen kök hedef türü")]
    UnsupportedRootType,
}

fn check_scan_control(
    cancellation: &CancellationToken,
    deadline: Instant,
) -> Result<(), ScanError> {
    if cancellation.is_cancelled() {
        Err(ScanError::Cancelled)
    } else if Instant::now() >= deadline {
        Err(ScanError::TimedOut)
    } else {
        Ok(())
    }
}

fn digest_to_hex(digest: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for byte in digest {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

/// Whether an ordinary path leads to the entry of this name. Windows removes dots and spaces at the
/// end and turns some names into devices, so `a.zip.` would be read as its neighbour `a.zip`. The
/// system itself is asked, because the rules differ between its versions.
#[cfg(windows)]
fn names_itself(name: &OsStr) -> bool {
    let path = Path::new(r"C:\nazar").join(name);
    // A colon names a stream of a file; no entry of a folder contains one.
    !name.as_encoded_bytes().contains(&b':')
        && std::path::absolute(&path).is_ok_and(|kept| kept.as_os_str() == path.as_os_str())
}

#[cfg(not(windows))]
fn names_itself(_name: &OsStr) -> bool {
    true
}

#[cfg(windows)]
fn is_link_or_reparse_point(metadata: &Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_type().is_symlink()
        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link_or_reparse_point(metadata: &Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(test)]
mod tests {
    use super::{
        CancellationToken, FileStamp, ScanError, ScanIssueCode, ScanLimits, Scanner, ThreatLookup,
        ThreatMatch,
    };
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::fs;
    use std::time::Duration;
    use tempfile::tempdir;

    #[derive(Default)]
    struct TestLookup {
        records: HashMap<[u8; 32], ThreatMatch>,
    }

    impl TestLookup {
        fn with_content(content: &[u8]) -> Self {
            let digest: [u8; 32] = Sha256::digest(content).into();
            Self {
                records: HashMap::from([(
                    digest,
                    ThreatMatch {
                        signature_id: "test.synthetic.1".to_owned(),
                        threat_name: "Synthetic.Test.Detection".to_owned(),
                    },
                )]),
            }
        }
    }

    impl ThreatLookup for TestLookup {
        fn lookup_sha256(&self, digest: &[u8; 32]) -> Option<ThreatMatch> {
            self.records.get(digest).cloned()
        }
    }

    #[test]
    fn exact_hash_match_is_reported_as_a_detection() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("synthetic.bin");
        let content = b"nazar synthetic detection fixture";
        fs::write(&path, content).expect("fixture should be written");
        let scanner = Scanner::new(TestLookup::with_content(content), ScanLimits::default())
            .expect("limits should be valid");

        let report = scanner
            .scan_path(&path, &CancellationToken::default())
            .expect("scan should succeed");

        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.detections.len(), 1);
        assert_eq!(report.detections[0].threat.signature_id, "test.synthetic.1");
    }

    #[test]
    fn absent_hash_is_reported_only_as_no_known_match() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("ordinary.txt");
        fs::write(&path, b"ordinary test content").expect("fixture should be written");
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");

        let report = scanner
            .scan_path(&path, &CancellationToken::default())
            .expect("scan should succeed");

        assert_eq!(report.files_scanned, 1);
        assert!(report.detections.is_empty());
    }

    #[test]
    fn every_scanned_file_is_listed_even_when_the_report_is_cut() {
        let directory = tempdir().expect("temporary directory should be created");
        for name in ["a.bin", "b.bin", "c.bin"] {
            fs::write(directory.path().join(name), b"same").expect("fixture should be written");
        }
        let limits = ScanLimits {
            max_reported_entries: 1,
            ..ScanLimits::default()
        };
        let scanner =
            Scanner::new(TestLookup::with_content(b"same"), limits).expect("limits are valid");

        let report = scanner
            .scan_path(directory.path(), &CancellationToken::default())
            .expect("scan should succeed");

        assert!(report.report_truncated);
        assert_eq!(report.detections.len(), 1);
        assert_eq!(report.files.len(), 3);
        for file in &report.files {
            assert!(file.threat.is_some());
            assert_eq!(file.stamp.size, 4);
            assert_eq!(FileStamp::read(&file.path).expect("stamp"), file.stamp);
        }
    }

    #[test]
    fn a_replaced_file_of_equal_size_and_time_has_another_stamp() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("a.bin");
        let other = directory.path().join("b.bin");
        fs::write(&path, b"one").expect("fixture should be written");
        fs::write(&other, b"two").expect("fixture should be written");
        let before = FileStamp::read(&path).expect("stamp");
        let modified = before.modified.expect("modification time");
        fs::File::options()
            .write(true)
            .open(&other)
            .and_then(|file| file.set_modified(modified))
            .expect("time should be set");
        fs::rename(&other, &path).expect("file should be replaced");

        let after = FileStamp::read(&path).expect("stamp");
        assert_eq!((after.size, after.modified), (before.size, before.modified));
        if cfg!(any(windows, unix)) {
            assert_ne!(after, before);
        }
    }

    /// Same file, size and modification time, but other content.
    #[cfg(any(windows, unix))]
    #[test]
    fn rewritten_content_with_a_restored_time_has_another_stamp() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("a.bin");
        fs::write(&path, b"one").expect("fixture should be written");
        let before = FileStamp::read(&path).expect("stamp");
        if before.changed.is_none() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
        fs::write(&path, b"two").expect("fixture should be written");
        fs::File::options()
            .write(true)
            .open(&path)
            .and_then(|file| file.set_modified(before.modified.expect("modification time")))
            .expect("time should be set");

        let after = FileStamp::read(&path).expect("stamp");
        assert_eq!(
            (after.size, after.modified, after.identity),
            (before.size, before.modified, before.identity)
        );
        assert_ne!(after, before);
    }

    #[test]
    fn reading_a_file_does_not_change_its_stamp() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("a.bin");
        fs::write(&path, b"content").expect("fixture should be written");
        let before = FileStamp::read(&path).expect("stamp");
        std::thread::sleep(Duration::from_millis(50));
        for _ in 0..3 {
            fs::read(&path).expect("fixture should be read");
        }
        assert_eq!(FileStamp::read(&path).expect("stamp"), before);
    }

    #[cfg(windows)]
    #[test]
    fn names_that_windows_would_change_are_gaps_and_never_opened() {
        let directory = tempdir().expect("temporary directory should be created");
        let root = directory.path();
        // Only this prefix creates such names.
        let verbatim = std::path::PathBuf::from(format!(r"\\?\{}", root.display()));
        fs::write(root.join("a.zip"), b"neighbour").expect("fixture should be written");
        fs::create_dir(root.join("sub")).expect("folder should be created");
        fs::write(root.join("sub").join("inner.bin"), b"inner").expect("fixture");
        fs::create_dir(verbatim.join("sub.")).expect("folder should be created");
        fs::write(verbatim.join("sub.").join("hidden.bin"), b"hidden").expect("fixture");
        let files = ["a.zip.", "a.zip ", "a.zip. .", "NUL"];
        for name in files {
            fs::write(verbatim.join(name), b"hidden").expect("fixture should be written");
        }
        let lookup = TestLookup::with_content(b"hidden");
        let scanner = Scanner::new(lookup, ScanLimits::default()).expect("limits are valid");
        let scan = |path: &std::path::Path| scanner.scan_path(path, &CancellationToken::default());

        let report = scan(root).expect("scan should succeed");
        let mut scanned: Vec<_> = report.files.iter().map(|file| file.path.clone()).collect();
        scanned.sort();
        assert_eq!(
            scanned,
            [root.join("a.zip"), root.join("sub").join("inner.bin")]
        );
        assert_eq!(report.files_seen, 2 + files.len() as u64);
        let mut gaps: Vec<_> = report
            .issues
            .iter()
            .map(|issue| {
                assert_eq!(issue.code, ScanIssueCode::UnsupportedName);
                issue.path.file_name().expect("name").to_owned()
            })
            .collect();
        gaps.sort();
        assert_eq!(gaps, ["NUL", "a.zip ", "a.zip.", "a.zip. .", "sub."]);

        for chosen in [
            "a.zip.",
            "a.zip ",
            "sub.",
            r"sub.\hidden.bin",
            "NUL",
            "a.zip:x",
        ] {
            for parent in [root, &verbatim] {
                assert!(
                    matches!(
                        scan(&parent.join(chosen)),
                        Err(ScanError::UnsupportedRootPath)
                    ),
                    "{chosen}"
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn additional_streams_are_noticed_and_the_download_mark_is_not() {
        use super::ExtraStreams;
        let directory = tempdir().expect("temporary directory should be created");
        let root = directory.path();
        let folder = root.join("folder");
        fs::create_dir(&folder).expect("folder should be created");
        for name in ["plain.bin", "marked.bin", "hiding.bin"] {
            fs::write(folder.join(name), b"content").expect("fixture should be written");
        }
        let stream = |path: &str| fs::write(folder.join(path), b"[ZoneTransfer]");
        stream("marked.bin:Zone.Identifier").expect("stream should be written");
        stream("hiding.bin:Zone.Identifier").expect("stream should be written");
        for number in 0..100 {
            stream(&format!("hiding.bin:a long stream name {number}")).expect("stream");
        }
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");
        let scan = || {
            let report = scanner
                .scan_path(root, &CancellationToken::default())
                .expect("scan should succeed");
            let mut files: Vec<_> = report
                .files
                .iter()
                .map(|file| {
                    let name = file.path.file_name().expect("name");
                    (name.to_str().expect("text").to_owned(), file.extra_streams)
                })
                .collect();
            files.sort_by(|left, right| left.0.cmp(&right.0));
            (files, report.issues)
        };
        let (files, issues) = scan();
        assert_eq!(
            files,
            [
                ("hiding.bin".to_owned(), ExtraStreams::Present),
                ("marked.bin".to_owned(), ExtraStreams::None),
                ("plain.bin".to_owned(), ExtraStreams::None),
            ]
        );
        assert!(issues.is_empty(), "{issues:?}");

        fs::write(format!("{}:hidden", folder.display()), b"x").expect("stream");
        let (_, issues) = scan();
        assert_eq!(issues.len(), 1);
        assert_eq!(issues[0].path, folder);
        assert_eq!(issues[0].code, ScanIssueCode::AdditionalStreams);
    }

    /// Runs as an ordinary user only: the administrator of a Unix system may list every folder.
    #[cfg(unix)]
    #[test]
    fn a_subfolder_that_may_not_be_listed_is_a_gap_and_the_scan_goes_on() {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempdir().expect("temporary directory should be created");
        let closed = directory.path().join("closed");
        fs::create_dir(&closed).expect("folder should be created");
        fs::write(directory.path().join("found.bin"), b"found").expect("fixture");
        let allow = |mode| fs::set_permissions(&closed, fs::Permissions::from_mode(mode));
        allow(0o000).expect("permissions should be set");
        if fs::read_dir(&closed).is_ok() {
            return;
        }
        let scanner = Scanner::new(TestLookup::with_content(b"found"), ScanLimits::default())
            .expect("limits should be valid");
        let whole = scanner.scan_path(directory.path(), &CancellationToken::default());
        let alone = scanner.scan_path(&closed, &CancellationToken::default());
        allow(0o700).expect("permissions should be restored");

        let report = whole.expect("the other files should be scanned");
        assert_eq!(report.detections.len(), 1);
        assert_eq!(report.issues.len(), 1);
        assert_eq!(report.issues[0].path, closed);
        assert_eq!(report.issues[0].code, ScanIssueCode::EntryUnavailable);
        assert!(matches!(alone, Err(ScanError::Io { .. })));
    }

    #[test]
    fn progress_reports_current_file_and_completed_byte_count() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("progress.bin");
        let content = vec![7_u8; 256 * 1024];
        fs::write(&path, &content).expect("fixture should be written");
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");
        let mut updates = Vec::new();

        let report = scanner
            .scan_path_with_progress(&path, &CancellationToken::default(), |update| {
                updates.push(update);
            })
            .expect("scan should succeed");

        let last = updates.last().expect("scan should emit progress");
        assert_eq!(last.target, path);
        assert_eq!(last.files_seen, 1);
        assert_eq!(last.files_scanned, 1);
        assert_eq!(last.bytes_scanned, content.len() as u64);
        assert_eq!(report.bytes_scanned, last.bytes_scanned);
    }

    #[test]
    fn directory_scan_respects_depth_and_file_size_limits() {
        let directory = tempdir().expect("temporary directory should be created");
        let nested = directory.path().join("nested");
        fs::create_dir(&nested).expect("nested directory should be created");
        fs::write(directory.path().join("small.bin"), b"small")
            .expect("small fixture should be written");
        fs::write(directory.path().join("large.bin"), vec![0_u8; 32])
            .expect("large fixture should be written");
        fs::write(nested.join("deep.bin"), b"deep").expect("deep fixture should be written");
        let limits = ScanLimits {
            max_file_size: 16,
            max_depth: 0,
            ..ScanLimits::default()
        };
        let scanner = Scanner::new(TestLookup::default(), limits).expect("limits should be valid");

        let report = scanner
            .scan_path(directory.path(), &CancellationToken::default())
            .expect("directory scan should succeed");

        assert_eq!(report.files_scanned, 1);
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.code == ScanIssueCode::FileTooLarge)
        );
        assert!(
            report
                .issues
                .iter()
                .any(|issue| issue.code == ScanIssueCode::DepthLimitReached)
        );
    }

    #[test]
    fn cancellation_is_checked_before_file_access() {
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");
        let cancellation = CancellationToken::default();
        cancellation.cancel();

        assert!(matches!(
            scanner.scan_path("does-not-need-to-exist", &cancellation),
            Err(ScanError::Cancelled)
        ));
    }

    #[test]
    fn zero_duration_times_out_before_file_access() {
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");

        assert!(matches!(
            scanner.scan_path_with_progress_for(
                "does-not-need-to-exist",
                &CancellationToken::default(),
                Duration::ZERO,
                |_| {},
            ),
            Err(ScanError::TimedOut)
        ));
    }

    #[test]
    fn explicit_cancellation_remains_distinct_from_timeout() {
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");
        let cancellation = CancellationToken::default();
        cancellation.cancel();

        assert!(matches!(
            scanner.scan_path_with_progress_for(
                "does-not-need-to-exist",
                &cancellation,
                Duration::ZERO,
                |_| {},
            ),
            Err(ScanError::Cancelled)
        ));
    }

    #[test]
    fn zero_resource_limits_are_rejected() {
        let limits = ScanLimits {
            max_file_size: 0,
            ..ScanLimits::default()
        };
        assert!(matches!(
            Scanner::new(TestLookup::default(), limits),
            Err(ScanError::InvalidLimits)
        ));

        let limits = ScanLimits {
            max_duration_ms: 0,
            ..ScanLimits::default()
        };
        assert!(matches!(
            Scanner::new(TestLookup::default(), limits),
            Err(ScanError::InvalidLimits)
        ));
    }
}
