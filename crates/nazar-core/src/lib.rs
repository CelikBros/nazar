use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::{self, File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};
use thiserror::Error;

mod stamp;

pub use stamp::{FileIdentity, FileStamp};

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
            let entries = entries.map_err(|source| ScanError::Io {
                operation: IoOperation::ReadDirectory,
                source,
            })?;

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

                report.files_seen = report.files_seen.saturating_add(1);
                emit_progress(report, Some(&path), 0, progress);
                check_scan_control(cancellation, deadline)?;
                if report.files_seen > self.limits.max_files {
                    return Err(ScanError::FileLimitExceeded {
                        limit: self.limits.max_files,
                    });
                }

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

        let initial_modified = initial_metadata.modified().ok();
        let file = File::open(path);
        check_scan_control(cancellation, deadline)?;
        let mut file = file.map_err(|source| ScanError::Io {
            operation: IoOperation::OpenFile,
            source,
        })?;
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

        let final_metadata = file.metadata();
        check_scan_control(cancellation, deadline)?;
        let final_metadata = final_metadata.map_err(|source| ScanError::Io {
            operation: IoOperation::ReadMetadata,
            source,
        })?;
        if final_metadata.len() != initial_metadata.len()
            || final_metadata.modified().ok() != initial_modified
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
                stamp: FileStamp::new(&file, &final_metadata),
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
    DepthLimitReached,
    EntryUnavailable,
    FileChanged,
    FileTooLarge,
    FileUnavailable,
    LinkOrReparsePointSkipped,
    MetadataUnavailable,
    UnsupportedFileType,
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
