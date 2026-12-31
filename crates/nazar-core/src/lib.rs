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
use std::time::{Duration, Instant, SystemTime};
use thiserror::Error;

mod drives;
mod residence;
mod stamp;
mod streams;

pub use drives::may_download;
pub use residence::{Residence, ResidenceSource, SystemResidence};
pub use stamp::{FileIdentity, FileStamp};
pub use streams::ExtraStreams;

const DEFAULT_MAX_FILE_SIZE: u64 = 512 * 1024 * 1024;
const DEFAULT_MAX_FILES: u64 = 100_000;
/// Enough for the greatest number of files with paths of some 600 bytes.
const DEFAULT_MAX_LIST_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_DEPTH: u32 = 64;
const DEFAULT_MAX_REPORTED_ENTRIES: usize = 4_096;
pub const DEFAULT_MAX_SCAN_DURATION_MS: u64 = 15 * 60 * 1_000;
const READ_BUFFER_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanLimits {
    pub max_file_size: u64,
    pub max_files: u64,
    /// Memory for the paths of the list that a scan works through.
    pub max_list_bytes: u64,
    pub max_depth: u32,
    pub max_reported_entries: usize,
    pub max_duration_ms: u64,
}

impl Default for ScanLimits {
    fn default() -> Self {
        Self {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            max_files: DEFAULT_MAX_FILES,
            max_list_bytes: DEFAULT_MAX_LIST_BYTES,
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
            || self.max_list_bytes == 0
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

/// Selects files and reads them. Listing and reading are separate steps, so that the caller can work
/// through a long list in parts.
#[derive(Debug, Clone)]
pub struct Scanner<L> {
    lookup: L,
    limits: ScanLimits,
    residence: Arc<dyn ResidenceSource>,
}

impl<L: ThreatLookup> Scanner<L> {
    pub fn new(lookup: L, limits: ScanLimits) -> Result<Self, ScanError> {
        limits.validate()?;
        Ok(Self {
            lookup,
            limits,
            residence: Arc::new(SystemResidence),
        })
    }

    /// Another source than the operating system, for tests.
    pub fn with_residence(mut self, residence: Arc<dyn ResidenceSource>) -> Self {
        self.residence = residence;
        self
    }

    /// Has to be asked again right before a file is touched some time after it was listed.
    pub fn residence_of(&self, path: &Path) -> io::Result<Residence> {
        self.residence.of_path(path)
    }

    /// Lists the files below `target` without opening one. A limit ends the list early and is
    /// named in it; only a limit that passed before anything was looked at is an error.
    /// `progress` is told the number of files so far and the place being looked at.
    pub fn list(
        &self,
        target: impl AsRef<Path>,
        cancellation: &CancellationToken,
        deadline: Instant,
        progress: &mut dyn FnMut(u64, &Path),
    ) -> Result<Listing, ScanError> {
        self.list_except(target, &[], cancellation, deadline, progress)
    }

    /// As [`Self::list`], but the folders `left_out` are not entered and nothing is said about them.
    /// They have to be written as the walk writes them: `target` and the names as they are in the
    /// folders.
    pub fn list_except(
        &self,
        target: impl AsRef<Path>,
        left_out: &[PathBuf],
        cancellation: &CancellationToken,
        deadline: Instant,
        progress: &mut dyn FnMut(u64, &Path),
    ) -> Result<Listing, ScanError> {
        let own_limit = Instant::now()
            .checked_add(Duration::from_millis(self.limits.max_duration_ms))
            .ok_or(ScanError::InvalidLimits)?;
        let deadline = deadline.min(own_limit);

        check_scan_control(cancellation, deadline)?;
        let target = target.as_ref();
        check_names(target)?;
        let mut list = ListBuilder {
            listing: Listing::new(target.to_path_buf()),
            limits: &self.limits,
            bytes: 0,
        };
        // Before anything that would open the target.
        match self.residence.of_path(target).map_err(no_metadata)? {
            Residence::Local => {}
            Residence::CloudOnlyFile => {
                list.listing.cloud_only_files = 1;
                return Ok(list.listing);
            }
            Residence::CloudOnlyFolder => {
                list.listing.cloud_only_folders = 1;
                return Ok(list.listing);
            }
        }
        let metadata = fs::symlink_metadata(target);
        check_scan_control(cancellation, deadline)?;
        let metadata = metadata.map_err(no_metadata)?;

        if is_link_or_reparse_point(&metadata) {
            return Err(ScanError::RootLinkOrReparsePoint);
        }
        if metadata.is_file() {
            self.check_size(metadata.len())?;
            list.listing.is_single_file = true;
            list.listing.files_seen = 1;
            list.listing
                .files
                .push(ListedFile::new(target.to_path_buf(), &metadata));
            progress(1, target);
            return Ok(list.listing);
        }
        if !metadata.is_dir() {
            return Err(ScanError::UnsupportedRootType);
        }

        let walk = self.list_directory(
            target,
            left_out,
            cancellation,
            deadline,
            &mut list,
            progress,
        );
        match walk {
            Ok(()) => {}
            Err(Interruption::Limit(limit)) => list.listing.stopped_by = Some(limit),
            Err(Interruption::Error(error)) => return Err(error),
        }
        Ok(list.listing)
    }

    fn list_directory(
        &self,
        root: &Path,
        left_out: &[PathBuf],
        cancellation: &CancellationToken,
        deadline: Instant,
        list: &mut ListBuilder<'_>,
        progress: &mut dyn FnMut(u64, &Path),
    ) -> Result<(), Interruption> {
        let check = || match check_scan_control(cancellation, deadline) {
            Err(ScanError::TimedOut) => Err(Interruption::Limit(ListingLimit::Time)),
            other => other.map_err(Interruption::Error),
        };
        let mut directories = VecDeque::from([(root.to_path_buf(), 0_u32)]);

        while let Some((directory, depth)) = directories.pop_front() {
            if depth > 0 {
                list.release(&directory);
            }
            check()?;
            progress(list.listing.files_seen, &directory);
            let entries = match fs::read_dir(&directory) {
                Ok(entries) => entries,
                // Only the chosen folder itself is worth giving up for.
                Err(source) if depth == 0 => {
                    return Err(Interruption::Error(ScanError::Io {
                        operation: IoOperation::ReadDirectory,
                        source,
                    }));
                }
                Err(_) => {
                    list.issue(directory, ScanIssueCode::EntryUnavailable);
                    continue;
                }
            };
            match streams::of_directory(&directory) {
                ExtraStreams::None => {}
                ExtraStreams::Present => {
                    list.issue(directory.clone(), ScanIssueCode::AdditionalStreams);
                }
                ExtraStreams::Unknown => {
                    list.issue(directory.clone(), ScanIssueCode::EntryUnavailable);
                }
            }

            for entry in entries {
                check()?;
                let Ok(entry) = entry else {
                    list.issue(directory.clone(), ScanIssueCode::EntryUnavailable);
                    continue;
                };
                let path = entry.path();
                if left_out.contains(&path) {
                    continue;
                }
                // Comes first: whatever else is wrong with it, such a file is not to be touched.
                match self.residence.of_entry(&entry) {
                    Ok(Residence::Local) => {}
                    Ok(Residence::CloudOnlyFile) => {
                        list.listing.cloud_only_files += 1;
                        continue;
                    }
                    Ok(Residence::CloudOnlyFolder) => {
                        list.listing.cloud_only_folders += 1;
                        continue;
                    }
                    Err(_) => {
                        list.issue(path, ScanIssueCode::MetadataUnavailable);
                        continue;
                    }
                }
                if !names_itself(&entry.file_name()) {
                    // The type comes from the listing; the path would lead to another entry.
                    if entry.file_type().is_ok_and(|kind| kind.is_file()) {
                        list.count_file()?;
                    }
                    list.issue(path, ScanIssueCode::UnsupportedName);
                    continue;
                }
                // On Windows this comes from the listing, too, and does not follow links.
                let Ok(metadata) = entry.metadata() else {
                    list.issue(path, ScanIssueCode::MetadataUnavailable);
                    continue;
                };

                if is_link_or_reparse_point(&metadata) {
                    list.issue(path, ScanIssueCode::LinkOrReparsePointSkipped);
                } else if metadata.is_dir() {
                    if depth >= self.limits.max_depth {
                        list.issue(path, ScanIssueCode::DepthLimitReached);
                    } else {
                        list.reserve(&path)?;
                        directories.push_back((path, depth + 1));
                    }
                } else if !metadata.is_file() {
                    list.issue(path, ScanIssueCode::UnsupportedFileType);
                } else {
                    list.reserve(&path)?;
                    list.count_file()?;
                    progress(list.listing.files_seen, &path);
                    list.listing.files.push(ListedFile::new(path, &metadata));
                }
            }
        }
        Ok(())
    }

    /// One file that is known by its path. It is not opened, and a link is not followed.
    pub fn find_file(&self, path: &Path) -> Result<FoundFile, ScanError> {
        check_names(path)?;
        match self.residence.of_path(path).map_err(no_metadata)? {
            Residence::Local => {}
            Residence::CloudOnlyFile => return Ok(FoundFile::CloudOnly),
            Residence::CloudOnlyFolder => return Err(ScanError::UnsupportedRootType),
        }
        let metadata = fs::symlink_metadata(path).map_err(no_metadata)?;
        if is_link_or_reparse_point(&metadata) {
            Err(ScanError::RootLinkOrReparsePoint)
        } else if !metadata.is_file() {
            Err(ScanError::UnsupportedRootType)
        } else {
            Ok(FoundFile::Local(ListedFile::new(
                path.to_path_buf(),
                &metadata,
            )))
        }
    }

    /// The first bytes of a listed file, at most `count`, unless it lies only in the cloud by now.
    /// Opening it can move its change time, so [`Self::read_file`] takes its first stamp later.
    pub fn first_bytes(&self, path: &Path, count: usize) -> Result<Vec<u8>, ScanError> {
        let failed = |operation| move |source| ScanError::Io { operation, source };
        if self.residence.of_path(path).map_err(no_metadata)? != Residence::Local {
            return Err(ScanError::CloudOnly);
        }
        let listed = FileStamp::read(path).map_err(no_metadata)?;
        let file = File::open(path).map_err(failed(IoOperation::OpenFile))?;
        let metadata = file.metadata().map_err(no_metadata)?;
        // The opening follows a link that took the place of the file since.
        if FileStamp::new(&file, &metadata).identity != listed.identity {
            return Err(ScanError::FileChanged);
        }
        let mut bytes = Vec::new();
        file.take(count as u64)
            .read_to_end(&mut bytes)
            .map_err(failed(IoOperation::ReadFile))?;
        Ok(bytes)
    }

    fn check_size(&self, size: u64) -> Result<(), ScanError> {
        if size > self.limits.max_file_size {
            return Err(ScanError::FileTooLarge {
                size,
                limit: self.limits.max_file_size,
            });
        }
        Ok(())
    }

    /// Reads a listed file to its end and compares its hash, unless it lies only in the cloud by
    /// now. `progress` is told how many bytes were read so far.
    pub fn read_file(
        &self,
        path: &Path,
        cancellation: &CancellationToken,
        deadline: Instant,
        progress: &mut dyn FnMut(u64),
    ) -> Result<ScannedFile, ScanError> {
        // OneDrive moves the change time of a file that is opened or read for the first time in a
        // long while, although nothing was written. The file is then opened and read once more from
        // the start, and that reading counts only if nothing at all moved during it.
        let mut furthest = 0;
        let mut progress = |bytes: u64| {
            furthest = bytes.max(furthest);
            progress(furthest);
        };
        match self.read_once(path, cancellation, deadline, &mut progress)? {
            Reading::Steady(file) => Ok(file),
            Reading::ChangeTimeMoved => {
                match self.read_once(path, cancellation, deadline, &mut progress)? {
                    Reading::Steady(file) => Ok(file),
                    Reading::ChangeTimeMoved => Err(ScanError::FileChanged),
                }
            }
        }
    }

    fn read_once(
        &self,
        path: &Path,
        cancellation: &CancellationToken,
        deadline: Instant,
        progress: &mut dyn FnMut(u64),
    ) -> Result<Reading, ScanError> {
        check_scan_control(cancellation, deadline)?;
        let failed = |operation| move |source| ScanError::Io { operation, source };
        let residence = self.residence.of_path(path);
        if residence.map_err(failed(IoOperation::ReadMetadata))? != Residence::Local {
            return Err(ScanError::CloudOnly);
        }
        // Of the entry itself. Between the listing and now a link could have taken its place, which
        // the opening below would follow.
        let listed_stamp = FileStamp::read(path).map_err(failed(IoOperation::ReadMetadata))?;
        self.check_size(listed_stamp.size)?;

        let mut file = File::open(path).map_err(failed(IoOperation::OpenFile))?;
        let stamp = |file: &File| {
            file.metadata()
                .map(|metadata| FileStamp::new(file, &metadata))
                .map_err(failed(IoOperation::ReadMetadata))
        };
        let opened_stamp = stamp(&file)?;
        if opened_stamp.differs_only_in_change_time(&listed_stamp) {
            return Ok(Reading::ChangeTimeMoved);
        }
        if opened_stamp != listed_stamp {
            return Err(ScanError::FileChanged);
        }
        let mut hasher = Sha256::new();
        let mut buffer = vec![0_u8; READ_BUFFER_BYTES];
        let mut bytes_scanned = 0_u64;

        loop {
            check_scan_control(cancellation, deadline)?;
            let bytes_read = file
                .read(&mut buffer)
                .map_err(failed(IoOperation::ReadFile))?;
            if bytes_read == 0 {
                break;
            }
            bytes_scanned = bytes_scanned.saturating_add(bytes_read as u64);
            self.check_size(bytes_scanned)?;
            hasher.update(&buffer[..bytes_read]);
            progress(bytes_scanned);
        }

        let final_stamp = stamp(&file)?;
        if final_stamp.size != bytes_scanned {
            return Err(ScanError::FileChanged);
        }
        if final_stamp.differs_only_in_change_time(&listed_stamp) {
            return Ok(Reading::ChangeTimeMoved);
        }
        if final_stamp != listed_stamp {
            return Err(ScanError::FileChanged);
        }

        let digest: [u8; 32] = hasher.finalize().into();
        Ok(Reading::Steady(ScannedFile {
            path: path.to_path_buf(),
            sha256: digest_to_hex(&digest),
            threat: self.lookup.lookup_sha256(&digest),
            bytes: bytes_scanned,
            stamp: final_stamp,
            extra_streams: streams::of_file(&file),
        }))
    }
}

enum Reading {
    Steady(ScannedFile),
    ChangeTimeMoved,
}

/// Why the walk through the folders ended early.
enum Interruption {
    Limit(ListingLimit),
    Error(ScanError),
}

/// The files that a scan has before it, and what the walk noticed on the way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listing {
    pub target: PathBuf,
    /// Local files whose content can be asked for, bounded by `max_files` and `max_list_bytes`.
    pub files: Vec<ListedFile>,
    /// Local files, also those that cannot be opened by their name.
    pub files_seen: u64,
    /// They were left alone. They have no part in `files_seen` and none in the limits.
    pub cloud_only_files: u64,
    /// Not entered; nobody knows what is in them.
    pub cloud_only_folders: u64,
    pub issues: Vec<ScanIssue>,
    /// There were more issues than are kept.
    pub issues_cut: bool,
    /// Set when there can be more files than were listed.
    pub stopped_by: Option<ListingLimit>,
    /// The target is a file itself.
    pub is_single_file: bool,
}

impl Listing {
    pub fn new(target: PathBuf) -> Self {
        Self {
            target,
            files: Vec::new(),
            files_seen: 0,
            cloud_only_files: 0,
            cloud_only_folders: 0,
            issues: Vec::new(),
            issues_cut: false,
            stopped_by: None,
            is_single_file: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedFile {
    pub path: PathBuf,
    /// As the listing said; the file itself may tell another one when it is opened.
    pub size: u64,
    /// When it was made here or last written, whichever is later: a file that was copied or
    /// unpacked keeps its old time of writing.
    pub newest: Option<SystemTime>,
}

impl ListedFile {
    fn new(path: PathBuf, metadata: &Metadata) -> Self {
        Self {
            path,
            size: metadata.len(),
            newest: metadata.modified().ok().max(metadata.created().ok()),
        }
    }
}

/// What [`Scanner::find_file`] found under a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FoundFile {
    Local(ListedFile),
    CloudOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListingLimit {
    Time,
    /// The number of files, or the memory for their paths.
    Files,
}

/// Keeps the memory for a list within `max_list_bytes`, whatever lies in the folders.
struct ListBuilder<'a> {
    listing: Listing,
    limits: &'a ScanLimits,
    bytes: u64,
}

impl ListBuilder<'_> {
    /// A path with what is kept beside it.
    fn cost(path: &Path) -> u64 {
        const BESIDE_THE_PATH: u64 = 64;
        path.as_os_str().len() as u64 + BESIDE_THE_PATH
    }

    fn reserve(&mut self, path: &Path) -> Result<(), Interruption> {
        let bytes = self.bytes + Self::cost(path);
        if bytes > self.limits.max_list_bytes {
            return Err(Interruption::Limit(ListingLimit::Files));
        }
        self.bytes = bytes;
        Ok(())
    }

    fn release(&mut self, path: &Path) {
        self.bytes = self.bytes.saturating_sub(Self::cost(path));
    }

    fn count_file(&mut self) -> Result<(), Interruption> {
        if self.listing.files_seen >= self.limits.max_files {
            return Err(Interruption::Limit(ListingLimit::Files));
        }
        self.listing.files_seen += 1;
        Ok(())
    }

    fn issue(&mut self, path: PathBuf, code: ScanIssueCode) {
        if self.listing.issues.len() < self.limits.max_reported_entries
            && self.reserve(&path).is_ok()
        {
            self.listing.issues.push(ScanIssue { path, code });
        } else {
            self.listing.issues_cut = true;
        }
    }
}

/// A file whose whole content was read and hashed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedFile {
    pub path: PathBuf,
    pub sha256: String,
    pub threat: Option<ThreatMatch>,
    pub bytes: u64,
    /// State right after the last byte was read; compare with [`FileStamp::read`] to notice a
    /// later change.
    pub stamp: FileStamp,
    pub extra_streams: ExtraStreams,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanIssue {
    pub path: PathBuf,
    pub code: ScanIssueCode,
}

/// What the walk through the folders left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanIssueCode {
    /// A folder carries data streams that nobody reads.
    AdditionalStreams,
    DepthLimitReached,
    EntryUnavailable,
    LinkOrReparsePointSkipped,
    MetadataUnavailable,
    UnsupportedFileType,
    /// An ordinary path with this name leads to another entry or to a device.
    UnsupportedName,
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
    #[error("content lies only in the cloud / içerik yalnız bulutta")]
    CloudOnly,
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

fn no_metadata(source: io::Error) -> ScanError {
    ScanError::Io {
        operation: IoOperation::ReadMetadata,
        source,
    }
}

fn check_names(path: &Path) -> Result<(), ScanError> {
    let kept = path.components().all(|component| match component {
        Component::Normal(name) => names_itself(name),
        _ => true,
    });
    kept.then_some(()).ok_or(ScanError::UnsupportedRootPath)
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
        CancellationToken, FileStamp, FoundFile, Listing, ListingLimit, Residence, ResidenceSource,
        ScanError, ScanIssueCode, ScanLimits, ScannedFile, Scanner, ThreatLookup, ThreatMatch,
    };
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;
    use std::fs::{self, DirEntry};
    use std::io;
    use std::path::Path;
    use std::sync::Arc;
    use std::time::{Duration, Instant};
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

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    fn list<L: ThreatLookup>(
        scanner: &Scanner<L>,
        target: impl AsRef<Path>,
    ) -> Result<Listing, ScanError> {
        scanner.list(
            target,
            &CancellationToken::default(),
            soon(),
            &mut |_, _| {},
        )
    }

    fn read<L: ThreatLookup>(scanner: &Scanner<L>, path: &Path) -> Result<ScannedFile, ScanError> {
        scanner.read_file(path, &CancellationToken::default(), soon(), &mut |_| {})
    }

    /// The list and the content of every listed file.
    fn scan<L: ThreatLookup>(
        scanner: &Scanner<L>,
        target: impl AsRef<Path>,
    ) -> Result<(Listing, Vec<ScannedFile>), ScanError> {
        let listing = list(scanner, target)?;
        let files = listing
            .files
            .iter()
            .map(|file| read(scanner, &file.path))
            .collect::<Result<_, _>>()?;
        Ok((listing, files))
    }

    #[test]
    fn a_file_known_by_its_path_is_looked_at_as_carefully_as_a_listed_one() {
        let directory = tempdir().expect("temporary directory should be created");
        let root = directory.path();
        let file = root.join("here.bin");
        let cloud = root.join("cloud.bin");
        for path in [&file, &cloud] {
            fs::write(path, b"content").expect("fixture should be written");
        }
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid")
            .with_residence(Arc::new(NamedResidence));

        let listed = list(&scanner, &file).expect("an answer").files.remove(0);
        assert!(listed.newest.is_some());
        assert_eq!(
            scanner.find_file(&file).expect("the file"),
            FoundFile::Local(listed)
        );
        assert_eq!(
            scanner.find_file(&cloud).expect("an answer"),
            FoundFile::CloudOnly
        );
        assert!(matches!(
            scanner.find_file(root),
            Err(ScanError::UnsupportedRootType)
        ));
        assert!(matches!(
            scanner.find_file(&root.join("gone.bin")),
            Err(ScanError::Io { .. })
        ));

        assert_eq!(scanner.first_bytes(&file, 3).expect("bytes"), b"con");
        assert_eq!(scanner.first_bytes(&file, 99).expect("bytes"), b"content");
        assert!(matches!(
            scanner.first_bytes(&cloud, 3),
            Err(ScanError::CloudOnly)
        ));
        #[cfg(unix)]
        {
            let link = root.join("link.bin");
            std::os::unix::fs::symlink(&file, &link).expect("link should be made");
            assert!(matches!(
                scanner.find_file(&link),
                Err(ScanError::RootLinkOrReparsePoint)
            ));
            assert!(matches!(
                scanner.first_bytes(&link, 3),
                Err(ScanError::FileChanged)
            ));
        }
    }

    #[test]
    fn a_folder_that_is_left_out_is_neither_entered_nor_counted() {
        let directory = tempdir().expect("temporary directory should be created");
        let root = directory.path();
        for folder in ["out", "in"] {
            fs::create_dir(root.join(folder)).expect("folder should be created");
            fs::write(root.join(folder).join("a.bin"), b"a").expect("fixture");
        }
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");
        let listing = scanner
            .list_except(
                root,
                &[root.join("out")],
                &CancellationToken::default(),
                soon(),
                &mut |_, _| {},
            )
            .expect("scan should succeed");
        assert_eq!(listing.files_seen, 1);
        assert_eq!(listing.files[0].path, root.join("in").join("a.bin"));
        assert!(listing.issues.is_empty());
    }

    /// Judges by the name.
    #[derive(Debug)]
    struct NamedResidence;

    impl ResidenceSource for NamedResidence {
        fn of_entry(&self, entry: &DirEntry) -> io::Result<Residence> {
            self.of_path(&entry.path())
        }

        fn of_path(&self, path: &Path) -> io::Result<Residence> {
            let name = path.file_name().and_then(|name| name.to_str());
            Ok(match name.unwrap_or_default() {
                name if name.starts_with("cloud-folder") => Residence::CloudOnlyFolder,
                name if name.starts_with("cloud") => Residence::CloudOnlyFile,
                _ => Residence::Local,
            })
        }
    }

    #[test]
    fn what_lies_only_in_the_cloud_is_counted_and_never_listed_or_read() {
        let directory = tempdir().expect("temporary directory should be created");
        let root = directory.path();
        fs::create_dir(root.join("cloud-folder")).expect("folder should be created");
        fs::write(root.join("cloud-folder").join("inner.bin"), b"inner").expect("fixture");
        for name in ["cloud-1.bin", "cloud-2.bin", "cloud-3.bin", "here.bin"] {
            fs::write(root.join(name), b"content").expect("fixture should be written");
        }
        // Such files have no share in the limit, or this list would end early.
        let limits = ScanLimits {
            max_files: 1,
            max_reported_entries: 1,
            ..ScanLimits::default()
        };
        let scanner = Scanner::new(TestLookup::default(), limits)
            .expect("limits should be valid")
            .with_residence(Arc::new(NamedResidence));

        let (listing, files) = scan(&scanner, root).expect("scan should succeed");
        assert_eq!(files.len(), 1);
        assert_eq!(files[0].path, root.join("here.bin"));
        assert_eq!(listing.files_seen, 1);
        assert_eq!(listing.cloud_only_files, 3);
        assert_eq!(listing.cloud_only_folders, 1);
        assert_eq!(listing.stopped_by, None);
        assert!(listing.issues.is_empty() && !listing.issues_cut);

        // Chosen itself, without a listing around it.
        let file = list(&scanner, root.join("cloud-1.bin")).expect("an answer");
        assert!(file.files.is_empty());
        assert_eq!((file.files_seen, file.cloud_only_files), (0, 1));
        let folder = list(&scanner, root.join("cloud-folder")).expect("an answer");
        assert!(folder.files.is_empty());
        assert_eq!((folder.files_seen, folder.cloud_only_folders), (0, 1));

        // Emptied by the provider after it was listed.
        assert!(matches!(
            read(&scanner, &root.join("cloud-1.bin")),
            Err(ScanError::CloudOnly)
        ));
    }

    /// With the marks of the system itself. A program that holds the file and shares it with
    /// nobody proves that it is not even opened.
    #[cfg(windows)]
    #[test]
    fn a_file_that_windows_marks_as_elsewhere_is_never_opened() {
        use std::os::windows::fs::OpenOptionsExt;
        let directory = tempdir().expect("temporary directory should be created");
        let away = directory.path().join("away.bin");
        fs::write(&away, b"content").expect("fixture should be written");
        super::residence::tests::mark_offline(&away);
        let held = fs::File::options()
            .read(true)
            .share_mode(0)
            .open(&away)
            .expect("the file should be held");
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");

        for target in [directory.path(), &away] {
            let listing = list(&scanner, target).expect("an answer");
            assert_eq!(listing.cloud_only_files, 1);
            assert!(listing.files.is_empty() && listing.issues.is_empty());
        }
        assert!(matches!(read(&scanner, &away), Err(ScanError::CloudOnly)));
        drop(held);
    }

    #[test]
    fn a_limit_ends_the_list_and_keeps_what_was_listed() {
        let directory = tempdir().expect("temporary directory should be created");
        for number in 0..5 {
            fs::write(directory.path().join(format!("{number}.bin")), b"x").expect("fixture");
        }
        let with = |limits| Scanner::new(TestLookup::default(), limits).expect("limits are valid");

        let few = with(ScanLimits {
            max_files: 3,
            ..ScanLimits::default()
        });
        let listing = list(&few, directory.path()).expect("a list");
        assert_eq!((listing.files.len(), listing.files_seen), (3, 3));
        assert_eq!(listing.stopped_by, Some(ListingLimit::Files));

        let exact = with(ScanLimits {
            max_files: 5,
            ..ScanLimits::default()
        });
        let listing = list(&exact, directory.path()).expect("a list");
        assert_eq!((listing.files_seen, listing.stopped_by), (5, None));

        let entry = super::ListBuilder::cost(&directory.path().join("0.bin"));
        let small = with(ScanLimits {
            max_list_bytes: 2 * entry,
            ..ScanLimits::default()
        });
        let listing = list(&small, directory.path()).expect("a list");
        assert_eq!(listing.files.len(), 2);
        assert_eq!(listing.stopped_by, Some(ListingLimit::Files));

        // The time runs out while the third file is being noted.
        let listing = with(ScanLimits::default())
            .list(
                directory.path(),
                &CancellationToken::default(),
                Instant::now() + Duration::from_millis(400),
                &mut |files, _| {
                    if files == 3 {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                },
            )
            .expect("a list");
        assert_eq!(listing.files.len(), 3);
        assert_eq!(listing.stopped_by, Some(ListingLimit::Time));
    }

    #[test]
    fn cancelling_during_the_walk_gives_no_list() {
        let directory = tempdir().expect("temporary directory should be created");
        fs::write(directory.path().join("a.bin"), b"x").expect("fixture");
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");
        let cancellation = CancellationToken::default();
        let result = scanner.list(directory.path(), &cancellation, soon(), &mut |_, _| {
            cancellation.cancel();
        });
        assert!(matches!(result, Err(ScanError::Cancelled)));
    }

    #[test]
    fn exact_hash_match_is_reported_as_a_detection() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("synthetic.bin");
        let content = b"nazar synthetic detection fixture";
        fs::write(&path, content).expect("fixture should be written");
        let scanner = Scanner::new(TestLookup::with_content(content), ScanLimits::default())
            .expect("limits should be valid");

        let (listing, files) = scan(&scanner, &path).expect("scan should succeed");

        assert!(listing.is_single_file);
        assert_eq!(files.len(), 1);
        let threat = files[0].threat.as_ref().expect("a match");
        assert_eq!(threat.signature_id, "test.synthetic.1");
    }

    #[test]
    fn absent_hash_is_reported_only_as_no_known_match() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("ordinary.txt");
        fs::write(&path, b"ordinary test content").expect("fixture should be written");
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");

        let (_, files) = scan(&scanner, &path).expect("scan should succeed");

        assert_eq!(files.len(), 1);
        assert!(files[0].threat.is_none());
    }

    #[test]
    fn every_file_is_listed_even_when_the_issues_are_cut() {
        let directory = tempdir().expect("temporary directory should be created");
        for name in ["a.bin", "b.bin", "c.bin"] {
            fs::write(directory.path().join(name), b"same").expect("fixture should be written");
        }
        for name in ["one", "two"] {
            fs::create_dir(directory.path().join(name)).expect("folder should be created");
        }
        let limits = ScanLimits {
            max_reported_entries: 1,
            max_depth: 0,
            ..ScanLimits::default()
        };
        let scanner =
            Scanner::new(TestLookup::with_content(b"same"), limits).expect("limits are valid");

        let (listing, files) = scan(&scanner, directory.path()).expect("scan should succeed");

        assert!(listing.issues_cut);
        assert_eq!(listing.issues.len(), 1);
        assert_eq!(files.len(), 3);
        for file in &files {
            assert!(file.threat.is_some());
            assert_eq!(file.stamp.size, 4);
            assert_eq!(FileStamp::read(&file.path).expect("stamp"), file.stamp);
        }
    }

    /// Between the listing and the reading a link took the place of the file.
    #[cfg(unix)]
    #[test]
    fn a_link_that_replaced_a_listed_file_is_not_followed() {
        let directory = tempdir().expect("temporary directory should be created");
        let outside = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("a.bin");
        fs::write(&path, b"content").expect("fixture");
        fs::write(outside.path().join("secret"), b"content").expect("fixture");
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");
        list(&scanner, directory.path()).expect("a list");
        fs::remove_file(&path).expect("file should be removed");
        std::os::unix::fs::symlink(outside.path().join("secret"), &path).expect("link");
        assert!(matches!(read(&scanner, &path), Err(ScanError::FileChanged)));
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

    /// OneDrive does the first of the two to files that were not read for a long time.
    #[test]
    fn a_change_time_that_moves_once_costs_a_second_reading_and_twice_the_file() {
        let directory = tempdir().expect("temporary directory should be created");
        let path = directory.path().join("a.bin");
        let scanner =
            Scanner::new(TestLookup::default(), ScanLimits::default()).expect("limits are valid");
        for (moves, steady) in [(1, true), (2, false)] {
            fs::write(&path, b"content").expect("fixture should be written");
            let mut readings = 0;
            let result =
                scanner.read_file(&path, &CancellationToken::default(), soon(), &mut |_| {
                    readings += 1;
                    if readings <= moves {
                        std::thread::sleep(Duration::from_millis(50));
                        let before = FileStamp::read(&path).expect("stamp");
                        let mut permissions = fs::metadata(&path).expect("metadata").permissions();
                        for readonly in [true, false] {
                            permissions.set_readonly(readonly);
                            fs::set_permissions(&path, permissions.clone()).expect("permissions");
                        }
                        let now = FileStamp::read(&path).expect("stamp");
                        assert!(now.differs_only_in_change_time(&before));
                    }
                });
            assert_eq!(readings, 2);
            match result {
                Ok(file) => assert!(steady && file.bytes == 7),
                Err(error) => assert!(!steady && matches!(error, ScanError::FileChanged)),
            }
        }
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

        let (listing, files_read) = scan(&scanner, root).expect("scan should succeed");
        let mut scanned: Vec<_> = files_read.iter().map(|file| file.path.clone()).collect();
        scanned.sort();
        assert_eq!(
            scanned,
            [root.join("a.zip"), root.join("sub").join("inner.bin")]
        );
        assert_eq!(listing.files_seen, 2 + files.len() as u64);
        let mut gaps: Vec<_> = listing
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
                        list(&scanner, parent.join(chosen)),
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
            let (listing, files) = scan(&scanner, root).expect("scan should succeed");
            let mut files: Vec<_> = files
                .iter()
                .map(|file| {
                    let name = file.path.file_name().expect("name");
                    (name.to_str().expect("text").to_owned(), file.extra_streams)
                })
                .collect();
            files.sort_by(|left, right| left.0.cmp(&right.0));
            (files, listing.issues)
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
        let whole = scan(&scanner, directory.path());
        let alone = scan(&scanner, &closed);
        allow(0o700).expect("permissions should be restored");

        let (listing, files) = whole.expect("the other files should be scanned");
        assert_eq!(files.len(), 1);
        assert!(files[0].threat.is_some());
        assert_eq!(listing.issues.len(), 1);
        assert_eq!(listing.issues[0].path, closed);
        assert_eq!(listing.issues[0].code, ScanIssueCode::EntryUnavailable);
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
        let cancellation = CancellationToken::default();
        let mut listed = Vec::new();
        scanner
            .list(&path, &cancellation, soon(), &mut |files, place| {
                listed.push((files, place.to_path_buf()));
            })
            .expect("a list");
        assert_eq!(listed.last(), Some(&(1, path.clone())));

        let mut bytes = Vec::new();
        let file = scanner
            .read_file(&path, &cancellation, soon(), &mut |read| bytes.push(read))
            .expect("the file should be read");
        assert_eq!(bytes, [128 * 1024, content.len() as u64]);
        assert_eq!(file.bytes, content.len() as u64);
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

        let listing = list(&scanner, directory.path()).expect("directory should be listed");

        assert_eq!(listing.files.len(), 2);
        for file in &listing.files {
            let result = read(&scanner, &file.path);
            if file.path.ends_with("large.bin") {
                assert!(matches!(
                    result,
                    Err(ScanError::FileTooLarge {
                        size: 32,
                        limit: 16
                    })
                ));
            } else {
                result.expect("the small file should be read");
            }
        }
        assert!(matches!(
            list(&scanner, directory.path().join("large.bin")),
            Err(ScanError::FileTooLarge { .. })
        ));
        assert!(
            listing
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
            scanner.list(
                "does-not-need-to-exist",
                &cancellation,
                soon(),
                &mut |_, _| {}
            ),
            Err(ScanError::Cancelled)
        ));
    }

    #[test]
    fn zero_duration_times_out_before_file_access() {
        let scanner = Scanner::new(TestLookup::default(), ScanLimits::default())
            .expect("limits should be valid");

        assert!(matches!(
            scanner.list(
                "does-not-need-to-exist",
                &CancellationToken::default(),
                Instant::now(),
                &mut |_, _| {},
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
            scanner.list(
                "does-not-need-to-exist",
                &cancellation,
                Instant::now(),
                &mut |_, _| {},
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
