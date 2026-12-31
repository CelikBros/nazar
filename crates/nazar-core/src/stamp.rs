use std::fs::{File, Metadata};
use std::io;
use std::path::Path;
use std::time::SystemTime;

/// What is remembered of a file to notice that it changed or was replaced later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub size: u64,
    pub modified: Option<SystemTime>,
    /// `None` when the platform or the file system gives none.
    pub identity: Option<FileIdentity>,
    /// Last change of the content or of the metadata, in units of the platform. Reading does not
    /// touch it, and programs that restore the modification time leave it alone. `None` when the
    /// file system gives none.
    pub changed: Option<ChangeTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeTime(i64, i64);

/// Names one file on one volume, whatever its path is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileIdentity {
    pub volume: u64,
    pub index: u64,
}

impl FileStamp {
    /// The same file with the same size and modification time; only its change time moved.
    pub(crate) fn differs_only_in_change_time(&self, other: &Self) -> bool {
        self != other
            && *self
                == Self {
                    changed: self.changed,
                    ..*other
                }
    }

    pub(crate) fn new(file: &File, metadata: &Metadata) -> Self {
        Self {
            size: metadata.len(),
            modified: metadata.modified().ok(),
            identity: identity(file, metadata),
            changed: change_time(file, metadata),
        }
    }

    /// Reads the present state without following a link and without reading content.
    #[cfg(windows)]
    pub fn read(path: &Path) -> io::Result<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ,
            FILE_SHARE_WRITE,
        };

        // Asking for attributes only also works while another program holds the file locked.
        let file = File::options()
            .access_mode(FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        Ok(Self::new(&file, &file.metadata()?))
    }

    /// Reads the present state without following a link and without reading content.
    #[cfg(not(windows))]
    pub fn read(path: &Path) -> io::Result<Self> {
        let metadata = std::fs::symlink_metadata(path)?;
        Ok(Self {
            size: metadata.len(),
            modified: metadata.modified().ok(),
            identity: metadata_identity(&metadata),
            changed: metadata_change_time(&metadata),
        })
    }
}

#[cfg(windows)]
fn identity(file: &File, _metadata: &Metadata) -> Option<FileIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut information = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle belongs to the borrowed open file and the out pointer is a live, writable structure. / GÜVENLİK: tutamaç ödünç alınan açık dosyaya aittir; çıkış işaretçisi canlı ve yazılabilir bir yapıdır.
    let succeeded =
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut information) } != 0;
    succeeded.then(|| FileIdentity {
        volume: u64::from(information.dwVolumeSerialNumber),
        index: u64::from(information.nFileIndexHigh) << 32 | u64::from(information.nFileIndexLow),
    })
}

#[cfg(not(windows))]
fn identity(_file: &File, metadata: &Metadata) -> Option<FileIdentity> {
    metadata_identity(metadata)
}

#[cfg(unix)]
fn metadata_identity(metadata: &Metadata) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;

    Some(FileIdentity {
        volume: metadata.dev(),
        index: metadata.ino(),
    })
}

#[cfg(not(any(windows, unix)))]
fn metadata_identity(_metadata: &Metadata) -> Option<FileIdentity> {
    None
}

#[cfg(windows)]
fn change_time(file: &File, _metadata: &Metadata) -> Option<ChangeTime> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_BASIC_INFO, FileBasicInfo, GetFileInformationByHandleEx,
    };

    let mut information = FILE_BASIC_INFO::default();
    // SAFETY: the handle belongs to the borrowed open file; pointer and size describe a live, writable structure of the requested class. / GÜVENLİK: tutamaç ödünç alınan açık dosyaya aittir; işaretçi ve boyut istenen sınıfın canlı ve yazılabilir yapısını anlatır.
    let succeeded = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileBasicInfo,
            (&raw mut information).cast(),
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    } != 0;
    // Zero: the file system does not know this time.
    (succeeded && information.ChangeTime != 0).then_some(ChangeTime(information.ChangeTime, 0))
}

#[cfg(not(windows))]
fn change_time(_file: &File, metadata: &Metadata) -> Option<ChangeTime> {
    metadata_change_time(metadata)
}

#[cfg(unix)]
fn metadata_change_time(metadata: &Metadata) -> Option<ChangeTime> {
    use std::os::unix::fs::MetadataExt;

    Some(ChangeTime(metadata.ctime(), metadata.ctime_nsec()))
}

#[cfg(not(any(windows, unix)))]
fn metadata_change_time(_metadata: &Metadata) -> Option<ChangeTime> {
    None
}
