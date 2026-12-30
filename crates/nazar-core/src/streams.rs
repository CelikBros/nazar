use std::fs::File;
use std::path::Path;

/// Whether a file or folder carries NTFS data streams that neither Nazar nor an engine reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtraStreams {
    /// Nothing but the main stream and the `Zone.Identifier` mark of downloaded files.
    None,
    Present,
    /// The system did not say.
    Unknown,
}

/// Other platforms and file systems without streams have nothing to report.
#[cfg(not(windows))]
pub(crate) fn of_file(_file: &File) -> ExtraStreams {
    ExtraStreams::None
}

#[cfg(not(windows))]
pub(crate) fn of_directory(_path: &Path) -> ExtraStreams {
    ExtraStreams::None
}

#[cfg(windows)]
pub(crate) fn of_directory(path: &Path) -> ExtraStreams {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    };

    File::options()
        .access_mode(FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_or(ExtraStreams::Unknown, |directory| of_file(&directory))
}

#[cfg(windows)]
pub(crate) fn of_file(file: &File) -> ExtraStreams {
    use std::io;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{
        ERROR_HANDLE_EOF, ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_MORE_DATA,
        ERROR_NOT_SUPPORTED,
    };
    use windows_sys::Win32::Storage::FileSystem::{FileStreamInfo, GetFileInformationByHandleEx};

    const FIRST_BYTES: usize = 4 * 1024;
    const MAX_BYTES: usize = 1024 * 1024;

    let mut size = FIRST_BYTES;
    while size <= MAX_BYTES {
        // `u64` items give the alignment the system expects.
        let mut buffer = vec![0_u64; size / 8];
        // SAFETY: the handle belongs to the borrowed open file; pointer and size describe the live, writable buffer. / GÜVENLİK: tutamaç ödünç alınan açık dosyaya aittir; işaretçi ve boyut canlı, yazılabilir tamponu anlatır.
        let succeeded = unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileStreamInfo,
                buffer.as_mut_ptr().cast(),
                size as u32,
            )
        } != 0;
        if succeeded {
            let bytes: Vec<u8> = buffer.iter().flat_map(|word| word.to_ne_bytes()).collect();
            return judge(&bytes);
        }
        match io::Error::last_os_error()
            .raw_os_error()
            .map(i32::cast_unsigned)
        {
            Some(ERROR_MORE_DATA) => size *= 4,
            // A folder without any stream, or a file system that knows none.
            Some(
                ERROR_HANDLE_EOF
                | ERROR_INVALID_FUNCTION
                | ERROR_INVALID_PARAMETER
                | ERROR_NOT_SUPPORTED,
            ) => return ExtraStreams::None,
            _ => return ExtraStreams::Unknown,
        }
    }
    ExtraStreams::Unknown
}

/// Reads a list of `FILE_STREAM_INFO`: offset of the next one, length of the name in bytes, two
/// sizes, name in UTF-16.
#[cfg(windows)]
fn judge(bytes: &[u8]) -> ExtraStreams {
    const NAME_OFFSET: usize = 24;
    const MAIN: &str = "::$DATA";
    const DOWNLOAD_MARK: &str = ":Zone.Identifier:$DATA";

    let number = |position: usize| {
        let field = bytes.get(position..)?.first_chunk::<4>()?;
        usize::try_from(u32::from_ne_bytes(*field)).ok()
    };
    let mut position = 0;
    loop {
        let (Some(next), Some(length)) = (number(position), number(position + 4)) else {
            return ExtraStreams::Unknown;
        };
        let start = position + NAME_OFFSET;
        let Some(name) = bytes.get(start..start + length) else {
            return ExtraStreams::Unknown;
        };
        let units: Vec<u16> = name
            .chunks_exact(2)
            .map(|unit| u16::from_ne_bytes([unit[0], unit[1]]))
            .collect();
        let name = String::from_utf16_lossy(&units);
        // An empty name is the unused buffer of a folder without streams.
        if !name.is_empty() && name != MAIN && !name.eq_ignore_ascii_case(DOWNLOAD_MARK) {
            return ExtraStreams::Present;
        }
        if next == 0 {
            return ExtraStreams::None;
        }
        position += next;
    }
}
