use serde::Serialize;
use serde::de::DeserializeOwned;
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;

static TEMPORARY_FILE_COUNTER: AtomicU64 = AtomicU64::new(1);

pub const MAX_SMALL_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_BUNDLE_JSON_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_PACKAGE_BYTES: usize = 256 * 1024 * 1024;
pub const MAX_JSONL_TOTAL_BYTES: usize = 512 * 1024 * 1024;
pub const MAX_JSONL_LINE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonlLimits {
    pub maximum_total_bytes: usize,
    pub maximum_line_bytes: usize,
    pub maximum_records: usize,
}

impl JsonlLimits {
    pub fn hardened(maximum_records: usize) -> Result<Self, BuilderIoError> {
        if maximum_records == 0 || maximum_records > crate::MAX_INDICATOR_RECORDS {
            return Err(BuilderIoError::InvalidLimit);
        }
        Ok(Self {
            maximum_total_bytes: MAX_JSONL_TOTAL_BYTES,
            maximum_line_bytes: MAX_JSONL_LINE_BYTES,
            maximum_records,
        })
    }

    fn validate(self) -> Result<Self, BuilderIoError> {
        if self.maximum_total_bytes == 0
            || self.maximum_total_bytes > MAX_JSONL_TOTAL_BYTES
            || self.maximum_line_bytes == 0
            || self.maximum_line_bytes > MAX_JSONL_LINE_BYTES
            || self.maximum_line_bytes > self.maximum_total_bytes
            || self.maximum_records == 0
            || self.maximum_records > crate::MAX_INDICATOR_RECORDS
        {
            return Err(BuilderIoError::InvalidLimit);
        }
        Ok(self)
    }
}

pub fn read_bounded_json_file<T: DeserializeOwned>(
    path: impl AsRef<Path>,
    maximum_bytes: usize,
) -> Result<T, BuilderIoError> {
    let path = path.as_ref();
    if maximum_bytes == 0 || maximum_bytes > MAX_BUNDLE_JSON_BYTES {
        return Err(BuilderIoError::InvalidLimit);
    }
    let file = open_safe_regular_input(path)?;
    let metadata = file.metadata().map_err(|source| BuilderIoError::Io {
        operation: IoOperation::InspectOpenedInput,
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() {
        return Err(BuilderIoError::UnsafeInputPath(path.to_path_buf()));
    }
    if metadata.len() > maximum_bytes as u64 {
        return Err(BuilderIoError::FileLimitExceeded(path.to_path_buf()));
    }
    serde_json::from_reader(BufReader::new(file)).map_err(BuilderIoError::Json)
}

pub fn read_bounded_jsonl_file<T: DeserializeOwned>(
    path: impl AsRef<Path>,
    limits: JsonlLimits,
) -> Result<Vec<T>, BuilderIoError> {
    let path = path.as_ref();
    let file = open_safe_regular_input(path)?;
    read_bounded_jsonl(file, limits)
}

pub fn read_bounded_jsonl<R: Read, T: DeserializeOwned>(
    reader: R,
    limits: JsonlLimits,
) -> Result<Vec<T>, BuilderIoError> {
    let limits = limits.validate()?;
    let mut reader = BufReader::new(reader);
    let mut line = Vec::new();
    let mut records = Vec::new();
    let mut total_bytes = 0_usize;
    let mut line_number = 1_usize;

    loop {
        let available = reader.fill_buf().map_err(|source| BuilderIoError::Io {
            operation: IoOperation::ReadInput,
            path: PathBuf::from("<stream>"),
            source,
        })?;
        if available.is_empty() {
            if !line.is_empty() {
                parse_json_line(&mut line, line_number, limits, &mut records)?;
            }
            break;
        }

        let newline = available.iter().position(|byte| *byte == b'\n');
        let consumed = newline.map_or(available.len(), |position| position + 1);
        total_bytes = total_bytes
            .checked_add(consumed)
            .ok_or(BuilderIoError::TotalLimitExceeded)?;
        if total_bytes > limits.maximum_total_bytes {
            return Err(BuilderIoError::TotalLimitExceeded);
        }
        let content_length = newline.unwrap_or(consumed);
        if line.len().saturating_add(content_length) > limits.maximum_line_bytes {
            return Err(BuilderIoError::LineLimitExceeded(line_number));
        }
        line.extend_from_slice(&available[..content_length]);
        reader.consume(consumed);

        if newline.is_some() {
            parse_json_line(&mut line, line_number, limits, &mut records)?;
            line_number = line_number
                .checked_add(1)
                .ok_or(BuilderIoError::RecordLimitExceeded)?;
        }
    }
    Ok(records)
}

pub fn read_bounded_bytes(
    path: impl AsRef<Path>,
    maximum_bytes: usize,
) -> Result<Vec<u8>, BuilderIoError> {
    let path = path.as_ref();
    if maximum_bytes == 0 || maximum_bytes > MAX_BUNDLE_JSON_BYTES {
        return Err(BuilderIoError::InvalidLimit);
    }
    let file = open_safe_regular_input(path)?;
    let maximum = u64::try_from(maximum_bytes).map_err(|_| BuilderIoError::InvalidLimit)?;
    let mut bytes = Vec::with_capacity(maximum_bytes.min(1024 * 1024));
    file.take(maximum.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|source| BuilderIoError::Io {
            operation: IoOperation::ReadInput,
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() > maximum_bytes {
        return Err(BuilderIoError::FileLimitExceeded(path.to_path_buf()));
    }
    Ok(bytes)
}

pub fn open_safe_regular_input(path: impl AsRef<Path>) -> Result<File, BuilderIoError> {
    let path = path.as_ref();
    reject_unsafe_input(path)?;
    File::open(path).map_err(|source| BuilderIoError::Io {
        operation: IoOperation::OpenInput,
        path: path.to_path_buf(),
        source,
    })
}

pub fn read_bounded_text(
    path: impl AsRef<Path>,
    maximum_bytes: usize,
) -> Result<String, BuilderIoError> {
    String::from_utf8(read_bounded_bytes(path, maximum_bytes)?)
        .map_err(|_| BuilderIoError::InvalidUtf8)
}

pub fn write_new_json<T: Serialize>(
    path: impl AsRef<Path>,
    value: &T,
) -> Result<(), BuilderIoError> {
    write_new_json_bounded(path, value, MAX_BUNDLE_JSON_BYTES)
}

pub fn preflight_new_outputs(paths: &[&Path]) -> Result<(), BuilderIoError> {
    let mut resolved = BTreeSet::new();
    for path in paths {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let file_name = path
            .file_name()
            .ok_or_else(|| BuilderIoError::InvalidOutputPath((*path).to_path_buf()))?;
        let parent_metadata =
            fs::symlink_metadata(parent).map_err(|source| BuilderIoError::Io {
                operation: IoOperation::InspectOutputParent,
                path: parent.to_path_buf(),
                source,
            })?;
        if !parent_metadata.is_dir() || is_link_or_reparse_point(&parent_metadata) {
            return Err(BuilderIoError::UnsafeOutputPath(parent.to_path_buf()));
        }
        let resolved_parent = fs::canonicalize(parent).map_err(|source| BuilderIoError::Io {
            operation: IoOperation::InspectOutputParent,
            path: parent.to_path_buf(),
            source,
        })?;
        if !resolved.insert(resolved_parent.join(file_name)) {
            return Err(BuilderIoError::DuplicateOutputPath((*path).to_path_buf()));
        }
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(BuilderIoError::OutputAlreadyExists((*path).to_path_buf())),
            Err(source) if source.kind() == io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(BuilderIoError::Io {
                    operation: IoOperation::InspectOutput,
                    path: (*path).to_path_buf(),
                    source,
                });
            }
        }
    }
    Ok(())
}

pub fn write_new_json_bounded<T: Serialize>(
    path: impl AsRef<Path>,
    value: &T,
    maximum_bytes: usize,
) -> Result<(), BuilderIoError> {
    if maximum_bytes == 0 || maximum_bytes > MAX_BUNDLE_JSON_BYTES {
        return Err(BuilderIoError::InvalidLimit);
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(BuilderIoError::Json)?;
    if bytes.len() > maximum_bytes {
        return Err(BuilderIoError::SerializedOutputLimitExceeded);
    }
    write_new_bytes(path, &bytes)
}

pub fn write_new_jsonl<T: Serialize>(
    path: impl AsRef<Path>,
    values: &[T],
    limits: JsonlLimits,
) -> Result<(), BuilderIoError> {
    let limits = limits.validate()?;
    if values.len() > limits.maximum_records {
        return Err(BuilderIoError::RecordLimitExceeded);
    }
    write_new_with(path.as_ref(), |file, temporary_path| {
        let mut written = 0_usize;
        for (index, value) in values.iter().enumerate() {
            // Bound one record in memory instead of buffering the complete JSONL output.
            let line = serde_json::to_vec(value).map_err(BuilderIoError::Json)?;
            if line.is_empty() || line.len() > limits.maximum_line_bytes {
                return Err(BuilderIoError::LineLimitExceeded(index + 1));
            }
            written = written
                .checked_add(line.len())
                .and_then(|length| length.checked_add(1))
                .ok_or(BuilderIoError::TotalLimitExceeded)?;
            if written > limits.maximum_total_bytes {
                return Err(BuilderIoError::TotalLimitExceeded);
            }
            file.write_all(&line).map_err(|source| BuilderIoError::Io {
                operation: IoOperation::WriteOutput,
                path: temporary_path.to_path_buf(),
                source,
            })?;
            file.write_all(b"\n").map_err(|source| BuilderIoError::Io {
                operation: IoOperation::WriteOutput,
                path: temporary_path.to_path_buf(),
                source,
            })?;
        }
        Ok(())
    })
}

pub fn write_new_bytes(path: impl AsRef<Path>, bytes: &[u8]) -> Result<(), BuilderIoError> {
    write_new_with(path.as_ref(), |file, temporary_path| {
        file.write_all(bytes).map_err(|source| BuilderIoError::Io {
            operation: IoOperation::WriteOutput,
            path: temporary_path.to_path_buf(),
            source,
        })
    })
}

fn write_new_with(
    path: &Path,
    write: impl FnOnce(&mut File, &Path) -> Result<(), BuilderIoError>,
) -> Result<(), BuilderIoError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let parent_metadata = fs::symlink_metadata(parent).map_err(|source| BuilderIoError::Io {
        operation: IoOperation::InspectOutputParent,
        path: parent.to_path_buf(),
        source,
    })?;
    if !parent_metadata.is_dir() || is_link_or_reparse_point(&parent_metadata) {
        return Err(BuilderIoError::UnsafeOutputPath(parent.to_path_buf()));
    }
    match fs::symlink_metadata(path) {
        Ok(_) => return Err(BuilderIoError::OutputAlreadyExists(path.to_path_buf())),
        Err(source) if source.kind() == io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(BuilderIoError::Io {
                operation: IoOperation::InspectOutput,
                path: path.to_path_buf(),
                source,
            });
        }
    }

    let file_name = path
        .file_name()
        .ok_or_else(|| BuilderIoError::InvalidOutputPath(path.into()))?
        .to_string_lossy();
    let temporary_path = parent.join(format!(
        ".{file_name}.{}-{}.tmp",
        std::process::id(),
        TEMPORARY_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary_path)
        .map_err(|source| BuilderIoError::Io {
            operation: IoOperation::CreateTemporary,
            path: temporary_path.clone(),
            source,
        })?;
    let result = (|| {
        write(&mut file, &temporary_path)?;
        file.sync_all().map_err(|source| BuilderIoError::Io {
            operation: IoOperation::SyncOutput,
            path: temporary_path.clone(),
            source,
        })?;
        drop(file);
        publish_without_overwrite(&temporary_path, path)?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary_path);
    }
    result
}

fn parse_json_line<T: DeserializeOwned>(
    line: &mut Vec<u8>,
    line_number: usize,
    limits: JsonlLimits,
    records: &mut Vec<T>,
) -> Result<(), BuilderIoError> {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    if line.is_empty() {
        return Err(BuilderIoError::BlankLine(line_number));
    }
    if records.len() >= limits.maximum_records {
        return Err(BuilderIoError::RecordLimitExceeded);
    }
    let record = serde_json::from_slice(line).map_err(|source| BuilderIoError::JsonLine {
        line: line_number,
        source,
    })?;
    records.push(record);
    line.clear();
    Ok(())
}

fn reject_unsafe_input(path: &Path) -> Result<(), BuilderIoError> {
    let metadata = fs::symlink_metadata(path).map_err(|source| BuilderIoError::Io {
        operation: IoOperation::InspectInput,
        path: path.to_path_buf(),
        source,
    })?;
    if !metadata.is_file() || is_link_or_reparse_point(&metadata) {
        return Err(BuilderIoError::UnsafeInputPath(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(windows)]
fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(windows))]
fn is_link_or_reparse_point(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

#[cfg(windows)]
fn publish_without_overwrite(temporary: &Path, output: &Path) -> Result<(), BuilderIoError> {
    // CreateHardLinkW, used by std on Windows, atomically creates a new directory
    // entry and fails if `output` already exists. Both paths are deliberately in
    // the same directory. A filesystem without hard-link support fails closed;
    // falling back to rename would reintroduce replacement races.
    // Atomic hard-link hedef varsa başarısız olur; rename fallback'i overwrite
    // yarışını yeniden açacağından desteklenmeyen dosya sisteminde fail-closed olur.
    match fs::hard_link(temporary, output) {
        Ok(()) => {}
        Err(source) if source.kind() == io::ErrorKind::AlreadyExists => {
            return Err(BuilderIoError::OutputAlreadyExists(output.to_path_buf()));
        }
        Err(source) => {
            return Err(BuilderIoError::Io {
                operation: IoOperation::PublishOutput,
                path: output.to_path_buf(),
                source,
            });
        }
    }
    fs::remove_file(temporary).map_err(|source| BuilderIoError::Io {
        operation: IoOperation::RemoveTemporary,
        path: temporary.to_path_buf(),
        source,
    })
}

#[cfg(not(windows))]
fn publish_without_overwrite(temporary: &Path, output: &Path) -> Result<(), BuilderIoError> {
    // A same-directory hard link gives atomic create-if-absent semantics; a plain POSIX
    // rename could silently replace a destination created after our preflight check.
    fs::hard_link(temporary, output).map_err(|source| BuilderIoError::Io {
        operation: IoOperation::PublishOutput,
        path: output.to_path_buf(),
        source,
    })?;
    fs::remove_file(temporary).map_err(|source| BuilderIoError::Io {
        operation: IoOperation::RemoveTemporary,
        path: temporary.to_path_buf(),
        source,
    })
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), BuilderIoError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| BuilderIoError::Io {
            operation: IoOperation::SyncOutputDirectory,
            path: path.to_path_buf(),
            source,
        })
}

#[cfg(windows)]
fn sync_directory(_path: &Path) -> Result<(), BuilderIoError> {
    // Rust's standard Windows file API does not provide a portable, reliable parent-
    // directory fsync. The private temporary file itself is sync_all'ed before the
    // same-directory atomic hard-link publication. Power-loss durability is therefore
    // a documented platform boundary rather than a protection claim made by this
    // offline tool.
    // Parent-directory fsync eksikliği belgelenmiş Windows sınırıdır; offline araç bu
    // konuda güç-kesintisi dayanıklılığı iddiasında bulunmaz.
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IoOperation {
    InspectInput,
    InspectOpenedInput,
    OpenInput,
    ReadInput,
    InspectOutputParent,
    InspectOutput,
    CreateTemporary,
    WriteOutput,
    SyncOutput,
    PublishOutput,
    RemoveTemporary,
    SyncOutputDirectory,
}

#[derive(Debug, Error)]
pub enum BuilderIoError {
    #[error(
        "I/O failure during {operation:?} for {path:?} / {path:?} için {operation:?} sırasında G/Ç hatası"
    )]
    Io {
        operation: IoOperation,
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid I/O safety limit / geçersiz G/Ç güvenlik sınırı")]
    InvalidLimit,
    #[error("input is not a safe regular file: {0:?} / girdi güvenli normal dosya değil: {0:?}")]
    UnsafeInputPath(PathBuf),
    #[error("output parent is unsafe: {0:?} / çıktı üst dizini güvenli değil: {0:?}")]
    UnsafeOutputPath(PathBuf),
    #[error("invalid output path: {0:?} / geçersiz çıktı yolu: {0:?}")]
    InvalidOutputPath(PathBuf),
    #[error("output already exists: {0:?} / çıktı zaten var: {0:?}")]
    OutputAlreadyExists(PathBuf),
    #[error("output paths are not distinct: {0:?} / çıktı yolları birbirinden farklı değil: {0:?}")]
    DuplicateOutputPath(PathBuf),
    #[error("input file exceeds its byte limit: {0:?} / girdi dosyası bayt sınırını aşıyor: {0:?}")]
    FileLimitExceeded(PathBuf),
    #[error("JSONL input exceeds the total byte limit / JSONL girdisi toplam bayt sınırını aşıyor")]
    TotalLimitExceeded,
    #[error("JSONL line {0} exceeds its byte limit / JSONL satırı {0} bayt sınırını aşıyor")]
    LineLimitExceeded(usize),
    #[error("JSONL record limit exceeded / JSONL kayıt sınırı aşıldı")]
    RecordLimitExceeded,
    #[error(
        "serialized JSON exceeds the output limit / serileştirilmiş JSON çıktı sınırını aşıyor"
    )]
    SerializedOutputLimitExceeded,
    #[error("blank JSONL line at {0} / {0}. satırda boş JSONL kaydı")]
    BlankLine(usize),
    #[error("invalid JSON on line {line} / {line}. satırda geçersiz JSON")]
    JsonLine {
        line: usize,
        #[source]
        source: serde_json::Error,
    },
    #[error("invalid JSON / geçersiz JSON")]
    Json(#[source] serde_json::Error),
    #[error("input is not UTF-8 / girdi UTF-8 değil")]
    InvalidUtf8,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;
    use std::io::Cursor;

    #[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct Row {
        value: u64,
    }

    #[test]
    fn bounded_reader_parses_crlf_and_lf() {
        let input = Cursor::new(b"{\"value\":1}\r\n{\"value\":2}\n");
        let rows: Vec<Row> = read_bounded_jsonl(
            input,
            JsonlLimits {
                maximum_total_bytes: 128,
                maximum_line_bytes: 64,
                maximum_records: 2,
            },
        )
        .expect("rows should parse");
        assert_eq!(rows, vec![Row { value: 1 }, Row { value: 2 }]);
    }

    #[test]
    fn oversized_line_is_rejected_before_unbounded_growth() {
        let input = Cursor::new(format!(
            "{{\"value\":{},\"padding\":\"{}\"}}",
            1,
            "x".repeat(100)
        ));
        let result: Result<Vec<Row>, _> = read_bounded_jsonl(
            input,
            JsonlLimits {
                maximum_total_bytes: 256,
                maximum_line_bytes: 32,
                maximum_records: 1,
            },
        );
        assert!(matches!(result, Err(BuilderIoError::LineLimitExceeded(1))));
    }

    #[test]
    fn unknown_fields_are_rejected_by_the_record_schema() {
        let input = Cursor::new(b"{\"value\":1,\"trusted\":true}\n");
        let result: Result<Vec<Row>, _> = read_bounded_jsonl(
            input,
            JsonlLimits {
                maximum_total_bytes: 128,
                maximum_line_bytes: 128,
                maximum_records: 1,
            },
        );
        assert!(matches!(result, Err(BuilderIoError::JsonLine { .. })));
    }

    #[test]
    fn record_limit_is_enforced() {
        let input = Cursor::new(b"{\"value\":1}\n{\"value\":2}\n");
        let result: Result<Vec<Row>, _> = read_bounded_jsonl(
            input,
            JsonlLimits {
                maximum_total_bytes: 128,
                maximum_line_bytes: 64,
                maximum_records: 1,
            },
        );
        assert!(matches!(result, Err(BuilderIoError::RecordLimitExceeded)));
    }

    #[test]
    fn bounded_json_is_rejected_before_output_publication() {
        let path = std::env::temp_dir().join(format!(
            "ergenekon-builder-bounded-json-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let result = write_new_json_bounded(&path, &"x".repeat(100), 16);
        assert!(matches!(
            result,
            Err(BuilderIoError::SerializedOutputLimitExceeded)
        ));
        assert!(!path.exists());
    }

    #[test]
    fn jsonl_publication_is_complete_and_never_overwrites() {
        let path = std::env::temp_dir().join(format!(
            "ergenekon-builder-jsonl-{}.jsonl",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let rows = [Row { value: 1 }, Row { value: 2 }];
        let limits = JsonlLimits {
            maximum_total_bytes: 128,
            maximum_line_bytes: 64,
            maximum_records: 2,
        };
        write_new_jsonl(&path, &rows, limits).expect("JSONL should publish atomically");
        let bytes = std::fs::read(&path).expect("published JSONL should be readable");
        assert_eq!(bytes, b"{\"value\":1}\n{\"value\":2}\n");
        assert!(matches!(
            write_new_jsonl(&path, &rows, limits),
            Err(BuilderIoError::OutputAlreadyExists(_))
        ));
        std::fs::remove_file(&path).expect("test output should be removable");
    }

    #[cfg(windows)]
    #[test]
    fn windows_publish_never_replaces_an_existing_target() {
        let nonce = TEMPORARY_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir();
        let temporary = directory.join(format!(
            "ergenekon-builder-publish-existing-{}-{nonce}.tmp",
            std::process::id()
        ));
        let output = directory.join(format!(
            "ergenekon-builder-publish-existing-{}-{nonce}.out",
            std::process::id()
        ));
        let _ = fs::remove_file(&temporary);
        let _ = fs::remove_file(&output);
        fs::write(&temporary, b"candidate").expect("temporary file should be created");
        fs::write(&output, b"original").expect("existing output should be created");

        assert!(matches!(
            publish_without_overwrite(&temporary, &output),
            Err(BuilderIoError::OutputAlreadyExists(path)) if path == output
        ));
        assert_eq!(
            fs::read(&output).expect("existing output should remain readable"),
            b"original"
        );
        assert_eq!(
            fs::read(&temporary).expect("failed publication should retain the temporary"),
            b"candidate"
        );

        fs::remove_file(&temporary).expect("temporary should be removable");
        fs::remove_file(&output).expect("output should be removable");
    }

    #[cfg(windows)]
    #[test]
    fn concurrent_windows_publish_has_exactly_one_winner() {
        use std::sync::{Arc, Barrier};
        use std::thread;

        let nonce = TEMPORARY_FILE_COUNTER.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir();
        let first_temporary = directory.join(format!(
            "ergenekon-builder-publish-race-a-{}-{nonce}.tmp",
            std::process::id()
        ));
        let second_temporary = directory.join(format!(
            "ergenekon-builder-publish-race-b-{}-{nonce}.tmp",
            std::process::id()
        ));
        let output = directory.join(format!(
            "ergenekon-builder-publish-race-{}-{nonce}.out",
            std::process::id()
        ));
        for path in [&first_temporary, &second_temporary, &output] {
            let _ = fs::remove_file(path);
        }
        fs::write(&first_temporary, b"first").expect("first temporary should be created");
        fs::write(&second_temporary, b"second").expect("second temporary should be created");

        let barrier = Arc::new(Barrier::new(3));
        let first = {
            let barrier = Arc::clone(&barrier);
            let temporary = first_temporary.clone();
            let output = output.clone();
            thread::spawn(move || {
                barrier.wait();
                publish_without_overwrite(&temporary, &output)
            })
        };
        let second = {
            let barrier = Arc::clone(&barrier);
            let temporary = second_temporary.clone();
            let output = output.clone();
            thread::spawn(move || {
                barrier.wait();
                publish_without_overwrite(&temporary, &output)
            })
        };
        barrier.wait();
        let results = [
            first.join().expect("first publisher should not panic"),
            second.join().expect("second publisher should not panic"),
        ];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(BuilderIoError::OutputAlreadyExists(_))))
                .count(),
            1
        );
        let published = fs::read(&output).expect("winning output should be readable");
        assert!(published == b"first" || published == b"second");

        for path in [&first_temporary, &second_temporary, &output] {
            let _ = fs::remove_file(path);
        }
    }
}
