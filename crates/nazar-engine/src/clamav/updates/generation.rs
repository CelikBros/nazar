//! What a generation consists of and whether it is still what was verified.
//! Bir kuşağın neden oluştuğu ve hâlâ doğrulanan kuşak olup olmadığı.

use super::super::database::read_header;
use super::super::manifest::{open_guarded, sha256_of};
use super::super::{Control, UPDATER_STATE};
use super::files::{self, Lines, ReadFailure};
use super::store::from_seconds;
use crate::IncompleteReason;
use nazar_core::FileStamp;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Later generations have higher numbers; a number is never used for another content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GenerationId(pub(super) u64);

impl fmt::Display for GenerationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:08}", self.0)
    }
}

impl GenerationId {
    pub fn from_number(number: u64) -> Option<Self> {
        (number > 0).then_some(Self(number))
    }

    pub fn number(self) -> u64 {
        self.0
    }

    /// Only the exact form that [`fmt::Display`] writes.
    pub(super) fn parse(text: &str) -> Option<Self> {
        let id = Self(text.parse().ok()?);
        (id.0 > 0 && id.to_string() == text).then_some(id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DatabaseInfo {
    /// `main`, `daily` or `bytecode`.
    pub name: String,
    pub version: u32,
    pub built: SystemTime,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RecordedFile {
    pub name: String,
    pub size: u64,
    pub sha256: String,
}

/// Written beside the signature files when they have been verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Record {
    /// Sorted by name.
    pub files: Vec<RecordedFile>,
    /// Name, version and build time in seconds.
    pub databases: Vec<(String, u32, u64)>,
}

const RECORD_TITLE: &str = "nazar-generation";
const RECORD_FILE: &str = "record";

pub(super) fn signature_dir(generation: &Path) -> PathBuf {
    generation.join("db")
}

impl Record {
    pub(super) fn write(&self, generation: &Path) -> io::Result<()> {
        let mut lines: Lines = Vec::new();
        for file in &self.files {
            lines.push((
                "file".to_owned(),
                format!("{} {} {}", file.name, file.size, file.sha256),
            ));
        }
        for (name, version, built) in &self.databases {
            lines.push(("database".to_owned(), format!("{name} {version} {built}")));
        }
        files::replace(
            &generation.join(RECORD_FILE),
            &files::seal(RECORD_TITLE, &lines),
            || {},
        )
    }

    fn read(generation: &Path) -> Result<Self, ReadFailure> {
        let lines = files::read_sealed(&generation.join(RECORD_FILE), RECORD_TITLE)?;
        Self::parse(&lines).ok_or(ReadFailure::Damaged)
    }

    fn parse(lines: &Lines) -> Option<Self> {
        let mut record = Self {
            files: Vec::new(),
            databases: Vec::new(),
        };
        for (key, value) in lines {
            let fields: Vec<&str> = value.split(' ').collect();
            match (key.as_str(), fields.as_slice()) {
                ("file", [name, size, sha256]) => record.files.push(RecordedFile {
                    name: (*name).to_owned(),
                    size: size.parse().ok()?,
                    sha256: (*sha256).to_owned(),
                }),
                ("database", [name, version, built]) => record.databases.push((
                    (*name).to_owned(),
                    version.parse().ok()?,
                    built.parse().ok()?,
                )),
                _ => return None,
            }
        }
        (!record.files.is_empty()).then_some(record)
    }

    /// Names the content: two generations with the same files have the same one.
    pub(super) fn digest(&self) -> String {
        let mut hasher = Sha256::new();
        for file in &self.files {
            hasher.update(format!("{} {}\n", file.name, file.sha256));
        }
        hex::encode(hasher.finalize())
    }

    pub(super) fn versions(&self) -> BTreeMap<String, u32> {
        self.databases
            .iter()
            .map(|(name, version, _)| (name.clone(), *version))
            .collect()
    }

    pub(super) fn infos(&self) -> Vec<DatabaseInfo> {
        self.databases
            .iter()
            .map(|(name, version, built)| DatabaseInfo {
                name: name.clone(),
                version: *version,
                built: from_seconds(*built).unwrap_or(SystemTime::UNIX_EPOCH),
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Depth {
    /// Names and sizes. The scanner verifies the content when it loads it.
    Names,
    /// Also the SHA-256 of every file.
    Content,
}

pub(super) enum Health {
    Good(Record),
    /// Not what was verified; never to be used again.
    Altered,
    /// Could not be read now.
    Unreadable,
}

pub(super) fn examine(generation: &Path, depth: Depth) -> Health {
    let record = match Record::read(generation) {
        Ok(record) => record,
        Err(ReadFailure::Unreadable) => return Health::Unreadable,
        Err(ReadFailure::Missing | ReadFailure::Damaged) => return Health::Altered,
    };
    if !files::is_marked(generation) {
        return Health::Altered;
    }
    let directory = signature_dir(generation);
    let names = match regular_files(&directory) {
        Ok(Some(names)) => names,
        Ok(None) => return Health::Altered,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Health::Altered,
        Err(_) => return Health::Unreadable,
    };
    if !names.iter().eq(record.files.iter().map(|file| &file.name)) {
        return Health::Altered;
    }
    for listed in &record.files {
        let path = directory.join(&listed.name);
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.len() == listed.size => {}
            Ok(_) => return Health::Altered,
            Err(_) => return Health::Unreadable,
        }
        if depth == Depth::Content {
            let digest = open_guarded(&path)
                .and_then(|mut file| copy_and_hash(&mut file, &mut io::sink(), || Ok(())));
            match digest {
                Ok(digest) if digest == listed.sha256 => {}
                Ok(_) => return Health::Altered,
                Err(_) => return Health::Unreadable,
            }
        }
    }
    Health::Good(record)
}

/// Sorted names, or `None` when there is anything but regular files.
fn regular_files(directory: &Path) -> io::Result<Option<Vec<String>>> {
    if !fs::symlink_metadata(directory)?.is_dir() {
        return Ok(None);
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else {
            return Ok(None);
        };
        if !fs::symlink_metadata(entry.path())?.is_file() {
            return Ok(None);
        }
        names.push(name);
    }
    names.sort_unstable();
    Ok(Some(names))
}

pub(super) enum CopyFailure {
    /// The source is not what was verified.
    Altered,
    Stopped(IncompleteReason),
    Failed,
}

/// Copies the recorded files and proves on the way that they are unchanged.
pub(super) fn copy_verified(
    record: &Record,
    generation: &Path,
    target: &Path,
    control: &Control,
) -> Result<(), CopyFailure> {
    for listed in &record.files {
        let mut source = open_guarded(&signature_dir(generation).join(&listed.name))
            .map_err(|_| CopyFailure::Failed)?;
        let mut copy = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(target.join(&listed.name))
            .map_err(|_| CopyFailure::Failed)?;
        let mut stopped = None;
        let digest = copy_and_hash(&mut source, &mut copy, || {
            control.check().map_err(|reason| {
                stopped = Some(reason);
                io::ErrorKind::Other.into()
            })
        });
        match (digest, stopped) {
            (_, Some(reason)) => return Err(CopyFailure::Stopped(reason)),
            (Ok(digest), None) if digest == listed.sha256 => {}
            (Ok(_), None) => return Err(CopyFailure::Altered),
            (Err(_), None) => return Err(CopyFailure::Failed),
        }
    }
    Ok(())
}

fn copy_and_hash(
    source: &mut File,
    target: &mut dyn Write,
    mut go_on: impl FnMut() -> io::Result<()>,
) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 256 * 1024];
    loop {
        go_on()?;
        match source.read(&mut buffer) {
            Ok(0) => return Ok(hex::encode(hasher.finalize())),
            Ok(count) => {
                hasher.update(&buffer[..count]);
                target.write_all(&buffer[..count])?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// `daily.cvd` as it comes from the server, `daily.cld` when it was built from patches.
pub(super) const FORMS: [&str; 2] = ["cvd", "cld"];

pub(super) fn version_of(directory: &Path, file_name: &str) -> Option<u32> {
    let path = directory.join(file_name);
    if !files::is_real_file(&path) {
        return None;
    }
    let mut file = File::open(path).ok()?;
    read_header(&mut file).map(|header| header.version)
}

/// State of the files of a candidate, to notice a change while the scanner proves it.
pub(super) type Stamps = Vec<(String, FileStamp)>;

pub(super) fn stamps(directory: &Path) -> io::Result<Option<Stamps>> {
    let Some(names) = regular_files(directory)? else {
        return Ok(None);
    };
    names
        .into_iter()
        .map(|name| FileStamp::read(&directory.join(&name)).map(|stamp| (name, stamp)))
        .collect::<io::Result<_>>()
        .map(Some)
}

/// Describes a candidate, or returns `None` when it is not exactly one form of every expected
/// database, with a detached signature beside each `.cvd`, and nothing else.
pub(super) fn describe(
    directory: &Path,
    expected: &[&str],
    control: &Control,
) -> Result<Option<Record>, IncompleteReason> {
    let Ok(Some(names)) = regular_files(directory) else {
        return Ok(None);
    };
    let mut databases = Vec::new();
    let mut wanted = Vec::new();
    for database in expected {
        let present: Vec<String> = FORMS
            .iter()
            .map(|form| format!("{database}.{form}"))
            .filter(|name| names.contains(name))
            .collect();
        let [name] = present.as_slice() else {
            return Ok(None);
        };
        let header = File::open(directory.join(name))
            .ok()
            .and_then(|mut file| read_header(&mut file));
        let Some((version, built)) =
            header.and_then(|header| header.built.map(|built| (header.version, built)))
        else {
            return Ok(None);
        };
        databases.push(((*database).to_owned(), version, built));
        wanted.push(name.clone());
        // A `.cld` carries its own list of hashes and never has a detached signature.
        if name.ends_with(".cvd") {
            wanted.push(format!("{database}-{version}.cvd.sign"));
        }
    }
    wanted.sort_unstable();
    if wanted != names {
        return Ok(None);
    }
    let mut files = Vec::new();
    for name in names {
        let Ok(mut file) = open_guarded(&directory.join(&name)) else {
            return Ok(None);
        };
        let Ok(size) = file.metadata().map(|metadata| metadata.len()) else {
            return Ok(None);
        };
        let Ok(sha256) = sha256_of(&mut file, control)? else {
            return Ok(None);
        };
        files.push(RecordedFile { name, size, sha256 });
    }
    Ok(Some(Record { files, databases }))
}

/// Everything the updater left must be on the disk before a generation is activated. Its own
/// working directories are removed; they are never part of a generation.
pub(super) fn settle(directory: &Path) -> io::Result<()> {
    files::clear_read_only(directory);
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let working = name.starts_with("tmp.") && files::is_real_directory(&entry.path());
        if working || name == UPDATER_STATE {
            if !files::remove_entry(&entry.path()) {
                return Err(io::ErrorKind::ResourceBusy.into());
            }
        } else if files::is_real_file(&entry.path()) {
            OpenOptions::new()
                .write(true)
                .open(entry.path())?
                .sync_all()?;
        }
    }
    files::flush_directory(directory)
}
