//! The folder of the scan history: one file per scan, the switch, and what is deleted when.
//! Tarama geçmişinin klasörü: tarama başına bir dosya, anahtar ve neyin ne zaman silindiği.
//!
//! `scan-ID.record` is the record itself, `scan-ID.lock` is held by the program whose scan still
//! runs, `scan-ID.new` is a record being written. Only the holder of the lock writes a record.
//! A change of the report type needs another record version that can still read this one.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    cmp::Reverse,
    fmt,
    fs::{self, File, Metadata, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, SystemTime},
};

use crate::{
    agent_runtime::{ScanCommandResult, ScanCommandState},
    database_runtime::is_link_or_reparse_point,
};
use nazar_protocol::ScanScope;

pub(super) const KEEP_DAYS: u64 = 90;
pub(super) const KEEP_SCANS: usize = 500;
const DAY: u64 = 24 * 60 * 60;

/// A report has at most 64 KiB and a path 32 KiB; written as JSON a path can grow.
pub(super) const MAX_RECORD_BYTES: u64 = 256 * 1024;
const RECORD_TITLE: &str = "nazar-scan-record ";
/// Version 2 added what is true of the whole scan. A program that knows only version 1 would leave
/// that out and show the scan as better than it was, so it is not to read such a record.
const RECORD_VERSION: &str = "2";
/// The first one is written, all are read. What a version did not have yet is said by the default.
const READABLE_VERSIONS: [&str; 2] = [RECORD_VERSION, "1"];

const PREFIX: &str = "scan-";
pub(super) const RECORD: &str = ".record";
pub(super) const LOCK: &str = ".lock";
pub(super) const ASIDE: &str = ".new";

const SETTINGS_FILE: &str = "settings";
const SETTINGS_TITLE: &str = "nazar-scan-history 1";
const MAX_SETTINGS_BYTES: u64 = 1024;

const READ_ATTEMPTS: u32 = 5;
const CHANGE_ATTEMPTS: u32 = 20;
const PAUSE: Duration = Duration::from_millis(20);

/// Another window may be replacing the file at this moment, or a virus scanner may look at it,
/// and then Windows refuses: tries a few times.
fn patiently<T>(attempts: u32, mut step: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    for _ in 1..attempts {
        match step() {
            Err(error)
                if !matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::AlreadyExists
                ) =>
            {
                thread::sleep(PAUSE);
            }
            done => return done,
        }
    }
    step()
}

/// Readable for this user only where a file has its own rights; on Windows the folder decides.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

fn is_real_file(metadata: &Metadata) -> bool {
    metadata.is_file() && !is_link_or_reparse_point(metadata)
}

fn seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

pub(crate) fn clock() -> u64 {
    seconds(SystemTime::now())
}

/// Written aside, flushed and put in place in one step.
fn replace(aside: &Path, file: &Path, content: &[u8]) -> io::Result<()> {
    remove(aside)?;
    let write = || {
        let mut new = private(OpenOptions::new().write(true).create_new(true)).open(aside)?;
        new.write_all(content)?;
        new.sync_all()?;
        drop(new);
        patiently(CHANGE_ATTEMPTS, || fs::rename(aside, file))
    };
    if let Err(error) = write() {
        let _ = remove(aside);
        return Err(error);
    }
    // Windows gives no way to flush a directory without special rights.
    if cfg!(unix)
        && let Some(directory) = file.parent()
    {
        File::open(directory)?.sync_all()?;
    }
    Ok(())
}

/// A link itself, never what it leads to.
fn remove(file: &Path) -> io::Result<()> {
    match patiently(CHANGE_ATTEMPTS, || fs::remove_file(file)) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        done => done,
    }
}

/// Part of a file name, so nothing but 32 small hexadecimal digits is one.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(super) struct RecordId(String);

impl RecordId {
    pub(super) fn random() -> Option<Self> {
        let mut random = [0_u8; 16];
        getrandom::fill(&mut random).ok()?;
        Some(Self(hex::encode(random)))
    }

    pub(super) fn parse(text: &str) -> Option<Self> {
        let valid = text.len() == 32
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        valid.then(|| Self(text.to_owned()))
    }
}

impl fmt::Display for RecordId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum RecordState {
    /// No end is known: the scan runs, or its program ended first.
    Begun,
    Completed,
    CancelledByUser,
    TimedOut,
    AgentRejected,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Record {
    pub id: String,
    pub program_version: String,
    pub state: RecordState,
    pub started_at: u64,
    pub ended_at: Option<u64>,
    /// Not written for one place, as before there was another kind of scan.
    #[serde(default, skip_serializing_if = "is_one_place")]
    pub scope: ScanScope,
    /// Absent for a quick scan.
    pub selected_path: Option<String>,
    pub development_fixture: bool,
    /// What the interface was told, with the Agent's report as it is. A failed scan has none.
    pub result: Option<ScanCommandResult>,
}

fn is_one_place(scope: &ScanScope) -> bool {
    *scope == ScanScope::Place
}

impl Record {
    /// `None` for a scan that failed without a result.
    pub(super) fn ended(&self, at: u64, result: Option<ScanCommandResult>) -> Self {
        Self {
            state: result
                .as_ref()
                .map_or(RecordState::Failed, |result| match result.state {
                    ScanCommandState::Completed => RecordState::Completed,
                    ScanCommandState::AgentRejected => RecordState::AgentRejected,
                    ScanCommandState::CancelledByUser => RecordState::CancelledByUser,
                    ScanCommandState::TimedOut => RecordState::TimedOut,
                }),
            ended_at: Some(at),
            result,
            ..self.clone()
        }
    }

    /// Says one thing only. Above all, nothing is completed without a report, and a quick scan is
    /// never taken for the scan of a whole place.
    fn is_consistent(&self) -> bool {
        let report = self.result.as_ref().and_then(|it| it.report.as_deref());
        let result = self
            .result
            .as_ref()
            .map(|result| (result.state, result.report.is_some()));
        self.selected_path.is_none() == (self.scope == ScanScope::Quick)
            && report.is_none_or(|report| report.scope == self.scope)
            && self.ended_at.is_some() == (self.state != RecordState::Begun)
            && result
                == match self.state {
                    RecordState::Begun | RecordState::Failed => None,
                    RecordState::Completed => Some((ScanCommandState::Completed, true)),
                    RecordState::CancelledByUser => {
                        Some((ScanCommandState::CancelledByUser, false))
                    }
                    RecordState::TimedOut => Some((ScanCommandState::TimedOut, false)),
                    RecordState::AgentRejected => Some((ScanCommandState::AgentRejected, false)),
                }
    }

    /// A title, the record in one line and a checksum. The checksum shows damage; it is no
    /// protection against someone who writes the file deliberately.
    pub(super) fn text(&self) -> Option<String> {
        let json = serde_json::to_string(self).ok()?;
        let body = format!("{RECORD_TITLE}{RECORD_VERSION}\n{json}\n");
        let text = format!("{body}{}", checksum(&body));
        (self.is_consistent() && text.len() as u64 <= MAX_RECORD_BYTES).then_some(text)
    }

    fn parse(id: &RecordId, bytes: &[u8]) -> Option<Self> {
        if bytes.len() as u64 > MAX_RECORD_BYTES {
            return None;
        }
        let text = std::str::from_utf8(bytes).ok()?;
        let end_of_body = text.strip_suffix('\n')?.rfind('\n')? + 1;
        let (body, last) = text.split_at(end_of_body);
        if last != checksum(body) {
            return None;
        }
        let (version, json) = body.strip_prefix(RECORD_TITLE)?.split_once('\n')?;
        if !READABLE_VERSIONS.contains(&version) {
            return None;
        }
        let record: Self = serde_json::from_str(json).ok()?;
        (record.id == id.0 && record.is_consistent()).then_some(record)
    }
}

pub(super) fn checksum(body: &str) -> String {
    format!("sha256 {}\n", hex::encode(Sha256::digest(body)))
}

/// Our title, or what a power failure can leave of it: nothing, its beginning or zeros.
fn has_our_title(bytes: &[u8]) -> bool {
    let title = RECORD_TITLE.as_bytes();
    let start = &bytes[..bytes.len().min(title.len())];
    title.starts_with(start) || start.iter().all(|byte| *byte == 0)
}

#[derive(Debug)]
pub(super) enum Content {
    Record(Box<Record>),
    /// Damaged, too large or of another version.
    Damaged,
    /// The system does not let us read it, so it is not even certain that it is ours.
    Refused,
}

#[derive(Debug)]
pub(super) struct Seen {
    pub id: RecordId,
    pub content: Content,
    /// Without an end, and the program that would write it is alive.
    pub held: bool,
    /// Last change of the file.
    touched: Option<u64>,
}

impl Seen {
    fn record(&self) -> Option<&Record> {
        match &self.content {
            Content::Record(record) => Some(record),
            Content::Damaged | Content::Refused => None,
        }
    }

    fn may_be_unfinished(&self) -> bool {
        self.record()
            .is_none_or(|record| record.state == RecordState::Begun)
    }

    fn recorded(&self) -> Option<u64> {
        self.record()
            .map(|record| record.ended_at.unwrap_or(record.started_at))
    }

    fn sorting_time(&self, now: u64) -> (u64, u64) {
        let started = self.record().map(|record| record.started_at);
        let place = self
            .touched
            .map_or(now, |touched| place(self.recorded(), touched, now));
        (place, started.unwrap_or_default())
    }

    fn age(&self, now: u64) -> Age {
        self.touched
            .map_or(Age::Keep, |touched| age(self.recorded(), touched, now))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Age {
    Keep,
    /// Keep, and set the last change of the file to this time.
    Mark(u64),
    Delete,
}

const KEEP: u64 = KEEP_DAYS * DAY;
/// From here on a record is old: one day before its time.
const OLD: u64 = KEEP - DAY;

/// A clock that runs ahead makes every record look old, so age alone deletes nothing: the file is
/// marked when its record is first seen as old, one day before its time, and deleted only when a
/// later look, at least a day after, still finds it old. A record dated in the future is kept as
/// long as any other, counted from the first look that finds it so.
///
/// So is a record that no look has found young: the clock may have been behind when it was
/// written. The first look a day or more after its date is marked too, which tells the two apart.
/// The mark for its whole time lies ahead, one day before its end like every other.
pub(super) fn age(recorded: Option<u64>, touched: u64, now: u64) -> Age {
    let Some(recorded) = recorded.filter(|time| *time <= now) else {
        return match now.checked_sub(touched) {
            None => Age::Mark(now),
            Some(age) if age >= KEEP => Age::Delete,
            Some(_) => Age::Keep,
        };
    };
    let (seen_again, old, end) = (recorded + DAY, recorded + OLD, recorded + KEEP);
    if now < seen_again {
        Age::Keep
    } else if now < old {
        if (seen_again..=now).contains(&touched) {
            Age::Keep
        } else {
            Age::Mark(now)
        }
    } else if (old..=now + OLD).contains(&touched) {
        if now >= end && now >= touched + DAY {
            Age::Delete
        } else {
            Age::Keep
        }
    } else if now < end || (seen_again..old).contains(&touched) {
        Age::Mark(now)
    } else {
        Age::Mark(now + OLD)
    }
}

/// The time that decides which records are the newest: the date of the record, or the look that
/// stands in for it because the date is still to come or was too old from the beginning.
fn place(recorded: Option<u64>, touched: u64, now: u64) -> u64 {
    match recorded.filter(|time| *time <= now) {
        None => touched.min(now),
        Some(recorded) => match age(Some(recorded), touched, now) {
            Age::Mark(time) if time > now => now,
            _ if (recorded + KEEP..=now + OLD).contains(&touched) => touched - OLD,
            _ => recorded,
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Removal {
    Removed,
    NotThere,
    Held,
    Failed,
}

/// The system releases it when the program ends in any way.
#[derive(Debug)]
struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // A program that is just being started may hold a copy of the handle for a moment.
        let _ = self.0.unlock();
    }
}

/// The right to write one record, and the sign for others that its scan still runs.
#[derive(Debug)]
pub(super) struct Claim {
    folder: Folder,
    id: RecordId,
    _lock: Lock,
}

impl Claim {
    pub(super) fn write(&self, record: &Record) -> io::Result<()> {
        let text = record.text().ok_or(io::ErrorKind::InvalidData)?;
        replace(
            &self.folder.file(&self.id, ASIDE),
            &self.folder.file(&self.id, RECORD),
            text.as_bytes(),
        )
    }

    /// After the last record. The lock goes with its file; what is left of it is tidied later.
    pub(super) fn release(self) {
        let _ = remove(&self.folder.file(&self.id, LOCK));
    }

    /// Leaves nothing of the scan. A record that cannot be removed will be shown as interrupted.
    pub(super) fn withdraw(self) {
        let _ = remove(&self.folder.file(&self.id, RECORD));
        self.release();
    }
}

#[derive(Debug, Clone)]
pub(super) struct Folder(PathBuf);

impl Folder {
    pub(super) fn new(path: PathBuf) -> Self {
        Self(path)
    }

    pub(super) fn file(&self, id: &RecordId, kind: &str) -> PathBuf {
        self.0.join(format!("{PREFIX}{id}{kind}"))
    }

    fn ids(&self, kind: &str) -> io::Result<Vec<RecordId>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.0)? {
            let name = entry?.file_name();
            ids.extend(
                name.to_str()
                    .and_then(|name| name.strip_prefix(PREFIX)?.strip_suffix(kind))
                    .and_then(RecordId::parse),
            );
        }
        Ok(ids)
    }

    /// Another window that is tidying may hold or remove the new lock file for a moment.
    pub(super) fn claim(&self, id: &RecordId) -> io::Result<Claim> {
        let path = self.file(id, LOCK);
        patiently(CHANGE_ATTEMPTS, || {
            let file = private(
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false),
            )
            .open(&path)?;
            file.try_lock().map_err(io::Error::from)?;
            let lock = Lock(file);
            if fs::symlink_metadata(&path).is_err() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(Claim {
                folder: self.clone(),
                id: id.clone(),
                _lock: lock,
            })
        })
    }

    /// Whether the program that began this record still lives. In doubt it does.
    fn is_held(&self, id: &RecordId) -> bool {
        let path = self.file(id, LOCK);
        let open = patiently(READ_ATTEMPTS, || {
            is_real_file(&fs::symlink_metadata(&path)?)
                .then(|| File::open(&path))
                .transpose()
        });
        match open {
            Ok(Some(file)) => match file.try_lock_shared() {
                Ok(()) => {
                    drop(Lock(file));
                    false
                }
                Err(_) => true,
            },
            Ok(None) => false,
            Err(error) => error.kind() != io::ErrorKind::NotFound,
        }
    }

    fn read(&self, id: &RecordId) -> Option<Seen> {
        let path = self.file(id, RECORD);
        let read = patiently(READ_ATTEMPTS, || {
            let metadata = fs::symlink_metadata(&path)?;
            if !is_real_file(&metadata) {
                return Ok(None);
            }
            let mut bytes = Vec::new();
            File::open(&path)?
                .take(MAX_RECORD_BYTES + 1)
                .read_to_end(&mut bytes)?;
            Ok(Some((metadata.modified().ok().map(seconds), bytes)))
        });
        let (touched, content) = match read {
            Ok(Some((touched, bytes))) if has_our_title(&bytes) => (
                touched,
                Record::parse(id, &bytes)
                    .map_or(Content::Damaged, |record| Content::Record(Box::new(record))),
            ),
            Ok(_) => return None,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
            Err(_) => (None, Content::Refused),
        };
        Some(Seen {
            id: id.clone(),
            content,
            held: false,
            touched,
        })
    }

    /// `None` when there is no such record. A link or a file without our title is none of ours.
    pub(super) fn look_at(&self, id: &RecordId) -> Option<Seen> {
        let seen = self.read(id)?;
        if !seen.may_be_unfinished() {
            return Some(seen);
        }
        if self.is_held(id) {
            return Some(Seen { held: true, ..seen });
        }
        // The end is written before the lock is released, so now it is there if there is one.
        self.read(id)
    }

    /// Newest first.
    pub(super) fn list(&self, now: u64) -> io::Result<Vec<Seen>> {
        let mut list: Vec<_> = self
            .ids(RECORD)?
            .iter()
            .filter_map(|id| self.look_at(id))
            .collect();
        list.sort_by_cached_key(|seen| Reverse((seen.sorting_time(now), seen.id.clone())));
        Ok(list)
    }

    fn remove_seen(&self, seen: &Seen) -> Removal {
        if seen.held {
            return Removal::Held;
        }
        if matches!(seen.content, Content::Refused) {
            return Removal::Failed;
        }
        match remove(&self.file(&seen.id, RECORD)) {
            Ok(()) => Removal::Removed,
            Err(_) => Removal::Failed,
        }
    }

    pub(super) fn remove(&self, id: &RecordId) -> Removal {
        self.look_at(id)
            .map_or(Removal::NotThere, |seen| self.remove_seen(&seen))
    }

    /// How many were deleted and how many are still there.
    pub(super) fn remove_all(&self, now: u64) -> io::Result<(u64, u64)> {
        let (mut deleted, mut remaining) = (0, 0);
        for seen in self.list(now)? {
            match self.remove_seen(&seen) {
                Removal::Removed => deleted += 1,
                _ => remaining += 1,
            }
        }
        self.tidy();
        Ok((deleted, remaining))
    }

    /// Removes what programs that were killed left beside the records.
    pub(super) fn tidy(&self) {
        let mut ids = self.ids(ASIDE).unwrap_or_default();
        ids.extend(self.ids(LOCK).unwrap_or_default());
        for id in ids {
            let (lock, aside) = (self.file(&id, LOCK), self.file(&id, ASIDE));
            let is_ours = |path: &Path, max: u64| {
                fs::symlink_metadata(path)
                    .is_ok_and(|metadata| is_real_file(&metadata) && metadata.len() <= max)
            };
            // Whoever writes a record aside holds the lock.
            let held = match fs::symlink_metadata(&lock) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Ok(_) if is_ours(&lock, 0) => {
                    let Ok(file) = OpenOptions::new().read(true).write(true).open(&lock) else {
                        continue;
                    };
                    match file.try_lock() {
                        Ok(()) => Some(Lock(file)),
                        Err(_) => continue,
                    }
                }
                _ => continue,
            };
            if is_ours(&aside, MAX_RECORD_BYTES)
                && fs::read(&aside).is_ok_and(|bytes| has_our_title(&bytes))
            {
                let _ = remove(&aside);
            }
            if held.is_some() {
                let _ = remove(&lock);
            }
        }
    }

    /// Deletes what is older than 90 days or beyond the newest 500. A running scan stays, and so
    /// does the record that was `written` in this step, whatever its date says.
    pub(super) fn prune(&self, now: u64, written: Option<&RecordId>) {
        let mut kept = usize::from(written.is_some());
        for seen in self.list(now).unwrap_or_default() {
            if Some(&seen.id) == written {
                // Its file is new, so a date that is old already can only be wrong.
                if seen.recorded().is_some_and(|date| date + OLD <= now) {
                    let _ = self.mark(&seen.id, now + OLD);
                }
                continue;
            }
            let delete = kept >= KEEP_SCANS
                || match seen.age(now) {
                    Age::Keep => false,
                    Age::Mark(time) => {
                        let _ = self.mark(&seen.id, time);
                        false
                    }
                    Age::Delete => true,
                };
            if !delete || self.remove_seen(&seen) != Removal::Removed {
                kept += 1;
            }
        }
    }

    fn mark(&self, id: &RecordId, time: u64) -> io::Result<()> {
        OpenOptions::new()
            .write(true)
            .open(self.file(id, RECORD))?
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(time))
    }

    /// On until it is switched off. Of a setting that is damaged or cannot be read only this much
    /// is known: somebody changed it once. Then nothing is kept.
    pub(super) fn is_saving(&self) -> bool {
        let path = self.0.join(SETTINGS_FILE);
        let read = patiently(READ_ATTEMPTS, || {
            let mut text = String::new();
            if is_real_file(&fs::symlink_metadata(&path)?) {
                File::open(&path)?
                    .take(MAX_SETTINGS_BYTES)
                    .read_to_string(&mut text)?;
            }
            Ok(text)
        });
        match read {
            Ok(text) => text == settings_text(true),
            Err(error) => error.kind() == io::ErrorKind::NotFound,
        }
    }

    pub(super) fn set_saving(&self, saving: bool) -> io::Result<()> {
        let file = self.0.join(SETTINGS_FILE);
        replace(
            &file.with_extension("new"),
            &file,
            settings_text(saving).as_bytes(),
        )
    }
}

fn settings_text(saving: bool) -> String {
    let saving = if saving { "on" } else { "off" };
    format!("{SETTINGS_TITLE}\nsaving {saving}\n")
}
