//! The store: which generation is active, who uses it and what is remembered.
//! Depo: hangi kuşak etkin, kim kullanıyor ve neler hatırlanıyor.

use super::super::manifest::open_guarded;
use super::super::{UPDATER_STATE, process};
use super::files::{self, Lines, ReadFailure};
use super::generation::{self, Depth, GenerationId, Health, Record};
use super::pauses::Pauses;
use super::updater::Source;
use super::{
    Clock, CurrentGeneration, StoreConfig, StoreError, StoreNotice, StoreStatus, UpdateFailure,
};
use nazar_core::CancellationToken;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime};

const REFUSED_KEPT: usize = 32;

const ACTIVE_FILE: &str = "active";
const ACTIVE_TITLE: &str = "nazar-active";
const STATE_FILE: &str = "state";
const STATE_TITLE: &str = "nazar-update-state";
const STAGING_PREFIX: &str = "staging-";
const LOCK_SUFFIX: &str = ".lock";

pub(super) fn to_seconds(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

pub(super) fn from_seconds(seconds: u64) -> Option<SystemTime> {
    SystemTime::UNIX_EPOCH.checked_add(Duration::from_secs(seconds))
}

/// Limits of one run of a program and of the work on files between two of them.
#[derive(Debug, Clone, Copy)]
pub(super) struct Limits {
    pub time: Duration,
    /// Enforced on Windows and Linux.
    pub updater_memory: u64,
    /// The copy, the patch directory and the new files together stay well below this. The
    /// updater is stopped when it writes more.
    pub free_space: u64,
}

pub(super) type FreeSpace = Box<dyn Fn(&Path) -> io::Result<u64> + Send + Sync>;

pub struct SignatureStore {
    pub(super) config: StoreConfig,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) source: Source,
    pub(super) limits: Limits,
    pub(super) free_space: FreeSpace,
    /// Called after every step of an update, so that a test can end the process there.
    #[cfg(test)]
    pub(super) on_step: Box<dyn Fn(&str) + Send + Sync>,
    memory: Mutex<Memory>,
}

#[derive(Default)]
struct Memory {
    /// Generations that were found altered; a look at names and sizes would not show it again.
    altered: BTreeSet<GenerationId>,
    notices: Vec<StoreNotice>,
}

/// What survives a restart beside the generations.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct State {
    /// Highest version of every database that was ever active.
    pub highest: BTreeMap<String, u32>,
    /// The generation of which it was proved that nothing newer was offered, and when.
    pub last_check: Option<(GenerationId, u64)>,
    pub last_success: Option<u64>,
    pub last_failure: Option<(UpdateFailure, u64)>,
    pub pauses: Pauses,
    /// Numbers up to this one have been used.
    pub last_id: u64,
    /// Digests of generations that failed; the latest come last.
    pub refused: Vec<String>,
}

impl State {
    fn parse(lines: &Lines) -> Option<Self> {
        let mut state = Self::default();
        let pair = |value: &str| -> Option<(u64, u64)> {
            let (first, second) = value.split_once(' ')?;
            Some((first.parse().ok()?, second.parse().ok()?))
        };
        for (key, value) in lines {
            match key.as_str() {
                "highest" => {
                    let (name, version) = value.split_once(' ')?;
                    state.highest.insert(name.to_owned(), version.parse().ok()?);
                }
                "last-check" => {
                    let (id, time) = pair(value)?;
                    state.last_check = Some((GenerationId(id), time));
                }
                "last-success" => state.last_success = Some(value.parse().ok()?),
                "last-failure" => {
                    let (code, time) = value.split_once(' ')?;
                    state.last_failure =
                        Some((UpdateFailure::from_code(code)?, time.parse().ok()?));
                }
                "last-id" => state.last_id = value.parse().ok()?,
                "own-wait" => state.pauses.own = Some(value.parse().ok()?),
                "server-wait" => {
                    let (from, until) = pair(value).filter(|(from, until)| from < until)?;
                    state.pauses.server.push((from, until));
                }
                "refused" => state.refused.push(value.clone()),
                _ => return None,
            }
        }
        Some(state)
    }

    fn lines(&self) -> Lines {
        let mut lines = Vec::new();
        let mut add = |key: &str, value: String| lines.push((key.to_owned(), value));
        for (name, version) in &self.highest {
            add("highest", format!("{name} {version}"));
        }
        add("last-id", self.last_id.to_string());
        if let Some((id, time)) = self.last_check {
            add("last-check", format!("{} {time}", id.0));
        }
        for (from, until) in &self.pauses.server {
            add("server-wait", format!("{from} {until}"));
        }
        for (key, time) in [
            ("last-success", self.last_success),
            ("own-wait", self.pauses.own),
        ] {
            if let Some(time) = time {
                add(key, time.to_string());
            }
        }
        if let Some((failure, time)) = self.last_failure {
            add("last-failure", format!("{} {time}", failure.code()));
        }
        for digest in &self.refused {
            add("refused", digest.clone());
        }
        lines
    }

    pub(super) fn raise_highest(&mut self, versions: &BTreeMap<String, u32>) {
        for (name, version) in versions {
            let highest = self.highest.entry(name.clone()).or_default();
            *highest = (*highest).max(*version);
        }
    }

    pub(super) fn refuse(&mut self, digest: String) {
        self.refused.retain(|known| *known != digest);
        self.refused.push(digest);
        let surplus = self.refused.len().saturating_sub(REFUSED_KEPT);
        self.refused.drain(..surplus);
    }
}

/// A generation that verifies and is not refused.
#[derive(Debug, Clone)]
pub(super) struct Usable {
    pub id: GenerationId,
    pub record: Record,
}

pub(super) struct View {
    pub active: Option<Usable>,
    /// `active` on the disk should name it from now on. Not so when the one it names could only
    /// not be read at this moment.
    pub replace_active: bool,
}

enum Useless {
    /// Altered or refused.
    ForGood,
    /// Could not be read; perhaps later.
    Now,
}

/// Only its holder changes the store. The system releases it when the Agent ends in any way.
pub(super) struct Lock(File);

impl Drop for Lock {
    fn drop(&mut self) {
        // A program that is just being started may hold a copy of the handle for a moment.
        let _ = self.0.unlock();
    }
}

fn open_lock(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

/// `None` when somebody else holds it.
fn lock_exclusively(path: &Path) -> io::Result<Option<Lock>> {
    let file = open_lock(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(Lock(file))),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(error)) => Err(error),
    }
}

/// A generation in use. It is neither changed nor removed before this is dropped, whatever
/// updates do meanwhile.
pub struct GenerationGuard {
    generation: CurrentGeneration,
    /// On Windows nobody can replace these files while they are open.
    _files: Vec<File>,
    _lock: Lock,
}

impl GenerationGuard {
    pub fn generation(&self) -> &CurrentGeneration {
        &self.generation
    }
}

impl SignatureStore {
    /// Opens the store or makes a new one. Verifies the content of the active generation, which
    /// reads about 110 to 180 MB, and removes what killed runs left behind.
    pub fn open(config: StoreConfig, clock: Arc<dyn Clock>) -> Result<Self, StoreError> {
        let store = Self {
            config,
            clock,
            source: Source::official(),
            limits: Limits {
                time: Duration::from_secs(15 * 60),
                updater_memory: 1024 * 1024 * 1024,
                free_space: 1024 * 1024 * 1024,
            },
            free_space: Box::new(process::free_space),
            #[cfg(test)]
            on_step: Box::new(|_| {}),
            memory: Mutex::default(),
        };
        store.prepare()?;
        Ok(store)
    }

    pub(super) fn prepare(&self) -> Result<(), StoreError> {
        let config = &self.config;
        if ![&config.store_dir, &config.engine_dir, &config.temp_dir]
            .iter()
            .all(|path| path.is_absolute())
        {
            return Err(StoreError::NotAbsolute);
        }
        for directory in [self.path("generations"), self.path("locks")] {
            fs::create_dir_all(&directory).map_err(|_| StoreError::Unavailable)?;
            if !files::is_real_directory(&directory) {
                return Err(StoreError::Unavailable);
            }
        }
        match self.lock().map_err(|_| StoreError::Unavailable)? {
            Some(_lock) => {
                let mut state = self.load_state();
                if self.memory().notices.contains(&StoreNotice::StateLost) {
                    self.save_state(&state);
                }
                self.tidy();
                self.settle_pauses(&mut state);
                if let Some(active) = self.repair(&mut state, Depth::Content) {
                    self.remove_old(&state, active.id);
                }
            }
            // Another Agent is updating: use what there is and repair nothing.
            None => {
                self.view(&self.load_state(), Depth::Content);
            }
        }
        Ok(())
    }

    pub(super) fn path(&self, name: &str) -> PathBuf {
        self.config.store_dir.join(name)
    }

    pub(super) fn generation_dir(&self, id: GenerationId) -> PathBuf {
        self.path("generations").join(id.to_string())
    }

    pub(super) fn staging_dir(&self, id: GenerationId) -> PathBuf {
        self.path(&format!("{STAGING_PREFIX}{id}"))
    }

    fn use_lock(&self, id: GenerationId) -> PathBuf {
        self.path("locks").join(format!("{id}{LOCK_SUFFIX}"))
    }

    pub(super) fn lock(&self) -> io::Result<Option<Lock>> {
        lock_exclusively(&self.path("store.lock"))
    }

    pub(super) fn step(&self, _name: &str) {
        #[cfg(test)]
        (self.on_step)(_name);
    }

    fn memory(&self) -> MutexGuard<'_, Memory> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn notice(&self, notice: StoreNotice) {
        let notices = &mut self.memory().notices;
        if !notices.contains(&notice) {
            notices.push(notice);
        }
    }

    pub(super) fn mark_altered(&self, id: GenerationId) {
        self.memory().altered.insert(id);
    }

    /// Never fails: what cannot be read is lost, and the store says so.
    pub(super) fn load_state(&self) -> State {
        let read = files::read_sealed(&self.path(STATE_FILE), STATE_TITLE)
            .and_then(|lines| State::parse(&lines).ok_or(ReadFailure::Damaged));
        let mut state = match read {
            Ok(state) => state,
            Err(failure) => {
                if failure != ReadFailure::Missing || !self.generations().is_empty() {
                    self.notice(StoreNotice::StateLost);
                }
                let mut state = State::default();
                for id in self.generations() {
                    if let Health::Good(record) =
                        generation::examine(&self.generation_dir(id), Depth::Names)
                    {
                        state.raise_highest(&record.versions());
                    }
                }
                state
            }
        };
        // Killed between the switch and the state: the active one counts all the same.
        if let Ok(Some(id)) = self.read_active()
            && let Health::Good(record) =
                generation::examine(&self.generation_dir(id), Depth::Names)
        {
            state.raise_highest(&record.versions());
        }
        state
    }

    pub(super) fn save_state(&self, state: &State) {
        let content = files::seal(STATE_TITLE, &state.lines());
        let saved = files::replace(&self.path(STATE_FILE), &content, || {
            self.step("state written aside");
        });
        if saved.is_err() {
            self.notice(StoreNotice::StateNotSaved);
        }
    }

    /// `Ok(None)` when the store says that no generation is active.
    fn read_active(&self) -> Result<Option<GenerationId>, ReadFailure> {
        let lines = files::read_sealed(&self.path(ACTIVE_FILE), ACTIVE_TITLE)?;
        match lines.as_slice() {
            [(key, value)] if key == "generation" && value == "none" => Ok(None),
            [(key, value)] if key == "generation" => GenerationId::parse(value)
                .map(Some)
                .ok_or(ReadFailure::Damaged),
            _ => Err(ReadFailure::Damaged),
        }
    }

    pub(super) fn write_active(&self, id: Option<GenerationId>) -> io::Result<()> {
        let value = id.map_or_else(|| "none".to_owned(), |id| id.to_string());
        let content = files::seal(ACTIVE_TITLE, &[("generation".to_owned(), value)]);
        files::replace(&self.path(ACTIVE_FILE), &content, || {
            self.step("active written aside");
        })
    }

    /// Newest first.
    fn generations(&self) -> Vec<GenerationId> {
        let mut ids: Vec<_> = fs::read_dir(self.path("generations"))
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| GenerationId::parse(&entry.file_name().to_string_lossy()))
            .collect();
        ids.sort_unstable_by(|left, right| right.cmp(left));
        ids
    }

    pub(super) fn next_id(&self, state: &State) -> GenerationId {
        let highest = fs::read_dir(&self.config.store_dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|entry| staging_id(&entry.file_name().to_string_lossy()))
            .chain(self.generations())
            .chain(self.read_active().ok().flatten())
            .chain(self.memory().altered.last().copied())
            .max()
            .map_or(0, |id| id.0);
        GenerationId(highest.max(state.last_id) + 1)
    }

    fn examine(&self, state: &State, depth: Depth, id: GenerationId) -> Result<Usable, Useless> {
        if self.memory().altered.contains(&id) {
            return Err(Useless::ForGood);
        }
        match generation::examine(&self.generation_dir(id), depth) {
            Health::Good(record) if state.refused.contains(&record.digest()) => {
                Err(Useless::ForGood)
            }
            Health::Good(record) => Ok(Usable { id, record }),
            Health::Altered => {
                self.mark_altered(id);
                Err(Useless::ForGood)
            }
            Health::Unreadable => Err(Useless::Now),
        }
    }

    /// Those of `ids` that verify and are not refused, in the same order.
    pub(super) fn usable(
        &self,
        state: &State,
        depth: Depth,
        ids: impl IntoIterator<Item = GenerationId>,
    ) -> impl Iterator<Item = Usable> {
        ids.into_iter()
            .filter_map(move |id| self.examine(state, depth, id).ok())
    }

    pub(super) fn others(&self, active: GenerationId) -> Vec<GenerationId> {
        let mut ids = self.generations();
        ids.retain(|id| *id != active);
        ids
    }

    /// The generation `active` names, or else the newest one that verifies.
    pub(super) fn view(&self, state: &State, depth: Depth) -> View {
        let read = self.read_active();
        let named = read.ok().flatten();
        let all = self.generations();
        let others = all.iter().copied().filter(|id| Some(*id) != named);
        let first = named.map(|id| self.examine(state, depth, id));
        let only_now = matches!(first, Some(Err(Useless::Now)));
        let active = first
            .and_then(Result::ok)
            .or_else(|| self.usable(state, depth, others).next());
        let fell_back = match (&active, named) {
            (Some(active), Some(named)) => active.id != named,
            (Some(_), None) | (None, Some(_)) => true,
            // A new store has neither; a store that lost everything has a damaged file.
            (None, None) => !matches!(read, Ok(None) | Err(ReadFailure::Missing)),
        };
        if fell_back {
            self.notice(StoreNotice::FellBack);
        }
        View {
            active,
            replace_active: fell_back && !only_now,
        }
    }

    /// As [`Self::view`], and lets `active` name what is used from now on. Needs the store lock.
    pub(super) fn repair(&self, state: &mut State, depth: Depth) -> Option<Usable> {
        let view = self.view(state, depth);
        if view.replace_active {
            // When this fails, every reader comes to the same result by itself.
            let _ = self.write_active(view.active.as_ref().map(|active| active.id));
            self.save_state(state);
        }
        view.active
    }

    /// Removes what killed runs left behind. Needs the store lock: nobody else is updating.
    pub(super) fn tidy(&self) {
        let mut clean = true;
        for entry in fs::read_dir(&self.config.store_dir)
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            if staging_id(&name).is_some() {
                if files::is_marked(&entry.path()) {
                    // The server's wait time must outlive the run that received it.
                    let _ = self.keep_updater_state(&entry.path());
                }
                clean &= files::remove_marked(&entry.path());
            }
        }
        for name in [ACTIVE_FILE, STATE_FILE, UPDATER_STATE] {
            let aside = self.path(&format!("{name}{}", files::ASIDE_SUFFIX));
            if fs::symlink_metadata(&aside).is_ok_and(|metadata| !metadata.is_dir()) {
                clean &= files::remove_entry(&aside);
            }
        }
        if !clean {
            self.notice(StoreNotice::LeftoversRemain);
        }
    }

    /// Keeps the active generation and the newest other one that can be used; removes the rest
    /// unless a scan uses it. Needs the store lock.
    pub(super) fn remove_old(&self, state: &State, active: GenerationId) {
        let others = self.others(active);
        let kept = self
            .usable(state, Depth::Names, others.iter().copied())
            .next()
            .map(|usable| usable.id);
        for id in others {
            // Without a look inside it nobody knows whether it is still needed.
            let unknown = matches!(self.examine(state, Depth::Names, id), Err(Useless::Now));
            if Some(id) != kept && !unknown && !self.remove_generation(id) {
                self.notice(StoreNotice::LeftoversRemain);
            }
        }
        // Lock files whose generation is gone.
        for entry in fs::read_dir(self.path("locks"))
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = entry.file_name().to_string_lossy().into_owned();
            let id = name.strip_suffix(LOCK_SUFFIX).and_then(GenerationId::parse);
            if id.is_some_and(|id| fs::symlink_metadata(self.generation_dir(id)).is_err()) {
                let _ = fs::remove_file(entry.path());
            }
        }
    }

    /// `true` when it is gone or still in use; then a later run removes it.
    fn remove_generation(&self, id: GenerationId) -> bool {
        match lock_exclusively(&self.use_lock(id)) {
            Ok(Some(_lock)) => files::remove_marked(&self.generation_dir(id)),
            Ok(None) => true,
            Err(_) => false,
        }
    }

    /// The generation for a scan, or `None` when there is none.
    pub fn acquire(&self) -> Option<GenerationGuard> {
        for _ in 0..50 {
            let active = self.view(&self.load_state(), Depth::Names).active?;
            if let Some(guard) = self.try_acquire(&active) {
                return Some(guard);
            }
            // It is just being removed, so another one is active by now.
            thread::sleep(Duration::from_millis(20));
        }
        None
    }

    /// Exactly this generation, also when another one is active by now. `None` when it is gone,
    /// altered or refused.
    pub fn acquire_exactly(&self, id: GenerationId) -> Option<GenerationGuard> {
        let usable = self.usable(&self.load_state(), Depth::Names, [id]).next()?;
        self.try_acquire(&usable)
    }

    /// Whether the pinned files of the updater are all there and unchanged. Reads them completely.
    pub fn has_updater(&self) -> bool {
        self.config
            .updater
            .verify(
                &self.config.engine_dir,
                &self.control(&CancellationToken::default()),
            )
            .is_ok()
    }

    /// For the tests of other crates: asks a server on this machine instead of the official one.
    #[cfg(feature = "test-local-source")]
    pub fn use_local_source(&mut self, mirror: &str, databases: &[&'static str]) {
        assert!(mirror.starts_with("http://127.0.0.1:"));
        self.source = Source::local(mirror.to_owned(), databases);
    }

    fn try_acquire(&self, active: &Usable) -> Option<GenerationGuard> {
        let lock = open_lock(&self.use_lock(active.id)).ok()?;
        lock.try_lock_shared().ok()?;
        let lock = Lock(lock);
        // Only now nobody removes it any more.
        let directory = self.generation_dir(active.id);
        let Health::Good(record) = generation::examine(&directory, Depth::Names) else {
            return None;
        };
        let signature_dir = generation::signature_dir(&directory);
        let files = record
            .files
            .iter()
            .map(|file| open_guarded(&signature_dir.join(&file.name)))
            .collect::<io::Result<_>>()
            .ok()?;
        Some(GenerationGuard {
            generation: self.describe(active),
            _files: files,
            _lock: lock,
        })
    }

    fn describe(&self, usable: &Usable) -> CurrentGeneration {
        CurrentGeneration {
            id: usable.id,
            signature_dir: generation::signature_dir(&self.generation_dir(usable.id)),
            databases: usable.record.infos(),
        }
    }

    /// The time as this store sees it.
    pub fn now(&self) -> SystemTime {
        self.clock.now()
    }

    pub fn status(&self) -> StoreStatus {
        let mut state = self.load_state();
        let active = self.view(&state, Depth::Names).active;
        state
            .pauses
            .note_server(self.server_wait(), to_seconds(self.now()));
        let latest_record = [
            state.last_check.map(|(_, time)| time),
            state.last_success,
            state.last_failure.map(|(_, time)| time),
        ]
        .into_iter()
        .flatten()
        .max();
        let proved = state
            .last_check
            .filter(|(id, _)| active.as_ref().is_some_and(|active| active.id == *id));
        StoreStatus {
            current: active.map(|usable| self.describe(&usable)),
            last_proven_check: proved.and_then(|(_, time)| from_seconds(time)),
            last_success: state.last_success.and_then(from_seconds),
            last_failure: state
                .last_failure
                .and_then(|(failure, time)| Some((failure, from_seconds(time)?))),
            pauses: state.pauses,
            latest_record,
            notices: self.memory().notices.clone(),
        }
    }

    /// Brings the pauses to the present time and saves them, also for the updater, which keeps
    /// the server's one itself. Returns what is still to come. Needs the store lock.
    pub(super) fn settle_pauses(&self, state: &mut State) -> Option<SystemTime> {
        let now = to_seconds(self.now());
        let before = state.pauses.clone();
        state.pauses.note_server(self.server_wait(), now);
        state.pauses.settle(now);
        let server = state.pauses.server.last().map(|(_, until)| *until);
        if server != self.server_wait() {
            // When this fails, the updater itself says that it still has to wait.
            let _ = files::read_small(&self.path(UPDATER_STATE)).map(|content| {
                super::updater::with_server_wait(&content, server)
                    .map(|content| files::replace(&self.path(UPDATER_STATE), &content, || {}))
            });
        }
        if state.pauses != before {
            self.save_state(state);
        }
        state.pauses.until(now).and_then(from_seconds)
    }

    /// As the updater has recorded it; it may be over.
    pub(super) fn server_wait(&self) -> Option<u64> {
        let content = files::read_small(&self.path(UPDATER_STATE)).ok()?;
        super::updater::server_wait(&content)
    }

    /// Takes the updater's own state out of a staging directory. What does not look like it is
    /// left there.
    pub(super) fn keep_updater_state(&self, staging: &Path) -> io::Result<()> {
        let source =
            generation::signature_dir(&super::run::candidate_dir(staging)).join(UPDATER_STATE);
        let content = match files::read_small(&source) {
            Ok(content) if super::updater::is_updater_state(&content) => content,
            _ => return Ok(()),
        };
        files::replace(&self.path(UPDATER_STATE), &content, || {
            self.step("updater state written aside");
        })
    }
}

fn staging_id(name: &str) -> Option<GenerationId> {
    GenerationId::parse(name.strip_prefix(STAGING_PREFIX)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_state_survives_writing_and_every_damage_is_noticed() {
        let mut state = State {
            last_check: Some((GenerationId(3), 5)),
            last_failure: Some((UpdateFailure::Offline, 7)),
            pauses: Pauses {
                own: Some(9),
                server: vec![(1, 4), (2, 5)],
            },
            ..State::default()
        };
        state.raise_highest(&BTreeMap::from([("main".to_owned(), 63)]));
        state.raise_highest(&BTreeMap::from([("main".to_owned(), 60)]));
        state.refuse("ab".to_owned());
        assert_eq!(state.highest["main"], 63);

        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state");
        let sealed = files::seal(STATE_TITLE, &state.lines());
        fs::write(&path, &sealed).unwrap();
        let lines = files::read_sealed(&path, STATE_TITLE).unwrap();
        assert_eq!(State::parse(&lines), Some(state));

        for index in 0..sealed.len() {
            let mut damaged = sealed.clone();
            damaged[index] ^= 1;
            fs::write(&path, &damaged).unwrap();
            assert_eq!(
                files::read_sealed(&path, STATE_TITLE),
                Err(ReadFailure::Damaged)
            );
            fs::write(&path, &sealed[..index]).unwrap();
            assert_eq!(
                files::read_sealed(&path, STATE_TITLE),
                Err(ReadFailure::Damaged)
            );
        }
    }

    #[test]
    fn the_refused_list_keeps_the_latest() {
        let mut state = State::default();
        for number in 0..40 {
            state.refuse(number.to_string());
        }
        assert_eq!(state.refused.len(), REFUSED_KEPT);
        assert_eq!(state.refused.last().unwrap(), "39");
    }
}
