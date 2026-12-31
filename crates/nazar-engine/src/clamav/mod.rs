//! ClamAV as a separate program: one `clamscan` process per scan, no daemon and no socket.
//! Ayrı program olarak ClamAV: tarama başına bir `clamscan` süreci; daemon ve soket yok.
//!
//! Observed with ClamAV 1.5.5 on Windows and relied on here:
//! - The program declares UTF-8 as its code page, so the file list and the output carry the same
//!   UTF-8 bytes whatever the system code page is. Results are matched on those exact bytes; if a
//!   build ever behaved differently, the lines would match nothing and the run would be
//!   incomplete, never wrong.
//! - Names of archive members are printed unescaped by `--archive-verbose`, line breaks included,
//!   so a hostile archive could write result lines of its own. The option is therefore not used
//!   and findings carry no inner path.
//! - A line of the file list longer than 1024 bytes is cut in two.
//! - Without `--allmatch` a detection hides a notice about encrypted content or a limit in the
//!   same file; with it both are printed.

mod database;
mod manifest;
mod parser;
mod process;
pub mod updates;

pub use manifest::{EngineManifest, ManifestFile};

use crate::{
    EngineFailure, EngineIdentity, FileErrorCode, FileOutcome, FileResult, IncompleteReason,
    RunReport, RunStatus, ScanEngine, ScanRequest, SignatureSource, UnavailableCause,
};
use nazar_core::{CancellationToken, FileStamp};
use parser::OutputParser;
use process::{EngineProcess, LaunchSpec, Rights};
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use thiserror::Error;

pub const ENGINE_ID: &str = "clamav";
pub const ENGINE_DIR_SETTING: &str = "NAZAR_CLAMAV_ENGINE_DIR";
pub const SIGNATURE_DIR_SETTING: &str = "NAZAR_CLAMAV_DB_DIR";
pub const TEMP_DIR_SETTING: &str = "NAZAR_CLAMAV_TEMP_DIR";
/// The signature store that updates fill; not used while [`SIGNATURE_DIR_SETTING`] is given.
pub const STORE_DIR_SETTING: &str = "NAZAR_CLAMAV_STORE_DIR";

/// The scanner reads the list in pieces of 1024 bytes; this leaves room for the line end.
const MAX_PATH_BYTES: usize = 1_000;
const POLL_INTERVAL: Duration = Duration::from_millis(25);
/// How long output may still arrive after the process has ended.
const DRAIN_LIMIT: Duration = Duration::from_secs(2);
const READ_BUFFER_BYTES: usize = 64 * 1024;
const MAX_VERSION_ANSWER_BYTES: usize = 4 * 1024;
const IDENTITY_TIME_LIMIT: Duration = Duration::from_secs(120);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ClamAvConfigError {
    #[error("setting {name} is missing / {name} ayarı eksik")]
    MissingSetting { name: &'static str },
    #[error("{name} must be an absolute path / {name} mutlak bir yol olmalı")]
    NotAbsolute { name: &'static str },
    #[error(
        "no pinned engine manifest for this platform / bu platform için sabitlenmiş motor listesi yok"
    )]
    NoPinnedManifest,
    #[error("invalid engine limits / geçersiz motor sınırları")]
    InvalidLimits,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamAvLimits {
    pub max_file_size: u64,
    /// Data examined per listed file, contents of archives included.
    pub max_scan_size: u64,
    pub max_files_per_container: u32,
    pub max_recursion: u32,
    pub max_time_per_file: Duration,
    /// Enforced on Windows only.
    pub memory_cap: u64,
    pub version_time_limit: Duration,
}

impl Default for ClamAvLimits {
    fn default() -> Self {
        Self {
            max_file_size: 100 * 1024 * 1024,
            max_scan_size: 400 * 1024 * 1024,
            max_files_per_container: 10_000,
            max_recursion: 17,
            max_time_per_file: Duration::from_secs(120),
            memory_cap: 3 * 1024 * 1024 * 1024,
            version_time_limit: Duration::from_secs(20),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClamAvConfig {
    pub engine_dir: PathBuf,
    pub signature_dir: PathBuf,
    /// Existing private directory; every run makes and removes its own directory in it. The user
    /// must be allowed to make directories there; a run's own one gets its rights from us.
    pub temp_dir: PathBuf,
    pub manifest: EngineManifest,
    pub limits: ClamAvLimits,
}

impl ClamAvConfig {
    /// Reads the directories from the environment and uses the manifest pinned in this crate.
    pub fn from_env() -> Result<Self, ClamAvConfigError> {
        Self::from_settings(std::env::var_os::<&'static str>)
    }

    fn from_settings(
        read: impl Fn(&'static str) -> Option<OsString>,
    ) -> Result<Self, ClamAvConfigError> {
        let directory = |name| directory_setting(&read, name);
        Ok(Self {
            engine_dir: directory(ENGINE_DIR_SETTING)?,
            signature_dir: directory(SIGNATURE_DIR_SETTING)?,
            temp_dir: directory(TEMP_DIR_SETTING)?,
            manifest: EngineManifest::pinned().ok_or(ClamAvConfigError::NoPinnedManifest)?,
            limits: ClamAvLimits::default(),
        })
    }
}

fn directory_setting(
    read: impl Fn(&'static str) -> Option<OsString>,
    name: &'static str,
) -> Result<PathBuf, ClamAvConfigError> {
    read(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .ok_or(ClamAvConfigError::MissingSetting { name })
}

/// Stops work when the caller cancels or the deadline passes.
#[derive(Clone)]
struct Control {
    deadline: Instant,
    cancellation: CancellationToken,
}

impl Control {
    fn check(&self) -> Result<(), IncompleteReason> {
        if self.cancellation.is_cancelled() {
            return Err(IncompleteReason::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(IncompleteReason::TimedOut);
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct ClamAvEngine {
    config: ClamAvConfig,
}

impl ClamAvEngine {
    pub fn new(config: ClamAvConfig) -> Result<Self, ClamAvConfigError> {
        for (name, path) in [
            (ENGINE_DIR_SETTING, &config.engine_dir),
            (SIGNATURE_DIR_SETTING, &config.signature_dir),
            (TEMP_DIR_SETTING, &config.temp_dir),
        ] {
            if !path.is_absolute() {
                return Err(ClamAvConfigError::NotAbsolute { name });
            }
        }
        let limits = &config.limits;
        // Zero would mean "no limit" to the scanner.
        if limits.max_file_size == 0
            || limits.max_scan_size == 0
            || limits.max_files_per_container == 0
            || limits.max_recursion == 0
            || limits.max_time_per_file.as_millis() == 0
            || limits.memory_cap == 0
            || limits.version_time_limit.is_zero()
        {
            return Err(ClamAvConfigError::InvalidLimits);
        }
        Ok(Self { config })
    }

    /// Everything that must hold before a scan. The returned files stay open for the whole run.
    fn prepare(
        &self,
        run: &RunDir,
        control: &Control,
    ) -> Result<(EngineIdentity, Vec<File>), IncompleteReason> {
        let mut guards = self
            .config
            .manifest
            .verify(&self.config.engine_dir, control)?;
        let (signatures, files) = read_signatures(&self.config.signature_dir, control)?;
        guards.extend(files);
        self.check_version(run, control)?;
        Ok((
            EngineIdentity {
                engine_id: ENGINE_ID.to_owned(),
                program_version: self.config.manifest.version.clone(),
                signatures,
            },
            guards,
        ))
    }

    fn check_version(&self, run: &RunDir, control: &Control) -> Result<(), IncompleteReason> {
        let no_answer = IncompleteReason::EngineUnavailable(UnavailableCause::NoVersionAnswer);
        let own_limit = Instant::now() + self.config.limits.version_time_limit;
        let limited = Control {
            deadline: control.deadline.min(own_limit),
            cancellation: control.cancellation.clone(),
        };
        let mut answer = Vec::new();
        let end = self.run_process(vec!["--version".into()], run, &limited, &mut |bytes| {
            let room = MAX_VERSION_ANSWER_BYTES.saturating_sub(answer.len());
            answer.extend_from_slice(&bytes[..bytes.len().min(room)]);
        })?;
        match end.stopped {
            // The time that ran out may be the caller's or only the one for this question.
            Some(IncompleteReason::TimedOut) => {
                control.check()?;
                return Err(no_answer);
            }
            Some(reason) => return Err(reason),
            None => {}
        }
        if end.exit_code != Some(0) {
            return Err(no_answer);
        }
        // `ClamAV 1.5.5`, or `ClamAV 1.5.5/28226/DATE` when a default database exists.
        let version = answer
            .strip_prefix(b"ClamAV ")
            .and_then(|rest| {
                rest.split(|byte| *byte == b'/' || byte.is_ascii_whitespace())
                    .next()
            })
            .unwrap_or_default();
        if version != self.config.manifest.version.as_bytes() {
            return Err(IncompleteReason::VersionMismatch);
        }
        Ok(())
    }

    fn scan_arguments(&self, run: &RunDir, extra_rules: Option<&Path>) -> Vec<OsString> {
        let limits = &self.config.limits;
        let with_path = |option: &str, path: &Path| {
            let mut argument = OsString::from(option);
            argument.push(path);
            argument
        };
        let mut arguments = vec![
            "--stdout".into(),
            with_path("--database=", &self.config.signature_dir),
            with_path("--tempdir=", &run.scratch()),
            with_path("--file-list=", &run.list()),
            "--allmatch=yes".into(),
            "--alert-encrypted=yes".into(),
            "--alert-exceeds-max=yes".into(),
            "--recursive=no".into(),
            "--follow-file-symlinks=0".into(),
            "--follow-dir-symlinks=0".into(),
            format!("--max-filesize={}", limits.max_file_size).into(),
            format!("--max-scansize={}", limits.max_scan_size).into(),
            format!("--max-files={}", limits.max_files_per_container).into(),
            format!("--max-recursion={}", limits.max_recursion).into(),
            format!("--max-scantime={}", limits.max_time_per_file.as_millis()).into(),
        ];
        if self.config.manifest.lists_certificates() {
            arguments.push(with_path(
                "--cvdcertsdir=",
                &self.config.engine_dir.join("certs"),
            ));
        }
        if let Some(rules) = extra_rules {
            arguments.push(with_path("--database=", rules));
        }
        arguments
    }

    /// Names and state of everything in the engine and signature directories.
    fn engine_files(&self) -> Result<Vec<(OsString, Option<FileStamp>)>, IncompleteReason> {
        let engine = &self.config.engine_dir;
        let certificates = engine.join("certs");
        let mut files = list_state(engine, UnavailableCause::EngineDirectory)?;
        if certificates.is_dir() {
            files.extend(list_state(
                &certificates,
                UnavailableCause::EngineDirectory,
            )?);
        }
        files.extend(list_state(
            &self.config.signature_dir,
            UnavailableCause::SignatureDirectory,
        )?);
        Ok(files)
    }

    /// Runs the scanner program to its end or stops it when `control` says so.
    fn run_process(
        &self,
        arguments: Vec<OsString>,
        run: &RunDir,
        control: &Control,
        on_output: &mut dyn FnMut(&[u8]),
    ) -> Result<ProcessEnd, IncompleteReason> {
        run_program(
            &LaunchSpec {
                program: &self.config.engine_dir.join(&self.config.manifest.program),
                arguments: &arguments,
                working_dir: run.root(),
                memory_cap: self.config.limits.memory_cap,
                rights: Rights::Scanner,
            },
            control,
            on_output,
        )
    }

    fn scan_files(
        &self,
        request: &ScanRequest,
        extra_rules: Option<&Path>,
        control: &Control,
        run: &RunDir,
        identity: &mut Option<EngineIdentity>,
        progress: &mut Progress<'_>,
    ) -> Result<RunStatus, IncompleteReason> {
        // Taken first, so that every later change shows. The open files cannot be replaced on
        // Windows, but files can still be added; on Unix nothing is held.
        let before = self.engine_files()?;
        let (verified, _guards) = self.prepare(run, control)?;
        *identity = Some(verified);
        let listed = write_file_list(&request.files, &run.list(), control, progress)?;

        let mut parser = OutputParser::new(listed);
        let arguments = self.scan_arguments(run, extra_rules);
        let end = self.run_process(arguments, run, control, &mut |bytes| {
            parser.feed(bytes, &mut |result| progress.deliver(result));
        });
        let missing = parser.finish(&mut |result| progress.deliver(result));
        progress.unrecognised_lines = parser.unrecognised();
        progress.findings_cut = parser.findings_cut();
        progress.signatures_loaded = parser.signatures_loaded();
        let end = end?;
        if end.stopped.is_none() && !self.engine_files().is_ok_and(|after| after == before) {
            // It is not known which signatures were used.
            *identity = None;
            return Ok(RunStatus::Incomplete(IncompleteReason::EngineFilesChanged));
        }
        Ok(parser.judge(
            end.stopped,
            end.exit_code,
            &self.config.manifest.version,
            missing.len(),
        ))
    }

    /// `extra_rules` is one more signature file for this run only. Also returns how many
    /// signatures the engine says it has loaded.
    fn scan_with(
        &self,
        request: &ScanRequest,
        extra_rules: Option<&Path>,
        on_result: &mut dyn FnMut(FileResult),
    ) -> (RunReport, Option<u64>) {
        let started = Instant::now();
        let control = Control {
            deadline: request.deadline,
            cancellation: request.cancellation.clone(),
        };
        let mut progress = Progress {
            delivered: vec![false; request.files.len()],
            unrecognised_lines: 0,
            findings_cut: false,
            signatures_loaded: None,
            on_result,
        };
        let mut identity = None;
        let mut temp_cleanup_failed = false;

        let status = control
            .check()
            .and_then(|()| RunDir::create(&self.config.temp_dir))
            .and_then(|run| {
                let status = self.scan_files(
                    request,
                    extra_rules,
                    &control,
                    &run,
                    &mut identity,
                    &mut progress,
                );
                temp_cleanup_failed = !run.remove();
                status
            })
            .unwrap_or_else(RunStatus::Incomplete);

        let files_without_result = progress.deliver_missing();
        let report = RunReport {
            identity,
            status,
            files_requested: request.files.len(),
            files_without_result,
            unrecognised_lines: progress.unrecognised_lines,
            findings_cut: progress.findings_cut,
            duration: started.elapsed(),
            temp_cleanup_failed,
        };
        (report, progress.signatures_loaded)
    }
}

impl ScanEngine for ClamAvEngine {
    fn remove_leftovers(&self) -> bool {
        remove_leftovers(&self.config.temp_dir)
    }

    fn identity(&self) -> Result<EngineIdentity, IncompleteReason> {
        let control = Control {
            deadline: Instant::now() + IDENTITY_TIME_LIMIT,
            cancellation: CancellationToken::default(),
        };
        let run = RunDir::create(&self.config.temp_dir)?;
        let result = self.prepare(&run, &control).map(|(identity, _)| identity);
        run.remove();
        result
    }

    fn scan(&self, request: &ScanRequest, on_result: &mut dyn FnMut(FileResult)) -> RunReport {
        self.scan_with(request, None, on_result).0
    }
}

/// Ends every scanner and updater of this process at once and lets no new one start. Only for a
/// process that is about to end itself: on Windows and Linux the system does the same, elsewhere
/// nobody else does.
pub fn end_all_programs() {
    process::end_all();
}

/// Runs a program to its end or stops it when `control` says so.
fn run_program(
    spec: &LaunchSpec<'_>,
    control: &Control,
    on_output: &mut dyn FnMut(&[u8]),
) -> Result<ProcessEnd, IncompleteReason> {
    control.check()?;
    let (mut process, output) = EngineProcess::start(spec)
        .map_err(|_| IncompleteReason::EngineUnavailable(UnavailableCause::StartFailed))?;
    let chunks = read_in_background(output)
        .map_err(|_| IncompleteReason::EngineUnavailable(UnavailableCause::StartFailed))?;
    let lost = |_| IncompleteReason::EngineFailed(EngineFailure::ProcessLost);

    let mut output_ended = false;
    loop {
        if let Err(reason) = control.check() {
            // A process that ended by itself just before is judged by what it said.
            let exit_code = process.try_wait().map_err(lost)?;
            if exit_code.is_none() {
                process.kill();
            }
            drain(&chunks, on_output);
            return Ok(match exit_code {
                Some(code) => ProcessEnd {
                    stopped: None,
                    exit_code: code,
                },
                None => ProcessEnd {
                    stopped: Some(reason),
                    exit_code: None,
                },
            });
        }
        if output_ended {
            thread::sleep(POLL_INTERVAL);
        } else {
            match chunks.recv_timeout(POLL_INTERVAL) {
                Ok(chunk) => {
                    on_output(&chunk);
                    continue;
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => output_ended = true,
            }
        }
        if let Some(exit_code) = process.try_wait().map_err(lost)? {
            drain(&chunks, on_output);
            return Ok(ProcessEnd {
                stopped: None,
                exit_code,
            });
        }
    }
}

struct ProcessEnd {
    stopped: Option<IncompleteReason>,
    exit_code: Option<i32>,
}

/// Hands results to the caller and remembers which files have one.
struct Progress<'a> {
    delivered: Vec<bool>,
    unrecognised_lines: u64,
    findings_cut: bool,
    signatures_loaded: Option<u64>,
    on_result: &'a mut dyn FnMut(FileResult),
}

impl Progress<'_> {
    fn deliver(&mut self, result: FileResult) {
        self.delivered[result.index] = true;
        (self.on_result)(result);
    }

    fn deliver_error(&mut self, index: usize, code: FileErrorCode) {
        self.deliver(FileResult {
            index,
            outcomes: vec![FileOutcome::Error(code)],
        });
    }

    fn deliver_missing(&mut self) -> usize {
        let missing: Vec<usize> = (0..self.delivered.len())
            .filter(|index| !self.delivered[*index])
            .collect();
        for index in &missing {
            self.deliver_error(*index, FileErrorCode::NoResult);
        }
        missing.len()
    }
}

/// Private directory of one run. The scanner can write only to `scratch`, not to the file list
/// or to its own working directory.
struct RunDir {
    /// Held locked for the whole run; the system releases it when the Agent ends in any way.
    /// Comes first, so that it is closed before the directory is removed.
    lock: File,
    directory: TempDir,
}

/// Nobody else names a directory like this: an empty one is a run that was killed at its start.
const RUN_PREFIX: &str = "nazar-run-";
const RUN_LOCK: &str = "nazar-run.lock";
/// Written under the lock: a directory without exactly this is not certainly ours.
const RUN_MARK: &[u8] = b"Nazar engine run / Nazar motor calismasi\n";

impl RunDir {
    fn create(parent: &Path) -> Result<Self, IncompleteReason> {
        let unavailable = |_| IncompleteReason::EngineUnavailable(UnavailableCause::TempDirectory);
        // Another Agent that starts just now may take the still empty directory for a leftover. While
        // it is being removed Windows denies the access.
        let run = (0..5)
            .find_map(|_| match Self::create_marked(parent) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::PermissionDenied
                            | io::ErrorKind::WouldBlock
                    ) && parent.is_dir() =>
                {
                    None
                }
                result => Some(result),
            })
            .unwrap_or_else(|| Err(io::ErrorKind::NotFound.into()))
            .map_err(unavailable)?;
        fs::create_dir(run.scratch()).map_err(unavailable)?;
        process::allow_engine_writes(&run.scratch()).map_err(unavailable)?;
        Ok(run)
    }

    fn create_marked(parent: &Path) -> io::Result<Self> {
        let directory = tempfile::Builder::new()
            .prefix(RUN_PREFIX)
            .tempdir_in(parent)?;
        process::keep_for_this_user(directory.path())?;
        let lock_path = directory.path().join(RUN_LOCK);
        let mut lock = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)?;
        lock.try_lock()?;
        // Whoever took it for a leftover did so under this lock; from here on nobody can.
        fs::symlink_metadata(&lock_path)?;
        lock.write_all(RUN_MARK)?;
        Ok(Self { lock, directory })
    }

    fn root(&self) -> &Path {
        self.directory.path()
    }

    fn scratch(&self) -> PathBuf {
        self.root().join("scratch")
    }

    fn list(&self) -> PathBuf {
        self.root().join("files.txt")
    }

    fn remove(self) -> bool {
        drop(self.lock);
        remove_run_directory(&self.directory.keep())
    }
}

/// Never follows a link. Another program, such as an antivirus, can hold a file for a moment: tries
/// a few times.
fn remove_run_directory(path: &Path) -> bool {
    for _ in 0..20 {
        // The lock file goes last: without it a later start would not know what remained as ours.
        let emptied = fs::read_dir(path).and_then(|mut entries| {
            entries.try_for_each(|entry| {
                let entry = entry?;
                match entry.file_type()?.is_dir() {
                    _ if entry.file_name() == RUN_LOCK => Ok(()),
                    true => fs::remove_dir_all(entry.path()),
                    // On Windows a link to a directory is removed like a directory.
                    false => {
                        fs::remove_file(entry.path()).or_else(|_| fs::remove_dir(entry.path()))
                    }
                }
            })
        });
        match emptied.and_then(|()| fs::remove_dir_all(path)) {
            Ok(()) => return true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return true,
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
    false
}

/// Removes the directories of runs whose Agent was killed; they hold paths of the user's files and
/// may hold extracted content. Everything else in `parent` stays.
fn remove_leftovers(parent: &Path) -> bool {
    let Ok(entries) = fs::read_dir(parent) else {
        // Without the directory there is nothing in it.
        return true;
    };
    let mut removed = true;
    for entry in entries.flatten() {
        let ours = entry.file_name().to_string_lossy().starts_with(RUN_PREFIX);
        if !ours {
            continue;
        }
        if is_abandoned_run(&entry.path()) {
            removed &= remove_run_directory(&entry.path());
        } else if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            remove_unmarked_run(&entry.path());
            // Only an empty one goes.
            let _ = fs::remove_dir(entry.path());
        }
    }
    removed
}

/// The lock file of a real directory, locked: no living Agent holds it.
fn lock_of_dead_run(directory: &Path) -> Option<File> {
    // On Windows a junction counts as a link here, too.
    let is_real = |path: &Path, wanted: fn(&fs::FileType) -> bool| {
        fs::symlink_metadata(path).is_ok_and(|metadata| wanted(&metadata.file_type()))
    };
    let lock = directory.join(RUN_LOCK);
    if !is_real(directory, fs::FileType::is_dir) || !is_real(&lock, fs::FileType::is_file) {
        return None;
    }
    let file = OpenOptions::new().read(true).write(true).open(&lock).ok()?;
    file.try_lock().is_ok().then_some(file)
}

/// The Agent was killed before it could write its mark, so there is nothing but an empty lock file.
/// It goes while we hold its lock: an Agent that is just creating it notices that and starts again.
fn remove_unmarked_run(directory: &Path) {
    if let Some(file) = lock_of_dead_run(directory)
        && file.metadata().is_ok_and(|metadata| metadata.len() == 0)
        && fs::read_dir(directory).is_ok_and(|entries| entries.count() == 1)
    {
        let _ = fs::remove_file(directory.join(RUN_LOCK));
    }
}

/// A real directory with our marked lock file in it, and no living Agent holds that lock.
fn is_abandoned_run(directory: &Path) -> bool {
    let Some(mut file) = lock_of_dead_run(directory) else {
        return false;
    };
    let mut content = Vec::with_capacity(RUN_MARK.len());
    file.rewind().is_ok()
        && (&mut file)
            .take(RUN_MARK.len() as u64 + 1)
            .read_to_end(&mut content)
            .is_ok()
        && content == RUN_MARK
}

/// Writes the list and returns the exact bytes of every listed path. Files that must not reach
/// the engine get their result here.
fn write_file_list(
    files: &[PathBuf],
    list: &Path,
    control: &Control,
    progress: &mut Progress<'_>,
) -> Result<HashMap<Vec<u8>, usize>, IncompleteReason> {
    let failed = |_| IncompleteReason::EngineUnavailable(UnavailableCause::TempDirectory);
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(list)
        .map_err(failed)?;
    let mut writer = BufWriter::new(file);
    let mut listed = HashMap::with_capacity(files.len());
    for (index, path) in files.iter().enumerate() {
        control.check()?;
        let Some(bytes) = list_entry(path) else {
            progress.deliver_error(index, FileErrorCode::UnsupportedPath);
            continue;
        };
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.is_file() => {}
            // A directory would be walked by the scanner.
            Ok(_) => {
                progress.deliver_error(index, FileErrorCode::NotARegularFile);
                continue;
            }
            Err(_) => {
                progress.deliver_error(index, FileErrorCode::Unreadable);
                continue;
            }
        }
        if listed.contains_key(&bytes) {
            progress.deliver_error(index, FileErrorCode::DuplicatePath);
            continue;
        }
        writer.write_all(&bytes).map_err(failed)?;
        writer.write_all(b"\n").map_err(failed)?;
        listed.insert(bytes, index);
    }
    writer
        .into_inner()
        .map_err(|_| IncompleteReason::EngineUnavailable(UnavailableCause::TempDirectory))?;
    Ok(listed)
}

fn list_entry(path: &Path) -> Option<Vec<u8>> {
    #[cfg(unix)]
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).to_vec();
    #[cfg(not(unix))]
    let bytes = path.to_str()?.as_bytes().to_vec();
    let usable = path.is_absolute()
        && bytes.len() <= MAX_PATH_BYTES
        && !bytes.iter().any(|byte| matches!(byte, b'\n' | b'\r' | 0));
    usable.then_some(bytes)
}

/// The updater's own state is no signature file and may change at any time.
const UPDATER_STATE: &str = "freshclam.dat";

/// Directories are only named. The order does not depend on the file system.
fn list_state(
    directory: &Path,
    cause: UnavailableCause,
) -> Result<Vec<(OsString, Option<FileStamp>)>, IncompleteReason> {
    let unavailable = |_| IncompleteReason::EngineUnavailable(cause);
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).map_err(unavailable)? {
        let entry = entry.map_err(unavailable)?;
        let name = entry.file_name();
        if name == UPDATER_STATE {
            continue;
        }
        let stamp = if entry.file_type().map_err(unavailable)?.is_dir() {
            None
        } else {
            let mut stamp = FileStamp::read(&entry.path()).map_err(unavailable)?;
            // Windows notes in a signed library that it was loaded, which moves this time. The
            // files that matter are held open there and cannot change.
            if cfg!(windows) {
                stamp.changed = None;
            }
            Some(stamp)
        };
        files.push((name, stamp));
    }
    files.sort_by(|left, right| left.0.cmp(&right.0));
    Ok(files)
}

/// The returned files stay open for the whole run, like those of the engine.
fn read_signatures(
    directory: &Path,
    control: &Control,
) -> Result<(Vec<SignatureSource>, Vec<File>), IncompleteReason> {
    let unavailable = || IncompleteReason::EngineUnavailable(UnavailableCause::SignatureDirectory);
    let mut signatures = Vec::new();
    let mut guards = Vec::new();
    for entry in fs::read_dir(directory).map_err(|_| unavailable())? {
        let entry = entry.map_err(|_| unavailable())?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == UPDATER_STATE || !entry.path().is_file() {
            continue;
        }
        let mut file = manifest::open_guarded(&entry.path()).map_err(|_| unavailable())?;
        // A detached signature is not a signature database, but the engine reads it.
        if name.ends_with(".sign") {
            guards.push(file);
            continue;
        }
        let identity = if name.ends_with(".cvd") || name.ends_with(".cld") {
            format!(
                "version:{}",
                database::read_header(&mut file)
                    .ok_or_else(unavailable)?
                    .version
            )
        } else {
            let digest = manifest::sha256_of(&mut file, control)?.map_err(|_| unavailable())?;
            format!("sha256:{digest}")
        };
        signatures.push(SignatureSource { name, identity });
        guards.push(file);
    }
    if signatures.is_empty() {
        return Err(unavailable());
    }
    signatures.sort_by(|left, right| left.name.cmp(&right.name));
    Ok((signatures, guards))
}

fn read_in_background(mut output: File) -> io::Result<Receiver<Vec<u8>>> {
    let (sender, receiver) = mpsc::sync_channel(16);
    thread::Builder::new()
        .name("nazar-engine-output".to_owned())
        .spawn(move || {
            let mut buffer = vec![0_u8; READ_BUFFER_BYTES];
            loop {
                match output.read(&mut buffer) {
                    Ok(0) => return,
                    Ok(count) => {
                        if sender.send(buffer[..count].to_vec()).is_err() {
                            return;
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => return,
                }
            }
        })?;
    Ok(receiver)
}

/// Takes what an ended process had already written.
fn drain(chunks: &Receiver<Vec<u8>>, on_output: &mut dyn FnMut(&[u8])) {
    let limit = Instant::now() + DRAIN_LIMIT;
    while let Ok(chunk) = chunks.recv_timeout(limit.saturating_duration_since(Instant::now())) {
        on_output(&chunk);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_the_missing_setting() {
        for missing in [ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING, TEMP_DIR_SETTING] {
            let error = ClamAvConfig::from_settings(|name| {
                (name != missing).then(|| OsString::from("/somewhere"))
            })
            .unwrap_err();
            assert_eq!(error, ClamAvConfigError::MissingSetting { name: missing });
            assert!(error.to_string().contains(missing));
        }
    }

    /// What a killed Agent leaves behind: everything but the lock.
    fn abandon(run: RunDir) -> PathBuf {
        // On Unix a program that another test starts just now holds a copy of the open file for a
        // moment, and closing alone would leave the lock with it.
        run.lock.unlock().unwrap();
        drop(run.lock);
        run.directory.keep()
    }

    fn link_directory(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        assert!(
            std::process::Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .args([link, target])
                .output()
                .unwrap()
                .status
                .success()
        );
    }

    #[test]
    fn only_abandoned_run_directories_are_removed_and_no_link_is_followed() {
        let root = tempfile::tempdir().unwrap();
        let parent = root.path().join("temp");
        let outside = root.path().join("outside");
        fs::create_dir(&parent).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join(RUN_LOCK), RUN_MARK).unwrap();
        fs::write(outside.join("user.txt"), b"user").unwrap();

        let run = RunDir::create(&parent).unwrap();
        fs::write(run.list(), b"/a/path").unwrap();
        fs::write(run.scratch().join("extracted"), b"content").unwrap();
        link_directory(&outside, &run.scratch().join("link"));
        let abandoned = abandon(run);
        let living = RunDir::create(&parent).unwrap();

        // Looks like a run, but is not certainly one.
        let unmarked = parent.join(format!("{RUN_PREFIX}abcdef"));
        fs::create_dir(&unmarked).unwrap();
        fs::write(unmarked.join("user.txt"), b"user").unwrap();
        let other_mark = parent.join(format!("{RUN_PREFIX}ghijkl"));
        fs::create_dir(&other_mark).unwrap();
        fs::write(other_mark.join(RUN_LOCK), b"something else").unwrap();
        let other_empty = parent.join("run-mine");
        fs::create_dir(&other_empty).unwrap();
        let empty_mark = parent.join(format!("{RUN_PREFIX}stuvwx"));
        fs::create_dir(&empty_mark).unwrap();
        fs::write(empty_mark.join(RUN_LOCK), b"").unwrap();
        fs::write(empty_mark.join("user.txt"), b"user").unwrap();
        // The Agent was killed before it had made the lock file, or before it had written the mark.
        let unborn = parent.join(format!("{RUN_PREFIX}mnopqr"));
        fs::create_dir(&unborn).unwrap();
        let newborn = parent.join(format!("{RUN_PREFIX}yzabcd"));
        fs::create_dir(&newborn).unwrap();
        fs::write(newborn.join(RUN_LOCK), b"").unwrap();
        // An Agent is just about to write it.
        let being_born = parent.join(format!("{RUN_PREFIX}efghij"));
        fs::create_dir(&being_born).unwrap();
        let held = File::create(being_born.join(RUN_LOCK)).unwrap();
        held.try_lock().unwrap();
        let other_name = parent.join("mine");
        fs::create_dir(&other_name).unwrap();
        fs::write(other_name.join(RUN_LOCK), RUN_MARK).unwrap();
        let file = parent.join(format!("{RUN_PREFIX}file"));
        fs::write(&file, RUN_MARK).unwrap();
        let link = parent.join(format!("{RUN_PREFIX}link"));
        link_directory(&outside, &link);

        assert!(remove_leftovers(&parent));
        assert!(!abandoned.exists());
        assert!(!unborn.exists());
        assert!(!newborn.exists());
        assert!(empty_mark.join(RUN_LOCK).exists());
        assert!(being_born.join(RUN_LOCK).exists());
        for kept in [
            living.root(),
            &unmarked,
            &other_mark,
            &other_empty,
            &other_name,
            &file,
        ] {
            assert!(kept.exists(), "{kept:?}");
        }
        assert!(fs::symlink_metadata(&link).is_ok());
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 2);
        assert!(living.remove());
        assert!(remove_leftovers(&root.path().join("missing")));
    }

    /// While one Agent starts runs, another that has just started looks for leftovers.
    #[test]
    fn a_start_beside_a_new_run_never_costs_the_run() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let parent = tempfile::tempdir().unwrap();
        let done = AtomicBool::new(false);
        thread::scope(|scope| {
            scope.spawn(|| {
                while !done.load(Ordering::Relaxed) {
                    remove_leftovers(parent.path());
                    thread::sleep(Duration::from_millis(1));
                }
            });
            let lost = (0..200)
                .filter(|_| match RunDir::create(parent.path()) {
                    Ok(run) => !run.root().join(RUN_LOCK).exists() || !run.remove(),
                    Err(_) => true,
                })
                .count();
            done.store(true, Ordering::Relaxed);
            assert_eq!(lost, 0);
        });
    }

    /// Another program holds a file; the directory must still be known as ours afterwards.
    #[cfg(windows)]
    #[test]
    fn a_removal_that_got_stuck_is_finished_later() {
        use std::os::windows::fs::OpenOptionsExt;
        let parent = tempfile::tempdir().unwrap();
        let run = RunDir::create(parent.path()).unwrap();
        let extracted = run.scratch().join("extracted");
        fs::write(&extracted, b"content").unwrap();
        // Without sharing.
        let holder = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&extracted)
            .unwrap();
        let path = run.root().to_owned();
        assert!(!run.remove());
        drop(holder);
        assert!(remove_leftovers(parent.path()));
        assert!(!path.exists());
    }

    #[test]
    fn refuses_paths_the_list_cannot_carry() {
        let root = if cfg!(windows) { "C:\\" } else { "/" };
        assert!(list_entry(Path::new(&format!("{root}ğ ı.txt"))).is_some());
        assert!(list_entry(Path::new("relative.txt")).is_none());
        assert!(list_entry(Path::new(&format!("{root}a\nb"))).is_none());
        assert!(list_entry(Path::new(&format!("{root}{}", "x".repeat(1_001)))).is_none());
    }
}
