//! Runs the official updater `freshclam` once and decides by proof what came of it.
//! Resmî güncelleyici `freshclam`'ı bir kez çalıştırır ve sonucu kanıta göre belirler.
//!
//! Observed with ClamAV 1.5.5 and relied on here:
//! - Exit code 0 also covers a missing or refused patch, unusable HTTPS, a running wait time and a
//!   damaged local file. The outcome therefore comes from the versions in the file headers before
//!   and after together with the known output lines; anything else is unknown, which is a failure.
//! - A damaged local database of the current version counts as "up-to-date". The copy it works on
//!   is therefore compared with the recorded SHA-256 while it is made.
//! - When the server announces a higher version and delivers a lower one, the newer local file is
//!   replaced.
//! - `--verbose` prints its identifier and the own network address; it is never used. The lines are
//!   read and forgotten; none of them reaches a result or a log.

use super::super::{Control, ProcessEnd, process, run_program};
use super::generation::FORMS;
use super::store::from_seconds;
use super::{StoreConfig, UpdateFailure};
use crate::IncompleteReason;
use process::{LaunchSpec, Rights};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::Path;

const ALL_DATABASES: [&str; 3] = ["main", "daily", "bytecode"];
const MAX_LINE_BYTES: usize = 4 * 1024;

/// Where the updater asks and what a complete generation consists of.
pub(super) struct Source {
    mirror: String,
    dns: bool,
    pub databases: Vec<&'static str>,
}

impl Source {
    /// The official server and all three databases.
    pub(super) fn official() -> Self {
        Self {
            mirror: "database.clamav.net".to_owned(),
            dns: true,
            databases: ALL_DATABASES.to_vec(),
        }
    }

    /// Tests ask a server on this machine and may expect fewer databases.
    #[cfg(any(test, feature = "test-local-source"))]
    pub(super) fn local(mirror: String, databases: &[&'static str]) -> Self {
        Self {
            mirror,
            dns: false,
            databases: databases.to_vec(),
        }
    }

    pub(super) fn settings(&self) -> String {
        let mut text = format!(
            "DatabaseMirror {}\nFIPSCryptoHashLimits yes\nTestDatabases no\nMaxAttempts 1\n",
            self.mirror
        );
        for database in ALL_DATABASES {
            if !self.databases.contains(&database) {
                text.push_str(&format!("ExcludeDatabase {database}\n"));
            }
        }
        text
    }
}

/// `FreshClamData`, format, identifier and the end of the wait time in seconds since 1970.
const STATE_MAGIC: &[u8] = b"FreshClamData";
const STATE_WAIT: std::ops::Range<usize> = 61..69;

pub(super) fn is_updater_state(content: &[u8]) -> bool {
    content.starts_with(STATE_MAGIC) && (STATE_WAIT.end..=4_096).contains(&content.len())
}

/// The wait time the server asked for; it may be over.
pub(super) fn server_wait(content: &[u8]) -> Option<u64> {
    if !is_updater_state(content) {
        return None;
    }
    let seconds = u64::from_le_bytes(content.get(STATE_WAIT)?.try_into().ok()?);
    // More than the clock can show is not a time.
    (seconds > 0 && from_seconds(seconds).is_some()).then_some(seconds)
}

/// The same state with another end of the wait time, or without one.
pub(super) fn with_server_wait(content: &[u8], until: Option<u64>) -> Option<Vec<u8>> {
    let mut content = content.to_vec();
    if !is_updater_state(&content) {
        return None;
    }
    content[STATE_WAIT].copy_from_slice(&until.unwrap_or(0).to_le_bytes());
    Some(content)
}

/// Runs the updater on `directory` until it ends or `control` stops it.
pub(super) fn run(
    config: &StoreConfig,
    source: &Source,
    memory_cap: u64,
    settings: &Path,
    directory: &Path,
    control: &Control,
    on_download: &mut dyn FnMut(),
) -> Result<(ProcessEnd, Answers), IncompleteReason> {
    let with_path = |option: &str, path: &Path| {
        let mut argument = OsString::from(option);
        argument.push(path);
        argument
    };
    let mut arguments = vec![
        "--stdout".into(),
        with_path("--config-file=", settings),
        with_path("--datadir=", directory),
    ];
    if config.updater.lists_certificates() {
        arguments.push(with_path(
            "--cvdcertsdir=",
            &config.engine_dir.join("certs"),
        ));
    }
    if !source.dns {
        arguments.push("--no-dns".into());
    }
    let mut answers = Answers::default();
    let mut lines = LineReader::default();
    let end = run_program(
        &LaunchSpec {
            program: &config.engine_dir.join(&config.updater.program),
            arguments: &arguments,
            // It looks for one library in its working directory, too: only pinned files are there.
            working_dir: &config.engine_dir,
            memory_cap,
            rights: Rights::Updater,
        },
        control,
        &mut |bytes| {
            lines.feed(bytes, &mut |line| {
                if answers.read(line) {
                    on_download();
                }
            });
        },
    )?;
    // The last line may lack its end.
    lines.feed(b"\n", &mut |line| {
        answers.read(line);
    });
    Ok((end, answers))
}

/// The progress display ends its lines with a carriage return only.
#[derive(Default)]
struct LineReader {
    line: Vec<u8>,
    too_long: bool,
}

impl LineReader {
    fn feed(&mut self, bytes: &[u8], on_line: &mut dyn FnMut(&str)) {
        for byte in bytes {
            if matches!(byte, b'\n' | b'\r') {
                if !std::mem::take(&mut self.too_long)
                    && let Ok(line) = std::str::from_utf8(&self.line)
                {
                    on_line(line);
                }
                self.line.clear();
            } else if self.line.len() < MAX_LINE_BYTES {
                self.line.push(*byte);
            } else {
                self.too_long = true;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Claim {
    file: String,
    version: u32,
    updated: bool,
}

/// What the known output lines say.
#[derive(Debug, Default)]
pub(super) struct Answers {
    /// The last word about every database; a newly announced version takes it back.
    claims: BTreeMap<String, Claim>,
    announced: BTreeMap<String, u32>,
    transfer_error: Option<u32>,
    still_waiting: bool,
    refused: bool,
    patch_missing: bool,
    cannot_unpack: bool,
    not_verified: bool,
    unexpected_answer: bool,
}

impl Answers {
    /// `true` when the line announces a download.
    fn read(&mut self, line: &str) -> bool {
        let number_after = |text: &str| -> Option<u32> {
            let rest = &line[line.find(text)? + text.len()..];
            let end = rest.find(|letter: char| !letter.is_ascii_digit())?;
            rest[..end].parse().ok()
        };
        for database in ALL_DATABASES {
            let Some(rest) = line.strip_prefix(database) else {
                continue;
            };
            if rest.starts_with(" database available for ") {
                self.claims.remove(database);
                if let Some(version) = number_after("remote version: ") {
                    self.announced.insert(database.to_owned(), version);
                }
                return true;
            }
            for form in FORMS {
                let Some(rest) = rest
                    .strip_prefix('.')
                    .and_then(|rest| rest.strip_prefix(form))
                else {
                    continue;
                };
                let updated = rest.starts_with(" updated (version: ");
                if !updated && !rest.starts_with(" database is up-to-date (version: ") {
                    continue;
                }
                if let Some(version) = number_after("(version: ") {
                    self.claims.insert(
                        database.to_owned(),
                        Claim {
                            file: format!("{database}.{form}"),
                            version,
                            updated,
                        },
                    );
                }
            }
        }
        if let Some(code) = number_after("Download failed (") {
            self.transfer_error.get_or_insert(code);
        }
        self.still_waiting |= line.contains("You are still on cool-down");
        self.refused |= line.contains("FreshClam received error code 4");
        self.patch_missing |= line.contains("doesn't have the latest patch");
        self.cannot_unpack |= line.contains("Can't unpack");
        self.not_verified |= line.contains("Can't verify database integrity");
        self.unexpected_answer |= line.contains("Unexpected response (")
            || line.contains("remote_cvdhead: file not found");
        false
    }
}

/// Everything that is known after a run.
pub(super) struct Evidence<'a> {
    pub end: &'a ProcessEnd,
    pub answers: &'a Answers,
    pub expected: &'a [&'static str],
    /// Versions of the copy the updater started from; empty for a first download.
    pub before: &'a BTreeMap<String, u32>,
    /// Reads the version from the header of a file as it is now.
    pub version_now: &'a dyn Fn(&str) -> Option<u32>,
    /// The server asked for a new pause during this run.
    pub new_server_wait: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Judgement {
    Updated { newest: bool },
    AlreadyCurrent,
    StillWaiting,
    Failed(UpdateFailure),
}

pub(super) fn judge(evidence: &Evidence<'_>) -> Judgement {
    let Evidence {
        end,
        answers,
        before,
        version_now,
        new_server_wait,
        ..
    } = *evidence;
    let failed = Judgement::Failed;
    match end.stopped {
        Some(IncompleteReason::Cancelled) => return failed(UpdateFailure::Cancelled),
        Some(_) => return failed(UpdateFailure::TimedOut),
        None => {}
    }
    if new_server_wait || answers.refused {
        return failed(UpdateFailure::ServerRefused);
    }
    if answers.still_waiting {
        return Judgement::StillWaiting;
    }
    let lowered = before.iter().any(|(database, version)| {
        FORMS
            .iter()
            .filter_map(|form| version_now(&format!("{database}.{form}")))
            .any(|now| now < *version)
    });
    if lowered {
        return failed(UpdateFailure::LowerVersion);
    }
    if end.exit_code == Some(0) && !answers.patch_missing {
        return judge_success(evidence);
    }
    if answers.cannot_unpack {
        // The copy was sound, so this says nothing about the server or the data.
        return failed(UpdateFailure::Unknown);
    }
    if answers.patch_missing {
        return failed(UpdateFailure::PatchUnavailable);
    }
    // Numbers of the transfer library: 6 name not resolved, 23 writing the data failed.
    let failure = match (answers.transfer_error, end.exit_code) {
        (Some(6), _) => UpdateFailure::Offline,
        (Some(23), _) => UpdateFailure::NotEnoughSpace,
        (Some(_), _) => UpdateFailure::ConnectionFailed,
        _ if answers.not_verified => UpdateFailure::DamagedData,
        _ if answers.unexpected_answer => UpdateFailure::ServerError,
        (None, Some(7 | 8)) => UpdateFailure::DamagedData,
        (None, Some(17)) => UpdateFailure::ServerRefused,
        (None, Some(5)) => UpdateFailure::ConnectionFailed,
        _ => UpdateFailure::Unknown,
    };
    failed(failure)
}

/// The updater says that all went well: every database needs a last word that its file confirms.
fn judge_success(evidence: &Evidence<'_>) -> Judgement {
    let answers = evidence.answers;
    let mut newest = true;
    let mut changed = false;
    for database in evidence.expected {
        let Some(claim) = answers.claims.get(*database) else {
            return Judgement::Failed(UpdateFailure::Unknown);
        };
        let raised = evidence
            .before
            .get(*database)
            .is_none_or(|before| claim.version > *before);
        if (evidence.version_now)(&claim.file) != Some(claim.version) || claim.updated != raised {
            return Judgement::Failed(UpdateFailure::Unknown);
        }
        changed |= raised;
        newest &= answers
            .announced
            .get(*database)
            .is_none_or(|announced| claim.version >= *announced);
    }
    match (changed, newest) {
        (true, newest) => Judgement::Updated { newest },
        (false, true) => Judgement::AlreadyCurrent,
        (false, false) => Judgement::Failed(UpdateFailure::Unknown),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answers(output: &str) -> Answers {
        let mut answers = Answers::default();
        let mut lines = LineReader::default();
        for part in output.as_bytes().chunks(7) {
            lines.feed(part, &mut |line| {
                answers.read(line);
            });
        }
        answers
    }

    /// One database, `bytecode`, with the version before and after.
    fn verdict(output: &str, exit_code: i32, before: Option<u32>, after: Option<u32>) -> Judgement {
        let before = before
            .map(|version| ("bytecode".to_owned(), version))
            .into_iter()
            .collect();
        judge(&Evidence {
            end: &ProcessEnd {
                stopped: None,
                exit_code: Some(exit_code),
            },
            answers: &answers(output),
            expected: &["bytecode"],
            before: &before,
            version_now: &|name| after.filter(|_| name == "bytecode.cvd"),
            new_server_wait: false,
        })
    }

    fn failed(failure: UpdateFailure) -> Judgement {
        Judgement::Failed(failure)
    }

    // The texts are what the pinned version printed against a server on this machine.
    const ANNOUNCED: &str = "Time:    0.0s, ETA:    0.0s [=>]  512B/512B\r\nOK\r\nbytecode database available for download (remote version: 339)\r\nTime: 0.0s\rTime: 0.1s\r\n";
    const UPDATED: &str =
        "bytecode.cvd updated (version: 339, sigs: 80, f-level: 90, builder: nrandolp)\r\n";
    const CURRENT: &str = "bytecode.cvd database is up-to-date (version: 339, sigs: 80, f-level: 90, builder: nrandolp)\r\n";
    const BEHIND: &str =
        "bytecode database available for update (local version: 338, remote version: 339)\r\n";

    #[test]
    fn success_needs_words_and_files_that_agree() {
        let updated = format!("{ANNOUNCED}{UPDATED}");
        let newest = Judgement::Updated { newest: true };
        assert_eq!(verdict(&updated, 0, None, Some(339)), newest);
        assert_eq!(verdict(&updated, 0, Some(338), Some(339)), newest);
        assert_eq!(
            verdict(CURRENT, 0, Some(339), Some(339)),
            Judgement::AlreadyCurrent
        );

        let unknown = failed(UpdateFailure::Unknown);
        assert_eq!(verdict("", 0, Some(339), Some(339)), unknown);
        assert_eq!(verdict(CURRENT, 0, Some(338), Some(338)), unknown);
        assert_eq!(verdict(CURRENT, 0, None, None), unknown);
        assert_eq!(verdict(&updated, 0, Some(338), Some(338)), unknown);
        assert_eq!(verdict(&updated, 0, None, None), unknown);
        assert_eq!(verdict(&updated, 0, Some(339), Some(339)), unknown);
        assert_eq!(verdict(&updated, 1, Some(338), Some(339)), unknown);
        // Announced and then not mentioned again.
        let silent = format!("{CURRENT}{BEHIND}");
        assert_eq!(verdict(&silent, 0, Some(339), Some(339)), unknown);
        let contradiction =
            format!("{BEHIND}{CURRENT}").replace("remote version: 339", "remote version: 340");
        assert_eq!(verdict(&contradiction, 0, Some(339), Some(339)), unknown);
    }

    #[test]
    fn a_lower_version_than_announced_is_not_called_newest() {
        let output =
            format!("{ANNOUNCED}{UPDATED}").replace("remote version: 339", "remote version: 345");
        assert_eq!(
            verdict(&output, 0, Some(338), Some(339)),
            Judgement::Updated { newest: false }
        );
        assert_eq!(
            verdict(&output, 0, Some(340), Some(339)),
            failed(UpdateFailure::LowerVersion)
        );
    }

    #[test]
    fn known_failures_are_named() {
        let transfer = |code: u32| {
            format!("ERROR: remote_cvdhead: Download failed ({code}) ERROR:  Message: x\r\n")
        };
        let missing = "The database server doesn't have the latest patch for the bytecode database (version 339). The server will likely have updated if you check again in a few hours.\r\n";
        let cases = [
            (transfer(6), 11, UpdateFailure::Offline),
            (transfer(7), 11, UpdateFailure::ConnectionFailed),
            (transfer(18), 5, UpdateFailure::ConnectionFailed),
            (transfer(23), 5, UpdateFailure::NotEnoughSpace),
            (
                "ERROR: remote_cvdhead: Unexpected response (500) from x\r\n".to_owned(),
                11,
                UpdateFailure::ServerError,
            ),
            (
                "WARNING: remote_cvdhead: file not found: x\r\n".to_owned(),
                11,
                UpdateFailure::ServerError,
            ),
            (
                "ERROR: Verification: Can't verify database integrity\r\n".to_owned(),
                7,
                UpdateFailure::DamagedData,
            ),
            (String::new(), 8, UpdateFailure::DamagedData),
            (String::new(), 11, UpdateFailure::Unknown),
            (String::new(), -1_073_740_791, UpdateFailure::Unknown),
            (format!("{BEHIND}{missing}"), 0, UpdateFailure::PatchUnavailable),
            (
                format!("{BEHIND}ERROR: x: Can't unpack bytecode.cvd into y\r\n{missing}"),
                0,
                UpdateFailure::Unknown,
            ),
            (
                "WARNING: FreshClam received error code 429 from the ClamAV Content Delivery Network (CDN).\r\n".to_owned(),
                0,
                UpdateFailure::ServerRefused,
            ),
        ];
        for (output, exit_code, expected) in cases {
            assert_eq!(
                verdict(&output, exit_code, Some(338), Some(338)),
                failed(expected),
                "{output}"
            );
        }
        let waiting = "WARNING: FreshClam previously received error code 429 or 403 from the ClamAV Content Delivery Network (CDN).\r\nWARNING: You are still on cool-down until after: 2026-12-31 00:47:09\r\n";
        assert_eq!(
            verdict(waiting, 0, Some(338), Some(338)),
            Judgement::StillWaiting
        );
    }

    #[test]
    fn reads_the_wait_time_of_the_updater() {
        let mut content = b"FreshClamData\x01\x00\x00\x00".to_vec();
        content.resize(90, b'0');
        content[STATE_WAIT].copy_from_slice(&0_u64.to_le_bytes());
        assert!(is_updater_state(&content));
        assert_eq!(server_wait(&content), None);
        content[STATE_WAIT].copy_from_slice(&1_798_611_904_u64.to_le_bytes());
        assert_eq!(server_wait(&content), Some(1_798_611_904));
        let changed = with_server_wait(&content, Some(5)).unwrap();
        assert_eq!(server_wait(&changed), Some(5));
        assert_eq!(
            with_server_wait(&changed, Some(1_798_611_904)),
            Some(content.clone())
        );
        assert_eq!(
            server_wait(&with_server_wait(&content, None).unwrap()),
            None
        );
        assert_eq!(server_wait(&content[..60]), None);
        assert_eq!(server_wait(b"something else"), None);
    }

    #[test]
    fn the_official_settings_name_only_the_official_server() {
        assert_eq!(
            Source::official().settings(),
            "DatabaseMirror database.clamav.net\nFIPSCryptoHashLimits yes\nTestDatabases no\nMaxAttempts 1\n"
        );
    }
}
