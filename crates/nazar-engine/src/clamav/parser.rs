//! Reads the scanner's text output and decides whether a run was complete.
//! Tarayıcının metin çıktısını okur ve çalışmanın tam olup olmadığına karar verir.
//!
//! Every line must belong to a listed file or to the end summary. Whatever does not is counted
//! and never interpreted.

use crate::{
    CoverageCode, EngineFailure, FileErrorCode, FileOutcome, FileResult, IncompleteReason,
    RunStatus,
};
use std::collections::HashMap;

const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_RULE_NAME_BYTES: usize = 512;
/// Further findings of one file are not kept, which the run report says; coverage issues and errors always are.
const MAX_FINDINGS_PER_FILE: usize = 64;
const SUMMARY_HEADER: &[u8] = b"----------- SCAN SUMMARY -----------";
const ENCRYPTED_PREFIX: &str = "Heuristics.Encrypted.";
const LIMIT_PREFIX: &str = "Heuristics.Limits.Exceeded.";
const LOAD_ERROR_PREFIX: &[u8] = b"LibClamAV Error: Can't load ";
/// The reasons that speak about the content of a signature file; "Can't allocate memory" and the
/// like say nothing about it.
const LOAD_ERROR_REASONS: [&[u8]; 3] = [
    b": Can't verify database integrity",
    b": Broken or not a CVD file",
    b": Malformed database",
];
/// Marks names from signature files that ClamAV's publisher did not sign.
const UNOFFICIAL_SUFFIX: &str = ".UNOFFICIAL";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct Summary {
    started: bool,
    finished: bool,
    version: Option<Vec<u8>>,
    /// How many signatures the engine says it has loaded.
    signatures: Option<u64>,
}

struct OpenFile {
    index: usize,
    outcomes: Vec<FileOutcome>,
}

enum Status {
    Examined,
    Skipped,
    Found(String),
    Error,
    /// Repeats the notice printed just before it (a file above the size limit).
    NoticeRepeated,
}

pub(super) struct OutputParser {
    /// Path bytes exactly as written to the file list; taken out when the result is final.
    pending: HashMap<Vec<u8>, usize>,
    line: Vec<u8>,
    line_too_long: bool,
    open: Option<(Vec<u8>, OpenFile)>,
    summary: Summary,
    unrecognised: u64,
    found_lines: u64,
    findings_cut: bool,
    load_error: bool,
    /// Some file has a result, so the signatures had been loaded.
    any_result: bool,
}

impl OutputParser {
    pub(super) fn new(listed: HashMap<Vec<u8>, usize>) -> Self {
        Self {
            pending: listed,
            line: Vec::new(),
            line_too_long: false,
            open: None,
            summary: Summary::default(),
            unrecognised: 0,
            found_lines: 0,
            findings_cut: false,
            load_error: false,
            any_result: false,
        }
    }

    pub(super) fn feed(&mut self, bytes: &[u8], emit: &mut dyn FnMut(FileResult)) {
        for part in bytes.split_inclusive(|byte| *byte == b'\n') {
            let (text, ends) = match part.split_last() {
                Some((b'\n', text)) => (text, true),
                _ => (part, false),
            };
            if self.line.len() + text.len() > MAX_LINE_BYTES {
                self.line_too_long = true;
                self.line.clear();
            } else if !self.line_too_long {
                self.line.extend_from_slice(text);
            }
            if ends {
                let line = std::mem::take(&mut self.line);
                if std::mem::take(&mut self.line_too_long) {
                    self.unrecognised += 1;
                } else {
                    self.read_line(line.strip_suffix(b"\r").unwrap_or(&line), emit);
                }
            }
        }
    }

    /// Ends the input. Returns the files that never got a result.
    pub(super) fn finish(&mut self, emit: &mut dyn FnMut(FileResult)) -> Vec<usize> {
        // A line without its end may be cut anywhere, even inside a rule name: do not read it.
        if !self.line.is_empty() || self.line_too_long {
            self.unrecognised += 1;
            self.line.clear();
        }
        if let Some((_, file)) = &mut self.open {
            file.outcomes
                .push(FileOutcome::Coverage(CoverageCode::Interrupted));
        }
        self.close_open(emit);
        let mut missing: Vec<usize> = self.pending.drain().map(|(_, index)| index).collect();
        missing.sort_unstable();
        missing
    }

    pub(super) fn unrecognised(&self) -> u64 {
        self.unrecognised
    }

    pub(super) fn findings_cut(&self) -> bool {
        self.findings_cut
    }

    pub(super) fn signatures_loaded(&self) -> Option<u64> {
        self.summary.signatures
    }

    fn close_open(&mut self, emit: &mut dyn FnMut(FileResult)) {
        if let Some((_, file)) = self.open.take() {
            emit(FileResult {
                index: file.index,
                outcomes: file.outcomes,
            });
        }
    }

    fn read_line(&mut self, line: &[u8], emit: &mut dyn FnMut(FileResult)) {
        if line.is_empty() {
            return;
        }
        if self.summary.started {
            if !self.read_summary_line(line) {
                self.unrecognised += 1;
            }
            return;
        }
        if line == SUMMARY_HEADER {
            self.summary.started = true;
            self.close_open(emit);
            return;
        }
        let Some((path, status)) = self.split_line(line) else {
            self.unrecognised += 1;
            self.load_error |= line.starts_with(LOAD_ERROR_PREFIX)
                && LOAD_ERROR_REASONS
                    .iter()
                    .any(|reason| line.ends_with(reason));
            return;
        };

        if let Some((open_path, file)) = &mut self.open
            && *open_path == path
        {
            match status {
                Status::Found(name) => {
                    self.found_lines += 1;
                    self.findings_cut |= !add_outcome(&mut file.outcomes, classify(name));
                }
                Status::NoticeRepeated => {}
                Status::Error => {
                    add_outcome(
                        &mut file.outcomes,
                        FileOutcome::Error(FileErrorCode::EngineError),
                    );
                }
                Status::Examined | Status::Skipped => self.unrecognised += 1,
            }
            return;
        }

        self.close_open(emit);
        let Some(index) = self.pending.remove(&path) else {
            self.unrecognised += 1;
            return;
        };
        self.any_result = true;
        let outcome = match status {
            Status::Found(name) => {
                self.found_lines += 1;
                let outcomes = vec![classify(name)];
                self.open = Some((path, OpenFile { index, outcomes }));
                return;
            }
            Status::Examined => FileOutcome::Clean,
            Status::Skipped => FileOutcome::Error(FileErrorCode::Skipped),
            Status::Error if line.starts_with(b"WARNING: ") => {
                FileOutcome::Error(FileErrorCode::Unreadable)
            }
            Status::Error | Status::NoticeRepeated => {
                FileOutcome::Error(FileErrorCode::EngineError)
            }
        };
        emit(FileResult {
            index,
            outcomes: vec![outcome],
        });
    }

    fn is_listed(&self, path: &[u8]) -> bool {
        self.pending.contains_key(path) || self.open.as_ref().is_some_and(|(open, _)| open == path)
    }

    /// Finds the one listed path this line speaks about. A path may itself contain `: `, so every
    /// separator is tried; two possible readings are as bad as none.
    fn split_line(&self, line: &[u8]) -> Option<(Vec<u8>, Status)> {
        if let Some(warning) = line.strip_prefix(b"WARNING: ") {
            let path = warning.strip_suffix(b": Can't access file").or_else(|| {
                let rest = warning.strip_prefix(b"Can't open file ")?;
                let end = rest.windows(2).rposition(|pair| pair == b": ")?;
                Some(&rest[..end])
            })?;
            return self.is_listed(path).then(|| (path.to_vec(), Status::Error));
        }

        let mut found = None;
        for (position, _) in line
            .windows(2)
            .enumerate()
            .filter(|(_, pair)| *pair == b": ")
        {
            let path = &line[..position];
            if !self.is_listed(path) {
                continue;
            }
            if let Some(status) = read_status(&line[position + 2..]) {
                if found.is_some() {
                    return None;
                }
                found = Some((path.to_vec(), status));
            }
        }
        found
    }

    fn read_summary_line(&mut self, line: &[u8]) -> bool {
        let Some(colon) = line.iter().position(|byte| *byte == b':') else {
            return false;
        };
        if self.summary.finished {
            return false;
        }
        let value = line[colon + 1..].trim_ascii();
        match &line[..colon] {
            b"Engine version" => {
                self.summary.version = Some(value.to_vec());
                true
            }
            b"End Date" => {
                self.summary.finished = true;
                true
            }
            // A directory must never have been walked.
            b"Scanned directories" => value == b"0",
            b"Known viruses" => {
                self.summary.signatures = std::str::from_utf8(value)
                    .ok()
                    .and_then(|count| count.parse().ok());
                true
            }
            b"Scanned files" | b"Infected files" | b"Total errors" | b"Data scanned"
            | b"Data read" | b"Time" | b"Start Date" => true,
            _ => false,
        }
    }

    /// The completeness proof. `exit_code` is `None` when the process was ended by a signal.
    pub(super) fn judge(
        &self,
        stopped: Option<IncompleteReason>,
        exit_code: Option<i32>,
        pinned_version: &str,
        missing: usize,
    ) -> RunStatus {
        let failed = |failure| RunStatus::Incomplete(IncompleteReason::EngineFailed(failure));
        // First of all: after our own kill the exit code means nothing.
        if let Some(reason) = stopped {
            return RunStatus::Incomplete(reason);
        }
        let Some(exit_code) = exit_code else {
            return failed(EngineFailure::Signalled);
        };
        if !(0..=2).contains(&exit_code) {
            return failed(EngineFailure::ExitCode(exit_code));
        }
        if exit_code == 2 && self.load_error && !self.any_result {
            return failed(EngineFailure::SignaturesNotLoaded);
        }
        if let Some(version) = &self.summary.version
            && version != pinned_version.as_bytes()
        {
            return RunStatus::Incomplete(IncompleteReason::VersionMismatch);
        }
        if !self.summary.finished || self.summary.version.is_none() {
            return failed(EngineFailure::SummaryMissing);
        }
        if self.unrecognised > 0 {
            return failed(EngineFailure::MalformedOutput);
        }
        if self.summary.signatures.is_none_or(|count| count == 0) {
            return failed(EngineFailure::NoSignatures);
        }
        if exit_code == 2 {
            return failed(EngineFailure::ReportedErrors);
        }
        if (exit_code == 1) != (self.found_lines > 0) {
            return failed(EngineFailure::ExitCodeContradiction);
        }
        if missing > 0 {
            return RunStatus::Incomplete(IncompleteReason::NoResult { files: missing });
        }
        RunStatus::Complete
    }
}

/// `false` when the outcome is new but there is no room for it.
fn add_outcome(outcomes: &mut Vec<FileOutcome>, outcome: FileOutcome) -> bool {
    if outcomes.contains(&outcome) {
        return true;
    }
    if matches!(outcome, FileOutcome::Finding { .. }) && outcomes.len() >= MAX_FINDINGS_PER_FILE {
        return false;
    }
    outcomes.push(outcome);
    true
}

fn read_status(text: &[u8]) -> Option<Status> {
    match text {
        // An empty file has nothing to examine.
        b"OK" | b"Empty file" => return Some(Status::Examined),
        b"Excluded" | b"Symbolic link" => return Some(Status::Skipped),
        b"Virus(es) detected ERROR" => return Some(Status::NoticeRepeated),
        _ => {}
    }
    if let Some(name) = text.strip_suffix(b" FOUND") {
        let name = std::str::from_utf8(name).ok()?;
        let acceptable = !name.is_empty()
            && name.len() <= MAX_RULE_NAME_BYTES
            && !name.chars().any(char::is_control);
        return acceptable.then(|| Status::Found(name.to_owned()));
    }
    text.strip_suffix(b" ERROR")
        .filter(|message| !message.is_empty())
        .map(|_| Status::Error)
}

fn classify(name: String) -> FileOutcome {
    if !name.ends_with(UNOFFICIAL_SUFFIX) {
        if let Some(kind) = name.strip_prefix(ENCRYPTED_PREFIX) {
            return FileOutcome::Coverage(CoverageCode::EncryptedContent {
                kind: kind.to_owned(),
            });
        }
        if let Some(which) = name.strip_prefix(LIMIT_PREFIX) {
            return FileOutcome::Coverage(CoverageCode::LimitExceeded {
                which: which.to_owned(),
            });
        }
    }
    FileOutcome::Finding {
        rule_name: name,
        inner_path: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const END: &str = "\r\n----------- SCAN SUMMARY -----------\r\nKnown viruses: 2\r\nEngine version: 1.5.5\r\nScanned directories: 0\r\nScanned files: 1\r\nInfected files: 0\r\nData scanned: 0 B\r\nData read: 0 B (ratio 0.00:1)\r\nTime: 0.009 sec (0 m 0 s)\r\nStart Date: 2026:12:30 17:42:15\r\nEnd Date:   2026:12:30 17:42:15\r\n";

    struct Run {
        parser: OutputParser,
        results: Vec<FileResult>,
        missing: Vec<usize>,
    }

    fn run(paths: &[&str], output: &str, chunk: usize) -> Run {
        let listed = paths
            .iter()
            .enumerate()
            .map(|(index, path)| (path.as_bytes().to_vec(), index))
            .collect();
        let mut parser = OutputParser::new(listed);
        let mut results = Vec::new();
        for part in output.as_bytes().chunks(chunk) {
            parser.feed(part, &mut |result| results.push(result));
        }
        let missing = parser.finish(&mut |result| results.push(result));
        Run {
            parser,
            results,
            missing,
        }
    }

    impl Run {
        fn judge(&self, exit_code: i32) -> RunStatus {
            self.parser
                .judge(None, Some(exit_code), "1.5.5", self.missing.len())
        }
    }

    fn failed(failure: EngineFailure) -> RunStatus {
        RunStatus::Incomplete(IncompleteReason::EngineFailed(failure))
    }

    fn finding(name: &str) -> FileOutcome {
        FileOutcome::Finding {
            rule_name: name.to_owned(),
            inner_path: None,
        }
    }

    #[test]
    fn reads_paths_with_separators_spaces_and_letters_in_any_chunking() {
        let paths = ["/x/a: b.txt", "C:\\çğ ıİ\\文件.txt", "/x/a", "/x/empty"];
        let output = format!(
            "/x/a: b.txt: OK\r\nC:\\çğ ıİ\\文件.txt: Test.Rule FOUND\r\n/x/a: OK\n/x/empty: Empty file\r\n{END}"
        );
        for chunk in [1, 3, 7, 4096] {
            let run = run(&paths, &output, chunk);
            assert_eq!(run.parser.unrecognised(), 0);
            assert_eq!(run.results.len(), 4);
            assert_eq!(run.results[1].index, 1);
            assert_eq!(run.results[1].outcomes, vec![finding("Test.Rule")]);
            assert_eq!(run.judge(1), RunStatus::Complete);
        }
    }

    #[test]
    fn maps_engine_notices_to_coverage_beside_a_finding() {
        let output = format!(
            "/a: Test.Rule FOUND\n/a: Heuristics.Encrypted.Zip FOUND\n/a: Test.Rule FOUND\n/b: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n/b: Virus(es) detected ERROR\n/c: Heuristics.Encrypted.Mine.UNOFFICIAL FOUND\n{END}"
        );
        let run = run(&["/a", "/b", "/c"], &output, 5);
        assert_eq!(
            run.results[0].outcomes,
            vec![
                finding("Test.Rule"),
                FileOutcome::Coverage(CoverageCode::EncryptedContent { kind: "Zip".into() })
            ]
        );
        assert_eq!(
            run.results[1].outcomes,
            vec![FileOutcome::Coverage(CoverageCode::LimitExceeded {
                which: "MaxFileSize".into()
            })]
        );
        assert_eq!(
            run.results[2].outcomes,
            vec![finding("Heuristics.Encrypted.Mine.UNOFFICIAL")]
        );
        assert_eq!(run.judge(2), failed(EngineFailure::ReportedErrors));
    }

    #[test]
    fn reads_file_errors() {
        let output = format!(
            "WARNING: /gone: Can't access file\nWARNING: Can't open file /lock: ed: Permission denied\n/big: Can't get file status ERROR\n/link: Symbolic link\n{END}"
        );
        let run = run(&["/gone", "/lock: ed", "/big", "/link"], &output, 9);
        let codes: Vec<_> = run.results.iter().map(|r| r.outcomes[0].clone()).collect();
        assert_eq!(
            codes,
            [
                FileErrorCode::Unreadable,
                FileErrorCode::Unreadable,
                FileErrorCode::EngineError,
                FileErrorCode::Skipped
            ]
            .map(FileOutcome::Error)
        );
        assert_eq!(run.parser.unrecognised(), 0);
    }

    #[test]
    fn never_guesses_about_unknown_lines() {
        for line in [
            "/other: OK",
            "/a: Maybe",
            "/a:OK",
            "/a:  FOUND",
            "noise",
            "WARNING: something",
            "WARNING: /other: Can't access file",
        ] {
            let run = run(&["/a"], &format!("{line}\n{END}"), 4096);
            assert_eq!(run.parser.unrecognised(), 1, "{line}");
            assert_eq!(run.missing, vec![0], "{line}");
            assert_eq!(run.judge(0), failed(EngineFailure::MalformedOutput));
        }
    }

    #[test]
    fn refuses_an_ambiguous_line_and_a_second_result() {
        let ambiguous = run(
            &["/a", "/a: b"],
            &format!("/a: b: Can't read ERROR\n{END}"),
            4096,
        );
        assert_eq!(ambiguous.missing, vec![0, 1]);
        assert_eq!(ambiguous.parser.unrecognised(), 1);

        let twice = run(
            &["/a"],
            &format!("/a: OK\n/a: Test.Rule FOUND\n{END}"),
            4096,
        );
        assert_eq!(twice.judge(1), failed(EngineFailure::MalformedOutput));
        let mixed = run(
            &["/a"],
            &format!("/a: Test.Rule FOUND\n/a: OK\n{END}"),
            4096,
        );
        assert_eq!(mixed.results[0].outcomes, vec![finding("Test.Rule")]);
        assert_eq!(mixed.judge(1), failed(EngineFailure::MalformedOutput));
    }

    #[test]
    fn bounds_the_line_length_and_ignores_a_cut_line() {
        let long = "x".repeat(MAX_LINE_BYTES * 3);
        let run_long = run(&["/a"], &format!("{long}\n/a: OK\n{END}"), 1000);
        assert_eq!(run_long.parser.unrecognised(), 1);
        assert_eq!(run_long.results.len(), 1);

        let cut = run(&["/a", "/b"], "/a: Test.Rule FOUND\n/b: OK", 4096);
        assert_eq!(cut.missing, vec![1]);
        assert_eq!(
            cut.results[0].outcomes,
            vec![
                finding("Test.Rule"),
                FileOutcome::Coverage(CoverageCode::Interrupted)
            ]
        );
    }

    #[test]
    fn findings_beyond_the_bound_are_dropped_but_not_silently() {
        let lines = |count: usize| {
            let mut output: String = (0..count)
                .map(|number| format!("/a: Test.Rule.{number} FOUND\n"))
                .collect();
            // A repeated one needs no room; a notice always gets it.
            output += "/a: Test.Rule.0 FOUND\n/a: Heuristics.Encrypted.Zip FOUND\n";
            output + END
        };
        for (count, kept, cut) in [
            (MAX_FINDINGS_PER_FILE, MAX_FINDINGS_PER_FILE, false),
            (MAX_FINDINGS_PER_FILE + 1, MAX_FINDINGS_PER_FILE, true),
        ] {
            let run = run(&["/a"], &lines(count), 4096);
            assert_eq!(run.parser.findings_cut(), cut);
            assert_eq!(run.results[0].outcomes.len(), kept + 1);
            assert_eq!(run.judge(1), RunStatus::Complete);
        }
    }

    /// The texts are what the pinned version printed for damaged signature files.
    #[test]
    fn a_refused_signature_file_is_told_from_every_other_failure() {
        let end = END.replace("Known viruses: 2", "Known viruses: 0");
        let refused = |reason: &str| {
            format!(
                "LibClamAV Error: Can't load C:/x\\daily.cvd: {reason}\nLibClamAV Error: cli_loaddbdir: error loading database C:/x\\daily.cvd\nERROR: {reason}\n{end}"
            )
        };
        let not_loaded = failed(EngineFailure::SignaturesNotLoaded);
        let malformed = failed(EngineFailure::MalformedOutput);
        for reason in ["Can't verify database integrity", "Malformed database"] {
            let run = run(&["/a"], &refused(reason), 4096);
            assert_eq!(run.judge(2), not_loaded);
            assert_eq!(run.judge(0), malformed);
        }
        let memory = run(&["/a"], &refused("Can't allocate memory"), 4096);
        assert_eq!(memory.judge(2), malformed);
        // Once a file has a result, the signatures had been loaded.
        let later = format!("/a: OK\n{}", refused("Malformed database"));
        assert_eq!(run(&["/a"], &later, 4096).judge(2), malformed);
    }

    #[test]
    fn completeness_needs_a_loaded_signature() {
        for count in [
            "Known viruses: 0",
            "Known viruses: many",
            "Known viruses:",
            "",
        ] {
            let end = END.replace("Known viruses: 2", count);
            let output = format!("/a: OK\n{end}");
            for exit_code in [0, 2] {
                assert_eq!(
                    run(&["/a"], &output, 4096).judge(exit_code),
                    failed(EngineFailure::NoSignatures),
                    "{count}"
                );
            }
        }
    }

    #[test]
    fn completeness_needs_every_part_of_the_proof() {
        let good = run(&["/a"], &format!("/a: OK\n{END}"), 4096);
        assert_eq!(good.judge(0), RunStatus::Complete);
        assert_eq!(good.judge(1), failed(EngineFailure::ExitCodeContradiction));
        assert_eq!(good.judge(2), failed(EngineFailure::ReportedErrors));
        assert_eq!(good.judge(-7), failed(EngineFailure::ExitCode(-7)));
        assert_eq!(
            good.parser.judge(None, None, "1.5.5", 0),
            failed(EngineFailure::Signalled)
        );
        assert_eq!(
            good.parser.judge(None, Some(0), "1.5.6", 0),
            RunStatus::Incomplete(IncompleteReason::VersionMismatch)
        );
        assert_eq!(
            good.parser
                .judge(Some(IncompleteReason::Cancelled), Some(1), "1.5.5", 0),
            RunStatus::Incomplete(IncompleteReason::Cancelled)
        );

        let found = run(&["/a"], &format!("/a: Test.Rule FOUND\n{END}"), 4096);
        assert_eq!(found.judge(1), RunStatus::Complete);
        assert_eq!(found.judge(0), failed(EngineFailure::ExitCodeContradiction));

        let missing = run(&["/a", "/b"], &format!("/a: OK\n{END}"), 4096);
        assert_eq!(
            missing.judge(0),
            RunStatus::Incomplete(IncompleteReason::NoResult { files: 1 })
        );

        let cut_summary = &END[..END.find("Start Date").unwrap()];
        for output in ["/a: OK\n".to_owned(), format!("/a: OK\n{cut_summary}")] {
            assert_eq!(
                run(&["/a"], &output, 4096).judge(0),
                failed(EngineFailure::SummaryMissing)
            );
        }

        let walked = END.replace("directories: 0", "directories: 1");
        assert_eq!(
            run(&["/a"], &format!("/a: OK\n{walked}"), 4096).judge(0),
            failed(EngineFailure::MalformedOutput)
        );
    }
}
