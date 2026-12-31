//! Scans through the whole session with an engine that answers what the test tells it to.

use crate::AgentSession;
use crate::batches::BatchPlan;
use crate::content_engine::{ContentEngine, LogSink};
use nazar_core::{Residence, ResidenceSource, ScanLimits, Scanner};
use nazar_coverage::EngineLimits;
use nazar_engine::{
    CoverageCode, EngineFailure, EngineIdentity, FileErrorCode, FileOutcome, FileResult,
    IncompleteReason, RunReport, RunStatus, ScanEngine, ScanRequest, SignatureSource,
    UnavailableCause,
};
use nazar_protocol::{
    ActionPolicy, AgentRequest, AgentResponse, CancelScanRequest, ContentEngineState,
    CoverageCounts, CoverageIssueCode, CoverageSource, EngineId, EngineStatus, ErrorCode,
    HealthResponse, MAX_FRAME_BYTES, MAX_SCAN_DURATION_MS, OverallCoverage, PROTOCOL_VERSION,
    RequestEnvelope, ResponseEnvelope, ScanNoteCode, ScanNoteResponse, ScanPathRequest,
    ScanProgressResponse, ScanReportResponse,
};
use nazar_threat_db::{ExactHashDatabase, ExactHashRecord, SourceReference};
use std::collections::HashMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{TempDir, tempdir};
use zips::{end_record, item, parts, zip};

#[cfg(windows)]
#[path = "quick/scan_tests.rs"]
mod quick;
#[path = "../../nazar-coverage/tests/common/mod.rs"]
mod zips;

const TOKEN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CLEAN: FileOutcome = FileOutcome::Clean;

type Answer = dyn Fn(&ScanRequest, &mut dyn FnMut(FileResult)) -> RunStatus + Send + Sync;

struct FakeEngine {
    check: Result<Duration, IncompleteReason>,
    findings_cut: bool,
    answer: Box<Answer>,
}

fn identity() -> EngineIdentity {
    EngineIdentity {
        engine_id: "clamav".to_owned(),
        program_version: "1.5.5".to_owned(),
        signatures: vec![SignatureSource {
            name: "daily.cvd".to_owned(),
            identity: "version:28226".to_owned(),
        }],
    }
}

impl ScanEngine for FakeEngine {
    fn identity(&self) -> Result<EngineIdentity, IncompleteReason> {
        thread::sleep(self.check.clone()?);
        Ok(identity())
    }

    fn scan(&self, request: &ScanRequest, on_result: &mut dyn FnMut(FileResult)) -> RunReport {
        let status = (self.answer)(request, on_result);
        let proven = !matches!(
            status,
            RunStatus::Incomplete(IncompleteReason::EngineUnavailable(_))
        );
        RunReport {
            identity: proven.then(identity),
            status,
            files_requested: request.files.len(),
            files_without_result: 0,
            unrecognised_lines: 0,
            findings_cut: self.findings_cut,
            duration: Duration::ZERO,
            temp_cleanup_failed: false,
        }
    }
}

struct Lab {
    folder: TempDir,
    log: Arc<Mutex<Vec<String>>>,
    session: AgentSession,
}

impl Lab {
    fn without_engine() -> Self {
        // SHA-256 of `a`.
        let record = ExactHashRecord {
            sha256: "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb".to_owned(),
            signature_id: "test.synthetic.1".to_owned(),
            threat_name: "Synthetic.Test.Detection".to_owned(),
            source: SourceReference {
                source_id: "test-fixture".to_owned(),
                source_record_id: "synthetic-a".to_owned(),
            },
        };
        let database = ExactHashDatabase::from_records("test-1", [record]).unwrap();
        Self {
            folder: tempdir().unwrap(),
            log: Arc::default(),
            session: AgentSession::with_database(TOKEN.to_owned(), database).unwrap(),
        }
    }

    fn with_engine(engine: FakeEngine) -> Self {
        let mut lab = Self::without_engine();
        let lines = Arc::clone(&lab.log);
        let log: LogSink = Arc::new(move |line| lines.lock().unwrap().push(line.to_owned()));
        let engine = ContentEngine::start(Arc::new(engine), EngineLimits::default(), log);
        lab.session = lab.session.with_content_engine(engine);
        lab
    }

    fn answering(
        answer: impl Fn(&ScanRequest, &mut dyn FnMut(FileResult)) -> RunStatus + Send + Sync + 'static,
    ) -> Self {
        Self::with_engine(FakeEngine {
            check: Ok(Duration::ZERO),
            findings_cut: false,
            answer: Box::new(answer),
        })
    }

    /// Every file gets the same outcomes.
    fn giving(outcomes: Vec<FileOutcome>, status: RunStatus) -> Self {
        Self::answering(move |request, on_result| {
            for index in 0..request.files.len() {
                on_result(FileResult {
                    index,
                    outcomes: outcomes.clone(),
                });
            }
            status.clone()
        })
    }

    fn clean() -> Self {
        Self::giving(vec![CLEAN], RunStatus::Complete)
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.folder.path().join(name);
        fs::write(&path, content).unwrap();
        path
    }

    fn request(&self, request: AgentRequest) -> RequestEnvelope {
        RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: "request-1".to_owned(),
            session_token: TOKEN.to_owned(),
            request,
        }
    }

    fn respond(
        &self,
        path: &Path,
        max_duration_ms: u64,
        progress: impl FnMut(ScanProgressResponse),
    ) -> ResponseEnvelope {
        let request = self.request(AgentRequest::ScanPath(ScanPathRequest {
            scan_id: "scan-1".to_owned(),
            path: path.to_str().unwrap().to_owned(),
            max_duration_ms,
            expected_signature_generation: None,
        }));
        self.session.handle_with_progress(request, progress)
    }

    fn scan(&self) -> ScanReportResponse {
        report(self.respond(self.folder.path(), MAX_SCAN_DURATION_MS, |_| {}))
    }

    fn health(&self) -> HealthResponse {
        match self
            .session
            .handle(self.request(AgentRequest::Health))
            .response
        {
            AgentResponse::Health(health) => health,
            other => panic!("expected health, got {other:?}"),
        }
    }

    fn log_lines(&self) -> Vec<String> {
        let lines = self.log.lock().unwrap().clone();
        let folder = self.folder.path().file_name().unwrap().to_str().unwrap();
        for line in &lines {
            assert!(
                !line.contains(folder) && !line.contains(".bin"),
                "path in: {line}"
            );
        }
        lines
    }
}

#[track_caller]
fn report(response: ResponseEnvelope) -> ScanReportResponse {
    match response.response {
        AgentResponse::ScanCompleted(report) => report,
        other => panic!("expected a report, got {other:?}"),
    }
}

#[track_caller]
fn error(response: ResponseEnvelope) -> ErrorCode {
    match response.response {
        AgentResponse::Error(error) => error.code,
        other => panic!("expected an error, got {other:?}"),
    }
}

fn failed(failure: EngineFailure) -> RunStatus {
    RunStatus::Incomplete(IncompleteReason::EngineFailed(failure))
}

fn finding(rule: &str) -> FileOutcome {
    FileOutcome::Finding {
        rule_name: rule.to_owned(),
        inner_path: None,
    }
}

fn encrypted() -> FileOutcome {
    FileOutcome::Coverage(CoverageCode::EncryptedContent { kind: "Zip".into() })
}

/// The one class of a report about one file.
#[track_caller]
fn class_of(report: &ScanReportResponse) -> &'static str {
    let counts = &report.coverage_counts;
    let classes = [
        ("examined", counts.examined),
        ("structure_verified", counts.structure_verified),
        ("coverage_unverified", counts.coverage_unverified),
        ("partially_examined", counts.partially_examined),
        ("not_examined", counts.not_examined),
    ];
    assert_eq!(classes.iter().map(|class| class.1).sum::<u64>(), 1);
    assert_eq!(report.files_seen, 1);
    classes.iter().find(|class| class.1 == 1).unwrap().0
}

fn issues(report: &ScanReportResponse) -> Vec<(CoverageSource, CoverageIssueCode)> {
    report
        .coverage_issues
        .iter()
        .map(|issue| (issue.source, issue.code))
        .collect()
}

fn notes(report: &ScanReportResponse) -> Vec<(ScanNoteCode, u64)> {
    let of = |note: &ScanNoteResponse| (note.code, note.count);
    report.scan_notes.iter().map(of).collect()
}

fn clamav(report: &ScanReportResponse) -> EngineStatus {
    assert_eq!(report.engines.len(), 2);
    assert_eq!(report.engines[0].id, EngineId::NazarHash);
    assert_eq!(report.engines[0].status, EngineStatus::Ran);
    assert_eq!(report.engines[1].id, EngineId::Clamav);
    report.engines[1].status
}

#[test]
fn content_decides_the_class_of_a_file() {
    use CoverageIssueCode::*;
    use OverallCoverage::*;

    let good = zip(&[item("a.txt", b"text")]);
    let locked = zip(&[item("a.txt", b"text").flags(1)]);
    let mut wide = item("a.txt", b"text");
    wide.name = vec![b'n'; 5_000];
    let two_reasons = zip(&[
        item("a.txt", b"text").flags(1),
        item("b.txt", b"text").method(14),
    ]);
    type Row<'a> = (
        &'a str,
        Vec<u8>,
        &'a str,
        &'a [CoverageIssueCode],
        OverallCoverage,
    );
    let rows: Vec<Row> = vec![
        ("plain", b"text".to_vec(), "examined", &[], NoKnownGap),
        ("empty", Vec::new(), "examined", &[], NoKnownGap),
        ("zip", good.clone(), "structure_verified", &[], NoKnownGap),
        (
            "encrypted",
            locked,
            "partially_examined",
            &[EncryptedContent],
            Incomplete,
        ),
        (
            "two reasons",
            two_reasons,
            "partially_examined",
            &[EncryptedContent, UnsupportedCompression],
            Incomplete,
        ),
        (
            "zip64",
            parts(&[item("a.txt", b"text")]).finish_zip64(),
            "partially_examined",
            &[Zip64Entry],
            Incomplete,
        ),
        (
            "truncated",
            good[..good.len() - 5].to_vec(),
            "partially_examined",
            &[DamagedArchive],
            Incomplete,
        ),
        (
            "trailing data",
            [good.clone(), b"tail".to_vec()].concat(),
            "partially_examined",
            &[InconsistentArchive],
            Incomplete,
        ),
        (
            "over the limit",
            zip(&[item("a.txt", b"text").declared_size(200 * 1024 * 1024)]),
            "partially_examined",
            &[LimitExceeded],
            Incomplete,
        ),
        (
            "over the inspection budget",
            zip(&[wide]),
            "coverage_unverified",
            &[InspectionFailed],
            Unverified,
        ),
        (
            "rar 4",
            b"Rar!\x1A\x07\x00rest".to_vec(),
            "partially_examined",
            &[UnsupportedContainer],
            Incomplete,
        ),
        (
            "rar 5",
            b"Rar!\x1A\x07\x01\x00rest".to_vec(),
            "partially_examined",
            &[UnsupportedContainer],
            Incomplete,
        ),
        (
            "pdf",
            b"%PDF-1.7".to_vec(),
            "coverage_unverified",
            &[],
            Unverified,
        ),
        (
            "gzip",
            b"\x1F\x8B\x08".to_vec(),
            "coverage_unverified",
            &[],
            Unverified,
        ),
        (
            "hidden between entries",
            {
                let mut hiding = item("a.txt", b"text");
                hiding.data.extend(b"hidden");
                zip(&[hiding, item("b.txt", b"text")])
            },
            "partially_examined",
            &[InconsistentArchive],
            Incomplete,
        ),
        (
            "archive inside another file",
            [b"MZ".to_vec(), good.clone(), vec![b'.'; 100_000]].concat(),
            "coverage_unverified",
            &[EmbeddedArchive],
            Unverified,
        ),
        (
            "end record without archive",
            end_record(1, 60, 0, b""),
            "partially_examined",
            &[DamagedArchive],
            Incomplete,
        ),
    ];
    for (name, content, class, codes, overall) in rows {
        let lab = Lab::clean();
        lab.file("sample", &content);
        let report = lab.scan();
        assert_eq!(class_of(&report), class, "{name}");
        let codes: Vec<_> = codes
            .iter()
            .map(|code| (CoverageSource::Nazar, *code))
            .collect();
        assert_eq!(issues(&report), codes, "{name}");
        assert_eq!(report.overall_coverage, overall, "{name}");
        assert_eq!(clamav(&report), EngineStatus::Ran, "{name}");
        assert!(report.findings.is_empty() && !report.report_truncated);
        assert!(report.actions.is_empty());
        assert_eq!(report.action_policy, ActionPolicy::ReportOnly);
        assert!(lab.log_lines().is_empty());
    }
}

#[test]
fn engine_outcomes_only_lower_the_class() {
    use CoverageIssueCode::*;

    let limit = FileOutcome::Coverage(CoverageCode::LimitExceeded {
        which: "MaxFiles".into(),
    });
    let rows = [
        (CLEAN, "examined", None),
        (finding("Rule.A"), "examined", None),
        (encrypted(), "partially_examined", Some(EncryptedContent)),
        (limit, "partially_examined", Some(LimitExceeded)),
        (
            FileOutcome::Coverage(CoverageCode::Interrupted),
            "partially_examined",
            Some(EngineInterrupted),
        ),
        (
            FileOutcome::Error(FileErrorCode::Unreadable),
            "not_examined",
            Some(Unreadable),
        ),
        (
            FileOutcome::Error(FileErrorCode::UnsupportedPath),
            "not_examined",
            Some(UnsupportedPath),
        ),
        (
            FileOutcome::Error(FileErrorCode::EngineError),
            "not_examined",
            Some(EngineError),
        ),
        (
            FileOutcome::Error(FileErrorCode::Skipped),
            "not_examined",
            Some(EngineSkipped),
        ),
    ];
    for (outcome, class, code) in rows {
        let lab = Lab::giving(vec![outcome.clone()], RunStatus::Complete);
        lab.file("a.bin", b"text");
        let report = lab.scan();
        assert_eq!(class_of(&report), class, "{outcome:?}");
        let expected: Vec<_> = code
            .iter()
            .map(|code| (CoverageSource::Clamav, *code))
            .collect();
        assert_eq!(issues(&report), expected, "{outcome:?}");
        assert_eq!(
            report.overall_coverage == OverallCoverage::NoKnownGap,
            code.is_none(),
            "{outcome:?}"
        );
    }

    // A clean answer does not lift what the structure check has found.
    let lab = Lab::clean();
    lab.file("a.rar", b"Rar!\x1A\x07\x00rest");
    assert_eq!(class_of(&lab.scan()), "partially_examined");
}

#[test]
fn findings_of_both_engines_stand_beside_a_coverage_issue() {
    let lab = Lab::giving(vec![finding("Rule.A"), encrypted()], RunStatus::Complete);
    let path = lab.file("a.bin", b"a");
    let report = lab.scan();
    let findings: Vec<_> = report
        .findings
        .iter()
        .map(|finding| (finding.engine_id, finding.rule_name.as_str()))
        .collect();
    assert_eq!(
        findings,
        [
            (EngineId::NazarHash, "Synthetic.Test.Detection"),
            (EngineId::Clamav, "Rule.A")
        ]
    );
    assert!(report.findings.iter().all(|finding| {
        Path::new(&finding.path) == path && finding.sha256.starts_with("ca978112")
    }));
    assert_eq!(class_of(&report), "partially_examined");
    assert_eq!(
        issues(&report),
        [(CoverageSource::Clamav, CoverageIssueCode::EncryptedContent)]
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_file_changed_during_the_scan_is_not_examined_but_keeps_its_finding() {
    type Change = fn(&Path);
    let changes: [Change; 4] = [
        |path| fs::write(path, b"longer than before").unwrap(),
        |path| fs::remove_file(path).unwrap(),
        |path| {
            // Same size and time, but another file.
            let modified = fs::metadata(path).unwrap().modified().unwrap();
            let other = path.with_extension("other");
            fs::write(&other, b"X").unwrap();
            let file = fs::File::options().write(true).open(&other).unwrap();
            file.set_modified(modified).unwrap();
            drop(file);
            fs::rename(&other, path).unwrap();
        },
        |path| {
            // The same file with its size and time restored.
            let modified = fs::metadata(path).unwrap().modified().unwrap();
            thread::sleep(Duration::from_millis(50));
            fs::write(path, b"X").unwrap();
            let file = fs::File::options().write(true).open(path).unwrap();
            file.set_modified(modified).unwrap();
        },
    ];
    for change in changes {
        let lab = Lab::answering(move |request, on_result| {
            change(&request.files[0]);
            on_result(FileResult {
                index: 0,
                outcomes: vec![finding("Rule.A")],
            });
            RunStatus::Complete
        });
        lab.file("a.bin", b"b");
        let report = lab.scan();
        assert_eq!(class_of(&report), "not_examined");
        assert_eq!(
            issues(&report),
            [(CoverageSource::Nazar, CoverageIssueCode::ChangedDuringScan)]
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    }
}

#[test]
fn without_a_content_engine_coverage_is_unverified_at_best() {
    let lab = Lab::without_engine();
    assert_eq!(
        lab.health().content_engine.state,
        ContentEngineState::NotConfigured
    );
    lab.file("a.bin", b"text");
    let report = lab.scan();
    assert_eq!(clamav(&report), EngineStatus::NotConfigured);
    assert_eq!(class_of(&report), "coverage_unverified");
    assert!(report.coverage_issues.is_empty());
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);

    // The structure of an archive alone proves nothing either, and a known gap stays one.
    lab.file("a.zip", &zip(&[item("a.txt", b"text")]));
    lab.file("b.rar", b"Rar!\x1A\x07\x00rest");
    let report = lab.scan();
    assert_eq!(
        report.coverage_counts,
        CoverageCounts {
            coverage_unverified: 2,
            partially_examined: 1,
            ..CoverageCounts::default()
        }
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_configured_but_unusable_engine_makes_the_scan_incomplete() {
    let lab = Lab::with_engine(FakeEngine {
        check: Err(IncompleteReason::EngineFilesNotTrusted),
        findings_cut: false,
        answer: Box::new(|_, _| panic!("an unusable engine must not run")),
    });
    lab.file("a.bin", b"text");
    let report = lab.scan();
    assert_eq!(clamav(&report), EngineStatus::Unavailable);
    assert_eq!(report.engines[1].program_version, None);
    assert_eq!(class_of(&report), "coverage_unverified");
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    let health = lab.health().content_engine;
    assert_eq!(health.state, ContentEngineState::Unavailable);
    assert_eq!(health.identity, None);
    let lines = lab.log_lines();
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("pinned manifest"), "{lines:?}");
}

#[test]
fn an_unfinished_run_proves_nothing_and_keeps_its_findings() {
    let rows = [
        (failed(EngineFailure::ExitCode(3)), EngineStatus::Failed),
        (failed(EngineFailure::SummaryMissing), EngineStatus::Failed),
        (
            RunStatus::Incomplete(IncompleteReason::NoResult { files: 1 }),
            EngineStatus::Failed,
        ),
        // Both claim more than they delivered.
        (RunStatus::Complete, EngineStatus::Failed),
        (failed(EngineFailure::ReportedErrors), EngineStatus::Failed),
        (
            RunStatus::Incomplete(IncompleteReason::EngineFilesChanged),
            EngineStatus::Failed,
        ),
        (
            RunStatus::Incomplete(IncompleteReason::VersionMismatch),
            EngineStatus::Unavailable,
        ),
        (
            RunStatus::Incomplete(IncompleteReason::EngineUnavailable(
                UnavailableCause::StartFailed,
            )),
            EngineStatus::Unavailable,
        ),
    ];
    for (status, expected) in rows {
        let answer = status.clone();
        let lab = Lab::answering(move |request, on_result| {
            assert_eq!(request.files.len(), 2);
            on_result(FileResult {
                index: 0,
                outcomes: vec![finding("Rule.A")],
            });
            answer.clone()
        });
        lab.file("a.bin", b"text");
        lab.file("b.bin", b"text");
        let report = lab.scan();
        assert_eq!(clamav(&report), expected, "{status:?}");
        assert_eq!(
            report.coverage_counts,
            CoverageCounts {
                not_examined: 2,
                ..CoverageCounts::default()
            }
        );
        assert_eq!(report.findings.len(), 1);
        assert_eq!(
            issues(&report),
            [(CoverageSource::Clamav, CoverageIssueCode::EngineNoResult)]
        );
        assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
        assert_eq!(lab.log_lines().len(), 1, "{status:?}");
    }

    // All results arrived, but the run did not end properly.
    let lab = Lab::giving(vec![CLEAN], failed(EngineFailure::SummaryMissing));
    lab.file("a.bin", b"text");
    let report = lab.scan();
    assert_eq!(class_of(&report), "not_examined");
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn errors_about_single_files_are_not_an_engine_failure() {
    let lab = Lab::answering(|_, on_result| {
        for (index, outcome) in [FileOutcome::Error(FileErrorCode::Unreadable), CLEAN]
            .into_iter()
            .enumerate()
        {
            on_result(FileResult {
                index,
                outcomes: vec![outcome],
            });
        }
        failed(EngineFailure::ReportedErrors)
    });
    lab.file("a.bin", b"text");
    lab.file("b.bin", b"text");
    let report = lab.scan();
    assert_eq!(clamav(&report), EngineStatus::Ran);
    assert_eq!(report.coverage_counts.examined, 1);
    assert_eq!(report.coverage_counts.not_examined, 1);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    assert!(lab.log_lines().is_empty());

    // An error that no file explains is one of the engine.
    let lab = Lab::giving(vec![CLEAN], failed(EngineFailure::ReportedErrors));
    lab.file("a.bin", b"text");
    let report = lab.scan();
    assert_eq!(clamav(&report), EngineStatus::Failed);
    assert_eq!(class_of(&report), "not_examined");
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn findings_the_engine_did_not_keep_cut_the_report() {
    let lab = Lab::with_engine(FakeEngine {
        check: Ok(Duration::ZERO),
        findings_cut: true,
        answer: Box::new(|_, on_result| {
            on_result(FileResult {
                index: 0,
                outcomes: vec![finding("Rule.A")],
            });
            RunStatus::Complete
        }),
    });
    lab.file("a.bin", b"text");
    let report = lab.scan();
    assert_eq!(clamav(&report), EngineStatus::Ran);
    assert_eq!(report.findings.len(), 1);
    assert!(report.report_truncated);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[cfg(windows)]
#[test]
fn additional_streams_and_changed_names_are_gaps() {
    let lab = Lab::clean();
    let path = lab.file("a.bin", b"text");
    let stream = |name: &str| fs::write(format!("{}:{name}", path.display()), b"x").unwrap();
    stream("Zone.Identifier");
    assert_eq!(lab.scan().overall_coverage, OverallCoverage::NoKnownGap);
    stream("hidden");
    let report = lab.scan();
    assert_eq!(class_of(&report), "partially_examined");
    assert_eq!(
        issues(&report),
        [(CoverageSource::Nazar, CoverageIssueCode::AdditionalStreams)]
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);

    fs::remove_file(&path).unwrap();
    // Only this prefix creates such a name.
    fs::write(format!(r"\\?\{}.", path.display()), b"text").unwrap();
    let report = lab.scan();
    assert_eq!(class_of(&report), "not_examined");
    assert_eq!(
        issues(&report),
        [(CoverageSource::Nazar, CoverageIssueCode::UnsupportedPath)]
    );
    let chosen = PathBuf::from(format!("{}.", path.display()));
    let response = lab.respond(&chosen, MAX_SCAN_DURATION_MS, |_| {});
    assert_eq!(error(response), ErrorCode::InvalidPath);
}

#[test]
fn a_cut_report_fits_the_frame_and_keeps_exact_counts() {
    const FILES: u64 = 700;
    let lab = Lab::giving(vec![finding("Rule.A"), encrypted()], RunStatus::Complete);
    for number in 0..FILES {
        lab.file(&format!("ş {number}.bin"), b"text");
    }
    let response = lab.respond(lab.folder.path(), MAX_SCAN_DURATION_MS, |_| {});
    let size = serde_json::to_vec(&response).unwrap().len();
    assert!(size <= MAX_FRAME_BYTES, "{size}");
    // Not cut much earlier than needed.
    assert!(size > MAX_FRAME_BYTES - 1_024, "{size}");
    nazar_protocol::write_frame(&mut Vec::new(), &response).unwrap();
    let cut = report(response);
    assert!(cut.report_truncated);
    assert!(cut.findings.len() > 100 && cut.findings.len() < 700);
    assert_eq!(cut.files_seen, FILES);
    assert_eq!(cut.coverage_counts.partially_examined, FILES);
    assert_eq!(cut.overall_coverage, OverallCoverage::Incomplete);

    // A cut list alone also makes the coverage incomplete.
    let mut lab = Lab::giving(vec![finding("Rule.A")], RunStatus::Complete);
    lab.session.max_reported_entries = 2;
    for number in 0..5 {
        lab.file(&format!("{number}.bin"), b"text");
    }
    let cut = lab.scan();
    assert!(cut.report_truncated);
    assert_eq!(cut.findings.len(), 2);
    assert_eq!(cut.coverage_counts.examined, 5);
    assert_eq!(cut.overall_coverage, OverallCoverage::Incomplete);
}

#[cfg(windows)]
#[test]
fn a_file_the_walker_could_not_read_is_not_examined() {
    use std::os::windows::fs::OpenOptionsExt;
    let lab = Lab::clean();
    lab.file("a.bin", b"text");
    let path = lab.file("locked.bin", b"text");
    let _lock = fs::File::options()
        .read(true)
        .share_mode(0)
        .open(path)
        .unwrap();
    let report = lab.scan();
    assert_eq!((report.files_seen, report.files_scanned), (2, 1));
    assert_eq!(report.coverage_counts.examined, 1);
    assert_eq!(report.coverage_counts.not_examined, 1);
    assert_eq!(
        issues(&report),
        [(CoverageSource::Nazar, CoverageIssueCode::FileUnavailable)]
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn health_answers_during_the_check_and_a_scan_waits_for_it() {
    let lab = Lab::with_engine(FakeEngine {
        check: Ok(Duration::from_millis(600)),
        findings_cut: false,
        answer: Box::new(|_, on_result| {
            on_result(FileResult {
                index: 0,
                outcomes: vec![CLEAN],
            });
            RunStatus::Complete
        }),
    });
    lab.file("a.bin", b"text");
    let asked = Instant::now();
    let health = lab.health().content_engine;
    assert!(asked.elapsed() < Duration::from_millis(300));
    assert_eq!(health.state, ContentEngineState::Checking);
    assert_eq!(health.identity, None);

    // Too little time for the check: a report that says so.
    let late = report(lab.respond(lab.folder.path(), 200, |_| {}));
    assert_eq!(clamav(&late), EngineStatus::TimedOut);
    assert_eq!(late.engines[1].program_version, None);
    assert_eq!(class_of(&late), "not_examined");
    assert_eq!(notes(&late), [(ScanNoteCode::TimeLimit, 1)]);
    assert_eq!(late.overall_coverage, OverallCoverage::Incomplete);

    let report = lab.scan();
    assert_eq!(clamav(&report), EngineStatus::Ran);
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
    let health = lab.health().content_engine;
    assert_eq!(health.state, ContentEngineState::Ready);
    let identity = health.identity.unwrap();
    assert_eq!(identity.program_version, "1.5.5");
    assert_eq!(identity.signature_sources[0].identity, "version:28226");
    assert_eq!(
        report.engines[1].signature_sources,
        identity.signature_sources
    );
}

#[test]
fn progress_goes_on_while_the_engine_is_silent() {
    let lab = Lab::answering(|_, on_result| {
        thread::sleep(Duration::from_millis(3_500));
        on_result(FileResult {
            index: 0,
            outcomes: vec![CLEAN],
        });
        RunStatus::Complete
    });
    let path = lab.file("a.bin", b"text");
    let mut events = Vec::new();
    let started = Instant::now();
    report(lab.respond(&path, MAX_SCAN_DURATION_MS, |update| {
        events.push((started.elapsed(), update));
    }));
    let longest = events
        .windows(2)
        .map(|pair| pair[1].0 - pair[0].0)
        .max()
        .unwrap();
    assert!(longest < Duration::from_secs(3), "{longest:?}");
    let repeated = events
        .iter()
        .filter(|(time, _)| *time > Duration::from_millis(900))
        .count();
    assert!((2..=4).contains(&repeated), "{repeated}");
    let last = &events.last().unwrap().1;
    assert_eq!((last.files_scanned, last.bytes_scanned), (1, 4));
    assert_eq!(last.current_path.as_deref(), path.to_str());
}

#[test]
fn during_the_engine_phase_a_cancel_gives_no_report_and_the_time_limit_gives_one() {
    fn wait_for_the_end(request: &ScanRequest) -> RunStatus {
        while !request.cancellation.is_cancelled() && Instant::now() < request.deadline {
            thread::sleep(Duration::from_millis(5));
        }
        RunStatus::Incomplete(if request.cancellation.is_cancelled() {
            IncompleteReason::Cancelled
        } else {
            IncompleteReason::TimedOut
        })
    }

    let lab = Lab::answering(|request, _| wait_for_the_end(request));
    lab.file("a.bin", b"text");
    let started = Instant::now();
    let report = report(lab.respond(lab.folder.path(), 1_000, |_| {}));
    // Before the limit that the desktop named, not at it.
    assert!(started.elapsed() < Duration::from_millis(1_000));
    assert_eq!(clamav(&report), EngineStatus::TimedOut);
    assert_eq!(class_of(&report), "not_examined");
    assert!(report.coverage_issues.is_empty());
    assert_eq!(notes(&report), [(ScanNoteCode::TimeLimit, 1)]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);

    let session = lab.session.clone();
    let cancel = lab.request(AgentRequest::CancelScan(CancelScanRequest {
        scan_id: "scan-1".to_owned(),
    }));
    let canceller = thread::spawn(move || {
        thread::sleep(Duration::from_millis(300));
        session.handle(cancel)
    });
    let response = lab.respond(lab.folder.path(), MAX_SCAN_DURATION_MS, |_| {});
    assert_eq!(error(response), ErrorCode::ScanCancelled);
    assert!(matches!(
        canceller.join().unwrap().response,
        AgentResponse::CancellationRequested(answer) if answer.was_active
    ));
}

#[test]
fn a_crash_inside_the_examination_is_a_failed_scan() {
    let lab = Lab::answering(|_, _| panic!("expected in this test"));
    lab.file("a.bin", b"text");
    let response = lab.respond(lab.folder.path(), MAX_SCAN_DURATION_MS, |_| {});
    assert_eq!(error(response), ErrorCode::ScanFailed);
    assert!(lab.session.active_scans.lock().unwrap().is_empty());
}

/// Answers a run with its number, counted from one.
type Script = dyn Fn(u32, &ScanRequest, &mut dyn FnMut(FileResult)) -> (RunStatus, EngineIdentity)
    + Send
    + Sync;

/// Remembers the names of the files that every run was given.
struct ScriptedEngine {
    runs: Arc<Mutex<Vec<Vec<String>>>>,
    script: Box<Script>,
}

impl ScanEngine for ScriptedEngine {
    fn identity(&self) -> Result<EngineIdentity, IncompleteReason> {
        Ok(identity())
    }

    fn scan(&self, request: &ScanRequest, on_result: &mut dyn FnMut(FileResult)) -> RunReport {
        let name = |path: &PathBuf| path.file_name().unwrap().to_str().unwrap().to_owned();
        let number = {
            let mut runs = self.runs.lock().unwrap();
            runs.push(request.files.iter().map(name).collect());
            runs.len() as u32
        };
        let (status, identity) = (self.script)(number, request, on_result);
        RunReport {
            identity: Some(identity),
            status,
            files_requested: request.files.len(),
            files_without_result: 0,
            unrecognised_lines: 0,
            findings_cut: false,
            duration: Duration::ZERO,
            temp_cleanup_failed: false,
        }
    }
}

type Runs = Arc<Mutex<Vec<Vec<String>>>>;

/// Three files are one part, and a start costs nothing.
fn parts_of_three() -> BatchPlan {
    BatchPlan {
        target: Duration::from_millis(3),
        stretch: Duration::from_millis(3),
        bytes_per_second: u64::MAX,
        per_file: Duration::from_millis(1),
        engine_start: Duration::ZERO,
        max_failed_runs: 2,
    }
}

/// `files` files named `0.bin` and so on, examined in parts of three.
fn scripted(
    files: u32,
    script: impl Fn(u32, &ScanRequest, &mut dyn FnMut(FileResult)) -> (RunStatus, EngineIdentity)
    + Send
    + Sync
    + 'static,
) -> (Lab, Runs) {
    let mut lab = Lab::without_engine();
    let runs = Runs::default();
    let engine = ScriptedEngine {
        runs: Arc::clone(&runs),
        script: Box::new(script),
    };
    let log: LogSink = Arc::new(|_| {});
    let engine = ContentEngine::start(Arc::new(engine), EngineLimits::default(), log);
    lab.session = lab.session.with_content_engine(engine);
    lab.session.batch_plan = parts_of_three();
    for number in 0..files {
        lab.file(&format!("{number}.bin"), b"text");
    }
    (lab, runs)
}

fn all_clean(request: &ScanRequest, on_result: &mut dyn FnMut(FileResult)) {
    for index in 0..request.files.len() {
        on_result(FileResult {
            index,
            outcomes: vec![CLEAN],
        });
    }
}

fn sizes(runs: &Runs) -> Vec<usize> {
    runs.lock().unwrap().iter().map(Vec::len).collect()
}

#[test]
fn a_large_scan_goes_through_the_engine_in_parts_and_a_small_one_at_once() {
    let clean = |_, request: &ScanRequest, on_result: &mut dyn FnMut(FileResult)| {
        all_clean(request, on_result);
        (RunStatus::Complete, identity())
    };
    let (lab, runs) = scripted(8, clean);
    let mut last = None;
    let whole = report(
        lab.respond(lab.folder.path(), MAX_SCAN_DURATION_MS, |update| {
            last = Some(update);
        }),
    );
    assert_eq!(sizes(&runs), [3, 3, 2]);
    let mut names = runs.lock().unwrap().concat();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 8);
    assert_eq!(whole.coverage_counts.examined, 8);
    assert_eq!((whole.files_seen, whole.files_scanned), (8, 8));
    assert_eq!(whole.bytes_scanned, 32);
    assert_eq!(clamav(&whole), EngineStatus::Ran);
    assert_eq!(whole.overall_coverage, OverallCoverage::NoKnownGap);
    assert!(whole.scan_notes.is_empty() && whole.file_list_complete);
    let last = last.unwrap();
    assert_eq!(
        (last.files_seen, last.files_scanned, last.bytes_scanned),
        (8, 8, 32)
    );

    let (lab, runs) = scripted(3, clean);
    lab.scan();
    assert_eq!(sizes(&runs), [3]);

    // Nothing to examine still tells whether the engine works.
    let (lab, runs) = scripted(0, clean);
    let empty = lab.scan();
    assert_eq!(sizes(&runs), [0]);
    assert_eq!(clamav(&empty), EngineStatus::Ran);
}

#[test]
fn the_time_limit_keeps_the_finished_parts_and_only_the_findings_of_the_stopped_one() {
    let (lab, runs) = scripted(8, |run, request, on_result| {
        if run == 1 {
            all_clean(request, on_result);
            return (RunStatus::Complete, identity());
        }
        for (index, outcome) in [finding("Rule.A"), CLEAN].into_iter().enumerate() {
            on_result(FileResult {
                index,
                outcomes: vec![outcome],
            });
        }
        thread::sleep(request.deadline.saturating_duration_since(Instant::now()));
        (
            RunStatus::Incomplete(IncompleteReason::TimedOut),
            identity(),
        )
    });
    let report = report(lab.respond(lab.folder.path(), 2_000, |_| {}));
    assert_eq!(sizes(&runs), [3, 3]);
    assert_eq!(report.files_seen, 8);
    assert_eq!(
        report.coverage_counts,
        CoverageCounts {
            examined: 3,
            not_examined: 5,
            ..CoverageCounts::default()
        }
    );
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_name, "Rule.A");
    assert_eq!(notes(&report), [(ScanNoteCode::TimeLimit, 5)]);
    assert!(report.coverage_issues.is_empty() && report.file_list_complete);
    assert_eq!(clamav(&report), EngineStatus::TimedOut);
    assert_eq!(report.engines[1].program_version.as_deref(), Some("1.5.5"));
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn no_run_begins_that_could_not_end_in_time() {
    let (mut lab, runs) = scripted(8, |_, request, on_result| {
        all_clean(request, on_result);
        (RunStatus::Complete, identity())
    });
    lab.session.batch_plan.engine_start = Duration::from_secs(60);
    let report = report(lab.respond(lab.folder.path(), 20_000, |_| {}));
    assert_eq!(sizes(&runs), [3]);
    assert_eq!(report.coverage_counts.examined, 3);
    assert_eq!(notes(&report), [(ScanNoteCode::TimeLimit, 5)]);
    // Its one run ended properly.
    assert_eq!(clamav(&report), EngineStatus::Ran);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_file_without_time_for_the_last_look_is_not_examined() {
    let (lab, _) = scripted(1, |_, request, on_result| {
        on_result(FileResult {
            index: 0,
            outcomes: vec![finding("Rule.A")],
        });
        let end = request.deadline + Duration::from_millis(200);
        thread::sleep(end.saturating_duration_since(Instant::now()));
        (RunStatus::Complete, identity())
    });
    let report = report(lab.respond(lab.folder.path(), 1_000, |_| {}));
    assert_eq!(class_of(&report), "not_examined");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(notes(&report), [(ScanNoteCode::TimeLimit, 1)]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_crash_costs_its_part_and_a_second_one_ends_the_use_of_the_engine() {
    let crashing = |crashes: &'static [u32]| {
        scripted(11, move |run, request, on_result| {
            if crashes.contains(&run) {
                on_result(FileResult {
                    index: 0,
                    outcomes: vec![finding("Rule.A")],
                });
                return (failed(EngineFailure::ExitCode(3)), identity());
            }
            all_clean(request, on_result);
            (RunStatus::Complete, identity())
        })
    };

    let (lab, runs) = crashing(&[2]);
    let once = lab.scan();
    assert_eq!(sizes(&runs), [3, 3, 3, 2]);
    assert_eq!(once.coverage_counts.examined, 8);
    assert_eq!(once.coverage_counts.not_examined, 3);
    assert_eq!(once.findings.len(), 1);
    assert_eq!(clamav(&once), EngineStatus::Failed);
    assert!(once.scan_notes.is_empty());
    assert_eq!(once.overall_coverage, OverallCoverage::Incomplete);

    let (lab, runs) = crashing(&[1, 2, 3, 4]);
    lab.file("10.bin", b"a");
    let twice = lab.scan();
    assert_eq!(sizes(&runs), [3, 3]);
    assert_eq!(twice.coverage_counts.not_examined, 11);
    assert_eq!(notes(&twice), [(ScanNoteCode::EngineStopped, 5)]);
    // The other files were still read and compared.
    assert_eq!(twice.files_scanned, 11);
    let by_hash = |finding: &&nazar_protocol::FindingResponse| {
        finding.engine_id == EngineId::NazarHash && finding.path.ends_with("10.bin")
    };
    assert_eq!(twice.findings.iter().filter(by_hash).count(), 1);
    assert_eq!(clamav(&twice), EngineStatus::Failed);
    assert_eq!(twice.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn an_engine_that_cannot_work_is_not_started_again() {
    for status in [
        failed(EngineFailure::SignaturesNotLoaded),
        failed(EngineFailure::NoSignatures),
        RunStatus::Incomplete(IncompleteReason::EngineFilesNotTrusted),
    ] {
        let (lab, runs) = scripted(8, move |_, _, _| (status.clone(), identity()));
        let report = lab.scan();
        assert_eq!(sizes(&runs), [3]);
        assert_eq!(report.coverage_counts.not_examined, 8);
        assert_eq!(notes(&report), [(ScanNoteCode::EngineStopped, 5)]);
        assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    }
}

#[test]
fn results_with_other_signatures_are_not_mixed_in() {
    let (lab, runs) = scripted(8, |run, request, on_result| {
        let mut now = identity();
        if run > 1 {
            now.signatures[0].identity = "version:28227".to_owned();
            on_result(FileResult {
                index: 0,
                outcomes: vec![finding("Rule.A")],
            });
        } else {
            all_clean(request, on_result);
        }
        (RunStatus::Complete, now)
    });
    let report = lab.scan();
    assert_eq!(sizes(&runs), [3, 3]);
    assert_eq!(report.coverage_counts.examined, 3);
    assert_eq!(report.coverage_counts.not_examined, 5);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(
        notes(&report),
        [
            (ScanNoteCode::EngineStopped, 2),
            (ScanNoteCode::SignaturesChanged, 3)
        ]
    );
    assert_eq!(clamav(&report), EngineStatus::Failed);
    let named = &report.engines[1].signature_sources[0].identity;
    assert_eq!(named, "version:28226");
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

/// Says for a path and the number of times it was asked before whether the content is here.
struct AskedResidence<F> {
    asked: Mutex<HashMap<PathBuf, u32>>,
    is_local: F,
}

impl<F> std::fmt::Debug for AskedResidence<F> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AskedResidence")
    }
}

impl<F: Fn(&str, u32) -> bool + Send + Sync> ResidenceSource for AskedResidence<F> {
    fn of_entry(&self, entry: &fs::DirEntry) -> io::Result<Residence> {
        self.of_path(&entry.path())
    }

    fn of_path(&self, path: &Path) -> io::Result<Residence> {
        let mut asked = self.asked.lock().unwrap();
        let times = asked.entry(path.to_owned()).or_default();
        *times += 1;
        let name = path.file_name().unwrap_or_default().to_str().unwrap();
        Ok(if (self.is_local)(name, *times) {
            Residence::Local
        } else {
            Residence::CloudOnlyFile
        })
    }
}

fn place(lab: &mut Lab, is_local: impl Fn(&str, u32) -> bool + Send + Sync + 'static) {
    let source = AskedResidence {
        asked: Mutex::default(),
        is_local,
    };
    lab.session.scanner = lab.session.scanner.clone().with_residence(Arc::new(source));
}

#[test]
fn files_in_the_cloud_are_counted_and_no_engine_gets_them() {
    let (mut lab, runs) = scripted(5, |_, request, on_result| {
        all_clean(request, on_result);
        (RunStatus::Complete, identity())
    });
    place(&mut lab, |name, _| !["1.bin", "3.bin"].contains(&name));
    let part = lab.scan();
    let mut handed = runs.lock().unwrap().concat();
    handed.sort();
    assert_eq!(handed, ["0.bin", "2.bin", "4.bin"]);
    assert_eq!((part.files_seen, part.files_scanned), (3, 3));
    assert_eq!(part.coverage_counts.examined, 3);
    assert_eq!(notes(&part), [(ScanNoteCode::CloudOnlyFiles, 2)]);
    assert!(part.coverage_issues.is_empty() && part.file_list_complete);
    assert_eq!(part.overall_coverage, OverallCoverage::Unverified);

    // Chosen alone it is not read either, and the report says why there is nothing in it.
    let chosen = lab.folder.path().join("1.bin");
    let alone = report(lab.respond(&chosen, MAX_SCAN_DURATION_MS, |_| {}));
    assert_eq!((alone.files_seen, alone.files_scanned), (0, 0));
    assert_eq!(notes(&alone), [(ScanNoteCode::CloudOnlyFiles, 1)]);
    assert_eq!(alone.overall_coverage, OverallCoverage::Unverified);
}

/// The questions about one file: the listing, before it is read, before its structure is read,
/// before the engine, afterwards.
#[test]
fn a_file_that_the_provider_takes_away_meanwhile_is_left_alone_from_then_on() {
    for gone_from in 1..=5 {
        let (mut lab, runs) = scripted(0, |_, _, on_result| {
            on_result(FileResult {
                index: 0,
                outcomes: vec![finding("Rule.A")],
            });
            (RunStatus::Complete, identity())
        });
        lab.file("a.bin", b"a");
        place(&mut lab, move |name, times| {
            name != "a.bin" || times < gone_from
        });
        let report = lab.scan();
        let handed = usize::from(gone_from == 5);
        assert_eq!(sizes(&runs), [handed], "{gone_from}");
        assert_eq!((report.files_seen, report.files_scanned), (0, 0));
        assert_eq!(notes(&report), [(ScanNoteCode::CloudOnlyFiles, 1)]);
        assert_eq!(report.coverage_counts, CoverageCounts::default());
        assert!(report.coverage_issues.is_empty(), "{gone_from}");
        assert_eq!(report.overall_coverage, OverallCoverage::Unverified);
        // What was found while it was here stays true.
        let by_hash = usize::from(gone_from > 2);
        assert_eq!(report.findings.len(), by_hash + handed, "{gone_from}");
    }
}

#[test]
fn a_usb_stick_pulled_out_during_the_scan_gives_an_incomplete_report() {
    // The engine still says clean about everything, which is the worst it could do.
    let stick = Arc::new(Mutex::new(None::<PathBuf>));
    let pulled = Arc::clone(&stick);
    let (lab, runs) = scripted(0, move |number, request, on_result| {
        if number == 2 {
            fs::remove_dir_all(pulled.lock().unwrap().as_ref().unwrap()).unwrap();
        }
        all_clean(request, on_result);
        (RunStatus::Complete, identity())
    });
    let root = lab.folder.path().join("stick");
    fs::create_dir(&root).unwrap();
    *stick.lock().unwrap() = Some(root.clone());
    for number in 0..8 {
        fs::write(root.join(format!("{number}.bin")), b"text").unwrap();
    }
    let report = report(lab.respond(&root, MAX_SCAN_DURATION_MS, |_| {}));
    assert!(runs.lock().unwrap().len() >= 2);
    assert_eq!(report.files_seen, 8);
    // Only the part that was finished before.
    assert_eq!(report.coverage_counts.examined, 3);
    assert_eq!(report.coverage_counts.not_examined, 5);
    assert_eq!(report.coverage_issues.len(), 5);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);

    // Pulled out before it began: no report at all.
    let gone = lab.respond(&root, MAX_SCAN_DURATION_MS, |_| {});
    assert!(matches!(gone.response, AgentResponse::Error(_)));
}

#[test]
fn the_file_limit_and_a_listing_out_of_time_give_a_report_of_what_was_listed() {
    let clean = |_, request: &ScanRequest, on_result: &mut dyn FnMut(FileResult)| {
        all_clean(request, on_result);
        (RunStatus::Complete, identity())
    };
    let (mut lab, _) = scripted(6, clean);
    let database = ExactHashDatabase::empty_for_development();
    let limits = ScanLimits {
        max_files: 4,
        ..ScanLimits::default()
    };
    lab.session.scanner = Scanner::new(Arc::new(database), limits).unwrap();
    let cut = lab.scan();
    assert_eq!((cut.files_seen, cut.coverage_counts.examined), (4, 4));
    assert_eq!(notes(&cut), [(ScanNoteCode::FileLimit, 4)]);
    assert!(!cut.file_list_complete);
    assert_eq!(clamav(&cut), EngineStatus::Ran);
    assert_eq!(cut.overall_coverage, OverallCoverage::Incomplete);

    let (mut lab, _) = scripted(30, clean);
    place(&mut lab, |_, times| {
        if times == 1 {
            thread::sleep(Duration::from_millis(100));
        }
        true
    });
    let late = report(lab.respond(lab.folder.path(), 4_000, |_| {}));
    assert!((1..30).contains(&late.files_seen), "{}", late.files_seen);
    assert_eq!(late.coverage_counts.examined, late.files_seen);
    assert_eq!(notes(&late), [(ScanNoteCode::TimeLimit, 0)]);
    assert!(!late.file_list_complete);
    assert_eq!(late.overall_coverage, OverallCoverage::Incomplete);
}

#[cfg(not(windows))]
#[test]
fn there_is_no_quick_scan_on_this_system_and_the_answer_says_so() {
    let lab = Lab::clean();
    for (max_duration_ms, code) in [
        (1_000, ErrorCode::QuickScanUnavailable),
        (0, ErrorCode::InvalidRequest),
    ] {
        let request = lab.request(AgentRequest::ScanQuick(nazar_protocol::ScanQuickRequest {
            scan_id: "scan-1".to_owned(),
            max_duration_ms,
            expected_signature_generation: None,
        }));
        assert_eq!(error(lab.session.handle(request)), code);
    }
}
