//! Scans through the whole session with an engine that answers what the test tells it to.

use crate::AgentSession;
use crate::content_engine::{ContentEngine, LogSink};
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
    RequestEnvelope, ResponseEnvelope, ScanPathRequest, ScanProgressResponse, ScanReportResponse,
};
use nazar_threat_db::{ExactHashDatabase, ExactHashRecord, SourceReference};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::{TempDir, tempdir};
use zips::{end_record, item, parts, zip};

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
fn an_unfinished_run_leaves_files_without_result_not_examined() {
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
            RunStatus::Incomplete(IncompleteReason::TimedOut),
            EngineStatus::TimedOut,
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
                examined: 1,
                not_examined: 1,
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
    assert_eq!(class_of(&report), "examined");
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

    // Too little time for the check: the same answer as for any other scan out of time.
    let response = lab.respond(lab.folder.path(), 100, |_| {});
    assert_eq!(error(response), ErrorCode::ScanTimedOut);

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
fn cancel_and_timeout_during_the_engine_phase_give_no_report() {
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
    let response = lab.respond(lab.folder.path(), 400, |_| {});
    assert_eq!(error(response), ErrorCode::ScanTimedOut);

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
