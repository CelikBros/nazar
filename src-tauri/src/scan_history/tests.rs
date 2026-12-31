use super::{store::*, *};
use crate::agent_runtime::ScanCommandState;
use nazar_protocol::{
    ActionPolicy, CoverageCounts, CoverageIssueCode, CoverageIssueResponse, CoverageSource,
    EngineId, EngineReport, EngineStatus, ErrorCode, FindingResponse, QuickPlace, QuickPlaceReport,
    ScanNoteCode, SignatureSourceResponse,
};
use std::{
    collections::BTreeSet,
    fs,
    io::Read,
    path::Path,
    process::{Child, Command, Stdio},
    time::{Instant, SystemTime},
};

const DAY: u64 = 24 * 60 * 60;
const NOW: u64 = 1_798_700_000;
const CHILD_FOLDER: &str = "NAZAR_TEST_HISTORY_FOLDER";
const CHILD_ID: &str = "NAZAR_TEST_HISTORY_ID";

pub(crate) struct TestFolder(pub(crate) PathBuf);

impl TestFolder {
    pub(crate) fn new() -> Self {
        let mut random = [0_u8; 8];
        getrandom::fill(&mut random).unwrap();
        let path = std::env::temp_dir().join(format!("nazar-history-{}", hex::encode(random)));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn folder(&self) -> Folder {
        Folder::new(self.0.clone())
    }

    /// Another one for the same folder is another window of the program.
    pub(crate) fn window(&self) -> ScanHistory {
        let history = ScanHistory::default();
        let path = self.0.clone();
        history.open_at(move || Ok(path.clone()));
        history
    }

    pub(crate) fn names(&self) -> BTreeSet<String> {
        fs::read_dir(&self.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// Nobody can make a file in it, but those that are there can be read.
    fn refuse_new_files(&self, refuse: bool) {
        #[cfg(windows)]
        {
            // Everyone, by the number that is the same in every language.
            let rights: &[&str] = if refuse {
                &["/deny", "*S-1-1-0:(WD,AD)"]
            } else {
                &["/remove:d", "*S-1-1-0"]
            };
            let done = Command::new("icacls")
                .arg(&self.0)
                .args(rights)
                .output()
                .unwrap();
            assert!(done.status.success());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if refuse { 0o500 } else { 0o700 };
            fs::set_permissions(&self.0, fs::Permissions::from_mode(mode)).unwrap();
        }
    }
}

impl Drop for TestFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl ScanHistory {
    pub(crate) fn entries(&self) -> Vec<ScanHistoryEntry> {
        let list = self.shared.list();
        assert!(list.available);
        list.entries
    }

    pub(crate) fn result(&self, id: &str) -> Option<ScanCommandResult> {
        self.shared.record(id).unwrap().result
    }

    fn wait_for_the_disk(&self) {
        let (answer, answered) = mpsc::channel();
        self.jobs.send(Job::Settle(answer)).unwrap();
        answered.recv_timeout(Duration::from_secs(60)).unwrap();
    }
}

fn chosen(path: &str) -> ScanTarget {
    ScanTarget::Place(path.to_owned())
}

fn report() -> ScanReportResponse {
    let finding = |path: &str, engine_id| FindingResponse {
        path: path.to_owned(),
        sha256: "ab".repeat(32),
        engine_id,
        rule_name: "Test.Rule".to_owned(),
    };
    ScanReportResponse {
        target: "C:\\Örnek klasör".to_owned(),
        database_version: Some("fixture-1".to_owned()),
        database_release_sequence: Some(7),
        database_package_sha256: Some("cd".repeat(32)),
        signature_count: 42,
        files_seen: 10,
        files_scanned: 9,
        bytes_scanned: u64::MAX,
        engines: vec![EngineReport {
            id: EngineId::Clamav,
            program_version: Some("1.5.5".to_owned()),
            signature_sources: vec![SignatureSourceResponse {
                name: "daily.cvd".to_owned(),
                identity: "version:28226".to_owned(),
            }],
            signature_generation: Some(4),
            signatures_built_at: None,
            status: EngineStatus::Ran,
        }],
        coverage_counts: CoverageCounts {
            examined: 4,
            structure_verified: 3,
            coverage_unverified: 1,
            partially_examined: 1,
            not_examined: 1,
        },
        overall_coverage: OverallCoverage::Incomplete,
        findings: vec![
            finding("C:\\Örnek klasör\\a \"b\"\n\u{1}.txt", EngineId::NazarHash),
            finding("C:\\Örnek klasör\\a \"b\"\n\u{1}.txt", EngineId::Clamav),
            finding("C:\\Örnek klasör\\漢字.txt", EngineId::Clamav),
        ],
        coverage_issues: vec![CoverageIssueResponse {
            path: "C:\\Örnek klasör\\gizli.zip".to_owned(),
            source: CoverageSource::Nazar,
            code: CoverageIssueCode::EncryptedContent,
        }],
        scan_notes: vec![
            ScanNoteResponse {
                code: ScanNoteCode::TimeLimit,
                count: 1,
            },
            ScanNoteResponse {
                code: ScanNoteCode::CloudOnlyFiles,
                count: 74,
            },
        ],
        file_list_complete: false,
        scope: ScanScope::Place,
        places: Vec::new(),
        entries_without_effect: Vec::new(),
        actions: Vec::new(),
        action_policy: ActionPolicy::ReportOnly,
        report_truncated: true,
    }
}

pub(crate) fn told(state: ScanCommandState) -> ScanCommandResult {
    let completed = state == ScanCommandState::Completed;
    ScanCommandResult {
        state,
        selected_path: Some("C:\\Örnek klasör".to_owned()),
        report: completed.then(|| Box::new(report())),
        error_code: match state {
            ScanCommandState::Completed => None,
            ScanCommandState::AgentRejected => Some(ErrorCode::ScanFailed),
            ScanCommandState::CancelledByUser => Some(ErrorCode::ScanCancelled),
            ScanCommandState::TimedOut => Some(ErrorCode::ScanTimedOut),
        },
        database_trust_mode: completed.then_some(DatabaseTrustModeDto::Preview),
        development_fixture: false,
    }
}

fn number(number: u32) -> RecordId {
    RecordId::parse(&format!("{number:032x}")).unwrap()
}

fn begun(id: &RecordId, started_at: u64) -> Record {
    Record {
        id: id.to_string(),
        program_version: "0.1.0".to_owned(),
        state: RecordState::Begun,
        started_at,
        ended_at: None,
        scope: ScanScope::Place,
        selected_path: Some("C:\\Örnek klasör".to_owned()),
        development_fixture: false,
        result: None,
    }
}

fn completed(id: &RecordId, at: u64) -> Record {
    begun(id, at).ended(at, Some(told(ScanCommandState::Completed)))
}

/// As if its program had written it at that time.
fn put(folder: &Folder, record: &Record) {
    let id = RecordId::parse(&record.id).unwrap();
    let claim = folder.claim(&id).unwrap();
    claim.write(record).unwrap();
    claim.release();
    touch(folder, &id, record.ended_at.unwrap_or(record.started_at));
}

fn touch(folder: &Folder, id: &RecordId, time: u64) {
    fs::OpenOptions::new()
        .write(true)
        .open(folder.file(id, RECORD))
        .unwrap()
        .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(time))
        .unwrap();
}

fn states(folder: &Folder, now: u64) -> Vec<(String, ScanHistoryState)> {
    folder
        .list(now)
        .unwrap()
        .iter()
        .map(ScanHistoryEntry::new)
        .map(|entry| (entry.id, entry.state))
        .collect()
}

fn scan(history: &ScanHistory, result: Option<ScanCommandResult>) -> Arc<HistoryTicket> {
    let ticket = history.begin(&chosen("C:\\Örnek klasör"), false).unwrap();
    ticket.end(clock(), result);
    ticket.wait(Duration::from_secs(60));
    history.wait_for_the_disk();
    ticket
}

fn read_kept(id: &RecordId, kept: &str) -> Option<Record> {
    let folder = TestFolder::new();
    fs::write(folder.folder().file(id, RECORD), kept).unwrap();
    match folder.folder().look_at(id).unwrap().content {
        Content::Record(read) => Some(*read),
        Content::Damaged | Content::Refused => None,
    }
}

fn kept_record() -> (RecordId, Record) {
    let id = number(1);
    let mut record = completed(&id, NOW);
    record.ended_at = Some(NOW + 60);
    (id, record)
}

/// The file as this version writes it. When this test fails, scans that people have kept can no
/// longer be read: then a new record version is needed that still reads this one.
#[test]
fn a_record_of_the_present_version_stays_readable() {
    let (id, record) = kept_record();
    let kept = include_str!("record-2.txt").replace("\r\n", "\n");
    assert_eq!(record.text().unwrap(), kept);
    assert_eq!(read_kept(&id, &kept), Some(record));
}

fn quick_record() -> (RecordId, Record) {
    let (id, mut record) = kept_record();
    record.scope = ScanScope::Quick;
    record.selected_path = None;
    let result = record.result.as_mut().unwrap();
    result.selected_path = None;
    let report = result.report.as_mut().unwrap();
    report.target = String::new();
    report.scope = ScanScope::Quick;
    report.places = vec![QuickPlaceReport {
        place: QuickPlace::Downloads,
        counts: report.coverage_counts,
        not_reached: 1,
        too_large: 0,
        other_kind: 340,
        cloud_only: 74,
        without_effect: 0,
        complete: false,
    }];
    (id, record)
}

#[test]
fn a_record_of_a_quick_scan_keeps_what_was_looked_at() {
    let (id, record) = quick_record();
    let kept = include_str!("record-2-quick.txt").replace("\r\n", "\n");
    assert_eq!(record.text().unwrap(), kept);
    assert_eq!(read_kept(&id, &kept), Some(record.clone()));

    let folder = TestFolder::new();
    put(&folder.folder(), &record);
    let entry = folder.window().entries().remove(0);
    assert_eq!((entry.scope, entry.selected_path), (ScanScope::Quick, None));
}

#[test]
fn a_record_keeps_the_entries_that_start_nothing() {
    let (id, mut record) = quick_record();
    let result = record.result.as_mut().unwrap();
    let report = result.report.as_mut().unwrap();
    report.places[0].without_effect = 2;
    report.entries_without_effect = vec!["HKCU\\Run\\a".to_owned(), "HKCU\\Run\\b".to_owned()];
    assert_eq!(read_kept(&id, &record.text().unwrap()), Some(record));
}

#[test]
fn a_quick_scan_is_never_recorded_as_the_scan_of_a_place() {
    let (_, quick) = quick_record();
    let (_, place) = kept_record();
    let mixed = [
        Record {
            scope: ScanScope::Place,
            ..quick.clone()
        },
        Record {
            scope: ScanScope::Place,
            selected_path: place.selected_path.clone(),
            ..quick.clone()
        },
        Record {
            scope: ScanScope::Quick,
            ..place.clone()
        },
        Record {
            scope: ScanScope::Quick,
            selected_path: None,
            ..place.clone()
        },
        Record {
            selected_path: None,
            ..place.clone()
        },
    ];
    assert!(quick.text().is_some() && place.text().is_some());
    for record in mixed {
        assert_eq!(record.text(), None, "{record:?}");
    }
}

/// Written before a report could say anything about the whole scan.
#[test]
fn a_record_of_the_first_version_stays_readable() {
    let (id, mut record) = kept_record();
    let report = record.result.as_mut().unwrap().report.as_mut().unwrap();
    report.scan_notes.clear();
    report.file_list_complete = true;
    let kept = include_str!("record-1.txt").replace("\r\n", "\n");
    assert!(kept.starts_with("nazar-scan-record 1\n") && !kept.contains("scanNotes"));
    assert_eq!(read_kept(&id, &kept), Some(record));
}

#[test]
fn a_record_of_an_unknown_version_is_not_read() {
    let (id, record) = kept_record();
    let text = record.text().unwrap();
    let body = &text[..text.trim_end().rfind('\n').unwrap() + 1];
    for (version, readable) in [("2", true), ("3", false), ("21", false), ("", false)] {
        let body = body.replacen("record 2", &format!("record {version}"), 1);
        let text = format!("{body}{}", checksum(&body));
        assert_eq!(read_kept(&id, &text).is_some(), readable, "{version}");
    }
}

#[test]
fn every_end_is_recorded_as_it_was_told() {
    let folder = TestFolder::new();
    let history = folder.window();
    for (result, state) in [
        (
            Some(told(ScanCommandState::Completed)),
            ScanHistoryState::Completed,
        ),
        (
            Some(told(ScanCommandState::CancelledByUser)),
            ScanHistoryState::CancelledByUser,
        ),
        (
            Some(told(ScanCommandState::TimedOut)),
            ScanHistoryState::TimedOut,
        ),
        (
            Some(told(ScanCommandState::AgentRejected)),
            ScanHistoryState::AgentRejected,
        ),
        (None, ScanHistoryState::Failed),
    ] {
        let before = clock();
        let ticket = scan(&history, result.clone());
        assert_eq!(ticket.outcome(), Some(HistoryOutcome::Saved));
        let id = ticket.id().unwrap();
        let read = history.shared.record(&id).unwrap();
        // The same bytes that the interface received with the status of the scan.
        assert_eq!(
            serde_json::to_string(&read.result).unwrap(),
            serde_json::to_string(&result).unwrap()
        );
        let entry = read.entry;
        assert_eq!((&entry.id, entry.state), (&id, state));
        assert!(entry.started_at.unwrap() >= before && entry.ended_at.unwrap() <= clock());
        assert_eq!(entry.selected_path.as_deref(), Some("C:\\Örnek klasör"));
        let completed = state == ScanHistoryState::Completed;
        assert_eq!(
            entry.summary,
            completed.then_some(ScanSummaryDto {
                scope: ScanScope::Place,
                files_seen: 10,
                examined: 4,
                coverage_unverified: 1,
                overall_coverage: OverallCoverage::Incomplete,
                coverage_issue_count: 1,
                finding_count: 3,
                matched_files: 2,
                report_truncated: true,
                content_engine_status: Some(EngineStatus::Ran),
                scan_notes: report().scan_notes,
                file_list_complete: false,
            })
        );
        assert_eq!(
            entry.database_trust_mode,
            completed.then_some(DatabaseTrustModeDto::Preview)
        );
    }
    assert_eq!(history.entries().len(), 5);
    // One file per scan and nothing else.
    let names = folder.names();
    assert_eq!(names.len(), 5);
    assert!(names.iter().all(|name| name.ends_with(RECORD)));
}

#[test]
fn the_page_receives_what_was_agreed() {
    let folder = TestFolder::new();
    let history = folder.window();
    let ticket = history.begin(&chosen("C:\\Örnek"), true).unwrap();
    ticket.end(clock(), Some(told(ScanCommandState::Completed)));
    history.wait_for_the_disk();
    let id = ticket.id().unwrap();
    let list = serde_json::to_value(history.shared.list()).unwrap();
    let entry = &list["entries"][0];
    assert_eq!(
        (&list["saving"], &list["keepDays"], &list["keepScans"]),
        (&true.into(), &90.into(), &500.into())
    );
    assert_eq!(list["available"], true);
    assert_eq!(entry["id"], id);
    assert_eq!(entry["state"], "completed");
    assert_eq!(entry["developmentFixture"], true);
    assert_eq!(entry["databaseTrustMode"], "preview");
    assert_eq!(entry["programVersion"], env!("CARGO_PKG_VERSION"));
    assert_eq!(
        entry["summary"],
        serde_json::json!({
            "scope": "place",
            "filesSeen": 10, "examined": 4, "coverageUnverified": 1,
            "overallCoverage": "incomplete", "coverageIssueCount": 1, "findingCount": 3, "matchedFiles": 2,
            "reportTruncated": true, "contentEngineStatus": "ran",
            "scanNotes": [
                {"code": "time_limit", "count": 1},
                {"code": "cloud_only_files", "count": 74}
            ],
            "fileListComplete": false
        })
    );
    for (error, text) in [
        (ScanHistoryError::NotFound, "not_found"),
        (ScanHistoryError::Unreadable, "unreadable"),
        (ScanHistoryError::InUse, "in_use"),
        (ScanHistoryError::NotDeleted, "not_deleted"),
        (ScanHistoryError::SettingsNotSaved, "settings_not_saved"),
    ] {
        assert_eq!(serde_json::to_value(error).unwrap(), text);
    }
}

/// Otherwise the list would show a scan that only compared hashes like a full one.
#[test]
fn the_list_tells_whether_the_content_engine_ran() {
    let mut report = report();
    for (status, shown) in [
        (EngineStatus::Ran, "ran"),
        (EngineStatus::NotConfigured, "not_configured"),
        (EngineStatus::Unavailable, "unavailable"),
        (EngineStatus::Failed, "failed"),
        (EngineStatus::TimedOut, "timed_out"),
    ] {
        report.engines[0].status = status;
        let summary = serde_json::to_value(ScanSummaryDto::new(&report)).unwrap();
        assert_eq!(summary["contentEngineStatus"], shown);
    }
    // The other engine does not stand in for it.
    report.engines[0].id = EngineId::NazarHash;
    let summary = serde_json::to_value(ScanSummaryDto::new(&report)).unwrap();
    assert!(summary["contentEngineStatus"].is_null());
}

/// The version that made the scan, not the one that shows it.
#[test]
fn the_list_names_the_version_that_made_the_scan() {
    let folder = TestFolder::new();
    let id = number(1);
    let mut record = completed(&id, NOW);
    record.program_version = "0.0.9".to_owned();
    put(&folder.folder(), &record);
    let entry = ScanHistoryEntry::new(&folder.folder().look_at(&id).unwrap());
    assert_eq!(entry.program_version.as_deref(), Some("0.0.9"));
}

#[test]
fn a_scan_is_running_until_its_end_and_two_windows_do_not_disturb_each_other() {
    let folder = TestFolder::new();
    let (here, there) = (folder.window(), folder.window());
    let (one, two) = (
        here.begin(&chosen("C:\\one"), false).unwrap(),
        there.begin(&chosen("C:\\two"), false).unwrap(),
    );
    here.wait_for_the_disk();
    there.wait_for_the_disk();
    for window in [&here, &there] {
        let entries = window.entries();
        assert_eq!(entries.len(), 2);
        for entry in &entries {
            assert_eq!(entry.state, ScanHistoryState::Running);
            assert_eq!(entry.ended_at, None);
            assert_eq!(
                window.shared.delete(&entry.id),
                Err(ScanHistoryError::InUse)
            );
        }
        let deletion = window.shared.delete_all().unwrap();
        assert_eq!((deletion.deleted, deletion.remaining), (0, 2));
    }
    // Neither the start nor the scans of a third window touch them.
    let third = folder.window();
    scan(&third, None);

    one.end(clock(), Some(told(ScanCommandState::Completed)));
    here.wait_for_the_disk();
    let state = |id: Option<String>| there.shared.record(&id.unwrap()).unwrap().entry.state;
    assert_eq!(state(one.id()), ScanHistoryState::Completed);
    assert_eq!(state(two.id()), ScanHistoryState::Running);
    let deletion = there.shared.delete_all().unwrap();
    assert_eq!((deletion.deleted, deletion.remaining), (2, 1));
    two.end(clock(), Some(told(ScanCommandState::TimedOut)));
    there.wait_for_the_disk();
    assert_eq!(state(two.id()), ScanHistoryState::TimedOut);
}

/// Not a test of its own: the test below starts it as another program that scans.
#[test]
fn child_process_that_holds_a_record() {
    let Some(folder) = std::env::var_os(CHILD_FOLDER) else {
        return;
    };
    let id = RecordId::parse(&std::env::var(CHILD_ID).unwrap()).unwrap();
    let folder = Folder::new(folder.into());
    let claim = folder.claim(&id).unwrap();
    claim.write(&begun(&id, clock())).unwrap();
    // Killed while it writes the end.
    let end = completed(&id, clock()).text().unwrap();
    fs::write(folder.file(&id, ASIDE), &end[..end.len() / 2]).unwrap();
    println!("begun");
    std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
    drop(claim);
}

fn child(folder: &Path, id: &RecordId) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "--nocapture"])
        .arg("scan_history::tests::child_process_that_holds_a_record")
        .env(CHILD_FOLDER, folder)
        .env(CHILD_ID, id.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn a_scan_whose_program_was_killed_is_interrupted() {
    let folder = TestFolder::new();
    let store = folder.folder();
    let (killed, living) = (number(1), number(2));
    let mut processes = [&killed, &living].map(|id| child(&folder.0, id));
    let started = Instant::now();
    // The first record is written aside too, so only what lies there after it is the end.
    let begun = |id| store.file(id, RECORD).exists() && store.file(id, ASIDE).exists();
    while !(begun(&killed) && begun(&living)) {
        assert!(started.elapsed() < Duration::from_secs(60));
        thread::sleep(Duration::from_millis(20));
    }
    let state = |id: &RecordId| ScanHistoryEntry::new(&store.look_at(id).unwrap()).state;
    assert_eq!(state(&killed), ScanHistoryState::Running);
    processes[0].kill().unwrap();
    processes[0].wait().unwrap();

    // The system may need a moment to release the lock.
    let killed_at = Instant::now();
    while state(&killed) == ScanHistoryState::Running {
        assert!(killed_at.elapsed() < Duration::from_secs(60));
        thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(state(&killed), ScanHistoryState::Interrupted);
    assert_eq!(state(&living), ScanHistoryState::Running);
    // The next start of the program tidies up behind the killed one only.
    folder.window().wait_for_the_disk();
    assert_eq!(state(&killed), ScanHistoryState::Interrupted);
    assert_eq!(state(&living), ScanHistoryState::Running);
    let [killed_record, record, lock, aside] = [
        store.file(&killed, RECORD),
        store.file(&living, RECORD),
        store.file(&living, LOCK),
        store.file(&living, ASIDE),
    ]
    .map(|path| path.file_name().unwrap().to_str().unwrap().to_owned());
    assert_eq!(
        folder.names(),
        BTreeSet::from([killed_record, record, lock, aside])
    );
    assert_eq!(store.remove(&killed), Removal::Removed);
    assert_eq!(store.remove(&living), Removal::Held);

    drop(processes[1].stdin.take());
    processes[1].wait().unwrap();
}

#[test]
fn a_damaged_or_unknown_record_is_shown_as_unreadable_and_can_be_deleted() {
    let id = number(1);
    let good = completed(&id, NOW).text().unwrap();
    let resealed = |change: &dyn Fn(&str) -> String| {
        let body = change(&good[..good.trim_end().rfind('\n').unwrap() + 1]);
        let digest = {
            use sha2::{Digest, Sha256};
            hex::encode(Sha256::digest(&body))
        };
        format!("{body}sha256 {digest}\n").into_bytes()
    };
    assert_eq!(resealed(&|body| body.to_owned()), good.as_bytes());
    let mut too_large = good.clone().into_bytes();
    too_large.resize(MAX_RECORD_BYTES as usize + 1, b' ');
    for (case, content) in [
        ("empty", Vec::new()),
        ("zeros", vec![0; good.len()]),
        ("cut in the title", good.as_bytes()[..9].to_vec()),
        ("cut", good.as_bytes()[..good.len() - 1].to_vec()),
        (
            "one digit",
            good.replace("\"filesSeen\":10", "\"filesSeen\":11")
                .into_bytes(),
        ),
        ("more", format!("{good}\n").into_bytes()),
        ("not text", [good.as_bytes(), &[0xff]].concat()),
        ("too large", too_large),
        (
            "another version",
            resealed(&|body| body.replacen("record 2", "record 3", 1)),
        ),
        (
            "an unknown field",
            resealed(&|body| body.replacen("{\"id\"", "{\"new\":1,\"id\"", 1)),
        ),
        (
            "of another scan",
            resealed(&|body| body.replacen("0001\"", "0002\"", 1)),
        ),
        (
            "completed without a report",
            resealed(&|body| {
                let (start, rest) = body.split_once("\"report\":").unwrap();
                let end = rest.find(",\"errorCode\"").unwrap();
                format!("{start}\"report\":null{}", &rest[end..])
            }),
        ),
        (
            "cancelled with a report",
            resealed(&|body| body.replace("\"completed\"", "\"cancelled_by_user\"")),
        ),
    ] {
        let folder = TestFolder::new();
        let file = folder.folder().file(&id, RECORD);
        fs::write(&file, &content).unwrap();
        let history = folder.window();
        history.wait_for_the_disk();
        let entries = history.entries();
        assert_eq!(entries.len(), 1, "{case}");
        let entry = serde_json::to_value(&entries[0]).unwrap();
        assert_eq!(entry["state"], "unreadable", "{case}");
        for field in [
            "startedAt",
            "endedAt",
            "selectedPath",
            "programVersion",
            "summary",
        ] {
            assert!(entry[field].is_null(), "{case}: {field}");
        }
        assert_eq!(
            history.shared.record(&id.to_string()).unwrap_err(),
            ScanHistoryError::Unreadable,
            "{case}"
        );
        assert_eq!(fs::read(&file).unwrap(), content, "{case}");
        history.shared.delete(&id.to_string()).unwrap();
        assert!(folder.names().is_empty(), "{case}");
    }
}

#[test]
fn foreign_files_and_links_are_neither_read_nor_deleted() {
    let folder = TestFolder::new();
    let outside = TestFolder::new();
    let store = folder.folder();
    // A real record, but it lies somewhere else.
    let linked = number(1);
    put(&outside.folder(), &completed(&linked, NOW - 1000 * DAY));
    let target = outside.folder().file(&linked, RECORD);
    let link = store.file(&linked, RECORD);
    #[cfg(unix)]
    let has_link = std::os::unix::fs::symlink(&target, &link).is_ok();
    // Needs developer mode or administrator rights.
    #[cfg(windows)]
    let has_link = std::os::windows::fs::symlink_file(&target, &link).is_ok();
    if !has_link {
        println!("not run with a link: this account may not make one");
    }

    // Everybody may make a junction, and it is a link as well.
    #[cfg(windows)]
    assert!(
        Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(store.file(&number(6), RECORD))
            .arg(&outside.0)
            .stdout(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside.0, store.file(&number(6), RECORD)).unwrap();

    let mut foreign = vec![
        store.file(&number(2), RECORD),
        store.file(&number(3), ASIDE),
        store.file(&number(4), LOCK),
        folder.0.join("scan-1.record"),
        folder
            .0
            .join("scan-0000000000000000000000000000000A.record"),
        folder.0.join("notes.txt"),
    ];
    for file in &foreign {
        fs::write(file, "somebody's notes\n").unwrap();
    }
    let directory = store.file(&number(5), RECORD);
    fs::create_dir(&directory).unwrap();
    foreign.push(directory);
    let names = folder.names();

    let history = folder.window();
    history.wait_for_the_disk();
    assert!(history.entries().is_empty());
    for id in [&linked, &number(2), &number(5), &number(6)] {
        let id = id.to_string();
        assert_eq!(
            history.shared.record(&id).unwrap_err(),
            ScanHistoryError::NotFound
        );
        assert_eq!(history.shared.delete(&id), Err(ScanHistoryError::NotFound));
    }
    let deletion = history.shared.delete_all().unwrap();
    assert_eq!((deletion.deleted, deletion.remaining), (0, 0));
    store.prune(NOW + 1000 * DAY, None);
    assert_eq!(folder.names(), names);
    assert!(target.exists());
}

#[test]
fn an_id_from_the_page_is_no_path() {
    let folder = TestFolder::new();
    let history = folder.window();
    let good = scan(&history, None).id().unwrap();
    let names = folder.names();
    for id in [
        "",
        "..",
        "../settings",
        "..\\settings",
        "C:\\Windows\\win.ini",
        "\\\\server\\share",
        &good[1..],
        &format!("{good}0"),
        &format!("{good}.record"),
        &format!("../{good}"),
        &format!("{}*", &good[1..]),
        &format!("{}:", &good[1..]),
        &format!("{}\0", &good[1..]),
        &format!("{}ı", &good[2..]),
        "ABCDEFABCDEFABCDEFABCDEFABCDEFAB",
        "00000000000000000000000000000000",
    ] {
        assert_eq!(
            history.shared.record(id).unwrap_err(),
            ScanHistoryError::NotFound,
            "{id:?}"
        );
        assert_eq!(
            history.shared.delete(id),
            Err(ScanHistoryError::NotFound),
            "{id:?}"
        );
    }
    assert_eq!(folder.names(), names);
    history.shared.delete(&good).unwrap();
    assert_eq!(
        history.shared.delete(&good),
        Err(ScanHistoryError::NotFound)
    );
}

#[test]
fn records_are_kept_for_ninety_days() {
    let folder = TestFolder::new();
    let store = folder.folder();
    let (old, young, interrupted, damaged) = (number(1), number(2), number(3), number(4));
    put(&store, &completed(&old, NOW));
    put(&store, &completed(&young, NOW + 10 * DAY));
    put(&store, &begun(&interrupted, NOW));
    fs::write(store.file(&damaged, RECORD), "nazar-scan-record 1\n").unwrap();
    touch(&store, &damaged, NOW);
    let left = |now: u64| {
        store.prune(now, None);
        states(&store, now).len()
    };
    // Used every day: gone after exactly 90 days.
    for day in 0..90 {
        assert_eq!(left(NOW + day * DAY), 4, "{day}");
    }
    assert_eq!(left(NOW + 90 * DAY), 1);
    assert_eq!(states(&store, NOW + 90 * DAY)[0].0, young.to_string());

    // Not used for a long time: gone with the second look, a day after the first.
    let late = NOW + 400 * DAY;
    assert_eq!(left(late), 1);
    assert_eq!(left(late + DAY - 1), 1);
    assert_eq!(left(late + DAY), 0);
}

#[test]
fn at_most_five_hundred_are_kept_and_a_running_one_always() {
    let folder = TestFolder::new();
    let store = folder.folder();
    let running = store.claim(&number(9999)).unwrap();
    running.write(&begun(&number(9999), NOW - DAY)).unwrap();
    for scan in 0..KEEP_SCANS as u32 + 3 {
        put(
            &store,
            &begun(&number(scan), NOW + u64::from(scan)).ended(NOW + 1000, None),
        );
    }
    store.prune(NOW + 2000, None);
    let kept = states(&store, NOW + 2000);
    assert_eq!(kept.len(), KEEP_SCANS + 1);
    assert_eq!(kept[0].0, number(KEEP_SCANS as u32 + 2).to_string());
    assert_eq!(kept[KEEP_SCANS - 1].0, number(3).to_string());
    assert_eq!(kept[KEEP_SCANS].1, ScanHistoryState::Running);
    running.release();
}

#[test]
fn a_clock_that_was_wrong_deletes_nothing_early_and_keeps_nothing_for_ever() {
    let year = 365 * DAY;
    // The clock runs ahead for an hour: every record looks old, and none goes.
    let folder = TestFolder::new();
    let store = folder.folder();
    let (before, ahead, after) = (number(1), number(2), number(3));
    put(&store, &completed(&before, NOW));
    let wrong = NOW + 10 * year;
    put(&store, &completed(&ahead, wrong));
    store.prune(wrong, None);
    store.prune(wrong + 3600, None);
    assert_eq!(states(&store, wrong + 3600).len(), 2);

    // Right again: the record from the future does not hide the newest scan.
    let now = NOW + DAY;
    store.prune(now, None);
    put(&store, &completed(&after, now + 60));
    let order: Vec<_> = states(&store, now + 120)
        .into_iter()
        .map(|(id, _)| id)
        .collect();
    assert_eq!(order, [&after, &ahead, &before].map(ToString::to_string));
    // Each goes in its time, the one from the future 90 days after it was first seen so.
    let left = |day: u64| {
        store.prune(NOW + day * DAY, None);
        states(&store, NOW + day * DAY).len()
    };
    assert_eq!(left(89), 3);
    assert_eq!(left(90), 2);
    assert_eq!(left(91), 1);
    assert_eq!(left(92), 0);

    // The clock was set back: records of yesterday lie in the future and stay.
    put(&store, &completed(&before, NOW));
    let back = NOW - 20 * year;
    store.prune(back, None);
    store.prune(back + 89 * DAY, None);
    assert_eq!(states(&store, back + 89 * DAY).len(), 1);
    store.prune(back + 90 * DAY, None);
    assert!(states(&store, back + 90 * DAY).is_empty());
}

/// The clock was behind when these were written, and is right when they are looked at.
#[test]
fn a_record_that_is_too_old_at_its_first_look_is_kept_as_long_as_a_new_one() {
    let folder = TestFolder::new();
    let store = folder.folder();
    let (ended, interrupted, seen) = (number(1001), number(1002), number(1003));
    let years_behind = NOW - 5 * 365 * DAY;
    // This one was looked at while it was young, so its date is right.
    put(&store, &completed(&seen, NOW - 200 * DAY));
    store.prune(NOW - 190 * DAY, None);
    put(&store, &completed(&ended, years_behind));
    put(&store, &begun(&interrupted, years_behind));
    // Fills all places together with the two.
    for scan in 0..KEEP_SCANS as u32 - 2 {
        put(&store, &completed(&number(scan), NOW - 3 * DAY));
    }
    let left = |now: u64| -> Vec<String> {
        store.prune(now, None);
        let mut left: Vec<_> = states(&store, now).into_iter().map(|(id, _)| id).collect();
        left.retain(|id| {
            [&ended, &interrupted, &seen]
                .iter()
                .any(|it| it.to_string() == *id)
        });
        left.sort();
        left
    };
    let both = [&ended, &interrupted].map(ToString::to_string);
    assert_eq!(left(NOW), both);
    // Newer scans take the places of older ones, not of these.
    for scan in 0..100 {
        put(&store, &completed(&number(2000 + scan), NOW + DAY));
    }
    assert_eq!(left(NOW + DAY), both);
    assert_eq!(states(&store, NOW + DAY).len(), KEEP_SCANS);
    assert_eq!(left(NOW + 45 * DAY), both);
    assert_eq!(left(NOW + 90 * DAY - 1), both);
    assert!(left(NOW + 90 * DAY).is_empty());
}

#[test]
fn a_record_is_not_pruned_in_the_step_that_wrote_it() {
    let folder = TestFolder::new();
    let store = folder.folder();
    let now = clock();
    for scan in 0..KEEP_SCANS as u32 {
        put(&store, &completed(&number(scan), now - 60));
    }
    let history = folder.window();
    let ticket = history.begin(&chosen("C:\\one"), false).unwrap();
    ticket.end(now - 5 * 365 * DAY, Some(told(ScanCommandState::Completed)));
    ticket.wait(Duration::from_secs(60));
    history.wait_for_the_disk();
    let id = ticket.id().expect("saved");
    let is_there = |now: u64| states(&store, now).iter().any(|(there, _)| *there == id);
    assert!(is_there(now));
    assert_eq!(states(&store, now).len(), KEEP_SCANS);

    // And it was judged in that step: its 90 days count from there.
    for day in [0, 2, 89] {
        store.prune(now + day * DAY, None);
        assert!(is_there(now + day * DAY), "{day}");
    }
    store.prune(now + 91 * DAY, None);
    assert!(!is_there(now + 91 * DAY));
}

#[test]
fn a_folder_that_refuses_files_costs_the_record_only() {
    let folder = TestFolder::new();
    let history = folder.window();
    let good = scan(&history, None).id().unwrap();
    let ticket = history.begin(&chosen("C:\\one"), false).unwrap();
    history.wait_for_the_disk();
    folder.refuse_new_files(true);
    if fs::write(folder.0.join("probe"), "").is_ok() {
        folder.refuse_new_files(false);
        println!("not run: this account may write everywhere");
        return;
    }
    // Refused at the end of one scan and from the start of another.
    ticket.end(clock(), Some(told(ScanCommandState::Completed)));
    let second = scan(&history, Some(told(ScanCommandState::Completed)));
    let written = history.shared.set_saving(false);
    folder.refuse_new_files(false);
    for ticket in [&ticket, &second] {
        assert_eq!(ticket.outcome(), Some(HistoryOutcome::NotSaved));
        assert_eq!(ticket.id(), None);
    }
    let entries = history.entries();
    assert!(entries.iter().any(|entry| entry.id == good));
    // Where not even the beginning could be removed, it may look worse than it was, never better.
    assert!(entries.len() <= 2);
    assert!(
        entries
            .iter()
            .filter(|entry| entry.id != good)
            .all(|entry| entry.state == ScanHistoryState::Interrupted)
    );

    // Switched off counts here although it could not be written, but not in another window.
    assert_eq!(written, Err(ScanHistoryError::SettingsNotSaved));
    assert!(!history.shared.list().saving);
    assert_eq!(scan(&history, None).outcome(), Some(HistoryOutcome::Off));
    assert!(folder.window().shared.list().saving);
    history.shared.set_saving(true).unwrap();
    assert_eq!(scan(&history, None).outcome(), Some(HistoryOutcome::Saved));
}

#[test]
fn without_a_folder_the_history_says_so() {
    let missing = ScanHistory::default();
    missing.open_at(|| Err("no place".to_owned()));
    let gone = ScanHistory::default();
    let folder = TestFolder::new();
    let path = folder.0.join("gone");
    gone.open_at(move || Ok(path.clone()));
    for history in [missing, gone] {
        assert_eq!(
            scan(&history, Some(told(ScanCommandState::Completed))).outcome(),
            Some(HistoryOutcome::NotSaved)
        );
        let list = history.shared.list();
        assert!(!list.available && list.entries.is_empty());
        assert_eq!(
            history.shared.delete_all(),
            Err(ScanHistoryError::NotDeleted)
        );
        assert_eq!(
            history.shared.set_saving(true),
            Err(ScanHistoryError::SettingsNotSaved)
        );
    }
}

#[test]
fn switched_off_nothing_new_is_written_and_the_old_stays() {
    let folder = TestFolder::new();
    let history = folder.window();
    let old = scan(&history, None).id().unwrap();
    let running = history.begin(&chosen("C:\\one"), false).unwrap();
    history.wait_for_the_disk();
    assert_eq!(history.entries().len(), 2);

    // In another window; the setting at the end of a scan decides.
    folder.window().shared.set_saving(false).unwrap();
    running.end(clock(), Some(told(ScanCommandState::Completed)));
    running.wait(Duration::from_secs(60));
    let next = scan(&history, Some(told(ScanCommandState::Completed)));
    for ticket in [&running, &next] {
        assert_eq!(ticket.outcome(), Some(HistoryOutcome::Off));
        assert_eq!(ticket.id(), None);
    }
    let list = history.shared.list();
    assert!(!list.saving && list.available);
    assert_eq!(list.entries.len(), 1);
    assert_eq!(list.entries[0].id, old);
    assert_eq!(folder.names().len(), 2);

    history.shared.set_saving(true).unwrap();
    assert!(folder.window().shared.list().saving);
    assert_eq!(scan(&history, None).outcome(), Some(HistoryOutcome::Saved));

    // Somebody has changed a setting that is damaged, so nothing is kept.
    fs::write(folder.0.join("settings"), "nazar-scan-history 1\nsaving").unwrap();
    assert!(!history.shared.list().saving);
    assert_eq!(scan(&history, None).outcome(), Some(HistoryOutcome::Off));
}

#[test]
fn deleting_everything_leaves_a_running_scan() {
    let folder = TestFolder::new();
    let history = folder.window();
    for _ in 0..3 {
        scan(&history, Some(told(ScanCommandState::Completed)));
    }
    let running = history.begin(&chosen("C:\\one"), false).unwrap();
    history.wait_for_the_disk();
    let deletion = history.shared.delete_all().unwrap();
    assert_eq!((deletion.deleted, deletion.remaining), (3, 1));
    let entries = history.entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(Some(&entries[0].id), running.id().as_ref());
    running.end(clock(), Some(told(ScanCommandState::Completed)));
    history.wait_for_the_disk();
    assert_eq!(running.outcome(), Some(HistoryOutcome::Saved));
    let deletion = history.shared.delete_all().unwrap();
    assert_eq!((deletion.deleted, deletion.remaining), (1, 0));
    assert!(folder.names().is_empty());
}

#[test]
fn a_record_that_would_be_too_large_is_not_written() {
    let folder = TestFolder::new();
    let history = folder.window();
    let mut result = told(ScanCommandState::Completed);
    let report = result.report.as_mut().unwrap();
    report.target = "a".repeat(MAX_RECORD_BYTES as usize);
    assert_eq!(
        scan(&history, Some(result)).outcome(),
        Some(HistoryOutcome::NotSaved)
    );
    assert!(folder.names().is_empty());
}

#[test]
fn an_end_that_comes_right_before_the_exit_is_written() {
    let folder = TestFolder::new();
    let history = folder.window();
    let ticket = history.begin(&chosen("C:\\one"), false).unwrap();
    ticket.end(clock(), Some(told(ScanCommandState::Completed)));
    history.settle(Duration::from_secs(60));
    assert_eq!(ticket.outcome(), Some(HistoryOutcome::Saved));
    // Never opened, so nobody would answer.
    let started = Instant::now();
    ScanHistory::default().settle(Duration::from_secs(60));
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[test]
fn nothing_that_is_logged_names_a_path() {
    let folder = TestFolder::new();
    let ticket = folder
        .window()
        .begin(&chosen("C:\\Users\\somebody"), false)
        .unwrap();
    assert!(!format!("{ticket:?}").contains("somebody"));
}
