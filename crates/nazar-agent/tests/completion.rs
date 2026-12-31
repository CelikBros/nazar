//! Stage 2 gate: an examination that was not complete is never reported as complete.
//! 2. aşama kapısı: tam olmayan bir inceleme hiçbir zaman tam diye bildirilmez.
//!
//! Everything here goes through the Agent process and its IPC and uses the real ClamAV, so each
//! test prints a note and returns unless `NAZAR_CLAMAV_ENGINE_DIR` and `NAZAR_CLAMAV_DB_DIR` are
//! set. There is a pinned engine only for Windows. All samples are harmless texts of our own; the
//! password of the protected ones is `nazar`.
//!
//! Names beginning with `known_limit` state a gap that is documented and not noticed today. They
//! do not say that it is right: when one fails because the gap is noticed, that is an improvement.

#![cfg(windows)]

use common::{Agent, MARKED, RealEngine, SIGNATURES};
use engine_process::EngineProcess;
use nazar_protocol::{
    AgentResponse, ContentEngineState, CoverageCounts, CoverageIssueCode, CoverageSource, EngineId,
    EngineStatus, ErrorCode, MAX_SCAN_DURATION_MS, OverallCoverage, ScanNoteCode, ScanNoteResponse,
    ScanReportResponse,
};
use std::fs::{self, File};
use std::io::Write;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};
use zips::{Item, item, zip};

mod common;
#[path = "common/engine_process.rs"]
mod engine_process;
#[path = "../../nazar-coverage/tests/common/mod.rs"]
mod zips;

const ENCRYPTED: &[u8] = include_bytes!("../../nazar-engine/tests/fixtures/encrypted.zip");
const ENCRYPTED_BESIDE_MARKER: &[u8] =
    include_bytes!("../../nazar-engine/tests/fixtures/encrypted-beside-marker.zip");
const ENCRYPTED_7Z: &[u8] = include_bytes!("fixtures/encrypted.7z");
const ENCRYPTED_NAMES_7Z: &[u8] = include_bytes!("fixtures/encrypted-names.7z");
const MARKED_7Z: &[u8] = include_bytes!("fixtures/marked.7z");
const MARKED_DEFLATED: &[u8] = include_bytes!("fixtures/marked-deflated.zip");
const MARKED_LZMA: &[u8] = include_bytes!("fixtures/marked-lzma.zip");
/// Holds the marker, but the compressed bytes were altered.
const DAMAGED_DATA: &[u8] = include_bytes!("fixtures/damaged-data.zip");
/// Finds the text beside the encrypted entry of `ENCRYPTED_BESIDE_MARKER`.
const HASH_SIGNATURES: &str =
    "d4c9b69a140975a01cb85cf5a75a4f1dcee2135f061584e024426e7935d6790c:824:Nazar.Test.Marker\n";
const BODY_RULE: &str = "Nazar.Test.Body.UNOFFICIAL";
const NO_LIMIT: Duration = Duration::from_millis(MAX_SCAN_DURATION_MS);
const MIB: usize = 1024 * 1024;

use CoverageIssueCode as Code;
use CoverageSource::{Clamav, Nazar};

/// Loading the official signatures takes about 1 GB of memory: one such test at a time.
fn official_signatures_in_use() -> MutexGuard<'static, ()> {
    static IN_USE: Mutex<()> = Mutex::new(());
    IN_USE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn agent_with_test_signatures(real: &RealEngine) -> Agent {
    real.agent(real.root.path().join("signatures").into())
}

fn issues(report: &ScanReportResponse, path: &str) -> Vec<(CoverageSource, Code)> {
    report
        .coverage_issues
        .iter()
        .filter(|issue| issue.path == path)
        .map(|issue| (issue.source, issue.code))
        .collect()
}

fn rules<'a>(report: &'a ScanReportResponse, path: &str) -> Vec<&'a str> {
    report
        .findings
        .iter()
        .filter(|finding| finding.path == path)
        .map(|finding| finding.rule_name.as_str())
        .collect()
}

fn engine_status(report: &ScanReportResponse) -> EngineStatus {
    assert_eq!(report.engines[1].id, EngineId::Clamav);
    report.engines[1].status
}

#[track_caller]
fn notes(report: &ScanReportResponse) -> Vec<(ScanNoteCode, u64)> {
    let of = |note: &ScanNoteResponse| (note.code, note.count);
    report.scan_notes.iter().map(of).collect()
}

fn completed(response: AgentResponse) -> ScanReportResponse {
    match response {
        AgentResponse::ScanCompleted(report) => report,
        other => panic!("expected a report, got {other:?}"),
    }
}

#[track_caller]
fn error(response: AgentResponse) -> ErrorCode {
    match response {
        AgentResponse::Error(error) => error.code,
        other => panic!("expected an error, got {other:?}"),
    }
}

/// `size` zero bytes and then `tail`, as a real Deflate stream that needs no compressor: fixed
/// codes and matches of 258 bytes at distance 1.
fn deflated_zeros(size: usize, tail: &[u8]) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    let mut filled = 0;
    let mut put = |code: u32, length: u32| {
        for position in (0..length).rev() {
            if filled % 8 == 0 {
                bytes.push(0);
            }
            *bytes.last_mut().unwrap() |= u8::from(code >> position & 1 == 1) << (filled % 8);
            filled += 1;
        }
    };
    put(0b110, 3); // last block, fixed codes
    put(0x30, 8); // one zero byte
    let matches = size / 258;
    for _ in 0..matches {
        put(0b1100_0101, 8);
        put(0, 5);
    }
    for byte in tail {
        assert!(*byte < 144);
        put(0x30 + u32::from(*byte), 8);
    }
    put(0, 7);
    (bytes, 1 + matches * 258 + tail.len())
}

/// An entry of `size` zero bytes with the marker at its end.
fn large_entry(size: usize) -> Item {
    let (data, real_size) = deflated_zeros(size, MARKED);
    item("large.bin", &data)
        .method(8)
        .declared_size(u32::try_from(real_size).unwrap())
}

/// Stays below every limit, but keeps the engine busy for a while.
fn slow_archive() -> Vec<u8> {
    let entry = large_entry(95 * MIB);
    zip(&[entry.clone(), entry.clone(), entry])
}

#[test]
fn archives_with_a_gap_are_never_examined_and_keep_their_findings() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    fs::write(
        real.root.path().join("signatures/nazar.hsb"),
        HASH_SIGNATURES,
    )
    .unwrap();
    let nested = zip(&[item("inner.zip", ENCRYPTED)]);
    let twice_nested = zip(&[item("middle.zip", &nested)]);
    let deep = (0..20).fold(MARKED_DEFLATED.to_vec(), |inner, _| {
        zip(&[item("inner.zip", &inner)])
    });
    let empty_files: Vec<Item> = (0..10_050)
        .map(|number| item(&number.to_string(), b""))
        .collect();
    let too_many = zip(&[item("inner.zip", &zip(&empty_files))]);

    let encrypted = (Clamav, Code::EncryptedContent);
    let limit = (Clamav, Code::LimitExceeded);
    type Row<'a> = (
        &'a str,
        &'a [u8],
        &'a [(CoverageSource, Code)],
        &'a [&'a str],
    );
    let rows: [Row; 9] = [
        ("protected zip in a zip.zip", &nested, &[encrypted], &[]),
        ("two levels down.zip", &twice_nested, &[encrypted], &[]),
        ("protected.7z", ENCRYPTED_7Z, &[encrypted], &[]),
        ("protected names.7z", ENCRYPTED_NAMES_7Z, &[encrypted], &[]),
        (
            "marker beside protected.zip",
            ENCRYPTED_BESIDE_MARKER,
            &[(Nazar, Code::EncryptedContent), encrypted],
            &["Nazar.Test.Marker.UNOFFICIAL"],
        ),
        // The marker in it is not found, and the gap says why.
        (
            "lzma.zip",
            MARKED_LZMA,
            &[(Nazar, Code::UnsupportedCompression)],
            &[],
        ),
        ("deep nesting.zip", &deep, &[limit], &[]),
        ("too many files inside.zip", &too_many, &[limit], &[]),
        // Not a gap: shows that a marker inside a compressed entry is found at all.
        ("marked.zip", MARKED_DEFLATED, &[], &[BODY_RULE]),
    ];
    let paths: Vec<String> = rows
        .iter()
        .map(|(name, content, ..)| real.file(name, content))
        .collect();
    // Nazar does not open 7z: the engine finds the marker, and the rest stays unverified.
    let open_7z = real.file("marked.7z", MARKED_7Z);

    let agent = agent_with_test_signatures(&real);
    let (report, _) = agent.scan(&real.files());
    for ((name, _, expected, found), path) in rows.iter().zip(&paths) {
        assert_eq!(issues(&report, path), *expected, "{name}");
        assert_eq!(rules(&report, path), *found, "{name}");
    }
    assert_eq!(issues(&report, &open_7z), []);
    assert_eq!(rules(&report, &open_7z), [BODY_RULE]);
    assert_eq!(engine_status(&report), EngineStatus::Ran);
    assert_eq!(
        report.coverage_counts,
        CoverageCounts {
            structure_verified: 1,
            coverage_unverified: 1,
            partially_examined: 8,
            ..CoverageCounts::default()
        }
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);

    // The 7z file alone is enough to keep the best level away.
    let (report, _) = agent.scan(Path::new(&open_7z));
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);
}

/// Documented under "What it cannot see": the marker is in every one of these files, nobody
/// finds it and nobody says so. The class must at least not be `examined`.
#[test]
fn known_limit_gaps_inside_a_sound_archive_are_not_noticed() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let over = large_entry(101 * MIB);
    let lying = over.clone().declared_size(10);
    let names = [
        real.file("damaged data.zip", DAMAGED_DATA),
        real.file("lzma inside.zip", &zip(&[item("inner.zip", MARKED_LZMA)])),
        real.file(
            "member over the limit inside.zip",
            &zip(&[item("inner.zip", &zip(&[over]))]),
        ),
        real.file("false size.zip", &zip(&[lying])),
    ];
    let agent = agent_with_test_signatures(&real);
    let (report, _) = agent.scan(&real.files());
    assert_eq!(report.coverage_counts.examined, 0);
    assert_eq!(report.coverage_counts.structure_verified, 4);
    for path in &names {
        assert_eq!(issues(&report, path), [], "{path}");
        assert_eq!(rules(&report, path), [""; 0], "{path}");
    }
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
}

/// Documented under "Unknown formats": neither Nazar nor the engine knows this container.
#[test]
fn known_limit_an_unknown_container_counts_as_examined() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let ace = [b"\0\0\x31\0\0\0\0**ACE**".as_slice(), &[0; 60]].concat();
    real.file("archive.ace", &ace);
    let (report, _) = agent_with_test_signatures(&real).scan(&real.files());
    assert_eq!(report.coverage_counts.examined, 1);
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
}

#[test]
fn a_time_limit_during_the_engine_run_gives_a_report_without_examined_files() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let _in_use = official_signatures_in_use();
    let path = real.file("clean.txt", b"ordinary text");
    let agent = real.agent(real.official_signatures.clone());
    assert_eq!(agent.checked_health().state, ContentEngineState::Ready);

    // Long enough for the engine to be started on a busy computer, and far shorter than the engine
    // needs for its signatures.
    let limit = Duration::from_secs(8);
    thread::scope(|scope| {
        let scan = scope.spawn(|| {
            let started = Instant::now();
            let response = agent.ask("scan-1", Path::new(&path), limit, |_| {});
            (response, started.elapsed())
        });
        let engine = EngineProcess::wait_for_scan(&agent, &real);
        let (response, took) = scan.join().unwrap();
        assert!(took < limit + Duration::from_secs(4));
        assert!(!engine.is_running());
        let report = completed(response);
        assert_eq!(engine_status(&report), EngineStatus::TimedOut);
        assert_eq!((report.files_seen, report.files_scanned), (1, 1));
        assert_eq!(report.coverage_counts.not_examined, 1);
        assert_eq!(notes(&report), [(ScanNoteCode::TimeLimit, 1)]);
        assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    });
    assert_eq!(EngineProcess::count(&agent), 0);
    assert!(real.no_temporary_files_left());
}

/// With the only mark of the three that an ordinary program may set. The file is held so that
/// every opening would fail and show as a gap.
#[test]
fn a_file_marked_as_lying_elsewhere_is_left_alone() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    real.file("here.txt", b"ordinary text");
    let away = real.file("away.txt", MARKED);
    run(Command::new("attrib").arg("+O").arg(&away));
    let _held = File::options()
        .read(true)
        .share_mode(0)
        .open(&away)
        .unwrap();
    let agent = agent_with_test_signatures(&real);

    let (folder, _) = agent.scan(&real.files());
    assert_eq!(folder.coverage_counts.examined, 1);
    // Without any file to examine the engine still proves what it is.
    let (alone, _) = agent.scan(Path::new(&away));
    for (report, seen) in [(folder, 1), (alone, 0)] {
        assert_eq!((report.files_seen, report.files_scanned), (seen, seen));
        assert_eq!(notes(&report), [(ScanNoteCode::CloudOnlyFiles, 1)]);
        assert!(report.findings.is_empty() && report.coverage_issues.is_empty());
        assert_eq!(engine_status(&report), EngineStatus::Ran);
        assert_eq!(report.overall_coverage, OverallCoverage::Unverified);
    }
}

/// Cancelled when the engine has already answered for one file.
#[test]
fn a_cancelled_engine_run_gives_no_report_and_leaves_nothing() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let first = real.file("0 clean.txt", b"ordinary text");
    real.file("1 slow.zip", &slow_archive());
    let agent = agent_with_test_signatures(&real);
    let mut asked = None;
    let response = agent.ask("scan-1", &real.files(), NO_LIMIT, |update| {
        if asked.is_none()
            && update.current_path.as_ref() == Some(&first)
            && EngineProcess::find(&agent, &real).is_some()
        {
            agent.client.cancel_scan("scan-1".to_owned()).unwrap();
            asked = Some(Instant::now());
        }
    });
    assert_eq!(error(response), ErrorCode::ScanCancelled);
    assert!(asked.expect("the engine was still working").elapsed() < Duration::from_secs(3));
    assert_eq!(EngineProcess::count(&agent), 0);
    assert!(real.no_temporary_files_left());

    // The Agent is not harmed by it.
    let (report, _) = agent.scan(Path::new(&first));
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
}

#[test]
fn an_engine_killed_between_results_keeps_its_findings_and_proves_nothing() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let clean = real.file("0 clean.txt", b"ordinary text");
    let marked = real.file("1 marked.txt", MARKED);
    let slow = real.file("2 slow.zip", &slow_archive());
    let last = real.file("3 clean.txt", b"ordinary text");
    let agent = agent_with_test_signatures(&real);
    let mut killed = false;
    let response = agent.ask("scan-1", &real.files(), NO_LIMIT, |update| {
        if !killed
            && update.current_path.as_ref() == Some(&clean)
            && let Some(engine) = EngineProcess::find(&agent, &real)
        {
            // The exit code of a run in which everything was found to be clean.
            engine.kill(0);
            killed = true;
        }
    });
    assert!(killed, "the engine was still working");
    let report = completed(response);
    assert_eq!(engine_status(&report), EngineStatus::Failed);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    assert_eq!(rules(&report, &marked), [BODY_RULE]);
    // The engine could have had more to say about the file it reported last.
    assert_eq!(
        issues(&report, &marked),
        [(Clamav, Code::EngineInterrupted)]
    );
    for path in [&slow, &last] {
        assert_eq!(issues(&report, path), [(Clamav, Code::EngineNoResult)]);
    }
    assert_eq!(
        report.coverage_counts,
        CoverageCounts {
            not_examined: 4,
            ..CoverageCounts::default()
        }
    );
    assert!(real.no_temporary_files_left());
    assert!(agent.log().contains("did not complete"));
}

#[test]
fn an_engine_killed_while_it_loads_signatures_is_incomplete_whatever_its_exit_code() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let _in_use = official_signatures_in_use();
    let path = real.file("clean.txt", b"ordinary text");
    let agent = real.agent(real.official_signatures.clone());
    // As if clean, as if something was found, and as after an access violation.
    for exit_code in [0, 1, 0xC000_0005] {
        let report = thread::scope(|scope| {
            let scan = scope.spawn(|| agent.scan(Path::new(&path)).0);
            EngineProcess::wait_for_scan(&agent, &real).kill(exit_code);
            scan.join().unwrap()
        });
        assert_eq!(engine_status(&report), EngineStatus::Failed, "{exit_code}");
        assert_eq!(report.coverage_counts.not_examined, 1);
        assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
        assert_eq!(EngineProcess::count(&agent), 0);
    }
    assert!(real.no_temporary_files_left());
}

#[test]
fn the_engine_ends_together_with_the_agent() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let _in_use = official_signatures_in_use();
    let path = real.file("clean.txt", b"ordinary text");
    let agent = real.agent(real.official_signatures.clone());
    let client = agent.client.clone();
    let scan = thread::spawn(move || client.scan_path("scan-1".to_owned(), path));
    let engine = EngineProcess::wait_for_scan(&agent, &real);
    agent.log();
    let limit = Instant::now() + Duration::from_secs(5);
    while engine.is_running() {
        assert!(Instant::now() < limit, "the engine outlived the Agent");
        thread::sleep(Duration::from_millis(20));
    }
    assert!(scan.join().unwrap().is_err());

    // The killed Agent could not clean up; the next one does, and touches nothing else.
    let temp = real.root.path().join("temp");
    fs::write(temp.join("other.txt"), b"not ours").unwrap();
    assert_eq!(fs::read_dir(&temp).unwrap().count(), 2);
    let next = real.agent(real.root.path().join("signatures").into());
    assert_eq!(next.checked_health().state, ContentEngineState::Ready);
    let left: Vec<_> = fs::read_dir(&temp)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(left, ["other.txt"]);
}

#[test]
fn engine_files_altered_or_removed_after_the_check_make_the_scan_incomplete() {
    let Some(mut real) = RealEngine::new() else {
        return;
    };
    let own_engine = real.root.path().join("engine");
    copy_folder(Path::new(&real.engine_dir), &own_engine);
    real.engine_dir = own_engine.clone().into();
    real.file("marked.txt", MARKED);
    let agent = agent_with_test_signatures(&real);
    assert_eq!(agent.checked_health().state, ContentEngineState::Ready);
    let (report, _) = agent.scan(&real.files());
    assert_eq!(engine_status(&report), EngineStatus::Ran);

    let alter: fn(&Path) = |engine| {
        let library = engine.join("libbz2.dll");
        let mut file = File::options().append(true).open(library).unwrap();
        file.write_all(b"x").unwrap();
    };
    let remove: fn(&Path) = |engine| fs::remove_dir_all(engine).unwrap();
    for change in [alter, remove] {
        change(&own_engine);
        let (report, _) = agent.scan(&real.files());
        assert_eq!(engine_status(&report), EngineStatus::Unavailable);
        assert_eq!(report.engines[1].program_version, None);
        assert_eq!(report.coverage_counts.not_examined, 1);
        assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
        assert!(report.findings.is_empty());
        // Documented: health describes the check after the start and is not repeated.
        assert_eq!(
            agent.health().content_engine.state,
            ContentEngineState::Ready
        );
    }
    assert!(agent.log().contains("pinned manifest"));
}

/// Signatures that cannot be loaded make the engine end by itself with an unexpected exit code.
#[test]
fn signatures_altered_or_removed_after_the_check_make_the_scan_incomplete() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let folder = real.root.path().join("signatures");
    real.file("marked.txt", MARKED);
    let agent = agent_with_test_signatures(&real);
    let checked = agent.checked_health();
    assert_eq!(checked.state, ContentEngineState::Ready);

    // Other signatures that can be loaded: the report names what was really used.
    let more = format!("{SIGNATURES}Nazar.Test.Other:0:*:4e415a41522d4f54484552\n");
    fs::write(folder.join("nazar.ndb"), more).unwrap();
    let (report, _) = agent.scan(&real.files());
    assert_eq!(engine_status(&report), EngineStatus::Ran);
    assert_ne!(
        report.engines[1].signature_sources,
        checked.identity.unwrap().signature_sources
    );

    for (content, expected) in [
        (Some("not a signature\n"), EngineStatus::Failed),
        (Some(""), EngineStatus::Failed),
        (None, EngineStatus::Unavailable),
    ] {
        match content {
            Some(content) => fs::write(folder.join("nazar.ndb"), content).unwrap(),
            None => fs::remove_dir_all(&folder).unwrap(),
        }
        let (report, _) = agent.scan(&real.files());
        assert_eq!(engine_status(&report), expected, "{content:?}");
        assert_eq!(report.coverage_counts.not_examined, 1);
        assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
        assert!(report.findings.is_empty());
    }
}

#[test]
fn an_engine_without_any_signature_is_not_a_complete_examination() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    // The engine accepts the file, loads nothing and answers "OK" for everything.
    fs::write(
        real.root.path().join("signatures/nazar.ndb"),
        "# no signature\n",
    )
    .unwrap();
    real.file("marked.txt", MARKED);
    let agent = agent_with_test_signatures(&real);
    let (report, _) = agent.scan(&real.files());
    assert_eq!(engine_status(&report), EngineStatus::Failed);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    // Documented: the check after the start does not load the signatures.
    assert_eq!(agent.checked_health().state, ContentEngineState::Ready);
    assert!(agent.log().contains("no signature loaded"));
}

/// One file with more findings than are kept for it.
#[test]
fn findings_that_are_not_kept_cut_the_report() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let rules: String = (0..100)
        .map(|number| SIGNATURES.replace("Nazar.Test.Body", &format!("Nazar.Test.Body.{number}")))
        .collect();
    fs::write(real.root.path().join("signatures/nazar.ndb"), rules).unwrap();
    let marked = real.file("marked.txt", MARKED);
    let (report, _) = agent_with_test_signatures(&real).scan(&real.files());
    assert_eq!(engine_status(&report), EngineStatus::Ran);
    assert_eq!(self::rules(&report, &marked).len(), 64);
    assert!(report.report_truncated);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

/// The Agent reads which signatures there are, and only then the engine loads them.
#[test]
fn signatures_replaced_while_the_engine_loads_are_not_reported_as_used() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let _in_use = official_signatures_in_use();
    let folder = real.root.path().join("signatures");
    copy_folder(Path::new(&real.official_signatures), &folder);
    let marked = real.file("marked.txt", MARKED);
    let agent = agent_with_test_signatures(&real);
    assert_eq!(agent.checked_health().state, ContentEngineState::Ready);
    let scan_while = |change: &dyn Fn()| {
        thread::scope(|scope| {
            let scan = scope.spawn(|| agent.scan(&real.files()).0);
            let engine = EngineProcess::wait_for_scan(&agent, &real);
            change();
            assert!(engine.is_running(), "changed too late");
            scan.join().unwrap()
        })
    };

    // What is in use cannot be replaced, so the report names what was really used.
    let report = scan_while(&|| {
        for entry in fs::read_dir(&folder).unwrap() {
            let path = entry.unwrap().path();
            if path.ends_with("freshclam.dat") {
                continue;
            }
            assert!(fs::write(&path, "# no signature\n").is_err(), "{path:?}");
            assert!(fs::rename(&path, folder.join("moved")).is_err(), "{path:?}");
        }
    });
    assert!(rules(&report, &marked).contains(&BODY_RULE), "{report:?}");
    assert_eq!(engine_status(&report), EngineStatus::Ran);
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);

    // An added file is noticed after the run, and no signatures are named at all.
    let report = scan_while(&|| fs::write(folder.join("added.ndb"), SIGNATURES).unwrap());
    assert_eq!(engine_status(&report), EngineStatus::Failed);
    assert!(report.engines[1].signature_sources.is_empty());
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

/// The walker has finished and the engine is still loading its signatures.
#[test]
fn files_changed_deleted_or_locked_during_the_engine_run_are_not_examined() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let _in_use = official_signatures_in_use();
    let steady = real.file("steady.txt", b"ordinary text");
    let grown = real.file("grown.txt", b"ordinary text");
    let restored = real.file("restored.txt", b"ordinary text");
    let rewritten = real.file("rewritten.txt", b"ordinary text");
    let deleted = real.file("deleted.txt", b"ordinary text");
    let locked = real.file("locked.txt", b"ordinary text");
    let agent = real.agent(real.official_signatures.clone());
    let report = thread::scope(|scope| {
        let scan = scope.spawn(|| agent.scan(&real.files()).0);
        let engine = EngineProcess::wait_for_scan(&agent, &real);
        let mut file = File::options().append(true).open(&grown).unwrap();
        file.write_all(b" and more").unwrap();
        fs::write(&rewritten, b"ORDINARY TEXT").unwrap();
        let modified = fs::metadata(&restored).unwrap().modified().unwrap();
        fs::write(&restored, b"ORDINARY TEXT").unwrap();
        let file = File::options().write(true).open(&restored).unwrap();
        file.set_modified(modified).unwrap();
        drop(file);
        fs::remove_file(&deleted).unwrap();
        let _lock = File::options()
            .read(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();
        assert!(engine.is_running(), "changed too late");
        scan.join().unwrap()
    });
    let changed = (Nazar, Code::ChangedDuringScan);
    let unreadable = (Clamav, Code::Unreadable);
    assert_eq!(issues(&report, &steady), []);
    assert_eq!(issues(&report, &grown), [changed]);
    assert_eq!(issues(&report, &rewritten), [changed]);
    assert_eq!(issues(&report, &restored), [changed]);
    assert_eq!(issues(&report, &deleted), [unreadable, changed]);
    assert_eq!(issues(&report, &locked), [unreadable]);
    // The complaints are about named files, so the run itself is accepted.
    assert_eq!(engine_status(&report), EngineStatus::Ran);
    assert_eq!(report.coverage_counts.examined, 1);
    assert_eq!(report.coverage_counts.not_examined, 5);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn files_over_a_size_limit_are_a_gap() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let zeros = |name: &str, size: u64| {
        let path = real.files().join(name);
        File::create(&path).unwrap().set_len(size).unwrap();
        path.to_str().unwrap().to_owned()
    };
    // Between the limit of the engine and the one of the walker, and above both.
    let large = zeros("large.bin", 101 * MIB as u64);
    let huge = zeros("huge.bin", 512 * MIB as u64 + 1);
    let marked = real.file("marked.txt", MARKED);
    let agent = agent_with_test_signatures(&real);
    let (report, _) = agent.scan(&real.files());
    assert_eq!(issues(&report, &large), [(Clamav, Code::LimitExceeded)]);
    assert_eq!(issues(&report, &huge), [(Nazar, Code::FileTooLarge)]);
    assert_eq!(rules(&report, &marked), [BODY_RULE]);
    assert_eq!(engine_status(&report), EngineStatus::Ran);
    assert_eq!(
        report.coverage_counts,
        CoverageCounts {
            examined: 1,
            partially_examined: 1,
            not_examined: 1,
            ..CoverageCounts::default()
        }
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);

    // Chosen alone it gives no report at all.
    let response = agent.ask("scan-1", Path::new(&huge), NO_LIMIT, |_| {});
    assert_eq!(error(response), ErrorCode::ScanLimitExceeded);
}

#[test]
fn long_and_unusual_names_are_examined_or_named_as_a_gap() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    // Without this prefix Windows would change or refuse some of the names.
    let files = PathBuf::from(format!(r"\\?\{}", real.files().display()));
    let below = |bytes: usize| {
        let mut folder = files.clone();
        while folder.as_os_str().len() < bytes {
            folder.push("uzun klasör adı ğüşiöç ".to_owned() + &"x".repeat(60));
        }
        fs::create_dir_all(&folder).unwrap();
        folder.join("marked.txt")
    };
    let over_260 = below(300);
    let over_1000 = below(1_050);
    let emoji = files.join("göz \u{1F9FF} 文件.txt");
    let trailing = files.join("ends with a dot and a space. ");
    let unpaired = files.join(std::ffi::OsString::from_wide(&[0x61, 0xD800, 0x62]));
    for path in [&over_260, &over_1000, &emoji, &trailing, &unpaired] {
        fs::write(path, MARKED).unwrap();
    }
    // Windows reads an ordinary path to one of these as its neighbour without the dot.
    let neighbour = real.file("a.zip", &zip(&[item("a.txt", b"harmless")]));
    let archive = files.join("a.zip.");
    fs::write(&archive, ENCRYPTED).unwrap();
    let folder = files.join("sub.");
    fs::create_dir(&folder).unwrap();
    fs::create_dir(files.join("sub")).unwrap();
    fs::write(folder.join("marked.txt"), MARKED).unwrap();
    let agent = agent_with_test_signatures(&real);
    let (report, _) = agent.scan(&real.files());
    let shown = |path: &Path| path.to_string_lossy().replacen(r"\\?\", "", 1);
    for path in [&over_260, &emoji] {
        assert_eq!(issues(&report, &shown(path)), [], "{path:?}");
        assert_eq!(rules(&report, &shown(path)), [BODY_RULE], "{path:?}");
    }
    for path in [&over_1000, &unpaired] {
        let expected = [(Clamav, Code::UnsupportedPath)];
        assert_eq!(issues(&report, &shown(path)), expected, "{path:?}");
    }
    assert_eq!(issues(&report, &neighbour), []);
    for path in [&trailing, &archive, &folder] {
        let expected = [(Nazar, Code::UnsupportedPath)];
        assert_eq!(issues(&report, &shown(path)), expected, "{path:?}");
        let response = agent.ask("scan-1", Path::new(&shown(path)), NO_LIMIT, |_| {});
        assert_eq!(error(response), ErrorCode::InvalidPath, "{path:?}");
    }
    assert_eq!(report.coverage_counts.examined, 2);
    assert_eq!(report.coverage_counts.structure_verified, 1);
    assert_eq!(report.coverage_counts.not_examined, 4);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

/// The marker is in both files; only the engine can say whether it looked there.
#[test]
fn an_archive_inside_another_file_and_a_data_stream_are_never_examined() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let mut program = b"MZ".to_vec();
    program.resize(5_000, b'.');
    program.extend(MARKED_DEFLATED);
    program.resize(200_000, b'.');
    let embedded = real.file("setup.bin", &program);
    let agent = agent_with_test_signatures(&real);
    let (report, _) = agent.scan(&real.files());
    assert_eq!(issues(&report, &embedded), [(Nazar, Code::EmbeddedArchive)]);
    assert_eq!(report.coverage_counts.coverage_unverified, 1);
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);

    let hiding = real.file("hiding.txt", b"ordinary text");
    fs::write(format!("{hiding}:hidden"), MARKED).unwrap();
    let (report, _) = agent.scan(&real.files());
    assert_eq!(issues(&report, &hiding), [(Nazar, Code::AdditionalStreams)]);
    assert_eq!(rules(&report, &hiding), [""; 0]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_folder_in_which_nothing_could_be_examined_is_incomplete() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let agent = agent_with_test_signatures(&real);

    // Only a link. The marked file behind it is outside of the chosen folder.
    let outside = real.root.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("marked.txt"), MARKED).unwrap();
    let link = real.files().join("link");
    run(Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([&link, &outside]));
    let (report, _) = agent.scan(&real.files());
    let shown = link.to_str().unwrap();
    assert_eq!(
        issues(&report, shown),
        [(Nazar, Code::LinkOrReparsePointSkipped)]
    );
    assert_eq!(report.files_seen, 0);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    let response = agent.ask("scan-1", &link, NO_LIMIT, |_| {});
    assert_eq!(error(response), ErrorCode::InvalidPath);
    fs::remove_dir(&link).unwrap();

    // Only a locked file.
    let path = real.file("locked.txt", MARKED);
    let lock = File::options()
        .read(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    let (report, _) = agent.scan(&real.files());
    assert_eq!(issues(&report, &path), [(Nazar, Code::FileUnavailable)]);
    assert_eq!((report.files_seen, report.files_scanned), (1, 0));
    assert_eq!(report.coverage_counts.not_examined, 1);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    drop(lock);
}

/// A subfolder that may not be listed is a gap; only the chosen folder itself ends the scan.
#[test]
fn a_folder_that_may_not_be_listed_never_gives_a_complete_report() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let marked = real.file("marked.txt", MARKED);
    let closed = real.files().join("closed");
    fs::create_dir(&closed).unwrap();
    let agent = agent_with_test_signatures(&real);
    // Everyone is refused to list it.
    run(Command::new("icacls")
        .arg(&closed)
        .args(["/deny", "*S-1-1-0:(RD)"]));
    let [alone, whole] =
        [&closed, &real.files()].map(|path| agent.ask("scan-1", path, NO_LIMIT, |_| {}));
    run(Command::new("icacls")
        .arg(&closed)
        .args(["/remove:d", "*S-1-1-0"]));
    assert_eq!(error(alone), ErrorCode::ScanFailed);
    let report = completed(whole);
    let expected = [(Nazar, Code::EntryUnavailable)];
    assert_eq!(issues(&report, closed.to_str().unwrap()), expected);
    assert_eq!(rules(&report, &marked), [BODY_RULE]);
    assert_eq!(engine_status(&report), EngineStatus::Ran);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

/// Two scans run side by side with an engine process each; a third one is refused.
#[test]
fn two_scans_have_their_own_engine_and_a_third_is_refused() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let slow = real.file("slow.zip", &slow_archive());
    let clean = real.file("clean.txt", b"ordinary text");
    let agent = agent_with_test_signatures(&real);
    agent.checked_health();
    let folder = real.files();
    let ask = |scan_id: &str, path: &str| agent.ask(scan_id, Path::new(path), NO_LIMIT, |_| {});
    thread::scope(|scope| {
        let first = scope.spawn(|| ask("scan-1", &slow));
        EngineProcess::wait_for_scan(&agent, &real);
        assert_eq!(error(ask("scan-1", &clean)), ErrorCode::InvalidRequest);
        let second = scope.spawn(|| ask("scan-2", folder.to_str().unwrap()));
        let limit = Instant::now() + Duration::from_secs(20);
        while EngineProcess::count(&agent) < 2 {
            assert!(Instant::now() < limit, "no second engine");
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(error(ask("scan-3", &clean)), ErrorCode::AgentBusy);

        // Stopping one of them does not touch the other.
        agent.client.cancel_scan("scan-1".to_owned()).unwrap();
        assert_eq!(error(first.join().unwrap()), ErrorCode::ScanCancelled);
        let report = completed(second.join().unwrap());
        assert_eq!(engine_status(&report), EngineStatus::Ran);
        assert_eq!(report.coverage_counts.examined, 1);
        assert_eq!(report.coverage_counts.structure_verified, 1);
    });
    assert_eq!(EngineProcess::count(&agent), 0);
    assert!(real.no_temporary_files_left());
}

#[track_caller]
fn run(command: &mut Command) {
    let status = command
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "{command:?}");
}

fn copy_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_folder(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}
