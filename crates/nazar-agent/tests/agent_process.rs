//! The Agent as its own program, configured through its environment.
//!
//! The scans with the real ClamAV run only when `NAZAR_CLAMAV_ENGINE_DIR` (pinned program files)
//! and `NAZAR_CLAMAV_DB_DIR` (official signatures) are set; otherwise each prints a note and
//! returns. All fixtures are harmless; the password of the zip is `nazar`.
//! Gerçek ClamAV taramaları yalnız iki ayar verilmişse çalışır; bütün örnekler zararsızdır.

use common::{Agent, MARKED, RealEngine};
use nazar_engine::clamav::{
    ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING, STORE_DIR_SETTING, TEMP_DIR_SETTING,
};
use nazar_protocol::{
    AgentResponse, ContentEngineState, CoverageCounts, CoverageIssueCode, CoverageSource,
    END_WITH_INPUT_ARGUMENT, EngineId, EngineStatus, ErrorCode, OverallCoverage, SignatureActivity,
    SignatureUpdates,
};
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use zips::{item, parts, zip};

mod common;
#[path = "../../nazar-coverage/tests/common/mod.rs"]
mod zips;

/// The desktop gives the Agent this long to answer for the first time.
const START_LIMIT: Duration = Duration::from_millis(2_500);
const ENCRYPTED: &[u8] = include_bytes!("../../nazar-engine/tests/fixtures/encrypted.zip");
const PLAIN_ZIP: &[u8] = include_bytes!("../../nazar-engine/tests/fixtures/two-files.zip");

#[test]
fn without_settings_the_engine_is_not_configured() {
    let agent = Agent::start(&[]);
    assert_eq!(agent.first_health.state, ContentEngineState::NotConfigured);
    assert_eq!(agent.log(), "");
}

/// The desktop holds the other end; the system closes it however the desktop ends.
#[test]
fn the_program_ends_with_its_input_only_when_told_to() {
    let start = |watch: &[&str]| {
        let endpoint = format!("nazar-input-test-{}-{}", std::process::id(), watch.len());
        std::process::Command::new(env!("CARGO_BIN_EXE_nazar-agent"))
            .args(watch)
            .args(["serve", &endpoint, &"a".repeat(64)])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    let mut watching = start(&[END_WITH_INPUT_ARGUMENT]);
    let mut other = start(&[]);
    std::thread::sleep(Duration::from_millis(500));
    assert!(watching.try_wait().unwrap().is_none());
    drop((watching.stdin.take(), other.stdin.take()));
    let limit = Instant::now() + Duration::from_secs(5);
    let ended = loop {
        let ended = watching.try_wait().unwrap();
        if ended.is_some() || Instant::now() > limit {
            break ended;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let still_there = other.try_wait().unwrap().is_none();
    for mut agent in [watching, other] {
        let _ = agent.kill();
        let _ = agent.wait();
    }
    assert!(ended.is_some_and(|status| status.success()), "{ended:?}");
    assert!(still_there);
}

#[test]
fn incomplete_or_invalid_settings_are_unavailable_and_named_without_their_value() {
    let place: OsString = std::env::temp_dir().join("nazar-secret-place").into();
    let relative: OsString = "nazar-secret-place".into();
    let rows = [
        (
            vec![(ENGINE_DIR_SETTING, place.clone())],
            SIGNATURE_DIR_SETTING,
        ),
        (
            vec![
                (ENGINE_DIR_SETTING, place.clone()),
                (SIGNATURE_DIR_SETTING, place.clone()),
            ],
            TEMP_DIR_SETTING,
        ),
        (
            vec![
                (ENGINE_DIR_SETTING, relative),
                (SIGNATURE_DIR_SETTING, place.clone()),
                (TEMP_DIR_SETTING, place),
            ],
            ENGINE_DIR_SETTING,
        ),
    ];
    for (settings, named) in rows {
        let agent = Agent::start(&settings);
        assert_eq!(agent.first_health.state, ContentEngineState::Unavailable);
        let log = agent.log();
        assert!(log.contains(named) || cfg!(not(windows)), "{log}");
        assert!(!log.contains("secret-place"), "{log}");
    }
}

/// The desktop names a store in every development build, also without an engine.
#[test]
fn a_store_alone_configures_nothing_and_is_not_made() {
    let root = tempfile::tempdir().unwrap();
    let store = root.path().join("nazar-secret-place");
    let agent = Agent::start(&[(STORE_DIR_SETTING, store.clone().into())]);
    let health = agent.health();
    assert_eq!(
        health.content_engine.state,
        ContentEngineState::NotConfigured
    );
    assert_eq!(
        health.signatures.updates,
        SignatureUpdates::EngineNotConfigured
    );
    assert_eq!(update_error(&agent), ErrorCode::SignatureUpdateUnavailable);
    assert_eq!(agent.log(), "");
    assert!(!store.exists());

    // With an engine that cannot be used the reason is the engine; no path reaches the log.
    let missing: OsString = root.path().join("nazar-secret-engine").into();
    let agent = Agent::start(&[
        (ENGINE_DIR_SETTING, missing),
        (STORE_DIR_SETTING, store.into()),
        (TEMP_DIR_SETTING, root.path().into()),
    ]);
    assert_eq!(
        agent.checked_health().state,
        ContentEngineState::Unavailable
    );
    assert_eq!(
        agent.health().signatures.updates,
        SignatureUpdates::EngineUnavailable
    );
    assert_eq!(update_error(&agent), ErrorCode::SignatureUpdateUnavailable);
    let log = agent.log();
    assert!(!log.contains("secret"), "{log}");
}

fn update_error(agent: &Agent) -> ErrorCode {
    match agent.client.start_signature_update(true).unwrap().response {
        AgentResponse::Error(error) => error.code,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[test]
fn a_folder_of_the_developer_comes_before_the_store() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let store = real.root.path().join("store");
    let settings = |signatures: OsString| {
        [
            (ENGINE_DIR_SETTING, real.engine_dir.clone()),
            (SIGNATURE_DIR_SETTING, signatures),
            (STORE_DIR_SETTING, store.clone().into()),
            (TEMP_DIR_SETTING, real.root.path().join("temp").into()),
        ]
    };
    let agent = Agent::start(&settings(real.root.path().join("signatures").into()));
    let engine = agent.checked_health();
    assert_eq!(engine.state, ContentEngineState::Ready);
    assert_eq!(engine.identity.unwrap().signature_generation, None);
    assert_eq!(
        agent.health().signatures.updates,
        SignatureUpdates::DeveloperFolder
    );
    assert_eq!(update_error(&agent), ErrorCode::SignatureUpdateUnavailable);
    assert!(!store.exists());
    drop(agent);

    // An empty setting counts as none.
    let agent = Agent::start(&settings(OsString::new()));
    assert_eq!(
        agent.checked_health().state,
        ContentEngineState::NoSignatures
    );
    let signatures = agent.health().signatures;
    assert_eq!(signatures.activity, SignatureActivity::Idle);
    let updater = Path::new(&real.engine_dir).join("freshclam.exe").exists();
    assert_eq!(
        signatures.updates,
        if updater {
            SignatureUpdates::Available
        } else {
            SignatureUpdates::UpdaterMissing
        }
    );
    assert!(store.exists());
}

#[test]
fn real_engine_reports_every_kind_of_file() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let whole = zip(&[item("a.txt", b"harmless text")]);
    let clean = real.file("clean.txt", b"ordinary text");
    let turkish = real.file("çğıİöşü ÇĞÖŞÜ.txt", b"ordinary text");
    let marked = real.file("işaretli.bin", MARKED);
    let plain_zip = real.file("plain.zip", PLAIN_ZIP);
    let encrypted = real.file("encrypted.zip", ENCRYPTED);
    let zip64 = real.file(
        "zip64.zip",
        &parts(&[item("a.txt", b"harmless text")]).finish_zip64(),
    );
    let truncated = real.file("truncated.zip", &whole[..whole.len() - 30]);
    let rar = real.file("archive.rar", b"Rar!\x1A\x07\x01\x00 not a real archive");

    let agent = real.agent(real.root.path().join("signatures").into());
    eprintln!("first health answer after {:?}", agent.first_answer);
    assert!(agent.first_answer < START_LIMIT);
    assert_eq!(agent.first_health.state, ContentEngineState::Checking);
    let (report, _) = agent.scan(&real.files());

    assert_eq!(report.engines[1].id, EngineId::Clamav);
    assert_eq!(report.engines[1].status, EngineStatus::Ran);
    let identity = agent.checked_health().identity.expect("ready");
    assert_eq!(
        report.engines[1].program_version.as_ref(),
        Some(&identity.program_version)
    );
    assert_eq!(
        report.engines[1].signature_sources,
        identity.signature_sources
    );

    let findings: Vec<_> = report
        .findings
        .iter()
        .map(|finding| (&finding.path, finding.engine_id, finding.rule_name.as_str()))
        .collect();
    assert_eq!(
        findings,
        [(&marked, EngineId::Clamav, "Nazar.Test.Body.UNOFFICIAL")]
    );
    let codes = |path: &str| -> Vec<_> {
        report
            .coverage_issues
            .iter()
            .filter(|issue| issue.path == path)
            .map(|issue| (issue.source, issue.code))
            .collect()
    };
    for path in [&clean, &turkish, &marked, &plain_zip] {
        assert_eq!(codes(path), [], "{path}");
    }
    assert_eq!(
        codes(&encrypted),
        [
            (CoverageSource::Nazar, CoverageIssueCode::EncryptedContent),
            (CoverageSource::Clamav, CoverageIssueCode::EncryptedContent)
        ]
    );
    for (path, code) in [
        (&zip64, CoverageIssueCode::Zip64Entry),
        (&truncated, CoverageIssueCode::DamagedArchive),
        (&rar, CoverageIssueCode::UnsupportedContainer),
    ] {
        assert!(codes(path).contains(&(CoverageSource::Nazar, code)));
    }
    assert_eq!(
        report.coverage_counts,
        CoverageCounts {
            examined: 3,
            structure_verified: 1,
            partially_examined: 4,
            ..CoverageCounts::default()
        }
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    assert!(!report.report_truncated);

    // Without the files that have a gap, nothing is left to complain about.
    for path in [encrypted, zip64, truncated, rar] {
        fs::remove_file(path).unwrap();
    }
    let (report, _) = agent.scan(&real.files());
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
    assert_eq!(report.findings.len(), 1);

    // An empty folder is a run without files, not a failure.
    fs::remove_dir_all(real.files()).unwrap();
    fs::create_dir(real.files()).unwrap();
    let (report, _) = agent.scan(&real.files());
    assert_eq!(report.engines[1].status, EngineStatus::Ran);
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);

    assert!(real.no_temporary_files_left());
    assert_eq!(agent.log(), "");
}

#[test]
fn progress_goes_on_while_official_signatures_are_loaded() {
    let Some(real) = RealEngine::new() else {
        return;
    };
    let path = real.file("clean.txt", b"ordinary text");
    let agent = real.agent(real.official_signatures.clone());
    let started = Instant::now();
    let (report, longest) = agent.scan(Path::new(&path));
    eprintln!(
        "first health answer after {:?}, scan {:?}, longest silence {longest:?}",
        agent.first_answer,
        started.elapsed()
    );
    assert!(agent.first_answer < START_LIMIT);
    assert!(longest < Duration::from_secs(5), "{longest:?}");
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
    assert!(
        report.engines[1]
            .signature_sources
            .iter()
            .any(|source| source.name.starts_with("main.")
                && source.identity.starts_with("version:"))
    );
}
