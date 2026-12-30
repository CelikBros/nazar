//! The Agent as its own program, configured through its environment.
//!
//! The scans with the real ClamAV run only when `NAZAR_CLAMAV_ENGINE_DIR` (pinned program files)
//! and `NAZAR_CLAMAV_DB_DIR` (official signatures) are set; otherwise each prints a note and
//! returns. All fixtures are harmless; the password of the zip is `nazar`.
//! Gerçek ClamAV taramaları yalnız iki ayar verilmişse çalışır; bütün örnekler zararsızdır.

use common::{Agent, MARKED, RealEngine};
use nazar_engine::clamav::{ENGINE_DIR_SETTING, SIGNATURE_DIR_SETTING, TEMP_DIR_SETTING};
use nazar_protocol::{
    ContentEngineState, CoverageCounts, CoverageIssueCode, CoverageSource, EngineId, EngineStatus,
    OverallCoverage,
};
use std::ffi::OsString;
use std::fs;
use std::path::Path;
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
