//! Quick scans through the whole session, on a small computer in a folder of the test.
//! Testin klasöründeki küçük bir bilgisayarda, bütün oturumdan geçen hızlı taramalar.

use super::*;
use crate::batches::QuickPlan;
use crate::quick::Programs;
use crate::quick::tests::{Computer, ShortcutParts, shortcut_bytes};
use nazar_protocol::{
    MAX_QUICK_SCAN_DURATION_MS, QuickPlace, QuickPlaceReport, ScanQuickRequest, ScanScope,
};
use std::process::Command;
use std::time::SystemTime;

use CoverageIssueCode as Code;
use ScanNoteCode as Note;

/// `scripted` with a computer in place of the real one. Three files are one part.
fn quick(
    script: impl Fn(u32, &ScanRequest, &mut dyn FnMut(FileResult)) -> (RunStatus, EngineIdentity)
    + Send
    + Sync
    + 'static,
) -> (Lab, Runs, Computer) {
    let (lab, runs) = scripted(0, script);
    let computer = Computer::new(lab.folder.path());
    (lab, runs, computer)
}

fn clean(
    _: u32,
    request: &ScanRequest,
    on_result: &mut dyn FnMut(FileResult),
) -> (RunStatus, EngineIdentity) {
    all_clean(request, on_result);
    (RunStatus::Complete, identity())
}

fn respond(
    lab: &mut Lab,
    computer: &Computer,
    max_duration_ms: u64,
    progress: impl FnMut(ScanProgressResponse),
) -> ResponseEnvelope {
    lab.session.surroundings = Arc::new(computer.clone());
    let request = lab.request(AgentRequest::ScanQuick(ScanQuickRequest {
        scan_id: "scan-1".to_owned(),
        max_duration_ms,
        expected_signature_generation: None,
    }));
    lab.session.handle_with_progress(request, progress)
}

/// A report whose places add up to its counts.
#[track_caller]
fn checked(response: ResponseEnvelope) -> ScanReportResponse {
    let report = report(response);
    let mut sum = CoverageCounts::default();
    for place in &report.places {
        sum.examined += place.counts.examined;
        sum.structure_verified += place.counts.structure_verified;
        sum.coverage_unverified += place.counts.coverage_unverified;
        sum.partially_examined += place.counts.partially_examined;
        sum.not_examined += place.counts.not_examined;
        assert!(place.not_reached + place.too_large <= place.counts.not_examined);
    }
    assert_eq!(sum, report.coverage_counts);
    assert_eq!(total(&sum), report.files_seen);
    assert_eq!(report.scope, ScanScope::Quick);
    assert_eq!(report.target, "");
    assert_ne!(report.overall_coverage, OverallCoverage::NoKnownGap);
    let order = [
        QuickPlace::Downloads,
        QuickPlace::Startup,
        QuickPlace::Desktop,
        QuickPlace::Temporary,
        QuickPlace::Programs,
    ];
    let places: Vec<_> = report.places.iter().map(|place| place.place).collect();
    assert_eq!(places, order);
    report
}

fn total(counts: &CoverageCounts) -> u64 {
    counts.examined
        + counts.structure_verified
        + counts.coverage_unverified
        + counts.partially_examined
        + counts.not_examined
}

fn scan(lab: &mut Lab, computer: &Computer) -> ScanReportResponse {
    checked(respond(lab, computer, MAX_QUICK_SCAN_DURATION_MS, |_| {}))
}

/// Files per place that were meant to be examined.
fn found(report: &ScanReportResponse) -> Vec<u64> {
    let of = |place: &QuickPlaceReport| total(&place.counts);
    report.places.iter().map(of).collect()
}

fn complete(report: &ScanReportResponse) -> Vec<bool> {
    report.places.iter().map(|place| place.complete).collect()
}

fn gaps(report: &ScanReportResponse) -> Vec<(&str, Code)> {
    let of = |issue: &'_ nazar_protocol::CoverageIssueResponse| issue.code;
    report
        .coverage_issues
        .iter()
        .map(|issue| (issue.path.as_str(), of(issue)))
        .collect()
}

fn age(path: &Path, days: u64) {
    let file = fs::OpenOptions::new().write(true).open(path).unwrap();
    let then = SystemTime::now() - Duration::from_secs(days * 86_400);
    let times = fs::FileTimes::new().set_modified(then);
    use std::os::windows::fs::FileTimesExt;
    file.set_times(times.set_created(then)).unwrap();
}

#[test]
fn every_place_is_looked_at_in_its_order_and_every_file_once() {
    let (mut lab, runs, mut computer) = quick(clean);
    let old = computer.file("Downloads/old.exe", b"x");
    let new = computer.file("Downloads/sub/new.zip.exe", b"x");
    age(&old, 9);
    age(&new, 1);
    computer.file("Desktop/letter.docx", b"x");
    computer.file("Temp/part.js", b"x");
    let started = computer.file("Programs/started.exe", b"x");
    let running = computer.file("Programs/large running.exe", &[0; 9]);
    let small = computer.file("Programs/small running.exe", b"x");
    // In two places each: counted in the first, and there it comes before the others.
    let both = computer.file("Downloads/picture.jpg", b"x");
    age(&both, 30);
    computer.starts("a", format!("\"{}\"", both.display()));
    computer.starts("b", started.display().to_string());
    computer.starts("c", started.display().to_string().to_uppercase());
    computer.programs = Some(Programs {
        files: vec![running.clone(), small, running, started, both],
        unseen: 0,
    });

    let mut places = Vec::new();
    let report = checked(respond(&mut lab, &computer, 60_000, |update| {
        assert_eq!(update.target, "");
        places.extend(update.place);
    }));
    assert_eq!(found(&report), [3, 1, 1, 1, 2]);
    assert_eq!(report.coverage_counts.examined, 8);
    assert_eq!(
        runs.lock().unwrap().concat(),
        [
            "picture.jpg",
            "new.zip.exe",
            "old.exe",
            "started.exe",
            "letter.docx",
            "part.js",
            "small running.exe",
            "large running.exe"
        ]
    );
    assert_eq!(complete(&report), [true; 5]);
    assert!(gaps(&report).is_empty() && notes(&report).is_empty());
    assert!(report.file_list_complete);
    assert_eq!(clamav(&report), EngineStatus::Ran);
    // Without any gap at all, and still not what a folder scan may say.
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);
    assert!(places.contains(&QuickPlace::Programs));
}

#[test]
fn only_kinds_that_can_carry_or_start_something_are_examined_by_name_or_by_first_bytes() {
    let (mut lab, runs, computer) = quick(clean);
    let archive = zip(&[item("a.txt", b"text")]);
    for place in ["Downloads", "Desktop", "Temp"] {
        for (name, content) in [
            ("by name.pdf", b"nothing".as_slice()),
            ("program.jpg", b"MZ\x90\0"),
            ("archive.txt", &archive),
            ("script", b"#!/bin/sh"),
            ("photo.jpg", b"\xFF\xD8\xFF\xE0"),
            ("notes.txt", b"hello"),
            ("empty.dat", b""),
        ] {
            computer.file(&format!("{place}/{name}"), content);
        }
    }
    // In the startup folder everything counts.
    computer.file("Startup/desktop.ini", b"hello");
    let report = scan(&mut lab, &computer);
    assert_eq!(found(&report), [4, 1, 4, 4, 0]);
    let other: Vec<_> = report.places.iter().map(|place| place.other_kind).collect();
    assert_eq!(other, [3, 0, 3, 3, 0]);
    assert_eq!(notes(&report), [(Note::OtherKind, 9)]);
    let handed = runs.lock().unwrap().concat();
    assert_eq!(handed.len(), 13);
    for harmless in ["photo.jpg", "notes.txt", "empty.dat"] {
        assert!(!handed.iter().any(|name| name == harmless), "{harmless}");
    }
    // They are counted and never listed.
    assert!(gaps(&report).is_empty());
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);
}

#[test]
fn a_file_that_cannot_be_read_is_never_taken_for_a_harmless_one() {
    use std::os::windows::fs::OpenOptionsExt;
    let (mut lab, _, computer) = quick(clean);
    let path = computer.file("Temp/locked.dat", b"hello");
    let _locked = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&path)
        .unwrap();
    let report = scan(&mut lab, &computer);
    assert_eq!(report.places[3].other_kind, 0);
    assert_eq!(report.places[3].counts.not_examined, 1);
    assert_eq!(
        gaps(&report),
        [(path.to_str().unwrap(), Code::FileUnavailable)]
    );
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_large_file_is_a_gap_in_a_folder_but_not_where_something_starts() {
    let (mut lab, runs, mut computer) = quick(clean);
    lab.session.quick_plan.max_folder_file = 10;
    computer.file("Downloads/large.exe", &[0; 11]);
    computer.file("Downloads/large.jpg", &[0; 11]);
    computer.file("Downloads/just.exe", &[0; 10]);
    let started = computer.file("Desktop/large started.exe", &[0; 11]);
    computer.starts("a", started.display().to_string());
    computer.programs.as_mut().unwrap().files = vec![computer.file("p.exe", &[0; 11])];
    let report = scan(&mut lab, &computer);
    let downloads = &report.places[0];
    assert_eq!((downloads.too_large, downloads.other_kind), (1, 1));
    assert_eq!(downloads.counts.not_examined, 1);
    assert_eq!(
        runs.lock().unwrap().concat(),
        ["just.exe", "large started.exe", "p.exe"]
    );
    assert_eq!(notes(&report), [(Note::TooLarge, 1), (Note::OtherKind, 1)]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    assert_eq!(QuickPlan::default().max_folder_file, 100_000_000);
}

#[test]
fn what_lies_in_the_cloud_is_counted_once_and_not_even_its_first_bytes_are_read() {
    let (mut lab, runs, mut computer) = quick(clean);
    computer.file("Desktop/cloud.jpg", b"MZ");
    let started = computer.file("Desktop/cloud started.exe", b"MZ");
    computer.starts("a", started.display().to_string());
    computer.file("Desktop/here.exe", b"MZ");
    let alone = computer.file("Programs/cloud alone.exe", b"MZ");
    computer.programs.as_mut().unwrap().files = vec![alone];
    place(&mut lab, |name, _| !name.starts_with("cloud"));
    // Nobody can open them for reading; it would be noticed as a file that cannot be read.
    use std::os::windows::fs::OpenOptionsExt;
    let _locked: Vec<_> = ["cloud.jpg", "cloud started.exe"]
        .iter()
        .map(|name| {
            let path = computer.root.join("Desktop").join(name);
            let mut options = fs::OpenOptions::new();
            options.read(true).share_mode(0).open(path).unwrap()
        })
        .collect();
    let report = scan(&mut lab, &computer);
    assert_eq!(runs.lock().unwrap().concat(), ["here.exe"]);
    let cloud: Vec<_> = report.places.iter().map(|place| place.cloud_only).collect();
    // One of the two on the desktop starts with the system, which comes first in the order.
    assert_eq!(cloud, [0, 1, 1, 0, 1]);
    assert_eq!(notes(&report), [(Note::CloudOnlyFiles, 3)]);
    assert!(gaps(&report).is_empty());
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);
}

#[test]
fn shortcuts_in_the_startup_folders_lead_to_their_files() {
    let (mut lab, runs, mut computer) = quick(clean);
    let target = computer.file("Programs/target.exe", b"x");
    let script = computer.file("Programs/script.vbs", b"x");
    let host = computer.file("Windows/System32/wscript.exe", b"x");
    let link = |parts: ShortcutParts| shortcut_bytes(&parts);
    let programs = target.parent().unwrap().display().to_string();
    computer.variables.insert("PROGRAMS", programs);
    let good = link(ShortcutParts {
        with_variables: Some(r"%programs%\target.exe"),
        ..ShortcutParts::default()
    });
    computer.file("Startup/good.lnk", &good);
    let with_script = link(ShortcutParts {
        wide_local: host.to_str(),
        arguments: Some(&format!("\"{}\"", script.display())),
        ..ShortcutParts::default()
    });
    computer.file("CommonStartup/host.lnk", &with_script);
    let gone = link(ShortcutParts {
        wide_local: Some(r"C:\nazar-test-gone\a.exe"),
        ..ShortcutParts::default()
    });
    let share = link(ShortcutParts {
        is_remote: true,
        ..ShortcutParts::default()
    });
    let part = link(ShortcutParts::default());
    let bad = [
        (
            "damaged.lnk",
            b"L\0\0\0".to_vec(),
            Code::StartupEntryUnclear,
        ),
        ("gone.lnk", gone, Code::StartupEntryWithoutFile),
        (
            "page.url",
            b"[InternetShortcut]".to_vec(),
            Code::StartupEntryUnclear,
        ),
        ("part of the system.lnk", part, Code::StartupEntryUnclear),
        ("share.lnk", share, Code::NetworkPlace),
    ];
    let expected: Vec<_> = bad
        .iter()
        .map(|(name, content, code)| (computer.file(&format!("Startup/{name}"), content), *code))
        .collect();
    let report = scan(&mut lab, &computer);
    let mut handed = runs.lock().unwrap().concat();
    handed.sort();
    assert_eq!(
        handed,
        [
            "damaged.lnk",
            "gone.lnk",
            "good.lnk",
            "host.lnk",
            "page.url",
            "part of the system.lnk",
            "script.vbs",
            "share.lnk",
            "target.exe",
            "wscript.exe"
        ]
    );
    let mut named: Vec<_> = gaps(&report)
        .into_iter()
        .map(|(path, code)| (PathBuf::from(path), code))
        .collect();
    named.sort_by(|one, other| one.0.cmp(&other.0));
    assert_eq!(named, expected);
    assert!(!report.places[1].complete);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_startup_entry_without_a_file_is_named_and_its_command_line_is_not() {
    let (mut lab, runs, mut computer) = quick(clean);
    computer.starts("gone", r"nazar-test-gone.exe --password=secret");
    computer.starts("share", r"\\nazar-test\share\a.exe --password=secret");
    computer.starts("other", r"%NAZAR_UNKNOWN%\a.exe --password=secret");
    let mut no_text = computer.entries.entries[0].clone();
    no_text.place = r"HKLM\Run\number".to_owned();
    no_text.command = None;
    computer.entries.entries.push(no_text);
    computer.entries.unread.push(r"HKLM\RunOnce".to_owned());
    // Making one needs a right that not every account has.
    let link = computer.root.join("link.exe");
    let target = computer.file("target.exe", b"x");
    let has_link = std::os::windows::fs::symlink_file(&target, &link).is_ok();
    if has_link {
        computer.starts("link", link.display().to_string());
    }
    let report = scan(&mut lab, &computer);
    let mut expected = vec![
        (r"HKLM\RunOnce", Code::EntryUnavailable),
        (r"HKCU\Run\gone", Code::StartupEntryWithoutFile),
        (r"HKCU\Run\share", Code::NetworkPlace),
        (r"HKCU\Run\other", Code::StartupEntryUnclear),
        (r"HKLM\Run\number", Code::StartupEntryUnclear),
    ];
    if has_link {
        expected.push((r"HKCU\Run\link", Code::LinkOrReparsePointSkipped));
    }
    assert_eq!(gaps(&report), expected);
    assert!(!serde_json::to_string(&report).unwrap().contains("secret"));
    assert_eq!(complete(&report), [true, false, true, true, true]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    // One run tells that the engine works, although there was nothing for it.
    assert_eq!(sizes(&runs), [0]);
    assert_eq!(clamav(&report), EngineStatus::Ran);
}

#[test]
fn an_entry_that_starts_nothing_is_told_and_is_no_gap() {
    let (mut lab, _, mut computer) = quick(clean);
    let there = computer.file("Programs/a.exe", b"x");
    computer.starts("there", there.display().to_string());
    let without = scan(&mut lab, &computer);
    let gone = computer.root.join("Programs").join("gone.exe");
    computer.starts("gone", format!("{} /s --password=secret", gone.display()));
    computer.starts("quoted", format!(r#""{}""#, gone.display()));
    computer.starts("empty", r#""""#);
    let report = scan(&mut lab, &computer);
    assert_eq!(gaps(&report), []);
    assert_eq!(notes(&report), notes(&without));
    assert_eq!(complete(&report), [true; 5]);
    assert_eq!(report.overall_coverage, without.overall_coverage);
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);
    let counted: Vec<_> = report.places.iter().map(|it| it.without_effect).collect();
    assert_eq!(counted, [0, 3, 0, 0, 0]);
    let named = [r"HKCU\Run\gone", r"HKCU\Run\quoted", r"HKCU\Run\empty"];
    assert_eq!(report.entries_without_effect, named);
    assert!(!serde_json::to_string(&report).unwrap().contains("secret"));

    // One real gap beside them counts as before.
    computer.starts("unclear", "nazar-test-gone.exe");
    let report = scan(&mut lab, &computer);
    assert_eq!(
        gaps(&report),
        [(r"HKCU\Run\unclear", Code::StartupEntryWithoutFile)]
    );
    assert_eq!(report.places[1].without_effect, 3);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn programs_that_are_not_shown_are_counted_and_no_list_at_all_is_a_gap() {
    let (mut lab, _, mut computer) = quick(clean);
    let program = computer.file("Programs/a.exe", b"x");
    let gone = computer.root.join("Programs").join("gone.exe");
    let away = computer.file("Away/b.exe", b"x");
    computer.elsewhere.push(computer.root.join("Away"));
    computer.programs = Some(Programs {
        files: vec![program.clone()],
        unseen: 7,
    });
    let report = scan(&mut lab, &computer);
    assert_eq!(notes(&report), [(Note::UnseenPrograms, 7)]);
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);

    computer.programs = Some(Programs {
        files: vec![program, gone.clone(), away.clone()],
        unseen: 0,
    });
    let report = scan(&mut lab, &computer);
    assert_eq!(found(&report), [0, 0, 0, 0, 1]);
    assert_eq!(
        gaps(&report),
        [
            (gone.to_str().unwrap(), Code::EntryUnavailable),
            (away.to_str().unwrap(), Code::NetworkPlace)
        ]
    );
    assert_eq!(complete(&report), [true, true, true, true, false]);

    computer.programs = None;
    let report = scan(&mut lab, &computer);
    assert!(gaps(&report).is_empty() && notes(&report).is_empty());
    assert_eq!(complete(&report), [true, true, true, true, false]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

/// By its path alone: a folder with the same name elsewhere is looked through.
#[test]
fn our_own_folder_is_left_out_by_its_path_and_never_a_whole_place() {
    let (mut lab, runs, mut computer) = quick(clean);
    computer.file("Temp/scan-temp/run-1/files.exe", b"x");
    computer.file("Temp/other/scan-temp/a.exe", b"x");
    computer.file("Temp/scan-temp 2/b.exe", b"x");
    // The setting may be written in another way than the disk writes it.
    computer.own_folder = Some(computer.root.join("temp").join("SCAN-TEMP"));
    let report = scan(&mut lab, &computer);
    assert_eq!(found(&report), [0, 0, 0, 2, 0]);
    let mut handed = runs.lock().unwrap().concat();
    handed.sort();
    assert_eq!(handed, ["a.exe", "b.exe"]);

    for around in [computer.root.join("Temp"), computer.root.clone()] {
        computer.own_folder = Some(around);
        assert_eq!(found(&scan(&mut lab, &computer)), [0, 0, 0, 3, 0]);
    }
}

#[test]
fn a_folder_that_is_missing_or_on_a_network_drive_is_a_gap_of_its_place() {
    let (mut lab, runs, mut computer) = quick(clean);
    let desktop = computer.file("Desktop/a.exe", b"x");
    let desktop = desktop.parent().unwrap();
    computer.file("Temp/b.exe", b"x");
    let normal = computer.folders.clone();
    let gone = computer.root.join("gone");
    let share = r"\\nazar-test\share";
    computer.folders.remove("Downloads");
    computer.folders.insert("Startup", gone.clone());
    computer.folders.insert("CommonStartup", share.into());
    computer.elsewhere.push(desktop.to_owned());
    let report = scan(&mut lab, &computer);
    assert_eq!(
        gaps(&report),
        [
            (gone.to_str().unwrap(), Code::EntryUnavailable),
            (share, Code::NetworkPlace),
            (desktop.to_str().unwrap(), Code::NetworkPlace)
        ]
    );
    assert_eq!(complete(&report), [false, false, false, true, true]);
    assert_eq!(runs.lock().unwrap().concat(), ["b.exe"]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);

    // Only a folder that the system does not name: no path is made up for it.
    computer.folders = normal;
    computer.folders.remove("Downloads");
    computer.elsewhere.clear();
    let report = scan(&mut lab, &computer);
    assert!(gaps(&report).is_empty() && notes(&report).is_empty());
    assert_eq!(complete(&report), [false, true, true, true, true]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

fn junction(link: &Path, target: &Path) {
    let done = Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([link, target])
        .output()
        .unwrap();
    assert!(done.status.success());
}

#[test]
fn links_are_not_followed_in_a_place_nor_when_they_are_the_place() {
    let (mut lab, runs, mut computer) = quick(clean);
    let hidden = computer.file("Elsewhere/hidden.exe", b"x");
    let inner = computer.root.join("Downloads").join("a longer name");
    junction(&inner, hidden.parent().unwrap());
    let whole = computer.root.join("link");
    junction(&whole, hidden.parent().unwrap());
    computer.folders.insert("Desktop", whole.clone());
    let report = scan(&mut lab, &computer);
    let mut named = gaps(&report);
    named.sort_by_key(|gap| gap.0.len());
    assert_eq!(
        named,
        [
            (whole.to_str().unwrap(), Code::LinkOrReparsePointSkipped),
            (inner.to_str().unwrap(), Code::LinkOrReparsePointSkipped)
        ]
    );
    assert_eq!(complete(&report), [false, true, false, true, true]);
    assert_eq!(sizes(&runs), [0]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_link_on_the_way_does_not_hide_that_something_lies_on_a_network_drive() {
    let (mut lab, runs, mut computer) = quick(clean);
    let far = computer.file("Far/Desktop/a.exe", b"x");
    let program = computer.file("Far/program.exe", b"x");
    let far = far.parent().unwrap().parent().unwrap();
    let link = computer.root.join("link");
    junction(&link, far);
    computer.elsewhere.push(far.to_owned());
    let (desktop, running) = (link.join("Desktop"), link.join("program.exe"));
    assert!(program.is_file() && running.is_file());
    computer.folders.insert("Desktop", desktop.clone());
    computer.programs.as_mut().unwrap().files = vec![running.clone()];
    let report = scan(&mut lab, &computer);
    assert_eq!(
        gaps(&report),
        [
            (desktop.to_str().unwrap(), Code::NetworkPlace),
            (running.to_str().unwrap(), Code::NetworkPlace)
        ]
    );
    assert_eq!(complete(&report), [true, true, false, true, false]);
    assert_eq!(sizes(&runs), [0]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_place_inside_another_one_is_looked_at_once() {
    for (inner, outer, expected) in [
        ("Desktop", "Downloads", [2, 0, 0, 0, 0]),
        ("Downloads", "Desktop", [1, 0, 1, 0, 0]),
        ("Desktop", "Desktop", [0, 0, 2, 0, 0]),
    ] {
        let (mut lab, _, mut computer) = quick(clean);
        computer.file(&format!("{outer}/inner/a.exe"), b"x");
        computer.file(&format!("{outer}/inner/notes.txt"), b"x");
        computer.file(&format!("{outer}/b.exe"), b"x");
        if inner != outer {
            let inside = computer.root.join(outer).join("inner");
            computer.folders.insert(inner, inside);
        }
        let report = scan(&mut lab, &computer);
        assert_eq!(found(&report), expected, "{inner} in {outer}");
        assert_eq!(notes(&report), [(Note::OtherKind, 1)]);
        assert_eq!(complete(&report), [true; 5]);
    }
}

/// OneDrive moves the change time at the first opening in a long while. The look at the first bytes
/// is that opening.
#[test]
fn looking_at_the_first_bytes_does_not_make_a_file_a_changed_one() {
    let (mut lab, runs, computer) = quick(clean);
    let path = computer.file("Desktop/program.jpg", b"MZ");
    place(&mut lab, move |name, times| {
        // The question before the first bytes are read, and the one before the reading.
        if name == "program.jpg" && matches!(times, 2 | 3) {
            for read_only in [true, false] {
                let mut rights = fs::metadata(&path).unwrap().permissions();
                rights.set_readonly(read_only);
                fs::set_permissions(&path, rights).unwrap();
            }
        }
        true
    });
    let report = scan(&mut lab, &computer);
    assert_eq!(runs.lock().unwrap().concat(), ["program.jpg"]);
    assert_eq!(report.coverage_counts.examined, 1);
    assert!(gaps(&report).is_empty());
}

/// A run with a file whose name begins with `slow` ends only when its time is over.
fn slow(
    _: u32,
    request: &ScanRequest,
    on_result: &mut dyn FnMut(FileResult),
) -> (RunStatus, EngineIdentity) {
    let is_slow = |path: &PathBuf| {
        let name = path.file_name().unwrap().to_str().unwrap();
        name.starts_with("slow")
    };
    if !request.files.iter().any(is_slow) {
        all_clean(request, on_result);
        return (RunStatus::Complete, identity());
    }
    for index in 0..request.files.len() {
        on_result(FileResult {
            index,
            outcomes: vec![finding("Rule.A")],
        });
    }
    thread::sleep(request.deadline.saturating_duration_since(Instant::now()));
    (
        RunStatus::Incomplete(IncompleteReason::TimedOut),
        identity(),
    )
}

#[test]
fn a_place_that_uses_up_its_time_leaves_the_others_theirs() {
    let (mut lab, runs, mut computer) = quick(slow);
    lab.session.quick_plan.grace = Duration::from_millis(200);
    computer.file("Downloads/slow 1.exe", b"x");
    computer.file("Downloads/slow 2.exe", b"x");
    let started = computer.file("Programs/started.exe", b"x");
    computer.starts("a", started.display().to_string());
    computer.file("Desktop/desktop.exe", b"x");
    computer.file("Temp/temp.exe", b"x");
    let start = Instant::now();
    let report = checked(respond(&mut lab, &computer, 4_000, |_| {}));
    // 35 percent of the 3.6 seconds for the work, and what a part may take after that.
    let taken = start.elapsed();
    assert!(taken < Duration::from_millis(2_700), "{taken:?}");

    // The startup file joined the part of the downloads and got its own time when that was over.
    let runs = runs.lock().unwrap();
    assert_eq!(runs.len(), 2);
    assert_eq!(runs[0].len(), 3);
    assert_eq!(runs[0][2], "started.exe");
    assert_eq!(runs[1], ["started.exe", "desktop.exe", "temp.exe"]);
    assert_eq!(report.places[0].not_reached, 2);
    assert_eq!(report.coverage_counts.examined, 3);
    assert_eq!(report.coverage_counts.not_examined, 2);
    assert_eq!(notes(&report), [(Note::TimeLimit, 2)]);
    // What was found before the time was over stays.
    assert_eq!(report.findings.len(), 3);
    assert_eq!(clamav(&report), EngineStatus::TimedOut);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_file_that_is_examined_a_second_time_has_its_finding_once() {
    let (mut lab, runs, mut computer) = quick(slow);
    lab.session.quick_plan.grace = Duration::ZERO;
    computer.file("Downloads/slow.exe", b"x");
    // The hash of `a` is known, so it is found in both runs.
    let started = computer.file("Programs/started.exe", b"a");
    computer.starts("a", started.display().to_string());
    let report = checked(respond(&mut lab, &computer, 4_000, |_| {}));
    assert_eq!(sizes(&runs), [2, 1]);
    let by_hash =
        |finding: &&nazar_protocol::FindingResponse| finding.engine_id == EngineId::NazarHash;
    assert_eq!(report.findings.iter().filter(by_hash).count(), 1);
    assert_eq!(report.files_scanned, 2);
}

#[test]
fn a_place_with_many_files_leaves_time_for_the_later_ones() {
    let (mut lab, runs, computer) = quick(|_, request, on_result| {
        thread::sleep(Duration::from_millis(100));
        all_clean(request, on_result);
        (RunStatus::Complete, identity())
    });
    for number in 0..100 {
        computer.file(&format!("Downloads/{number}.exe"), b"x");
    }
    computer.file("Desktop/desktop.exe", b"x");
    let report = checked(respond(&mut lab, &computer, 4_000, |_| {}));
    let downloads = &report.places[0];
    assert!(downloads.counts.examined > 0 && downloads.not_reached > 0);
    assert_eq!(downloads.counts.examined + downloads.not_reached, 100);
    assert_eq!(report.places[2].counts.examined, 1);
    assert_eq!(notes(&report), [(Note::TimeLimit, downloads.not_reached)]);
    assert_eq!(runs.lock().unwrap().last().unwrap(), &["desktop.exe"]);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn time_that_a_place_leaves_over_goes_to_the_later_ones() {
    for (name, percent) in [
        ("Downloads", 35),
        ("Startup", 50),
        ("Desktop", 65),
        ("Temp", 75),
    ] {
        let ends = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&ends);
        let (mut lab, _, computer) = quick(move |run, request, on_result| {
            seen.lock().unwrap().push(request.deadline);
            clean(run, request, on_result)
        });
        computer.file(&format!("{name}/a.exe"), b"x");
        let start = Instant::now();
        checked(respond(&mut lab, &computer, 600_000, |_| {}));
        let end = (ends.lock().unwrap()[0] - start).as_secs_f64();
        // The run itself may go on for a while after that.
        let expected = 580.0 * f64::from(percent) / 100.0 + 30.0;
        assert!((end - expected).abs() < 2.0, "{name}: {end}");
    }
}

/// A byte is a millisecond, and a start costs 100.
fn slow_bytes(lab: &mut Lab, grace: Duration) {
    lab.session.batch_plan = BatchPlan {
        target: Duration::from_secs(10),
        stretch: Duration::from_secs(10),
        bytes_per_second: 1_000,
        per_file: Duration::ZERO,
        engine_start: Duration::from_millis(100),
        max_failed_runs: 2,
    };
    lab.session.quick_plan.grace = grace;
}

/// A run that takes so many times longer than estimated, if it is given the time.
fn taking(
    times: f64,
) -> impl Fn(u32, &ScanRequest, &mut dyn FnMut(FileResult)) -> (RunStatus, EngineIdentity) {
    move |run, request, on_result| {
        let bytes: u64 = request
            .files
            .iter()
            .map(|file| fs::metadata(file).unwrap().len())
            .sum();
        let end = Instant::now() + Duration::from_millis(100 + bytes).mul_f64(times);
        thread::sleep(
            end.min(request.deadline)
                .saturating_duration_since(Instant::now()),
        );
        if end > request.deadline {
            let status = RunStatus::Incomplete(IncompleteReason::TimedOut);
            return (status, identity());
        }
        clean(run, request, on_result)
    }
}

#[test]
fn a_part_that_takes_longer_than_estimated_still_counts_and_a_far_too_long_one_does_not() {
    // The 9 seconds of the work give the downloads 3.15. The part is estimated at 2.4.
    for (times, examined) in [(1.5, 1), (20.0, 0)] {
        let (mut lab, runs, mut computer) = quick(move |run, request, on_result| {
            let is_large = request.files.iter().any(|file| file.ends_with("large.exe"));
            taking(if is_large { times } else { 1.0 })(run, request, on_result)
        });
        slow_bytes(&mut lab, Duration::ZERO);
        computer.file("Downloads/large.exe", &[0; 2_300]);
        for name in ["Startup/a.exe", "Desktop/a.exe", "Temp/a.exe"] {
            // These do not fit into the part of the downloads.
            computer.file(name, &[0; 200]);
        }
        let program = computer.file("Programs/a.exe", &[0; 200]);
        computer.programs.as_mut().unwrap().files = vec![program];
        let report = checked(respond(&mut lab, &computer, 10_000, |_| {}));
        let of = |place: &QuickPlaceReport| place.counts.examined;
        let counted: Vec<_> = report.places.iter().map(of).collect();
        assert_eq!(counted, [examined, 1, 1, 1, 1], "{times}");
        assert_eq!(report.places[0].not_reached, 1 - examined);
        assert!(runs.lock().unwrap()[0].contains(&"large.exe".to_owned()));
    }
}

#[test]
fn the_first_part_is_small_and_shows_how_fast_the_computer_is() {
    let (mut lab, runs, computer) = quick(taking(2.0));
    slow_bytes(&mut lab, Duration::ZERO);
    for number in 0..30 {
        computer.file(&format!("Downloads/{number}.exe"), &[0; 100]);
    }
    let report = checked(respond(&mut lab, &computer, 10_000, |_| {}));
    // A quarter of 3.15 seconds has room for 6 files after the start. They took 1.4 seconds, so
    // what is planned for the next part is half of the 1.75 that are left, less a reserve.
    let runs = sizes(&runs);
    assert_eq!(runs[0], 6);
    assert!((3..=6).contains(&runs[1]), "{runs:?}");
    assert_eq!(clamav(&report), EngineStatus::Ran);
    assert_eq!(
        report.coverage_counts.examined,
        runs.iter().sum::<usize>() as u64
    );
}

#[test]
fn a_slow_run_does_not_leave_a_later_place_without_any() {
    // Ten times slower. By that measure not even a start would fit into the time of the desktop.
    let (mut lab, runs, computer) = quick(|run, request, on_result| {
        if run == 1 {
            thread::sleep(Duration::from_millis(1_100));
        }
        clean(run, request, on_result)
    });
    slow_bytes(&mut lab, Duration::ZERO);
    computer.file("Downloads/a.exe", b"x");
    computer.file("Desktop/a.exe", &[0; 90]);
    computer.file("Desktop/b.exe", &[0; 90]);
    lab.session.quick_plan.first_part = 9;
    let report = checked(respond(&mut lab, &computer, 4_000, |_| {}));
    // The small one is a new measure, so the other file has its turn, too.
    assert_eq!(sizes(&runs), [1, 1, 1]);
    assert_eq!(report.places[2].counts.examined, 2);
}

#[test]
fn a_large_file_that_fits_no_more_does_not_keep_the_small_ones_waiting() {
    let (mut lab, runs, computer) = quick(clean);
    lab.session.batch_plan = BatchPlan {
        target: Duration::from_secs(1),
        stretch: Duration::from_secs(1),
        bytes_per_second: 1_000,
        ..parts_of_three()
    };
    // The newest one, but its 90 seconds do not fit into the share.
    let small = computer.file("Downloads/small.exe", b"x");
    age(&small, 1);
    computer.file("Downloads/large.exe", &[0; 90_000]);
    let report = checked(respond(&mut lab, &computer, 60_000, |_| {}));
    assert_eq!(runs.lock().unwrap().concat(), ["small.exe"]);
    assert_eq!(report.places[0].not_reached, 1);
    assert_eq!(notes(&report), [(Note::TimeLimit, 1)]);
}

#[test]
fn a_crash_of_the_engine_counts_over_all_places() {
    let (mut lab, runs, computer) =
        quick(|_, _, _| (failed(EngineFailure::ExitCode(3)), identity()));
    for number in 0..3 {
        computer.file(&format!("Downloads/{number}.exe"), b"x");
        computer.file(&format!("Desktop/{number}.exe"), b"x");
        computer.file(&format!("Temp/{number}.exe"), b"x");
    }
    let report = scan(&mut lab, &computer);
    assert_eq!(sizes(&runs), [3, 3]);
    assert_eq!(report.coverage_counts.not_examined, 9);
    assert_eq!(notes(&report), [(Note::EngineStopped, 3)]);
    assert_eq!(clamav(&report), EngineStatus::Failed);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_quick_scan_can_be_cancelled_and_has_its_own_limit() {
    let (mut lab, _, computer) = quick(clean);
    computer.file("Desktop/a.exe", b"x");
    let scans = Arc::clone(&lab.session.active_scans);
    let response = respond(&mut lab, &computer, 60_000, move |_| {
        for token in scans.lock().unwrap().values() {
            token.cancel();
        }
    });
    assert_eq!(error(response), ErrorCode::ScanCancelled);
    for refused in [0, MAX_QUICK_SCAN_DURATION_MS + 1] {
        let response = respond(&mut lab, &computer, refused, |_| {});
        assert_eq!(error(response), ErrorCode::InvalidRequest);
    }
}

#[test]
fn without_a_content_engine_a_quick_scan_only_compares_hashes() {
    let mut lab = Lab::without_engine();
    let computer = Computer::new(lab.folder.path());
    computer.file("Downloads/a.exe", b"a");
    let report = scan(&mut lab, &computer);
    assert_eq!(report.coverage_counts.coverage_unverified, 1);
    assert_eq!(report.findings.len(), 1);
    assert_eq!(clamav(&report), EngineStatus::NotConfigured);
}

#[test]
fn a_folder_that_was_not_listed_to_its_end_is_not_complete() {
    let (mut lab, _, computer) = quick(clean);
    for number in 0..6 {
        computer.file(&format!("Downloads/{number}.exe"), b"x");
    }
    let limits = ScanLimits {
        max_files: 4,
        ..ScanLimits::default()
    };
    let database = Arc::new(ExactHashDatabase::empty_for_development());
    lab.session.scanner = Scanner::new(database, limits).unwrap();
    let report = scan(&mut lab, &computer);
    assert_eq!(found(&report), [4, 0, 0, 0, 0]);
    assert_eq!(notes(&report), [(Note::FileLimit, 4)]);
    assert_eq!(complete(&report), [false, true, true, true, true]);
    assert!(!report.file_list_complete);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
}

#[test]
fn a_listing_that_takes_too_long_costs_only_its_own_place() {
    // The first question about a file is the one of the listing, the second one comes before its
    // first bytes are read.
    for slow_question in [1, 2] {
        let (mut lab, _, computer) = quick(clean);
        for number in 0..30 {
            computer.file(&format!("Downloads/{number}.jpg"), b"x");
        }
        computer.file("Desktop/a.exe", b"x");
        place(&mut lab, move |name, times| {
            if times == slow_question && name.ends_with(".jpg") {
                thread::sleep(Duration::from_millis(100));
            }
            true
        });
        let report = checked(respond(&mut lab, &computer, 4_000, |_| {}));
        let downloads = &report.places[0];
        assert_eq!(downloads.complete, slow_question == 2);
        assert_eq!(report.file_list_complete, slow_question == 2);
        // Nobody knows the kind of these.
        assert!(downloads.not_reached > 0);
        assert_eq!(notes(&report)[0], (Note::TimeLimit, downloads.not_reached));
        assert_eq!(report.places[2].counts.examined, 1);
        assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    }
}

/// With the program of the engine itself, when its folder is given like in `tests/completion.rs`.
/// The whole Agent cannot be tried here: it would look at the real folders of this computer.
#[test]
fn the_real_engine_finds_the_marked_files_of_every_place() {
    use nazar_engine::clamav::{
        ClamAvConfig, ClamAvEngine, ClamAvLimits, ENGINE_DIR_SETTING, EngineManifest,
    };
    const RULE: &str = "Nazar.Test.Body:0:*:4e415a41522d4841524d4c4553532d424f44592d4d41524b45522d3766336139316332\n";
    const MARKED: &[u8] = b"before NAZAR-HARMLESS-BODY-MARKER-7f3a91c2 after";

    let Some(engine_dir) = std::env::var_os(ENGINE_DIR_SETTING) else {
        eprintln!("NOT RUN / ÇALIŞTIRILMADI: {ENGINE_DIR_SETTING}");
        return;
    };
    let mut lab = Lab::without_engine();
    let mut computer = Computer::new(lab.folder.path());
    let signatures = computer.file("signatures/nazar.ndb", RULE.as_bytes());
    // Our own folder lies in the temporary one, and what is in it is no part of the scan.
    let ours = computer.file("Temp/ours/left.exe", MARKED);
    let ours = ours.parent().unwrap().to_owned();
    computer.own_folder = Some(ours.clone());
    let engine = ClamAvEngine::new(ClamAvConfig {
        engine_dir: engine_dir.into(),
        signature_dir: signatures.parent().unwrap().to_owned(),
        temp_dir: ours,
        manifest: EngineManifest::pinned().unwrap(),
        limits: ClamAvLimits::default(),
    })
    .unwrap();
    let log: LogSink = Arc::new(|line| eprintln!("{line}"));
    let engine = ContentEngine::start(Arc::new(engine), EngineLimits::default(), log);
    lab.session = lab.session.with_content_engine(engine);

    computer.file("Downloads/invoice.jpg", b"\xFF\xD8\xFF\xE0 only a picture");
    computer.file("Downloads/clean.js", b"var a = 1;");
    let marked = [
        computer.file("Downloads/fatura İğdır.js", MARKED),
        computer.file("Autostart/helper.bin", MARKED),
        computer.file("Desktop/letter.pdf", MARKED),
        computer.file("Temp/unpacked/setup.cmd", MARKED),
        computer.file("Programs/running.exe", MARKED),
    ];
    computer.starts("helper", format!("\"{}\" /min", marked[1].display()));
    computer.programs = Some(Programs {
        files: vec![marked[4].clone()],
        unseen: 0,
    });

    let report = checked(respond(
        &mut lab,
        &computer,
        MAX_QUICK_SCAN_DURATION_MS,
        |_| {},
    ));
    let mut names: Vec<_> = report.findings.iter().map(|it| it.path.as_str()).collect();
    names.sort_unstable();
    let mut expected: Vec<_> = marked.iter().map(|path| path.to_str().unwrap()).collect();
    expected.sort_unstable();
    assert_eq!(names, expected);
    assert_eq!(found(&report), [2, 1, 1, 1, 1]);
    assert_eq!(report.places[0].other_kind, 1);
    assert_eq!(clamav(&report), EngineStatus::Ran);
    assert_eq!(complete(&report), [true; 5]);
    assert_eq!(report.overall_coverage, OverallCoverage::Unverified);
}
