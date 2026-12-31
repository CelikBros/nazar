//! Updates with programs that imitate the updater and the scanner; no network, no ClamAV.
//! Güncelleyiciyi ve tarayıcıyı taklit eden programlarla güncellemeler; ağ ve ClamAV yok.

mod real;

use super::super::process::{LaunchSpec, Rights};
use super::super::{ClamAvLimits, Control, ManifestFile, run_program};
use super::*;
use nazar_core::CancellationToken;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const SCANNER: &str = "clamscan.exe";
const UPDATER: &str = "freshclam.exe";
const BUILT: u64 = 1_798_611_904;
const START: u64 = BUILT + 3_600;
const HOUR: u64 = 3_600;
const NEWEST: UpdateOutcome = UpdateOutcome::Updated { newest: true };

fn failed(failure: UpdateFailure) -> UpdateOutcome {
    UpdateOutcome::Failed(failure)
}

fn at(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

struct TestClock(AtomicU64);

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        at(self.0.load(Ordering::SeqCst))
    }
}

/// Notes the phases; refuses the permit as often as told.
#[derive(Default)]
struct Watcher {
    phases: Vec<UpdatePhase>,
    refusals: usize,
}

impl UpdateObserver for Watcher {
    fn phase(&mut self, phase: UpdatePhase) {
        self.phases.push(phase);
    }

    fn verification_permit(&mut self) -> Option<Box<dyn Any>> {
        if self.refusals > 0 {
            self.refusals -= 1;
            return None;
        }
        Some(Box::new(()))
    }
}

/// target/PROFILE/deps/TEST -> target/PROFILE
fn build_dir() -> PathBuf {
    let mut path = std::env::current_exe().unwrap();
    path.pop();
    path.pop();
    path
}

fn new_root() -> TempDir {
    // Unix: beside the programs, where programs may be started. Windows: in the user's own folder.
    let mut builder = tempfile::Builder::new();
    builder.prefix("nazar güncelleme ");
    if cfg!(unix) {
        builder.tempdir_in(build_dir()).unwrap()
    } else {
        builder.tempdir().unwrap()
    }
}

/// See the same step in `tests/fake_engine.rs` for the reason of `cp`.
fn install(example: &str, target: &Path) {
    let source = build_dir()
        .join("examples")
        .join(format!("{example}{}", std::env::consts::EXE_SUFFIX));
    if cfg!(unix) {
        let copied = Command::new("cp").arg(source).arg(target).status();
        assert!(copied.unwrap().success());
    } else {
        fs::copy(source, target).unwrap();
    }
}

struct Lab {
    root: TempDir,
    clock: Arc<TestClock>,
}

impl Lab {
    fn new() -> Self {
        let root = new_root();
        let engine = root.path().join("engine");
        fs::create_dir(&engine).unwrap();
        fs::create_dir(root.path().join("temp")).unwrap();
        install("fake-clamscan", &engine.join(SCANNER));
        install("fake-freshclam", &engine.join(UPDATER));
        fs::write(engine.join("scenario.txt"), "signatures").unwrap();
        Self {
            root,
            clock: Arc::new(TestClock(AtomicU64::new(START))),
        }
    }

    fn open(&self) -> SignatureStore {
        open(self.root.path(), self.clock.clone())
    }

    fn script(&self, script: &str) {
        fs::write(self.root.path().join("engine/updater.txt"), script).unwrap();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.path().join("store").join(name)
    }

    fn at_hour(&self, hour: u64) {
        self.clock.0.store(START + hour * HOUR, Ordering::SeqCst);
    }

    /// A store whose active generation has all databases at `version`.
    fn with_active(version: u32) -> (Self, SignatureStore) {
        let lab = Self::new();
        let store = lab.open();
        lab.script(&delivery(version));
        assert_eq!(check(&store).outcome, NEWEST);
        (lab, store)
    }
}

fn open(root: &Path, clock: Arc<TestClock>) -> SignatureStore {
    let engine_dir = root.join("engine");
    let manifest = |program: &str| EngineManifest {
        version: "1.5.5".to_owned(),
        program: program.to_owned(),
        files: vec![ManifestFile {
            path: program.to_owned(),
            sha256: hex::encode(Sha256::digest(fs::read(engine_dir.join(program)).unwrap())),
            required: true,
        }],
    };
    let mut store = SignatureStore::open(
        StoreConfig {
            store_dir: root.join("store"),
            engine_dir: engine_dir.clone(),
            temp_dir: root.join("temp"),
            scanner: manifest(SCANNER),
            updater: manifest(UPDATER),
            scanner_limits: ClamAvLimits::default(),
        },
        clock,
    )
    .unwrap();
    store.limits.time = Duration::from_secs(60);
    // How much is free on the machine that runs the tests is not what they are about.
    store.free_space = Box::new(|_| Ok(u64::MAX));
    store
}

fn check(store: &SignatureStore) -> UpdateReport {
    check_with(store, &mut Watcher::default())
}

fn check_with(store: &SignatureStore, watcher: &mut Watcher) -> UpdateReport {
    let report = store.check_now(&CancellationToken::default(), watcher);
    // Holds after every outcome: nothing of the run is left, and what is active verifies.
    let left = fs::read_dir(&store.config.store_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("staging-") || name.ends_with(".new"))
        .collect::<Vec<_>>();
    assert_eq!(left, Vec::<String>::new());
    assert_eq!(fs::read_dir(&store.config.temp_dir).unwrap().count(), 0);
    let text = format!("{report:?}");
    for private in ["127.0.0.1", "0000-4000", "store", "\\\\", "/"] {
        assert!(!text.contains(private), "{text}");
    }
    report
}

fn announced(name: &str, version: u32) -> String {
    format!("say {name} database available for download (remote version: {version})\n")
}

fn updated(name: &str, version: u32) -> String {
    format!("say {name}.cvd updated (version: {version}, sigs: 80, f-level: 90, builder: x)\n")
}

fn unchanged(name: &str, version: u32) -> String {
    format!(
        "say {name}.cvd database is up-to-date (version: {version}, sigs: 80, f-level: 90, builder: x)\n"
    )
}

fn delivered(name: &str, version: u32) -> String {
    format!(
        "{}db {name}.cvd {version} {BUILT} v{version}\n{}",
        announced(name, version),
        updated(name, version)
    )
}

/// An honest update of all databases to one version.
fn delivery(version: u32) -> String {
    ["daily", "main", "bytecode"]
        .map(|name| delivered(name, version))
        .concat()
}

/// Only `daily` changes, as on an ordinary day.
fn daily(before: u32, version: u32) -> String {
    format!(
        "{}{}{}",
        delivered("daily", version),
        unchanged("main", before),
        unchanged("bytecode", before)
    )
}

fn all_unchanged(version: u32) -> String {
    ["daily", "main", "bytecode"]
        .map(|name| unchanged(name, version))
        .concat()
}

fn version(store: &SignatureStore) -> Option<u32> {
    let current = store.status().current?;
    current
        .databases
        .iter()
        .find(|database| database.name == "daily")
        .map(|database| database.version)
}

fn id(store: &SignatureStore) -> GenerationId {
    store.status().current.unwrap().id
}

/// Names and content of everything below a directory.
fn snapshot(directory: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(snapshot(&path));
        } else {
            files.push((path.clone(), fs::read(path).unwrap()));
        }
    }
    files.sort();
    files
}

fn generations(lab: &Lab) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(lab.path("generations"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn a_first_update_and_then_a_proved_check() {
    let lab = Lab::new();
    let store = lab.open();
    assert_eq!(store.status().current, None);
    assert_eq!(store.status().notices, vec![]);
    assert!(store.acquire().is_none());

    lab.script(&format!(
        "state 0\nmkdir tmp.0123456789\nreadonly tmp.0123456789/part\n{}",
        delivery(5)
    ));
    let mut watcher = Watcher {
        refusals: 2,
        ..Watcher::default()
    };
    let report = check_with(&store, &mut watcher);
    assert_eq!(report.outcome, NEWEST);
    assert_eq!(report.databases.len(), 3);
    assert_eq!(report.databases[0].name, "main");
    assert_eq!(report.databases[0].built, at(BUILT));
    assert_eq!(
        watcher.phases,
        vec![
            UpdatePhase::Checking,
            UpdatePhase::Downloading,
            UpdatePhase::WaitingForScan,
            UpdatePhase::Verifying,
            UpdatePhase::Activating
        ]
    );
    let status = store.status();
    assert_eq!(status.last_proven_check, Some(at(START)));
    assert_eq!(status.last_success, Some(at(START)));
    assert_eq!(status.last_failure, None);
    assert_eq!(status.clock_problem(store.now()), None);
    // Neither the test rule nor the updater's own files are part of it.
    let mut names: Vec<_> = fs::read_dir(&status.current.unwrap().signature_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "bytecode-5.cvd.sign",
            "bytecode.cvd",
            "daily-5.cvd.sign",
            "daily.cvd",
            "main-5.cvd.sign",
            "main.cvd"
        ]
    );

    lab.at_hour(1);
    lab.script(&format!("need-state\n{}", all_unchanged(5)));
    let before = snapshot(&lab.path("generations"));
    assert_eq!(check(&store).outcome, UpdateOutcome::AlreadyCurrent);
    assert_eq!(snapshot(&lab.path("generations")), before);
    let status = lab.open().status();
    assert_eq!(status.last_proven_check, Some(at(START + HOUR)));
    assert_eq!(status.last_success, Some(at(START)));
    assert_eq!(status.notices, vec![]);
}

#[test]
fn every_failure_is_named_and_leaves_the_active_generation_alone() {
    use UpdateFailure as F;
    let transfer = |code: u32| {
        format!("say ERROR: remote_cvdhead: Download failed ({code}) ERROR:  Message: x\n")
    };
    let behind = "say daily database available for update (local version: 5, remote version: 6)\n";
    let missing = "say The database server doesn't have the latest patch for the daily database (version 6).\n";
    let main_and_bytecode = format!("{}{}", unchanged("main", 5), unchanged("bytecode", 5));
    let cases = [
        ("name not resolved", format!("{}exit 11", transfer(6)), F::Offline),
        ("no connection", format!("{}exit 11", transfer(7)), F::ConnectionFailed),
        (
            "cut half-way",
            format!("{}mkdir tmp.0123456789\nwrite tmp.0123456789/daily.cvd half\n{}exit 5", announced("daily", 6), transfer(18)),
            F::ConnectionFailed,
        ),
        (
            "403",
            "say WARNING: FreshClam received error code 403 from the ClamAV Content Delivery Network (CDN).\nexit 17".to_owned(),
            F::ServerRefused,
        ),
        (
            "500",
            "say ERROR: remote_cvdhead: Unexpected response (500) from x\nexit 11".to_owned(),
            F::ServerError,
        ),
        (
            "patch missing with exit code 0",
            format!("{behind}{missing}{main_and_bytecode}"),
            F::PatchUnavailable,
        ),
        (
            "altered data",
            format!("{}say ERROR: Verification: Can't verify database integrity\nexit 7", announced("daily", 6)),
            F::DamagedData,
        ),
        ("the scanner cannot load it", daily(5, 6).replace(" v6", " broken"), F::DamagedData),
        ("both forms", format!("{}add daily.cld 6 {BUILT}", daily(5, 6)), F::DamagedData),
        ("a database is missing", format!("{}remove main.cvd\n", daily(5, 6)), F::Unknown),
        ("a signature is missing", format!("{}remove main-5.cvd.sign\n", daily(5, 6)), F::DamagedData),
        ("one file too many", format!("{}write extra.ndb x\n", daily(5, 6)), F::DamagedData),
        ("one directory too many", format!("{}mkdir more\n", daily(5, 6)), F::DamagedData),
        (
            "higher version announced, lower one delivered",
            format!(
                "{}db daily.cvd 4 {BUILT} v4\n{}{main_and_bytecode}",
                announced("daily", 6),
                updated("daily", 4)
            ),
            F::LowerVersion,
        ),
        ("disk full while writing", format!("{}exit 5", transfer(23)), F::NotEnoughSpace),
        ("says nothing, exit code 0", String::new(), F::Unknown),
        ("says current, file says otherwise", all_unchanged(6), F::Unknown),
        ("says updated, nothing changed", format!("{}{main_and_bytecode}", updated("daily", 6)), F::Unknown),
        ("says current after announcing more", format!("{behind}{}", all_unchanged(5)), F::Unknown),
        ("crash after an honest delivery", format!("{}crash", daily(5, 6)), F::Unknown),
        ("unknown exit code", format!("{}exit 99", daily(5, 6)), F::Unknown),
    ];
    let (lab, store) = Lab::with_active(5);
    let before = snapshot(&lab.path("generations"));
    let state = fs::read(lab.path("state")).unwrap();
    for (name, script, failure) in cases {
        lab.at_hour(2);
        fs::write(lab.path("state"), &state).unwrap();
        lab.script(&script);
        let report = check(&store);
        assert_eq!(report.outcome, failed(failure), "{name}");
        assert_eq!(snapshot(&lab.path("generations")), before, "{name}");
        let status = store.status();
        assert_eq!(status.last_failure, Some((failure, at(START + 2 * HOUR))));
        // A failure is never a check.
        assert_eq!(status.last_proven_check, Some(at(START)), "{name}");
        assert_eq!(status.notices, vec![], "{name}");
        let pause = matches!(failure, F::ServerRefused | F::PatchUnavailable);
        assert_eq!(
            report.wait_until,
            pause.then(|| at(START + 6 * HOUR)),
            "{name}"
        );
    }
    lab.script(&daily(5, 6));
    fs::write(lab.path("state"), &state).unwrap();
    assert_eq!(check(&store).outcome, NEWEST);
}

#[test]
fn a_cld_replaces_a_cvd_and_an_older_delivery_than_announced_is_said() {
    let (lab, store) = Lab::with_active(5);
    lab.at_hour(1);
    lab.script(&format!(
        "{}db daily.cld 6 {BUILT} patched\nsay daily.cld updated (version: 6, sigs: 1)\n{}{}",
        announced("daily", 7),
        unchanged("main", 5),
        unchanged("bytecode", 5)
    ));
    assert_eq!(
        check(&store).outcome,
        UpdateOutcome::Updated { newest: false }
    );
    let status = store.status();
    assert_eq!(version(&store), Some(6));
    assert_eq!(status.last_success, Some(at(START + HOUR)));
    // Something newer is known; the check of the former signatures proves nothing about these.
    assert_eq!(status.last_proven_check, None);
}

#[test]
fn a_server_wait_is_kept_outside_and_respected_without_a_new_run() {
    let (lab, store) = Lab::with_active(5);
    let until = START + 9 * HOUR;
    lab.script(&format!("state {until}\nexit 11"));
    let report = check(&store);
    assert_eq!(report.outcome, failed(UpdateFailure::ServerRefused));
    assert_eq!(report.wait_until, Some(at(until)));

    // The script would change something if it ran.
    lab.script(&daily(5, 6));
    lab.at_hour(8);
    let waiting = UpdateOutcome::Waiting { until: at(until) };
    assert_eq!(check(&lab.open()).outcome, waiting);
    lab.at_hour(9);
    assert_eq!(check(&store).outcome, NEWEST);

    // The updater knows of a pause that we do not know.
    lab.script("say WARNING: You are still on cool-down until after: x\n");
    assert_eq!(check(&store).outcome, failed(UpdateFailure::Unknown));
}

#[test]
fn our_own_wait_ends_after_four_hours_even_if_the_clock_runs_backwards() {
    let (lab, store) = Lab::with_active(5);
    lab.at_hour(1_000);
    lab.script("say The database server doesn't have the latest patch for x\n");
    assert_eq!(
        check(&store).outcome,
        failed(UpdateFailure::PatchUnavailable)
    );
    lab.script(&daily(5, 6));

    lab.at_hour(100);
    let status = store.status();
    assert_eq!(
        status.clock_problem(store.now()),
        Some(ClockProblem::RanBackwards)
    );
    let until = at(START + 104 * HOUR);
    assert_eq!(check(&store).outcome, UpdateOutcome::Waiting { until });
    lab.at_hour(103);
    assert_eq!(check(&store).outcome, UpdateOutcome::Waiting { until });
    lab.at_hour(104);
    assert_eq!(check(&store).outcome, NEWEST);

    // Before the time at which the signatures were made; versions still decide alone.
    lab.clock.0.store(BUILT - 1, Ordering::SeqCst);
    assert_eq!(
        store.status().clock_problem(store.now()),
        Some(ClockProblem::BeforeBuildDate)
    );
    lab.script(&daily(5, 7));
    assert_eq!(check(&store).outcome, NEWEST);
}

/// The proof of a check speaks of the signatures that were active then, not of others.
#[test]
fn a_proved_check_belongs_to_the_signatures_in_use() {
    let proved = |store: &SignatureStore| store.status().last_proven_check;
    // By the way back.
    let (lab, store) = Lab::with_active(5);
    lab.at_hour(1);
    lab.script(&daily(5, 6));
    assert_eq!(check(&store).outcome, NEWEST);
    assert_eq!(proved(&store), Some(at(START + HOUR)));
    let first = GenerationId(1);
    assert_eq!(
        go_back(&store, id(&store)),
        GoBackOutcome::SwitchedTo(first)
    );
    assert_eq!(proved(&store), None);
    // The refused content comes once more; that proves nothing about the older one.
    assert_eq!(
        check(&store).outcome,
        failed(UpdateFailure::RefusedGeneration)
    );
    assert_eq!(proved(&lab.open()), None);
    lab.script(&all_unchanged(5));
    assert_eq!(check(&store).outcome, UpdateOutcome::AlreadyCurrent);
    assert_eq!(proved(&lab.open()), Some(at(START + HOUR)));

    // By the store itself, when it is opened.
    let (lab, store) = Lab::with_active(5);
    lab.script(&daily(5, 6));
    assert_eq!(check(&store).outcome, NEWEST);
    alter(&lab.path("generations/00000002/db/daily.cvd"));
    let store = lab.open();
    assert_eq!(version(&store), Some(5));
    assert_eq!(proved(&store), None);
}

/// Pauses that were written while the clock was a year ahead.
#[test]
fn a_pause_from_a_wrong_clock_ends_and_a_genuine_one_is_never_shortened() {
    const YEAR: u64 = 365 * 24;
    let wait = |store: &SignatureStore| store.status().wait_until(store.now());
    // Our own: shortened and saved when the store is opened, so that it does not begin anew.
    let (lab, store) = Lab::with_active(5);
    lab.at_hour(YEAR);
    lab.script("say The database server doesn't have the latest patch for x\n");
    assert_eq!(
        check(&store).outcome,
        failed(UpdateFailure::PatchUnavailable)
    );
    lab.at_hour(1);
    lab.open();
    lab.at_hour(3);
    assert_eq!(wait(&lab.open()), Some(at(START + 5 * HOUR)));
    lab.at_hour(5);
    assert_eq!(wait(&lab.open()), None);

    // The server's: as long as it was, from the moment at which the clock is seen to be back.
    let (lab, store) = Lab::with_active(5);
    lab.at_hour(YEAR);
    lab.script(&format!("state {}\nexit 11", START + (YEAR + 24) * HOUR));
    assert_eq!(check(&store).outcome, failed(UpdateFailure::ServerRefused));
    lab.at_hour(1);
    lab.open();
    lab.at_hour(3);
    assert_eq!(wait(&lab.open()), Some(at(START + 25 * HOUR)));
    lab.at_hour(25);
    lab.script(&daily(5, 6));
    assert_eq!(check(&lab.open()).outcome, NEWEST);

    // The other way round: received with a right clock, looked at with a wrong one, and then
    // the clock is right again. The server's time still counts.
    let (lab, store) = Lab::with_active(5);
    lab.at_hour(YEAR);
    let until = START + (YEAR + 24) * HOUR;
    lab.script(&format!("state {until}\nexit 11"));
    assert_eq!(check(&store).outcome, failed(UpdateFailure::ServerRefused));
    lab.at_hour(1);
    lab.open();
    lab.at_hour(YEAR + 23);
    assert_eq!(wait(&lab.open()), Some(at(until)));
    lab.at_hour(YEAR + 24);
    assert_eq!(wait(&lab.open()), None);
}

#[test]
fn a_hanging_updater_is_stopped_and_its_state_is_kept() {
    let (lab, mut store) = Lab::with_active(5);
    let beat = lab.root.path().join("beat");
    lab.script(&format!("state {START}\nbeat {}", beat.display()));
    store.limits.time = Duration::from_secs(3);
    assert_eq!(check(&store).outcome, failed(UpdateFailure::TimedOut));
    assert!(lab.path("freshclam.dat").exists());
    assert_stopped(&beat);

    store.limits.time = Duration::from_secs(60);
    let token = CancellationToken::default();
    let canceller = thread::spawn({
        let token = token.clone();
        move || {
            thread::sleep(Duration::from_secs(1));
            token.cancel();
        }
    });
    let failure = store.status().last_failure;
    let report = store.check_now(&token, &mut Watcher::default());
    canceller.join().unwrap();
    assert_eq!(report.outcome, failed(UpdateFailure::Cancelled));
    assert_eq!(store.status().last_failure, failure);
    assert_stopped(&beat);

    // Also while it waits for a scan.
    lab.script(&daily(5, 6));
    let token = CancellationToken::default();
    let mut watcher = CancelWhenWaiting(token.clone());
    let report = store.check_now(&token, &mut watcher);
    assert_eq!(report.outcome, failed(UpdateFailure::Cancelled));
    assert_eq!(version(&store), Some(5));
}

#[test]
fn an_answer_without_an_end_does_not_fill_the_disk() {
    let (lab, mut store) = Lab::with_active(5);
    let beat = lab.root.path().join("beat");
    lab.script(&format!("grow daily.part\nbeat {}", beat.display()));
    store.limits.time = Duration::from_secs(10);
    store.limits.free_space = 8 * 1024 * 1024;
    assert_eq!(check(&store).outcome, failed(UpdateFailure::DamagedData));
    // It was stopped long before it had written everything.
    assert!(!beat.exists());
    assert_eq!(version(&store), Some(5));
    lab.script(&daily(5, 6));
    assert_eq!(check(&store).outcome, NEWEST);
}

struct CancelWhenWaiting(CancellationToken);

impl UpdateObserver for CancelWhenWaiting {
    fn phase(&mut self, phase: UpdatePhase) {
        if phase == UpdatePhase::WaitingForScan {
            self.0.cancel();
        }
    }

    fn verification_permit(&mut self) -> Option<Box<dyn Any>> {
        None
    }
}

/// Gives up quietly; what follows then fails by itself.
fn wait_for(path: &Path) {
    let started = Instant::now();
    while !path.exists() && started.elapsed() < Duration::from_secs(30) {
        thread::sleep(Duration::from_millis(20));
    }
}

fn assert_stopped(beat: &Path) {
    let last = fs::read(beat).unwrap();
    thread::sleep(Duration::from_millis(500));
    assert_eq!(fs::read(beat).unwrap(), last, "the updater is still alive");
}

#[test]
fn too_little_space_and_untrusted_updater_files_start_nothing() {
    let (lab, mut store) = Lab::with_active(5);
    lab.script(&daily(5, 6));
    let limit = store.limits.free_space;
    store.free_space = Box::new(move |_| Ok(limit - 1));
    assert_eq!(check(&store).outcome, failed(UpdateFailure::NotEnoughSpace));
    store.free_space = Box::new(|_| Ok(u64::MAX));

    let refused = failed(UpdateFailure::UpdaterNotTrusted);
    let engine = lab.root.path().join("engine");
    fs::write(engine.join("planted.dll"), b"x").unwrap();
    assert_eq!(check(&store).outcome, refused);
    fs::remove_file(engine.join("planted.dll")).unwrap();

    let program = engine.join(UPDATER);
    let content = fs::read(&program).unwrap();
    fs::remove_file(&program).unwrap();
    assert_eq!(check(&store).outcome, refused);
    fs::write(&program, [content.as_slice(), b"x"].concat()).unwrap();
    assert_eq!(check(&store).outcome, refused);
    // The scanner does not care.
    assert!(store.acquire().is_some());
}

#[test]
fn a_scanner_that_cannot_run_proves_nothing_and_blames_nothing() {
    let (lab, store) = Lab::with_active(5);
    lab.script(&daily(5, 6));
    let scenario = lab.root.path().join("engine/scenario.txt");
    fs::write(&scenario, "wrong-version").unwrap();
    assert_eq!(check(&store).outcome, failed(UpdateFailure::ScannerFailed));
    assert_eq!(
        store.go_back(
            id(&store),
            &CancellationToken::default(),
            &mut Watcher::default()
        ),
        GoBackOutcome::Failed(UpdateFailure::ScannerFailed)
    );
    // Finds something in the marked sample, but not by our rule.
    fs::write(&scenario, "normal").unwrap();
    assert_eq!(check(&store).outcome, failed(UpdateFailure::DamagedData));
    assert_eq!(version(&store), Some(5));
}

/// A scanner that crashes, lacks memory or loses a result says nothing about the signatures.
#[test]
fn a_scanner_that_fails_during_the_proof_costs_no_generation() {
    let (lab, store) = Lab::with_active(5);
    lab.script(&daily(5, 6));
    assert_eq!(check(&store).outcome, NEWEST);
    let before = snapshot(&lab.path("."));
    let scenario = lab.root.path().join("engine/scenario.txt");
    let not_proved = GoBackOutcome::Failed(UpdateFailure::ScannerFailed);
    for failure in [
        "crash",
        "omit-summary",
        "omit-line",
        "lying-exit-code",
        "garbage",
    ] {
        fs::write(&scenario, failure).unwrap();
        assert_eq!(go_back(&store, id(&store)), not_proved, "{failure}");
        assert_eq!(snapshot(&lab.path(".")), before, "{failure}");
    }

    // A download that lets the scanner crash is not activated, but not refused for ever either.
    fs::write(&scenario, "crash").unwrap();
    lab.script(&daily(5, 7));
    assert_eq!(check(&store).outcome, failed(UpdateFailure::ScannerFailed));
    assert_eq!(version(&store), Some(6));
    fs::write(&scenario, "signatures").unwrap();
    assert_eq!(check(&store).outcome, NEWEST);
}

fn link_directory(target: &Path, link: &Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    assert!(
        Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .output()
            .unwrap()
            .status
            .success()
    );
}

#[test]
fn links_planted_in_staging_are_refused_and_never_followed() {
    let (lab, mut store) = Lab::with_active(5);
    let outside = lab.root.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("user.txt"), b"user").unwrap();
    lab.script(&daily(5, 6));
    let database = PathBuf::from("generation/db");
    for name in ["tmp.0123456789", "daily.cld", "more"] {
        let link = database.join(name);
        let staging = lab.path("staging-00000002");
        let target = outside.clone();
        store.on_step = Box::new(move |step| {
            if step == "updater ended" {
                link_directory(&target, &staging.join(&link));
            }
        });
        assert_eq!(check(&store).outcome, failed(UpdateFailure::DamagedData));
        assert_eq!(fs::read(outside.join("user.txt")).unwrap(), b"user");
    }
    // The whole directory is a link to a place with a complete set.
    let copy = lab.root.path().join("copy");
    let staging = lab.path("staging-00000002");
    store.on_step = Box::new(move |step| {
        if step == "updater ended" {
            fs::rename(staging.join("generation/db"), &copy).unwrap();
            link_directory(&copy, &staging.join("generation/db"));
        }
    });
    assert_eq!(check(&store).outcome, failed(UpdateFailure::DamagedData));
    assert!(lab.root.path().join("copy/daily.cvd").exists());
    assert_eq!(version(&store), Some(5));
}

#[test]
fn only_marked_leftovers_are_removed() {
    let (lab, store) = Lab::with_active(5);
    let make = |name: &str, mark: Option<&[u8]>, file: bool| {
        let directory = lab.path(name);
        fs::create_dir(&directory).unwrap();
        if let Some(mark) = mark {
            fs::write(directory.join("nazar.mark"), mark).unwrap();
        }
        if file {
            fs::write(directory.join("user.txt"), b"user").unwrap();
        }
        directory
    };
    let mark = fs::read(lab.path("generations/00000001/nazar.mark")).unwrap();
    let removed = [
        make("staging-00000007", Some(&mark), true),
        // Killed before the mark was complete.
        make("staging-00000008", None, false),
        make("staging-00000009", Some(&mark[..5]), false),
    ];
    let kept = [
        make("staging-00000010", None, true),
        make("staging-00000011", Some(b"other"), true),
        make("staging-12", Some(&mark), true),
        make("mine", Some(&mark), true),
    ];
    let link = lab.path("staging-00000013");
    link_directory(&kept[3], &link);
    drop(store);
    let store = lab.open();
    for path in removed {
        assert!(!path.exists(), "{path:?}");
    }
    for path in &kept {
        assert!(path.join("user.txt").exists(), "{path:?}");
    }
    assert!(fs::symlink_metadata(&link).is_ok());
    assert_eq!(version(&store), Some(5));
}

#[test]
fn only_one_store_updates_and_scans_go_on() {
    let (lab, store) = Lab::with_active(5);
    let beat = lab.root.path().join("beat");
    lab.script(&format!("beat {}", beat.display()));
    let other = lab.open();
    let token = CancellationToken::default();
    thread::scope(|scope| {
        let update = scope.spawn(|| store.check_now(&token, &mut Watcher::default()));
        wait_for(&beat);
        let mut watcher = Watcher::default();
        let report = other.check_now(&CancellationToken::default(), &mut watcher);
        assert_eq!(report.outcome, failed(UpdateFailure::Busy));
        assert_eq!(watcher.phases, vec![]);
        assert_eq!(
            other.go_back(id(&other), &CancellationToken::default(), &mut watcher),
            GoBackOutcome::Failed(UpdateFailure::Busy)
        );
        // Opened during the update: usable, and it removes nothing of it.
        let third = lab.open();
        assert_eq!(version(&third), Some(5));
        assert!(third.acquire().is_some());
        assert!(lab.path("staging-00000002").exists());
        token.cancel();
        let report = update.join().unwrap();
        assert_eq!(report.outcome, failed(UpdateFailure::Cancelled));
    });
    lab.script(&daily(5, 6));
    assert_eq!(check(&other).outcome, NEWEST);
    // The first store sees what the other one has activated.
    assert_eq!(version(&store), Some(6));
}

#[test]
fn a_generation_in_use_is_neither_changed_nor_removed() {
    let (lab, store) = Lab::with_active(5);
    let scan = store.acquire().unwrap();
    let directory = scan.generation().signature_dir.clone();
    let content = snapshot(&directory);
    for version in [6, 7] {
        lab.script(&daily(5, version));
        assert_eq!(check(&store).outcome, NEWEST);
    }
    assert_eq!(snapshot(&directory), content);
    assert_eq!(generations(&lab), ["00000001", "00000002", "00000003"]);
    drop(lab.open());
    assert_eq!(generations(&lab).len(), 3);

    drop(scan);
    drop(lab.open());
    // The active one and one before it.
    assert_eq!(generations(&lab), ["00000002", "00000003"]);
    assert!(!lab.path("locks/00000001.lock").exists());
    assert_eq!(store.status().notices, vec![]);
}

#[test]
fn a_missing_or_damaged_active_file_falls_back_and_says_so() {
    let (lab, store) = Lab::with_active(5);
    lab.script(&daily(5, 6));
    check(&store);
    let good = fs::read(lab.path("active")).unwrap();
    let mut flipped = good.clone();
    flipped[20] ^= 1;
    for damage in [None, Some(&b""[..]), Some(&good[..10]), Some(&flipped)] {
        fs::remove_file(lab.path("active")).unwrap();
        if let Some(content) = damage {
            fs::write(lab.path("active"), content).unwrap();
        }
        let store = lab.open();
        assert_eq!(version(&store), Some(6));
        assert_eq!(store.status().notices, vec![StoreNotice::FellBack]);
        // Repaired on the disk.
        assert_eq!(fs::read(lab.path("active")).unwrap(), good);
        assert_eq!(lab.open().status().notices, vec![]);
    }

    // Without its state the store still knows the highest versions.
    fs::write(lab.path("state"), b"damaged").unwrap();
    let store = lab.open();
    assert_eq!(store.status().notices, vec![StoreNotice::StateLost]);
    assert_eq!(store.status().last_success, None);
    assert_eq!(store.load_state().highest["daily"], 6);
    assert_eq!(lab.open().status().notices, vec![]);
}

/// Same length, so that only a look at the content shows it.
fn alter(path: &Path) {
    let mut content = fs::read(path).unwrap();
    *content.last_mut().unwrap() ^= 1;
    fs::write(path, content).unwrap();
}

#[test]
fn an_altered_generation_is_not_used_and_not_copied() {
    let (lab, store) = Lab::with_active(5);
    lab.script(&daily(5, 6));
    check(&store);
    let altered = lab.path("generations/00000002/db/daily.cvd");

    // Noticed while the store is open, when the next update copies it.
    alter(&altered);
    lab.script(&daily(5, 7));
    assert_eq!(check(&store).outcome, NEWEST);
    assert_eq!(version(&store), Some(7));
    assert_eq!(store.status().notices, vec![StoreNotice::FellBack]);
    assert_eq!(generations(&lab), ["00000001", "00000003"]);

    // Noticed when the store is opened.
    alter(&lab.path("generations/00000003/db/daily.cvd"));
    let store = lab.open();
    assert_eq!(version(&store), Some(5));
    assert_eq!(store.status().notices, vec![StoreNotice::FellBack]);
    // The highest version that was ever active stays the lower limit.
    lab.script(&daily(5, 6));
    assert_eq!(check(&store).outcome, failed(UpdateFailure::LowerVersion));

    // Nothing is left: starts from an empty directory, with the updater's state and a new number.
    fs::remove_file(lab.path("generations/00000001/record")).unwrap();
    lab.script("state 0");
    let store = lab.open();
    check(&store);
    assert!(store.acquire().is_none());
    lab.script(&format!("need-state\n{}", delivery(7)));
    assert_eq!(check(&store).outcome, NEWEST);
    assert_eq!(id(&store).to_string(), "00000004");
    assert_eq!(generations(&lab), ["00000004"]);
}

/// Another program holds a file for a while: that is no reason to give a generation up.
#[cfg(windows)]
#[test]
fn a_generation_that_cannot_be_read_now_is_neither_removed_nor_replaced_for_good() {
    use std::os::windows::fs::OpenOptionsExt;
    let (lab, store) = Lab::with_active(5);
    lab.script(&daily(5, 6));
    check(&store);
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(lab.path("generations/00000002/db/daily.cvd"))
        .unwrap();
    let store = lab.open();
    assert_eq!(version(&store), Some(6));
    assert_eq!(store.status().notices, vec![StoreNotice::FellBack]);
    // The scan cannot have it, but an update does not damage anything either.
    assert!(store.acquire().is_none());
    drop(held);
    assert_eq!(version(&lab.open()), Some(6));
    assert_eq!(lab.open().status().notices, vec![]);
    assert_eq!(generations(&lab).len(), 2);
}

fn go_back(store: &SignatureStore, failed: GenerationId) -> GoBackOutcome {
    store.go_back(
        failed,
        &CancellationToken::default(),
        &mut Watcher::default(),
    )
}

#[test]
fn a_named_generation_is_given_as_long_as_it_can_be_used() {
    let (lab, store) = Lab::with_active(5);
    let first = id(&store);
    assert_eq!(GenerationId::from_number(first.number()), Some(first));
    assert_eq!(GenerationId::from_number(0), None);
    lab.script(&daily(5, 6));
    check(&store);
    let second = id(&store);
    let versions = |id| {
        let guard = store.acquire_exactly(id)?;
        assert_eq!(guard.generation().id, id);
        Some(guard.generation().databases[1].version)
    };
    assert_eq!((versions(first), versions(second)), (Some(5), Some(6)));
    assert_eq!(versions(GenerationId(3)), None);
    lab.script(&daily(5, 7));
    check(&store);
    assert_eq!((versions(first), versions(second)), (None, Some(6)));

    // Refused, although a scan still holds it.
    let third = id(&store);
    let scan = store.acquire_exactly(third).unwrap();
    assert_eq!(go_back(&store, third), GoBackOutcome::SwitchedTo(second));
    assert_eq!(versions(third), None);
    drop(scan);
    assert!(store.has_updater());
    fs::remove_file(lab.root.path().join("engine").join(UPDATER)).unwrap();
    assert!(!store.has_updater());
}

/// Lets the scanner fail on a generation that was good, as after a change in the scanner. The
/// record is made to agree, so that only the scanner notices.
fn break_generation(lab: &Lab, number: &str) {
    let generation = lab.path("generations").join(number);
    let directory = generation.join("db");
    let text = fs::read_to_string(directory.join("daily.cvd")).unwrap();
    fs::write(directory.join("daily.cvd"), format!("{text} broken")).unwrap();
    let control = Control {
        deadline: Instant::now() + Duration::from_secs(60),
        cancellation: CancellationToken::default(),
    };
    generation::describe(&directory, &["main", "daily", "bytecode"], &control)
        .unwrap()
        .unwrap()
        .write(&generation)
        .unwrap();
}

#[test]
fn the_way_back_and_the_refused_generation() {
    let (lab, store) = Lab::with_active(5);
    let first = id(&store);
    lab.script(&daily(5, 6));
    check(&store);
    let second = id(&store);
    assert_eq!(
        go_back(&store, first),
        GoBackOutcome::NotActive(Some(second))
    );

    lab.at_hour(1);
    assert_eq!(go_back(&store, second), GoBackOutcome::SwitchedTo(first));
    let status = lab.open().status();
    assert_eq!(status.current.unwrap().id, first);
    assert_eq!(
        status.last_failure,
        Some((UpdateFailure::RefusedGeneration, at(START + HOUR)))
    );
    assert_eq!(generations(&lab), ["00000001"]);

    // The same content comes again, then a new one.
    assert_eq!(
        check(&store).outcome,
        failed(UpdateFailure::RefusedGeneration)
    );
    assert_eq!(version(&store), Some(5));
    lab.script(&daily(5, 7));
    assert_eq!(check(&store).outcome, NEWEST);
}

#[test]
fn the_way_back_without_another_good_generation() {
    // The only one works after all: it stays.
    let (lab, store) = Lab::with_active(5);
    let only = id(&store);
    assert_eq!(go_back(&store, only), GoBackOutcome::Kept);
    assert_eq!(id(&store), only);

    // Both are unusable.
    lab.script(&daily(5, 6));
    check(&store);
    break_generation(&lab, "00000001");
    break_generation(&lab, "00000002");
    assert_eq!(go_back(&store, id(&store)), GoBackOutcome::NoneLeft);
    assert!(store.acquire().is_none());
    let store = lab.open();
    assert_eq!(store.status().current, None);
    assert_eq!(generations(&lab), Vec::<String>::new());
    lab.script(&delivery(6));
    assert_eq!(check(&store).outcome, NEWEST);
}

#[test]
fn the_updater_process_is_confined() {
    let lab = Lab::new();
    let engine = lab.root.path().join("engine");
    let run = |script: &str, memory_cap: u64| {
        lab.script(script);
        let mut output = Vec::new();
        let end = run_program(
            &LaunchSpec {
                program: &engine.join(UPDATER),
                arguments: &[],
                working_dir: &engine,
                memory_cap,
                rights: Rights::Updater,
            },
            &Control {
                deadline: Instant::now() + Duration::from_secs(60),
                cancellation: CancellationToken::default(),
            },
            &mut |bytes| output.extend_from_slice(bytes),
        )
        .unwrap();
        (
            end.exit_code,
            String::from_utf8(output).unwrap().trim().to_owned(),
        )
    };
    let gigabyte = 1024 * 1024 * 1024;
    let expected = if cfg!(windows) {
        "probe OPENSSL_CONF,SystemRoot second=false beside-program=true"
    } else {
        "probe OPENSSL_CONF second=true beside-program=true"
    };
    let (_, output) = run("probe", gigabyte);
    // macOS adds a variable of its own.
    assert_eq!(output.replace(",__CF_USER_TEXT_ENCODING", ""), expected);
    assert_eq!(
        run("memory", 2 * gigabyte),
        (Some(0), "memory 64".to_owned())
    );
    if cfg!(any(windows, target_os = "linux")) {
        assert_ne!(run("memory", gigabyte / 4).0, Some(0));
    }
}

const CHILD_ROOT: &str = "NAZAR_TEST_CHILD_ROOT";
const CHILD_STEP: &str = "NAZAR_TEST_CHILD_STEP";
const CHILD_TASK: &str = "NAZAR_TEST_CHILD_TASK";
const CRASHED: i32 = 77;

/// Not a test of its own: the tests below start this program again with only this function, so
/// that a whole process can end in the middle of an update.
#[test]
fn child_process_of_the_crash_tests() {
    let Some(root) = std::env::var_os(CHILD_ROOT) else {
        return;
    };
    let last_step: usize = std::env::var(CHILD_STEP).unwrap().parse().unwrap();
    let clock = Arc::new(TestClock(AtomicU64::new(START)));
    let mut store = open(Path::new(&root), clock);
    let steps = AtomicUsize::new(0);
    store.on_step = Box::new(move |name| {
        if steps.fetch_add(1, Ordering::SeqCst) + 1 == last_step {
            println!("CRASH AFTER: {name}");
            // Runs no destructor; the system closes every file and lock.
            std::process::exit(CRASHED);
        }
    });
    if std::env::var(CHILD_TASK).unwrap() == "back" {
        go_back(&store, id(&store));
    } else {
        store.check_now(&CancellationToken::default(), &mut Watcher::default());
    }
}

fn child(root: &Path, step: usize, task: &str) -> Command {
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args(["--exact", "--nocapture"])
        .arg("clamav::updates::tests::child_process_of_the_crash_tests")
        .env(CHILD_ROOT, root)
        .env(CHILD_STEP, step.to_string())
        .env(CHILD_TASK, task);
    command
}

/// Every place at which the tests below end a process.
const STEPS: [&str; 13] = [
    "staging made",
    "copy made",
    "updater ended",
    "updater state written aside",
    "updater state kept",
    "candidate verified",
    "record written",
    "generation in place",
    "active written aside",
    "active replaced",
    "state written aside",
    "state saved",
    "old generation removed",
];

/// Ends a process after its first, second, ... step until one gets through. `prepare` makes the
/// store before the run; the versions are those that may be active after a crash.
fn crash_everywhere(
    prepare: impl Fn() -> (Lab, SignatureStore) + Sync,
    task: &str,
    allowed: &[Option<u32>],
    last: u32,
    steps: usize,
) {
    // `None` when the process got through.
    let one = |step: usize| -> Option<String> {
        let (lab, store) = prepare();
        drop(store);
        let output = child(lab.root.path(), step, task).output().unwrap();
        let text = String::from_utf8_lossy(&output.stdout).into_owned();
        let crashed = output.status.code() == Some(CRASHED);
        assert!(crashed || output.status.success(), "{text}");

        let store = lab.open();
        let after = version(&store);
        assert!(allowed.contains(&after), "{text}: {after:?}");
        // What is active is there as a whole and can be used by the scanner.
        if let Some(scan) = store.acquire() {
            let directory = &scan.generation().signature_dir;
            let proof = store.prove(directory, &CancellationToken::default());
            assert!(proof.is_ok(), "{text}");
        }
        lab.script(&delivery(last));
        assert_eq!(check(&store).outcome, NEWEST, "{text}");
        assert!(generations(&lab).len() <= 2, "{text}");
        crashed.then(|| {
            let name = text
                .lines()
                .find_map(|line| line.split_once("CRASH AFTER: "));
            name.unwrap().1.to_owned()
        })
    };
    let next = AtomicUsize::new(1);
    let seen = Mutex::new(Vec::new());
    thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                loop {
                    let step = next.fetch_add(1, Ordering::SeqCst);
                    match one(step) {
                        Some(name) => seen.lock().unwrap().push((step, name)),
                        None => break,
                    }
                }
            });
        }
    });
    let mut seen = seen.into_inner().unwrap();
    seen.sort();
    eprintln!("{task}: {seen:?}");
    assert_eq!(seen.len(), steps);
}

#[test]
fn a_crash_after_any_step_of_the_first_update() {
    crash_everywhere(
        || {
            let lab = Lab::new();
            lab.script(&format!("state 0\n{}", delivery(5)));
            let store = lab.open();
            (lab, store)
        },
        "check",
        &[None, Some(5)],
        9,
        STEPS.len(),
    );
}

#[test]
fn a_crash_after_any_step_of_a_later_update() {
    crash_everywhere(
        || {
            let (lab, store) = Lab::with_active(5);
            lab.script(&daily(5, 6));
            check(&store);
            lab.script(&format!("state 0\n{}", daily(5, 7)));
            (lab, store)
        },
        "check",
        &[Some(6), Some(7)],
        9,
        STEPS.len(),
    );
}

#[test]
fn a_crash_after_any_step_of_the_way_back() {
    crash_everywhere(
        || {
            let (lab, store) = Lab::with_active(5);
            lab.script(&daily(5, 6));
            check(&store);
            (lab, store)
        },
        "back",
        &[Some(5), Some(6)],
        9,
        // The state, the refusal, `active` twice and the removal.
        5,
    );
}

/// macOS has no way to end the updater together with the Agent.
#[cfg(not(target_os = "macos"))]
#[test]
fn the_updater_never_outlives_a_killed_agent() {
    let (lab, store) = Lab::with_active(5);
    drop(store);
    let beat = lab.root.path().join("beat");
    lab.script(&format!("state {}\nbeat {}", START + HOUR, beat.display()));
    let mut agent = child(lab.root.path(), usize::MAX, "check")
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    wait_for(&beat);
    agent.kill().unwrap();
    agent.wait().unwrap();
    thread::sleep(Duration::from_millis(500));
    assert_stopped(&beat);

    let store = lab.open();
    assert_eq!(version(&store), Some(5));
    assert!(!lab.path("staging-00000002").exists());
    // The wait time the server had given to the killed run is not forgotten.
    let until = at(START + HOUR);
    assert_eq!(check(&store).outcome, UpdateOutcome::Waiting { until });
}

#[test]
fn the_steps_of_an_update_have_a_fixed_order() {
    let (lab, mut store) = Lab::with_active(5);
    let steps = Arc::new(Mutex::new(Vec::new()));
    let seen = steps.clone();
    store.on_step = Box::new(move |name| seen.lock().unwrap().push(name.to_owned()));
    lab.script(&format!("state 0\n{}", daily(5, 6)));
    assert_eq!(check(&store).outcome, NEWEST);
    assert_eq!(*steps.lock().unwrap(), STEPS);
}

#[test]
fn a_store_needs_absolute_paths_and_real_directories() {
    let lab = Lab::new();
    let mut config = lab.open().config.clone();
    let clock = || Arc::new(SystemClock);
    config.temp_dir = PathBuf::from("relative");
    assert!(matches!(
        SignatureStore::open(config.clone(), clock()),
        Err(StoreError::NotAbsolute)
    ));
    config.temp_dir = lab.root.path().join("temp");
    let outside = lab.root.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::remove_dir(lab.path("generations")).unwrap();
    link_directory(&outside, &lab.path("generations"));
    assert!(matches!(
        SignatureStore::open(config, clock()),
        Err(StoreError::Unavailable)
    ));
}
