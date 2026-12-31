//! Everything that can go wrong around an update, seen from outside the Agent.
//! Güncelleme sırasında ters gidebilecekler, Agent'ın dışından bakarak.

use super::*;
use nazar_protocol::{SignatureClockProblem, SignatureStoreNotice};

const DESKTOP_ENDPOINT: &str = "NAZAR_TEST_DESKTOP_ENDPOINT";

/// Not a test of its own: plays the desktop that starts the Agent and is then killed.
#[test]
fn child_desktop() {
    let Ok(endpoint) = std::env::var(DESKTOP_ENDPOINT) else {
        return;
    };
    let mut agent = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "update_tests::child_agent", "--nocapture"])
        .env(CHILD_ENDPOINT, endpoint)
        .env(CHILD_OF_DESKTOP, "1")
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    // Waiting would close the input otherwise.
    let _input = agent.stdin.take();
    agent.wait().unwrap();
}

struct Desktop {
    process: Child,
    client: AgentClient,
}

impl Desktop {
    fn start(lab: &Lab) -> Self {
        let endpoint = format!(
            "nazar-desktop-test-{}-{}",
            std::process::id(),
            ENDPOINTS.fetch_add(1, Ordering::Relaxed)
        );
        let process = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "update_tests::failures::child_desktop",
                "--nocapture",
            ])
            .env(DESKTOP_ENDPOINT, &endpoint)
            .env(CHILD_ROOT, lab.root.path())
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let client = AgentClient::new(endpoint, TOKEN.to_owned(), None).unwrap();
        Self { process, client }
    }

    /// Kills the desktop alone. The Agent has inherited its output, which therefore ends only when
    /// both have ended.
    fn killed_and_the_agent_ends(mut self) {
        let mut output = self.process.stdout.take().unwrap();
        let (ended, end) = mpsc::channel();
        thread::spawn(move || {
            let _ = output.read_to_end(&mut Vec::new());
            let _ = ended.send(());
        });
        self.process.kill().unwrap();
        self.process.wait().unwrap();
        end.recv_timeout(Duration::from_secs(5))
            .expect("the Agent still runs");
    }

    fn wait_until_checked(&self) {
        until("the Agent answers", || {
            match self.client.health().ok()?.response {
                AgentResponse::Health(health) => {
                    (health.content_engine.state != ContentEngineState::Checking).then_some(())
                }
                _ => None,
            }
        });
    }
}

/// Windows and Linux do not let anybody write the file of a running program.
fn no_program_runs(lab: &Lab) {
    for program in [SCANNER, UPDATER] {
        let path = lab.path("engine").join(program);
        until(program, || {
            fs::OpenOptions::new().append(true).open(&path).ok()
        });
    }
}

/// On macOS nothing ends the programs of an Agent that was killed itself. They are ended here, or
/// [`no_program_runs`] would open the file of a running program for writing, and the system
/// refuses to start it afterwards.
#[cfg(target_os = "macos")]
fn end_orphans(lab: &Lab) {
    let root = lab.path("engine/").display().to_string();
    // The random part of the name; the rest holds letters a pattern may not match.
    let own = root.rsplit(' ').next().unwrap().to_owned();
    until("the orphans have ended", || {
        let found = Command::new("pkill").args(["-KILL", "-f", &own]).status();
        // 1: there is none.
        (found.unwrap().code() == Some(1)).then_some(())
    });
}

#[test]
fn the_agent_ends_with_a_killed_desktop_before_the_first_connection() {
    let lab = Lab::with_stand_ins();
    let desktop = Desktop::start(&lab);
    // As soon as the Agent has been started; nobody has spoken with it.
    until("the store", || lab.path("store").exists().then_some(()));
    desktop.killed_and_the_agent_ends();
    no_program_runs(&lab);
}

#[test]
fn the_agent_and_the_updater_end_with_a_killed_desktop() {
    let lab = Lab::with_stand_ins();
    let beat = lab.path("beat");
    lab.script(&format!(
        "say daily database available for download (remote version: 6)\nbeat {}\n",
        beat.display()
    ));
    let desktop = Desktop::start(&lab);
    desktop.wait_until_checked();
    desktop.client.start_signature_update(true).unwrap();
    until("the updater works", || {
        fs::metadata(&beat)
            .is_ok_and(|beat| beat.len() > 0)
            .then_some(())
    });
    desktop.killed_and_the_agent_ends();
    no_program_runs(&lab);

    lab.script(&delivery(6));
    let agent = lab.agent();
    assert!(!lab.staging_left());
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
}

#[test]
fn the_agent_and_the_scanner_end_with_a_killed_desktop() {
    let lab = Lab::with_stand_ins();
    drop(lab.agent_with(&[5]));
    lab.hold("clean.txt");
    let desktop = Desktop::start(&lab);
    desktop.wait_until_checked();
    let (client, file) = (desktop.client.clone(), lab.file());
    let (running, begun) = mpsc::channel();
    let scan = thread::spawn(move || {
        client.scan_path_with_progress_for(
            "scan-1".to_owned(),
            file.to_str().unwrap().to_owned(),
            MAX_SCAN_DURATION_MS,
            Some(1),
            |_| {
                let _ = running.send(());
            },
        )
    });
    begun.recv().unwrap();
    until("the scanner works", || {
        let mut runs = fs::read_dir(lab.path("temp")).unwrap().flatten();
        runs.any(|run| run.path().join("scratch/left-behind.tmp").exists())
            .then_some(())
    });
    desktop.killed_and_the_agent_ends();
    no_program_runs(&lab);
    assert!(scan.join().unwrap().is_err());

    lab.release("clean.txt");
    let agent = lab.agent();
    ran_with(&agent.scan(&lab.file(), Some(1)).unwrap(), 1, 5);
    assert_eq!(fs::read_dir(lab.path("temp")).unwrap().count(), 0);
}

/// A scan that begins while the proof waits does not put it off any further, or scans that
/// overlap could hold an update off for ever.
#[test]
fn overlapping_scans_cannot_hold_an_update_off() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5]);
    fs::write(lab.path("files/other.txt"), b"ordinary text").unwrap();
    // Before the scan: it notices every change in the engine directory, also this one.
    lab.script(&delivery(6));
    let first = lab.scan_that_waits(&agent);
    let (run, _) = agent.start_update(true).unwrap();
    agent.wait_for(SignatureActivity::WaitingForScan);
    let second = lab.scan_that_waits_with("other.txt", &agent);
    lab.release("clean.txt");
    ran_with(&first.join().unwrap().unwrap(), 1, 5);
    assert_eq!(agent.result(run).outcome, SignatureUpdateOutcome::Updated);
    assert!(!second.is_finished());
    lab.release("other.txt");
    ran_with(&second.join().unwrap().unwrap(), 1, 5);
}

/// The look at the engine can take 20 seconds, but the client gives up after 10 without a word.
#[test]
fn a_lost_generation_is_answered_before_the_engine_is_looked_at() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5, 6]);
    fs::remove_file(lab.path("store/generations/00000002/db/daily.cvd")).unwrap();
    lab.hold("version");
    let asked = Instant::now();
    let answer = agent.scan(&lab.file(), Some(2));
    assert_eq!(answer, Err(ErrorCode::SignatureGenerationGone));
    assert!(asked.elapsed() < Duration::from_secs(2));
    let health = agent.health();
    assert_eq!(health.content_engine.state, ContentEngineState::Checking);
    assert_eq!(health.content_engine.identity, None);
    // Another scan waits for the end of that look within its own time.
    let (client, file) = (agent.client.clone(), lab.file());
    let next = thread::spawn(move || scan(&client, &file, None));
    thread::sleep(Duration::from_millis(300));
    assert!(!next.is_finished());
    lab.release("version");
    ran_with(&next.join().unwrap().unwrap(), 1, 5);
    assert_eq!(agent.ready_generation(), Some(1));
}

/// As the desktop decides, see `automatic_check_is_due` and `manual_check_refusal` there: with a
/// pause that is still to come it does not ask the Agent at all.
fn desktop_may_ask(agent: &Agent, now: u64) -> bool {
    agent
        .signatures()
        .wait_until
        .is_none_or(|until| until <= now)
}

#[test]
fn a_pause_from_a_clock_far_ahead_does_not_block_the_desktop() {
    const HOUR: u64 = 3_600;
    const NOW: u64 = BUILT + 1_000 * HOUR;
    // Our own pause and one of the server, both written a year too late.
    let ahead = NOW + 365 * 24 * HOUR;
    for (script, hours) in [
        ("say WARNING: FreshClam received error code 429 from x\n", 4),
        (&*format!("state {}\nexit 11", ahead + 24 * HOUR), 24),
    ] {
        let lab = Lab::with_stand_ins();
        let set_clock = |time: u64| fs::write(lab.path(CLOCK_FILE), time.to_string()).unwrap();
        let may_ask_after = |agent: &Agent, hours: u64| {
            set_clock(NOW + hours * HOUR);
            desktop_may_ask(agent, NOW + hours * HOUR)
        };
        set_clock(NOW);
        let agent = lab.agent_with(&[5]);
        set_clock(ahead);
        lab.script(script);
        agent.update();
        assert!(!desktop_may_ask(&agent, ahead));
        // The Agent goes on running and nobody asks it for an update.
        assert!(!may_ask_after(&agent, 0));
        assert!(!may_ask_after(&agent, hours - 1));
        assert!(may_ask_after(&agent, hours));
        drop(agent);

        // An Agent that starts when the clock is right again saves the shorter pause.
        set_clock(NOW);
        assert!(!may_ask_after(&lab.agent(), 0));
        assert!(!may_ask_after(&lab.agent(), hours - 1));
        let agent = lab.agent();
        assert!(may_ask_after(&agent, hours));
        lab.script(&delivery(6));
        assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
    }
}

#[test]
fn the_clock_warning_follows_the_clock() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5]);
    let warning = || agent.signatures().clock_problem;
    assert_eq!(warning(), None);
    for (time, problem) in [
        (BUILT - 1, Some(SignatureClockProblem::BeforeBuildDate)),
        (BUILT + 1, Some(SignatureClockProblem::RanBackwards)),
    ] {
        fs::write(lab.path(CLOCK_FILE), time.to_string()).unwrap();
        assert_eq!(warning(), problem);
        fs::remove_file(lab.path(CLOCK_FILE)).unwrap();
        assert_eq!(warning(), None);
    }
}

/// Everything below a directory: names and sizes, without following links.
fn tree(directory: &Path) -> Vec<(PathBuf, u64)> {
    let mut found = Vec::new();
    for entry in fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let metadata = fs::symlink_metadata(entry.path()).unwrap();
        found.push((entry.path(), metadata.len()));
        if metadata.is_dir() {
            found.extend(tree(&entry.path()));
        }
    }
    found.sort();
    found
}

impl Lab {
    fn staging_number(&self) -> String {
        fs::read_dir(self.path("store"))
            .unwrap()
            .find_map(|entry| {
                let name = entry.unwrap().file_name().into_string().unwrap();
                name.strip_prefix("staging-").map(str::to_owned)
            })
            .unwrap()
    }

    /// Starts an update to this version that stays in `phase` until [`Self::clear_the_way`]. The
    /// last phase has only about two seconds, in which it tries again and again.
    fn update_that_stays_in(&self, phase: SignatureActivity, agent: &Agent, version: u32) -> u64 {
        self.script(&self.delivery_with_a_pause(version));
        if phase == SignatureActivity::Verifying {
            self.hold("harmless.txt");
        }
        let (run, _) = agent.start_update(true).unwrap();
        agent.wait_for(SignatureActivity::Downloading);
        if phase == SignatureActivity::Activating {
            // A folder of somebody else is in the way.
            let foreign = self.path("store/generations").join(self.staging_number());
            fs::create_dir(&foreign).unwrap();
            fs::write(foreign.join("user.txt"), b"user").unwrap();
        }
        if phase != SignatureActivity::Downloading {
            self.go_on();
            agent.wait_for(phase);
        }
        run
    }

    fn clear_the_way(&self) {
        let _ = fs::remove_file(self.path("go"));
        let _ = fs::remove_file(self.path("hold/harmless.txt"));
        for entry in fs::read_dir(self.path("store/generations")).unwrap() {
            let foreign = entry.unwrap().path();
            if foreign.join("user.txt").exists() {
                fs::remove_dir_all(foreign).unwrap();
            }
        }
    }
}

const PHASES: [SignatureActivity; 3] = [
    SignatureActivity::Downloading,
    SignatureActivity::Verifying,
    SignatureActivity::Activating,
];

#[test]
fn an_agent_killed_in_any_phase_leaves_working_signatures_and_nothing_that_grows() {
    let lab = Lab::with_stand_ins();
    let mut agent = lab.agent_with(&[5, 6]);
    let usual = tree(&lab.path("store")).len();
    let (mut generation, mut version) = (2, 6);
    for round in 0..2 {
        for phase in PHASES {
            let what = format!("{phase:?}, round {round}");
            lab.update_that_stays_in(phase, &agent, version + 1);
            drop(agent);
            #[cfg(target_os = "macos")]
            end_orphans(&lab);
            no_program_runs(&lab);
            let foreign = lab.path("store/generations").join(if phase == PHASES[2] {
                lab.staging_number()
            } else {
                "none".to_owned()
            });

            agent = lab.agent();
            assert!(!lab.staging_left(), "{what}");
            // What is not ours stays, also when it is in the way.
            assert_eq!(
                foreign.join("user.txt").exists(),
                phase == PHASES[2],
                "{what}"
            );
            assert_eq!(agent.ready_generation(), Some(generation), "{what}");
            let file = lab.file();
            // The scan finds a free scanner: nothing holds it any more.
            lab.clear_the_way();
            ran_with(&agent.scan(&file, None).unwrap(), generation, version);
            version += 1;
            lab.script(&delivery(version));
            assert_eq!(
                agent.update().outcome,
                SignatureUpdateOutcome::Updated,
                "{what}"
            );
            generation = agent.ready_generation().unwrap();
            assert_eq!(tree(&lab.path("store")).len(), usual, "{what}");
            assert_eq!(tree(&lab.path("temp")), [], "{what}");
        }
    }
}

/// As the desktop does when the consent is withdrawn.
#[test]
fn an_update_cancelled_in_any_phase_leaves_no_program_behind() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5]);
    for phase in PHASES {
        let run = lab.update_that_stays_in(phase, &agent, 6);
        let asked = Instant::now();
        assert!(agent.cancel_update());
        let result = agent.result(run);
        assert!(asked.elapsed() < Duration::from_secs(5), "{phase:?}");
        assert_eq!(result.outcome, SignatureUpdateOutcome::Failed, "{phase:?}");
        no_program_runs(&lab);
        assert!(!lab.staging_left());
        assert_eq!(agent.ready_generation(), Some(1));
        lab.clear_the_way();
    }
    lab.script(&delivery(6));
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
}

#[test]
fn a_store_that_cannot_be_written_keeps_what_it_has() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5]);
    lab.script(&delivery(6));
    let obstruct = |name: &str| fs::create_dir_all(lab.path("store").join(name).join("x")).unwrap();
    let clear = |name: &str| fs::remove_dir_all(lab.path("store").join(name)).unwrap();

    // The switch itself fails.
    obstruct("active.new");
    assert_eq!(
        agent.update().failure,
        Some(SignatureFailureCode::StoreFailed)
    );
    assert_eq!(agent.ready_generation(), Some(1));
    ran_with(&agent.scan(&lab.file(), None).unwrap(), 1, 5);
    clear("active.new");
    // The switch is made, but what is remembered cannot be saved: the store says so.
    obstruct("state.new");
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
    let notices = agent.signatures().notices;
    assert!(notices.contains(&SignatureStoreNotice::StateNotSaved));
    let active = agent.ready_generation().unwrap();
    ran_with(&agent.scan(&lab.file(), None).unwrap(), active, 6);
    clear("state.new");

    // No place for the proof.
    lab.script(&delivery(7));
    fs::remove_dir(lab.path("temp")).unwrap();
    assert_eq!(
        agent.update().failure,
        Some(SignatureFailureCode::ScannerFailed)
    );
    fs::create_dir(lab.path("temp")).unwrap();
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
    assert!(!lab.staging_left());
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
fn a_store_changed_by_hand_is_repaired_and_foreign_things_stay() {
    type Change = fn(&Lab);
    let changes: [(&str, u64, Change); 7] = [
        ("record damaged", 1, |lab| {
            fs::write(lab.path("store/generations/00000002/record"), b"x").unwrap();
        }),
        ("signature file altered", 1, |lab| {
            let file = lab.path("store/generations/00000002/db/daily.cvd");
            let mut content = fs::read(&file).unwrap();
            content[300] ^= 1;
            fs::write(file, content).unwrap();
        }),
        ("signature file removed", 1, |lab| {
            fs::remove_file(lab.path("store/generations/00000002/db/main.cvd")).unwrap();
        }),
        ("active damaged", 2, |lab| {
            fs::write(lab.path("store/active"), b"x").unwrap();
        }),
        ("active names nothing that exists", 2, |lab| {
            fs::write(
                lab.path("store/active"),
                sealed("nazar-active", "generation 00000077\n"),
            )
            .unwrap();
        }),
        ("state damaged", 2, |lab| {
            fs::write(lab.path("store/state"), b"x").unwrap();
        }),
        ("a link in place of the generation", 1, |lab| {
            let generation = lab.path("store/generations/00000002");
            fs::rename(&generation, lab.path("outside")).unwrap();
            link_directory(&lab.path("outside"), &generation);
        }),
    ];
    for (name, expected, change) in changes {
        let lab = Lab::with_stand_ins();
        drop(lab.agent_with(&[5, 6]));
        for place in ["store", "store/generations", "store/locks", "temp"] {
            fs::create_dir(lab.path(place).join("run-mine")).unwrap();
            fs::write(lab.path(place).join("run-mine/user.txt"), b"user").unwrap();
        }
        change(&lab);
        let outside = lab.path("outside");
        let linked = outside.exists().then(|| tree(&outside));

        let agent = lab.agent();
        assert_eq!(agent.ready_generation(), Some(expected), "{name}");
        let daily = u32::try_from(expected).unwrap() + 4;
        ran_with(&agent.scan(&lab.file(), None).unwrap(), expected, daily);
        lab.script(&delivery(7));
        assert_eq!(
            agent.update().outcome,
            SignatureUpdateOutcome::Updated,
            "{name}"
        );
        let active = agent.ready_generation().unwrap();
        ran_with(&agent.scan(&lab.file(), None).unwrap(), active, 7);
        for place in ["store", "store/generations", "store/locks", "temp"] {
            assert!(lab.path(place).join("run-mine/user.txt").exists(), "{name}");
        }
        assert_eq!(linked, outside.exists().then(|| tree(&outside)), "{name}");
    }
}

/// As the store writes its small files.
fn sealed(title: &str, lines: &str) -> String {
    let text = format!("{title} 1\n{lines}");
    let digest = hex::encode(Sha256::digest(text.as_bytes()));
    format!("{text}sha256 {digest}\n")
}

#[test]
fn two_agents_share_a_store() {
    let lab = Lab::with_stand_ins();
    let first = lab.agent_with(&[5]);
    let second = lab.agent();
    let file = lab.file();
    let run = lab.update_that_stays_in(SignatureActivity::Downloading, &first, 6);
    assert_eq!(second.update().failure, Some(SignatureFailureCode::Busy));
    // An Agent that starts meanwhile takes nothing away from the running update.
    let third = lab.agent();
    for agent in [&first, &second, &third] {
        ran_with(&agent.scan(&file, Some(1)).unwrap(), 1, 5);
    }
    // A scan of the one keeps its signatures while the other replaces them twice. The script of
    // the second update lies in the engine directory, which must not change during the scan.
    lab.script(&delivery(7));
    let scan = lab.scan_that_waits(&second);
    lab.go_on();
    assert_eq!(first.result(run).outcome, SignatureUpdateOutcome::Updated);
    let (run, _) = first.start_update(true).unwrap();
    assert_eq!(first.result(run).outcome, SignatureUpdateOutcome::Updated);
    lab.release("clean.txt");
    ran_with(&scan.join().unwrap().unwrap(), 1, 5);
    // The next update removes them, and the second Agent learns of it by asking once more.
    lab.script(&delivery(8));
    assert_eq!(first.update().outcome, SignatureUpdateOutcome::Updated);
    assert_eq!(
        second.scan(&file, Some(1)),
        Err(ErrorCode::SignatureGenerationGone)
    );
    assert_eq!(second.ready_generation(), Some(4));
    ran_with(&second.scan(&file, Some(4)).unwrap(), 4, 8);
}

/// Open handles of the Agent, where the system tells them.
fn open_handles(agent: &Agent) -> usize {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::Threading::GetProcessHandleCount;
        let mut count = 0;
        // SAFETY: the process handle is open and `count` a valid place for the answer.
        let answered = unsafe { GetProcessHandleCount(agent.process.as_raw_handle(), &mut count) };
        assert_ne!(answered, 0);
        count as usize
    }
    #[cfg(not(windows))]
    fs::read_dir(format!("/proc/{}/fd", agent.process.id())).map_or(0, Iterator::count)
}

#[test]
fn twenty_updates_leave_nothing_that_grows() {
    let lab = Lab::with_stand_ins();
    let agent = lab.agent_with(&[5, 6, 7]);
    let store = || -> Vec<u64> {
        tree(&lab.path("store"))
            .iter()
            .map(|(_, size)| *size)
            .collect()
    };
    let (files, handles) = (store().len(), open_handles(&agent));
    let size: u64 = store().iter().sum();
    for version in 8..28 {
        lab.script(&delivery(version));
        assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
        let active = agent.ready_generation().unwrap();
        ran_with(&agent.scan(&lab.file(), None).unwrap(), active, version);
    }
    eprintln!("handles: {handles} before, {} after", open_handles(&agent));
    assert!(open_handles(&agent) <= handles + 10);
    assert_eq!(store().len(), files);
    // Versions and times get longer, contents do not.
    assert!(store().iter().sum::<u64>() < size + 200);
    assert_eq!(tree(&lab.path("temp")), []);
    no_program_runs(&lab);
}

#[test]
fn a_faulty_server_never_harms_the_real_programs() {
    let Some((engine, official)) = real_programs() else {
        return;
    };
    let lab = Lab::new();
    let server = Server::start(&official);
    let agent = Agent::start(lab.root.path(), Some((&engine, &server.url)));
    let failures = [
        ("cut", Fault::Cut, SignatureFailureCode::ConnectionFailed),
        ("altered", Fault::Altered, SignatureFailureCode::DamagedData),
        (
            "no signature file",
            Fault::NoSignatureFile,
            SignatureFailureCode::DamagedData,
        ),
        ("endless", Fault::Endless, SignatureFailureCode::DamagedData),
        (
            "lower",
            Fault::LowerVersion,
            SignatureFailureCode::DamagedData,
        ),
    ];
    for (name, fault, failure) in failures {
        server.now(fault);
        assert_eq!(agent.update().failure, Some(failure), "{name}");
        assert_eq!(agent.ready_generation(), None, "{name}");
        assert!(!lab.staging_left(), "{name}");
    }

    // The consent is withdrawn while the server is silent: the connection ends, too.
    server.now(Fault::Silence);
    let (run, _) = agent.start_update(true).unwrap();
    agent.wait_for(SignatureActivity::Downloading);
    assert!(agent.cancel_update());
    assert_eq!(agent.result(run).outcome, SignatureUpdateOutcome::Failed);
    until("the server is left alone", || {
        (server.open.load(Ordering::SeqCst) == 0).then_some(())
    });
    let asked = server.requests.load(Ordering::SeqCst);

    // The updater follows a redirection. What comes from there is verified all the same.
    let elsewhere = Server::start(&official);
    elsewhere.now(Fault::Altered);
    server.now(Fault::Redirect(elsewhere.url.clone()));
    assert_eq!(
        agent.update().failure,
        Some(SignatureFailureCode::DamagedData)
    );
    assert!(server.requests.load(Ordering::SeqCst) > asked);
    assert!(elsewhere.requests.load(Ordering::SeqCst) > 0);

    server.now(Fault::Slow);
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
    // An older offer changes nothing.
    server.now(Fault::LowerVersion);
    assert_eq!(
        agent.update().outcome,
        SignatureUpdateOutcome::AlreadyCurrent
    );
    let report = agent.scan(&lab.file(), Some(1)).unwrap();
    assert_eq!(content_engine(&report).status, EngineStatus::Ran);

    // A refusal comes last: its pause counts for every later attempt.
    for (code, seconds) in [(403, 7_200), (429, 3_600)] {
        let lab = Lab::new();
        let agent = Agent::start(lab.root.path(), Some((&engine, &server.url)));
        server.now(Fault::Refuse(code, seconds));
        let before = SystemTime::now();
        assert_eq!(
            agent.update().failure,
            Some(SignatureFailureCode::ServerRefused)
        );
        let wait = agent.signatures().wait_until.unwrap();
        let wait = SystemTime::UNIX_EPOCH + Duration::from_secs(wait);
        eprintln!("{code}: wait {:?}", wait.duration_since(before).unwrap());
        let asked = server.requests.load(Ordering::SeqCst);
        assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Waiting);
        assert_eq!(server.requests.load(Ordering::SeqCst), asked);
    }
}

/// The record and the pointer agree with the damaged file, as if the damage had been there from
/// the beginning: only the real scanner can notice it.
#[test]
fn signatures_the_real_scanner_refuses_lead_back_to_the_previous_ones() {
    let Some((engine, official)) = real_programs() else {
        return;
    };
    let lab = Lab::new();
    let server = Server::start(&official);
    let agent = Agent::start(lab.root.path(), Some((&engine, &server.url)));
    assert_eq!(agent.update().outcome, SignatureUpdateOutcome::Updated);
    drop(agent);

    let first = lab.path("store/generations/00000001");
    let second = lab.path("store/generations/00000002");
    for (path, _) in tree(&first) {
        let target = second.join(path.strip_prefix(&first).unwrap());
        if path.is_dir() {
            fs::create_dir_all(target).unwrap();
        } else {
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::copy(path, target).unwrap();
        }
    }
    let database = second.join("db/bytecode.cvd");
    let mut content = fs::read(&database).unwrap();
    let digest = |content: &[u8]| hex::encode(Sha256::digest(content));
    let good = digest(&content);
    let middle = content.len() / 2;
    content[middle] ^= 1;
    fs::write(&database, &content).unwrap();
    let record = fs::read_to_string(second.join("record")).unwrap();
    assert!(record.contains(&good));
    let lines = record.replace(&good, &digest(&content));
    let (lines, _) = lines.split_once("sha256 ").unwrap();
    let lines = lines.split_once('\n').unwrap().1;
    fs::write(second.join("record"), sealed("nazar-generation", lines)).unwrap();
    fs::write(
        lab.path("store/active"),
        sealed("nazar-active", "generation 00000002\n"),
    )
    .unwrap();

    let agent = Agent::start(lab.root.path(), Some((&engine, &server.url)));
    assert_eq!(agent.ready_generation(), Some(2));
    let report = agent.scan(&lab.file(), Some(2)).unwrap();
    assert_eq!(content_engine(&report).status, EngineStatus::Failed);
    assert_eq!(report.overall_coverage, OverallCoverage::Incomplete);
    until("the way back has ended", || {
        (agent.ready_generation() == Some(1)).then_some(())
    });
    let report = agent.scan(&lab.file(), Some(1)).unwrap();
    assert_eq!(content_engine(&report).status, EngineStatus::Ran);
    assert_eq!(report.overall_coverage, OverallCoverage::NoKnownGap);
}
