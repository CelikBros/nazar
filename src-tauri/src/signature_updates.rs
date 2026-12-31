//! When signatures may be updated: the person's consent, automatic checks and their schedule.
//! İmzaların ne zaman güncellenebileceği: kişinin onayı, kendiliğinden denetimler ve zamanları.
//!
//! The decision is made here and never in the interface: whatever the web page asks for, without
//! a stored consent to the present text the Agent is not told to start. The Agent itself works
//! only for development builds yet; in every other build nothing here touches the disk.

use nazar_protocol::{SignatureActivity, SignatureHealth, SignatureUpdates};
use serde::Serialize;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant, SystemTime},
};
use tauri::{AppHandle, Manager};

use crate::{agent_runtime::AgentRuntime, database_runtime::signature_update_root};

/// Raised whenever the consent text changes in meaning; an earlier consent then no longer counts.
const CONSENT_TEXT_VERSION: u32 = 1;
/// An automatic check is made when the last proven one is older than this.
const CHECK_INTERVAL: u64 = 24 * 60 * 60;
/// Between two automatic attempts, whatever came of the first one.
const ATTEMPT_INTERVAL: u64 = 4 * 60 * 60;
/// No manual check this soon after a proven one.
const MANUAL_INTERVAL: u64 = 60 * 60;
const FIRST_LOOK: Duration = Duration::from_secs(10);
const LOOK_INTERVAL: Duration = Duration::from_secs(60);

const SETTINGS_FILE: &str = "settings";
const SETTINGS_TITLE: &str = "nazar-signature-updates 1";
const MAX_SETTINGS_BYTES: u64 = 1024;
const READ_ATTEMPTS: u32 = 5;
const READ_PAUSE: Duration = Duration::from_millis(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Settings {
    /// Version of the text the person agreed to.
    consent: Option<u32>,
    automatic: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            consent: None,
            automatic: true,
        }
    }
}

impl Settings {
    fn consent_counts(self) -> bool {
        self.consent == Some(CONSENT_TEXT_VERSION)
    }

    fn text(self) -> String {
        let consent = self
            .consent
            .map_or_else(|| "none".to_owned(), |version| version.to_string());
        let automatic = if self.automatic { "on" } else { "off" };
        format!("{SETTINGS_TITLE}\nconsent {consent}\nautomatic {automatic}\n")
    }

    /// Only exactly what [`Self::text`] writes.
    fn parse(text: &str) -> Option<Self> {
        let mut lines = text.lines().skip(1);
        let settings = Self {
            consent: match lines.next()?.strip_prefix("consent ")? {
                "none" => None,
                version => Some(version.parse().ok()?),
            },
            automatic: lines.next()?.strip_prefix("automatic ")? == "on",
        };
        (settings.text() == text).then_some(settings)
    }

    /// What is missing or damaged is no consent. Another window may be replacing the file at this
    /// moment, and then Windows refuses to open it: tries a few times.
    fn read(file: &Path) -> Self {
        let read = || -> io::Result<String> {
            let mut text = String::new();
            if fs::symlink_metadata(file)?.is_file() {
                File::open(file)?
                    .take(MAX_SETTINGS_BYTES)
                    .read_to_string(&mut text)?;
            }
            Ok(text)
        };
        for _ in 0..READ_ATTEMPTS {
            match read() {
                Ok(text) => return Self::parse(&text).unwrap_or_default(),
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    thread::sleep(READ_PAUSE);
                }
                Err(_) => break,
            }
        }
        Self::default()
    }

    /// Written aside, flushed and put in place in one step.
    fn write(self, file: &Path) -> io::Result<()> {
        let aside = file.with_extension("new");
        match fs::remove_file(&aside) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        let mut new = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&aside)?;
        new.write_all(self.text().as_bytes())?;
        new.sync_all()?;
        drop(new);
        fs::rename(&aside, file)?;
        // Windows gives no way to flush a directory without special rights.
        if cfg!(unix)
            && let Some(directory) = file.parent()
        {
            File::open(directory)?.sync_all()?;
        }
        Ok(())
    }
}

/// The time of day can be set back; how long this program has been running cannot.
#[derive(Debug, Clone, Copy)]
struct Now {
    /// Seconds since 1970.
    clock: u64,
    running: Duration,
}

impl Now {
    /// Less than `length` ago. A time that is still to come proves nothing.
    fn is_within(self, length: u64, time: Option<u64>) -> bool {
        time.and_then(|time| self.clock.checked_sub(time))
            .is_some_and(|age| age < length)
    }
}

fn automatic_check_is_due(
    signatures: &SignatureHealth,
    last_attempt: Option<Duration>,
    now: Now,
) -> bool {
    let attempted = last_attempt.is_some_and(|attempt| {
        now.running.saturating_sub(attempt) < Duration::from_secs(ATTEMPT_INTERVAL)
    });
    let failure = signatures.last_failure.map(|failure| failure.at);
    signatures.updates == SignatureUpdates::Available
        && signatures.activity == SignatureActivity::Idle
        && !attempted
        && signatures.wait_until.is_none_or(|until| until <= now.clock)
        && !now.is_within(CHECK_INTERVAL, signatures.last_proven_check)
        && !now.is_within(ATTEMPT_INTERVAL, failure)
        && !now.is_within(ATTEMPT_INTERVAL, signatures.last_success)
}

/// Why a check that the person asks for is not started, or `None` when it may be.
fn manual_check_refusal(signatures: &SignatureHealth, now: Now) -> Option<SignatureCheckResult> {
    let answer = SignatureCheckResult::new;
    if signatures.updates != SignatureUpdates::Available {
        return Some(answer(SignatureCheckAnswer::UpdatesUnavailable));
    }
    match signatures.activity {
        SignatureActivity::Idle => {}
        SignatureActivity::GoingBack => return Some(answer(SignatureCheckAnswer::AgentBusy)),
        _ => return Some(answer(SignatureCheckAnswer::AlreadyRunning)),
    }
    if let Some(until) = signatures.wait_until.filter(|until| *until > now.clock) {
        return Some(SignatureCheckResult {
            until: Some(until),
            ..answer(SignatureCheckAnswer::MustWait)
        });
    }
    let checked = signatures.last_proven_check;
    now.is_within(MANUAL_INTERVAL, checked)
        .then(|| SignatureCheckResult {
            until: checked.map(|time| time + MANUAL_INTERVAL),
            ..answer(SignatureCheckAnswer::CheckedRecently)
        })
}

/// The Agent as far as updates need it. It is never started for them.
trait UpdateAgent {
    fn signatures(&self) -> Option<SignatureHealth>;
    /// Says that the person has agreed.
    fn start(&self) -> Option<SignatureCheckResult>;
    /// Afterwards no update is running or it is about to end.
    fn stop(&self) -> bool;
}

struct RunningAgent<'a>(&'a AgentRuntime);

impl UpdateAgent for RunningAgent<'_> {
    fn signatures(&self) -> Option<SignatureHealth> {
        self.0.signature_health()
    }

    fn start(&self) -> Option<SignatureCheckResult> {
        self.0.start_agreed_signature_update()
    }

    fn stop(&self) -> bool {
        self.0.stop_signature_update()
    }
}

/// Every step holds the lock to its end, so that no start can slip past a withdrawn consent.
pub struct SignatureUpdateRuntime {
    /// Only development builds have a content engine to update.
    available: bool,
    started: Instant,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// The settings file. Its content is read anew for every step: another window of the program
    /// may have changed it.
    file: Option<PathBuf>,
    /// Withdrawn here, but the file could not be written. Counts until a new consent is given.
    withdrawn: bool,
    /// The same for automatic checks that were switched off here.
    switched_off: bool,
    last_attempt: Option<Duration>,
}

type Outcome<T> = Result<T, SignatureUpdateError>;

impl SignatureUpdateRuntime {
    pub fn new(available: bool) -> Self {
        Self {
            available,
            started: Instant::now(),
            state: Mutex::default(),
        }
    }

    fn now(&self) -> Now {
        Now {
            clock: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .map_or(0, |duration| duration.as_secs()),
            running: self.started.elapsed(),
        }
    }

    /// `root` is asked only in a build that has updates, because it makes the directory.
    fn open(
        &self,
        root: impl FnOnce() -> Result<PathBuf, String>,
    ) -> Outcome<(MutexGuard<'_, State>, PathBuf, Settings)> {
        if !self.available {
            return Err(SignatureUpdateError::NotAvailable);
        }
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let file = match &state.file {
            Some(file) => file.clone(),
            None => {
                let file = root()
                    .map_err(|_| SignatureUpdateError::SettingsUnavailable)?
                    .join(SETTINGS_FILE);
                state.file = Some(file.clone());
                file
            }
        };
        let mut settings = Settings::read(&file);
        if state.withdrawn {
            settings.consent = None;
        }
        settings.automatic &= !state.switched_off;
        Ok((state, file, settings))
    }

    fn status(
        &self,
        root: impl FnOnce() -> Result<PathBuf, String>,
        agent: &dyn UpdateAgent,
    ) -> Outcome<SignatureUpdateStatusDto> {
        let (state, _, settings) = self.open(root)?;
        drop(state);
        Ok(SignatureUpdateStatusDto {
            consent: match settings.consent {
                None => SignatureConsentState::NotGiven,
                Some(CONSENT_TEXT_VERSION) => SignatureConsentState::Given,
                Some(_) => SignatureConsentState::Outdated,
            },
            consent_text_version: CONSENT_TEXT_VERSION,
            automatic_checks: settings.automatic,
            signatures: agent.signatures(),
        })
    }

    fn give_consent(
        &self,
        root: impl FnOnce() -> Result<PathBuf, String>,
        text_version: u32,
    ) -> Outcome<()> {
        let (mut state, file, settings) = self.open(root)?;
        if text_version != CONSENT_TEXT_VERSION {
            return Err(SignatureUpdateError::ConsentTextOutdated);
        }
        let settings = Settings {
            consent: Some(text_version),
            ..settings
        };
        settings
            .write(&file)
            .map_err(|_| SignatureUpdateError::SettingsNotSaved)?;
        state.withdrawn = false;
        Ok(())
    }

    /// Counts at once, also when it cannot be written; the error then says that the next start
    /// of the program would find the old consent.
    fn withdraw_consent(
        &self,
        root: impl FnOnce() -> Result<PathBuf, String>,
        agent: &dyn UpdateAgent,
    ) -> Outcome<()> {
        let (mut state, file, settings) = self.open(root)?;
        let settings = Settings {
            consent: None,
            ..settings
        };
        let stopped = agent.stop();
        // Without the file there is no consent either.
        state.withdrawn = settings.write(&file).is_err() && fs::remove_file(&file).is_err();
        if state.withdrawn {
            return Err(SignatureUpdateError::SettingsNotSaved);
        }
        stopped
            .then_some(())
            .ok_or(SignatureUpdateError::AgentUnavailable)
    }

    fn set_automatic(
        &self,
        root: impl FnOnce() -> Result<PathBuf, String>,
        automatic: bool,
    ) -> Outcome<()> {
        let (mut state, file, settings) = self.open(root)?;
        let settings = Settings {
            automatic,
            ..settings
        };
        let written = settings.write(&file);
        if written.is_ok() || !automatic {
            state.switched_off = written.is_err();
        }
        written.map_err(|_| SignatureUpdateError::SettingsNotSaved)
    }

    fn check_now(
        &self,
        root: impl FnOnce() -> Result<PathBuf, String>,
        agent: &dyn UpdateAgent,
        now: Now,
    ) -> Outcome<SignatureCheckResult> {
        let (mut state, _, settings) = self.open(root)?;
        if !settings.consent_counts() {
            return Ok(SignatureCheckResult::new(SignatureCheckAnswer::NotAgreed));
        }
        let signatures = agent
            .signatures()
            .ok_or(SignatureUpdateError::AgentUnavailable)?;
        if let Some(refusal) = manual_check_refusal(&signatures, now) {
            return Ok(refusal);
        }
        state.last_attempt = Some(now.running);
        agent.start().ok_or(SignatureUpdateError::AgentUnavailable)
    }

    /// Starts a check when one is due. `true` when the Agent was asked to. Without a consent that
    /// counts it ends an update of this window instead: the consent may have been withdrawn in
    /// another one.
    fn look(
        &self,
        root: impl FnOnce() -> Result<PathBuf, String>,
        agent: &dyn UpdateAgent,
        now: Now,
    ) -> bool {
        let Ok((mut state, _, settings)) = self.open(root) else {
            return false;
        };
        if !settings.consent_counts() {
            let runs = agent.signatures().is_some_and(|signatures| {
                !matches!(
                    signatures.activity,
                    SignatureActivity::Idle | SignatureActivity::GoingBack
                )
            });
            if runs {
                agent.stop();
            }
            return false;
        }
        let due = settings.automatic
            && agent.signatures().is_some_and(|signatures| {
                automatic_check_is_due(&signatures, state.last_attempt, now)
            });
        if due {
            state.last_attempt = Some(now.running);
            agent.start();
        }
        due
    }
}

/// Looks regularly whether a check is due, as long as the program runs.
pub fn watch(app: AppHandle) -> io::Result<()> {
    if !app.state::<SignatureUpdateRuntime>().available {
        return Ok(());
    }
    thread::Builder::new()
        .name("nazar-signature-schedule".to_owned())
        .spawn(move || {
            thread::sleep(FIRST_LOOK);
            loop {
                let updates = app.state::<SignatureUpdateRuntime>();
                let runtime = app.state::<AgentRuntime>();
                updates.look(
                    || signature_update_root(&app),
                    &RunningAgent(&runtime),
                    updates.now(),
                );
                thread::sleep(LOOK_INTERVAL);
            }
        })
        .map(|_| ())
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureUpdateError {
    /// This release channel has no signature updates.
    NotAvailable,
    SettingsUnavailable,
    SettingsNotSaved,
    /// The person was shown another text than the present one.
    ConsentTextOutdated,
    AgentUnavailable,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureConsentState {
    NotGiven,
    Given,
    /// Given to an earlier text; it does not count.
    Outdated,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignatureUpdateStatusDto {
    pub consent: SignatureConsentState,
    /// To be handed back with the consent.
    pub consent_text_version: u32,
    pub automatic_checks: bool,
    /// Absent while no Agent answers.
    pub signatures: Option<SignatureHealth>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SignatureCheckAnswer {
    Started,
    AlreadyRunning,
    NotAgreed,
    CheckedRecently,
    /// The server or our own rule wants a pause.
    MustWait,
    /// See `signatures.updates` for the reason.
    UpdatesUnavailable,
    AgentBusy,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SignatureCheckResult {
    pub answer: SignatureCheckAnswer,
    /// With `checked_recently` and `must_wait`: seconds since 1970.
    pub until: Option<u64>,
    /// With `started` and `already_running` from the Agent: see `signatures.lastResult.run`.
    pub run: Option<u64>,
}

impl SignatureCheckResult {
    pub fn new(answer: SignatureCheckAnswer) -> Self {
        Self {
            answer,
            until: None,
            run: None,
        }
    }
}

#[tauri::command]
pub async fn get_signature_update_status(
    app: AppHandle,
    updates: tauri::State<'_, SignatureUpdateRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<SignatureUpdateStatusDto, SignatureUpdateError> {
    updates.status(
        || signature_update_root(&app),
        &RunningAgent(&agent_runtime),
    )
}

/// Withdrawing it also cancels a running update.
#[tauri::command]
pub async fn set_signature_update_consent(
    agreed: bool,
    text_version: u32,
    app: AppHandle,
    updates: tauri::State<'_, SignatureUpdateRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<(), SignatureUpdateError> {
    let root = || signature_update_root(&app);
    if agreed {
        updates.give_consent(root, text_version)
    } else {
        updates.withdraw_consent(root, &RunningAgent(&agent_runtime))
    }
}

#[tauri::command]
pub async fn set_automatic_signature_checks(
    enabled: bool,
    app: AppHandle,
    updates: tauri::State<'_, SignatureUpdateRuntime>,
) -> Result<(), SignatureUpdateError> {
    updates.set_automatic(|| signature_update_root(&app), enabled)
}

#[tauri::command]
pub async fn check_signatures_now(
    app: AppHandle,
    updates: tauri::State<'_, SignatureUpdateRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<SignatureCheckResult, SignatureUpdateError> {
    updates.check_now(
        || signature_update_root(&app),
        &RunningAgent(&agent_runtime),
        updates.now(),
    )
}

#[tauri::command]
pub async fn cancel_signature_update(
    updates: tauri::State<'_, SignatureUpdateRuntime>,
    agent_runtime: tauri::State<'_, AgentRuntime>,
) -> Result<(), SignatureUpdateError> {
    if !updates.available {
        return Err(SignatureUpdateError::NotAvailable);
    }
    agent_runtime
        .stop_signature_update()
        .then_some(())
        .ok_or(SignatureUpdateError::AgentUnavailable)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nazar_protocol::{SignatureFailureCode, SignatureFailureResponse};
    use std::cell::{Cell, RefCell};

    const HOUR: u64 = 60 * 60;
    const CLOCK: u64 = 1_798_700_000;

    fn at(hours: u64) -> Now {
        Now {
            clock: CLOCK + hours * HOUR,
            running: Duration::from_secs(hours * HOUR),
        }
    }

    fn idle() -> SignatureHealth {
        SignatureHealth::without_store(SignatureUpdates::Available)
    }

    struct FakeAgent {
        signatures: RefCell<Option<SignatureHealth>>,
        starts: Cell<u32>,
        stops: Cell<u32>,
        stoppable: bool,
    }

    impl FakeAgent {
        fn new(signatures: SignatureHealth) -> Self {
            Self {
                signatures: RefCell::new(Some(signatures)),
                starts: Cell::new(0),
                stops: Cell::new(0),
                stoppable: true,
            }
        }
    }

    impl UpdateAgent for FakeAgent {
        fn signatures(&self) -> Option<SignatureHealth> {
            self.signatures.borrow().clone()
        }

        fn start(&self) -> Option<SignatureCheckResult> {
            self.starts.set(self.starts.get() + 1);
            Some(SignatureCheckResult::new(SignatureCheckAnswer::Started))
        }

        fn stop(&self) -> bool {
            self.stops.set(self.stops.get() + 1);
            self.stoppable
        }
    }

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let mut random = [0_u8; 8];
            getrandom::fill(&mut random).unwrap();
            let path = std::env::temp_dir().join(format!("nazar-consent-{}", hex::encode(random)));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn root(&self) -> Result<PathBuf, String> {
            Ok(self.0.clone())
        }

        fn file(&self) -> PathBuf {
            self.0.join(SETTINGS_FILE)
        }

        fn consent(&self) -> SignatureConsentState {
            let agent = FakeAgent::new(idle());
            SignatureUpdateRuntime::new(true)
                .status(|| self.root(), &agent)
                .unwrap()
                .consent
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_an_intact_consent_to_the_present_text_counts() {
        let folder = Folder::new();
        assert_eq!(folder.consent(), SignatureConsentState::NotGiven);
        let updates = SignatureUpdateRuntime::new(true);
        updates
            .give_consent(|| folder.root(), CONSENT_TEXT_VERSION)
            .unwrap();
        updates.set_automatic(|| folder.root(), false).unwrap();
        assert_eq!(folder.consent(), SignatureConsentState::Given);
        assert_eq!(fs::read_dir(&folder.0).unwrap().count(), 1);

        let good = fs::read_to_string(folder.file()).unwrap();
        assert_eq!(
            good,
            "nazar-signature-updates 1\nconsent 1\nautomatic off\n"
        );
        for damaged in [
            "",
            &good[..good.len() - 1],
            &format!("{good}more\n"),
            &good.replace("consent 1", "consent 01"),
            &good.replace("consent 1", "consent yes"),
            &good.replace("off", "maybe"),
            &good.replace("updates 1", "updates 2"),
            &good.replace('\n', "\r\n"),
            &good.repeat(100),
        ] {
            fs::write(folder.file(), damaged).unwrap();
            assert_eq!(
                folder.consent(),
                SignatureConsentState::NotGiven,
                "{damaged}"
            );
        }
        for other in ["0", "2"] {
            let old = good.replace("consent 1", &format!("consent {other}"));
            fs::write(folder.file(), old).unwrap();
            assert_eq!(folder.consent(), SignatureConsentState::Outdated);
            let agent = FakeAgent::new(idle());
            let updates = SignatureUpdateRuntime::new(true);
            assert_eq!(
                updates
                    .check_now(|| folder.root(), &agent, at(0))
                    .unwrap()
                    .answer,
                SignatureCheckAnswer::NotAgreed
            );
            assert!(!updates.look(|| folder.root(), &agent, at(0)));
            assert_eq!(agent.starts.get(), 0);
        }
        // What the page showed must be the present text.
        assert_eq!(
            SignatureUpdateRuntime::new(true)
                .give_consent(|| folder.root(), CONSENT_TEXT_VERSION + 1),
            Err(SignatureUpdateError::ConsentTextOutdated)
        );
    }

    #[test]
    fn nothing_starts_without_consent_and_withdrawing_it_stops_an_update() {
        let folder = Folder::new();
        let root = || folder.root();
        let agent = FakeAgent::new(idle());
        let updates = SignatureUpdateRuntime::new(true);
        let check = |hours| updates.check_now(root, &agent, at(hours)).unwrap().answer;
        updates.set_automatic(root, true).unwrap();
        assert_eq!(check(0), SignatureCheckAnswer::NotAgreed);
        assert!(!updates.look(root, &agent, at(0)));
        assert_eq!(agent.starts.get(), 0);

        updates.give_consent(root, CONSENT_TEXT_VERSION).unwrap();
        assert_eq!(check(0), SignatureCheckAnswer::Started);
        updates.withdraw_consent(root, &agent).unwrap();
        assert_eq!((agent.starts.get(), agent.stops.get()), (1, 1));
        assert_eq!(check(10), SignatureCheckAnswer::NotAgreed);
        assert!(!updates.look(root, &agent, at(10)));
        assert_eq!(agent.starts.get(), 1);
        assert_eq!(folder.consent(), SignatureConsentState::NotGiven);
    }

    #[test]
    fn a_withdrawal_counts_even_when_it_cannot_be_written() {
        let folder = Folder::new();
        let root = || folder.root();
        let mut agent = FakeAgent::new(idle());
        let updates = SignatureUpdateRuntime::new(true);
        updates.give_consent(root, CONSENT_TEXT_VERSION).unwrap();
        // Neither a file nor its place: a directory that is not empty lies there.
        fs::remove_file(folder.file()).unwrap();
        fs::create_dir_all(folder.file().join("x")).unwrap();
        assert_eq!(
            updates.withdraw_consent(root, &agent),
            Err(SignatureUpdateError::SettingsNotSaved)
        );
        assert_eq!(agent.stops.get(), 1);
        assert!(!updates.look(root, &agent, at(0)));
        assert_eq!(
            updates.give_consent(root, CONSENT_TEXT_VERSION),
            Err(SignatureUpdateError::SettingsNotSaved)
        );
        assert!(!updates.look(root, &agent, at(0)));

        fs::remove_dir_all(folder.file()).unwrap();
        agent.stoppable = false;
        assert_eq!(
            updates.withdraw_consent(root, &agent),
            Err(SignatureUpdateError::AgentUnavailable)
        );
    }

    /// Two windows of the program share the settings but not their memory.
    #[test]
    fn a_consent_withdrawn_in_another_window_counts_here_too() {
        let folder = Folder::new();
        let root = || folder.root();
        let agent = FakeAgent::new(idle());
        let (here, there) = (
            SignatureUpdateRuntime::new(true),
            SignatureUpdateRuntime::new(true),
        );
        here.give_consent(root, CONSENT_TEXT_VERSION).unwrap();
        assert!(here.look(root, &agent, at(0)));
        there
            .withdraw_consent(root, &FakeAgent::new(idle()))
            .unwrap();

        // The update that runs here ends with the next regular look.
        for (activity, stops) in [
            (SignatureActivity::Idle, 0),
            (SignatureActivity::GoingBack, 0),
            (SignatureActivity::Downloading, 1),
            (SignatureActivity::Verifying, 2),
        ] {
            *agent.signatures.borrow_mut() = Some(SignatureHealth { activity, ..idle() });
            assert!(!here.look(root, &agent, at(10)));
            assert_eq!(agent.stops.get(), stops, "{activity:?}");
        }
        *agent.signatures.borrow_mut() = Some(idle());
        assert_eq!(
            here.check_now(root, &agent, at(10)).unwrap().answer,
            SignatureCheckAnswer::NotAgreed
        );
        // Another setting does not bring the consent back.
        here.set_automatic(root, false).unwrap();
        assert_eq!(folder.consent(), SignatureConsentState::NotGiven);
        assert_eq!(agent.starts.get(), 1);

        // Given again there, it counts here as well.
        there.give_consent(root, CONSENT_TEXT_VERSION).unwrap();
        let status = here.status(root, &agent).unwrap();
        assert_eq!(status.consent, SignatureConsentState::Given);
        assert!(!status.automatic_checks);
    }

    /// The file still holds the consent, but this window knows better.
    #[test]
    fn a_withdrawal_that_was_not_written_wins_until_a_new_consent() {
        let folder = Folder::new();
        let root = || folder.root();
        let agent = FakeAgent::new(idle());
        let updates = SignatureUpdateRuntime::new(true);
        updates.give_consent(root, CONSENT_TEXT_VERSION).unwrap();
        let given = fs::read(folder.file()).unwrap();
        fs::remove_file(folder.file()).unwrap();
        fs::create_dir_all(folder.file().join("x")).unwrap();
        updates.withdraw_consent(root, &agent).unwrap_err();
        fs::remove_dir_all(folder.file()).unwrap();
        fs::write(folder.file(), given).unwrap();
        assert!(!updates.look(root, &agent, at(0)));
        assert_eq!(
            updates.check_now(root, &agent, at(0)).unwrap().answer,
            SignatureCheckAnswer::NotAgreed
        );
        updates.give_consent(root, CONSENT_TEXT_VERSION).unwrap();
        assert!(updates.look(root, &agent, at(0)));
    }

    #[test]
    fn other_release_channels_have_no_updates_and_make_no_folder() {
        let updates = SignatureUpdateRuntime::new(false);
        let root = || -> Result<PathBuf, String> { panic!("no folder may be asked for") };
        let agent = FakeAgent::new(idle());
        const REFUSED: SignatureUpdateError = SignatureUpdateError::NotAvailable;
        assert_eq!(updates.status(root, &agent).unwrap_err(), REFUSED);
        assert_eq!(updates.give_consent(root, 1), Err(REFUSED));
        assert_eq!(updates.withdraw_consent(root, &agent), Err(REFUSED));
        assert_eq!(updates.set_automatic(root, true), Err(REFUSED));
        assert_eq!(updates.check_now(root, &agent, at(0)), Err(REFUSED));
        assert!(!updates.look(root, &agent, at(0)));
        assert_eq!((agent.starts.get(), agent.stops.get()), (0, 0));
    }

    #[test]
    fn automatic_checks_keep_their_intervals() {
        let failed = |hours: u64| {
            Some(SignatureFailureResponse {
                code: SignatureFailureCode::Offline,
                at: CLOCK + hours * HOUR,
            })
        };
        let time = |hours: u64| Some(CLOCK + hours * HOUR);
        let cases: [(&str, SignatureHealth, Option<u64>, u64, bool); 14] = [
            ("never checked", idle(), None, 0, true),
            (
                "checked 23 hours ago",
                SignatureHealth {
                    last_proven_check: time(0),
                    ..idle()
                },
                None,
                23,
                false,
            ),
            (
                "checked 24 hours ago",
                SignatureHealth {
                    last_proven_check: time(0),
                    ..idle()
                },
                None,
                24,
                true,
            ),
            (
                "failed 3 hours ago",
                SignatureHealth {
                    last_failure: failed(0),
                    ..idle()
                },
                None,
                3,
                false,
            ),
            (
                "failed 4 hours ago",
                SignatureHealth {
                    last_failure: failed(0),
                    ..idle()
                },
                None,
                4,
                true,
            ),
            // Nothing is recorded for a cancelled one, so this window remembers the attempt.
            ("tried 3 hours ago", idle(), Some(0), 3, false),
            ("tried 4 hours ago", idle(), Some(0), 4, true),
            (
                "updated, but not to the newest",
                SignatureHealth {
                    last_success: time(0),
                    ..idle()
                },
                None,
                3,
                false,
            ),
            (
                "the server wants a pause",
                SignatureHealth {
                    wait_until: time(5),
                    ..idle()
                },
                None,
                4,
                false,
            ),
            (
                "the pause is over",
                SignatureHealth {
                    wait_until: time(5),
                    ..idle()
                },
                None,
                5,
                true,
            ),
            (
                "the clock was set back",
                SignatureHealth {
                    last_proven_check: time(100),
                    last_failure: failed(100),
                    ..idle()
                },
                None,
                0,
                true,
            ),
            (
                "the clock was set back and this window has tried",
                SignatureHealth {
                    last_proven_check: time(100),
                    ..idle()
                },
                Some(0),
                1,
                false,
            ),
            (
                "something is running",
                SignatureHealth {
                    activity: SignatureActivity::GoingBack,
                    ..idle()
                },
                None,
                0,
                false,
            ),
            (
                "no updater",
                SignatureHealth::without_store(SignatureUpdates::UpdaterMissing),
                None,
                0,
                false,
            ),
        ];
        for (name, signatures, attempt, now, due) in cases {
            let attempt = attempt.map(|hours: u64| Duration::from_secs(hours * HOUR));
            assert_eq!(
                automatic_check_is_due(&signatures, attempt, at(now)),
                due,
                "{name}"
            );
        }
    }

    #[test]
    fn a_look_starts_one_check_and_only_when_they_are_switched_on() {
        let folder = Folder::new();
        let root = || folder.root();
        let agent = FakeAgent::new(idle());
        let updates = SignatureUpdateRuntime::new(true);
        updates.give_consent(root, CONSENT_TEXT_VERSION).unwrap();
        updates.set_automatic(root, false).unwrap();
        assert!(!updates.look(root, &agent, at(0)));
        updates.set_automatic(root, true).unwrap();
        *agent.signatures.borrow_mut() = None;
        assert!(!updates.look(root, &agent, at(0)));
        *agent.signatures.borrow_mut() = Some(idle());
        assert!(updates.look(root, &agent, at(0)));
        assert!(!updates.look(root, &agent, at(1)));
        assert!(updates.look(root, &agent, at(4)));
        assert_eq!(agent.starts.get(), 2);
        // Asked for by the person, it also counts for the next automatic one.
        assert_eq!(
            updates.check_now(root, &agent, at(7)).unwrap().answer,
            SignatureCheckAnswer::Started
        );
        assert!(!updates.look(root, &agent, at(9)));
    }

    #[test]
    fn a_manual_check_waits_for_an_hour_and_for_the_server_only() {
        let refusal = |signatures: SignatureHealth, now: u64| {
            manual_check_refusal(&signatures, at(now)).map(|result| (result.answer, result.until))
        };
        let checked = SignatureHealth {
            last_proven_check: Some(CLOCK + HOUR),
            ..idle()
        };
        assert_eq!(
            refusal(checked.clone(), 1),
            Some((
                SignatureCheckAnswer::CheckedRecently,
                Some(CLOCK + 2 * HOUR)
            ))
        );
        assert_eq!(refusal(checked.clone(), 2), None);
        // The clock was set back.
        assert_eq!(refusal(checked, 0), None);

        let failed = SignatureHealth {
            last_failure: Some(SignatureFailureResponse {
                code: SignatureFailureCode::Offline,
                at: CLOCK,
            }),
            ..idle()
        };
        assert_eq!(refusal(failed, 0), None);
        let paused = SignatureHealth {
            wait_until: Some(CLOCK + HOUR),
            ..idle()
        };
        assert_eq!(
            refusal(paused.clone(), 0),
            Some((SignatureCheckAnswer::MustWait, Some(CLOCK + HOUR)))
        );
        assert_eq!(refusal(paused, 1), None);
        for (activity, answer) in [
            (
                SignatureActivity::Verifying,
                SignatureCheckAnswer::AlreadyRunning,
            ),
            (
                SignatureActivity::GoingBack,
                SignatureCheckAnswer::AgentBusy,
            ),
        ] {
            let busy = SignatureHealth { activity, ..idle() };
            assert_eq!(refusal(busy, 0), Some((answer, None)));
        }
        let folder = SignatureHealth::without_store(SignatureUpdates::DeveloperFolder);
        assert_eq!(
            refusal(folder, 0),
            Some((SignatureCheckAnswer::UpdatesUnavailable, None))
        );
    }
}
