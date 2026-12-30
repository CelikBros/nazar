//! One update from the copy to the switch, and the way back.
//! Kopyadan geçişe kadar bir güncelleme ve geri dönüş yolu.

use super::super::{ClamAvConfig, ClamAvEngine, Control, RunDir, UPDATER_STATE};
use super::files;
use super::generation::{
    self, CopyFailure, Depth, GenerationId, Record, copy_verified, signature_dir,
};
use super::store::{OWN_WAIT, SignatureStore, State, Usable, to_seconds};
use super::updater::{self, Evidence, Judgement};
use super::{
    GoBackOutcome, StoreNotice, UpdateFailure, UpdateObserver, UpdateOutcome, UpdatePhase,
    UpdateReport,
};
use crate::{
    EngineFailure, FileOutcome, IncompleteReason, RunStatus, ScanRequest, UnavailableCause,
};
use nazar_core::CancellationToken;
use std::any::Any;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

const PERMIT_INTERVAL: Duration = Duration::from_millis(100);

/// Our own harmless samples. The rule for the second one exists only in the temporary directory
/// of the run that uses it.
const HARMLESS_SAMPLE: &[u8] = b"An ordinary text for the Nazar update check.\n";
const MARKED_SAMPLE: &[u8] = b"before NAZAR-HARMLESS-UPDATE-MARKER-51c8e07d after\n";
const RULE: &str = "Nazar.Update.Check:0:*:4e415a41522d4841524d4c4553532d5550444154452d4d41524b45522d3531633865303764\n";
const RULES: u64 = 1;
const RULE_FOUND: &str = "Nazar.Update.Check.UNOFFICIAL";

/// The part of a staging directory that becomes the generation.
pub(super) fn candidate_dir(staging: &Path) -> PathBuf {
    staging.join("generation")
}

/// Why the scanner did not prove that it can use a set of signatures.
pub(super) enum NotProven {
    /// The scanner ran and could not use them.
    Data,
    /// Something else came in the way; nothing is known about the signatures.
    Other(UpdateFailure),
}

impl From<NotProven> for UpdateFailure {
    fn from(failure: NotProven) -> Self {
        match failure {
            NotProven::Data => Self::DamagedData,
            NotProven::Other(failure) => failure,
        }
    }
}

fn stopped(reason: &IncompleteReason) -> UpdateFailure {
    match reason {
        IncompleteReason::Cancelled => UpdateFailure::Cancelled,
        IncompleteReason::TimedOut => UpdateFailure::TimedOut,
        _ => UpdateFailure::Unknown,
    }
}

fn store_failed(_: io::Error) -> UpdateFailure {
    UpdateFailure::StoreFailed
}

impl SignatureStore {
    /// Asks the official server once and activates what it delivers when it is proved to be newer
    /// and usable. Blocks until the end; only one update runs at a time, also across Agents.
    pub fn check_now(
        &self,
        cancellation: &CancellationToken,
        observer: &mut dyn UpdateObserver,
    ) -> UpdateReport {
        let _lock = match self.lock() {
            Ok(Some(lock)) => lock,
            Ok(None) => return self.report(UpdateOutcome::Failed(UpdateFailure::Busy)),
            Err(_) => return self.report(UpdateOutcome::Failed(UpdateFailure::StoreFailed)),
        };
        let mut state = self.load_state();
        self.tidy();
        let outcome = self
            .update(&mut state, cancellation, observer)
            .unwrap_or_else(UpdateOutcome::Failed);
        let now = to_seconds(self.clock.now());
        match outcome {
            UpdateOutcome::Failed(failure) => {
                if matches!(
                    failure,
                    UpdateFailure::ServerRefused | UpdateFailure::PatchUnavailable
                ) && self
                    .server_wait()
                    .is_none_or(|until| to_seconds(until) <= now)
                {
                    state.own_wait = Some(now + OWN_WAIT.as_secs());
                }
                // The person's own decision is not a failure to be shown later.
                if failure != UpdateFailure::Cancelled {
                    state.last_failure = Some((failure, now));
                }
                self.save_state(&state);
            }
            UpdateOutcome::AlreadyCurrent => {
                state.last_check = Some(now);
                state.own_wait = None;
                self.save_state(&state);
            }
            // The first has saved its state, the second has changed nothing.
            UpdateOutcome::Updated { .. } | UpdateOutcome::Waiting { .. } => {}
        }
        self.tidy();
        self.report(outcome)
    }

    fn report(&self, outcome: UpdateOutcome) -> UpdateReport {
        let status = self.status();
        UpdateReport {
            outcome,
            databases: status
                .current
                .map(|current| current.databases)
                .unwrap_or_default(),
            wait_until: status.wait_until,
        }
    }

    pub(super) fn control(&self, cancellation: &CancellationToken) -> Control {
        Control {
            deadline: Instant::now() + self.limits.time,
            cancellation: cancellation.clone(),
        }
    }

    fn update(
        &self,
        state: &mut State,
        cancellation: &CancellationToken,
        observer: &mut dyn UpdateObserver,
    ) -> Result<UpdateOutcome, UpdateFailure> {
        let now = self.clock.now();
        if let Some(until) = self.wait_until(state, now) {
            if let Some(own) = &mut state.own_wait {
                // See `wait_until`: from here on a clock that was set back counts normally.
                *own = (*own).min(to_seconds(now + OWN_WAIT));
                self.save_state(state);
            }
            return Ok(UpdateOutcome::Waiting { until });
        }

        observer.phase(UpdatePhase::Checking);
        let control = self.control(cancellation);
        let _updater_files = self
            .config
            .updater
            .verify(&self.config.engine_dir, &control)
            .map_err(|reason| match stopped(&reason) {
                UpdateFailure::Unknown => UpdateFailure::UpdaterNotTrusted,
                failure => failure,
            })?;
        let space = (self.free_space)(&self.config.store_dir).map_err(store_failed)?;
        if space < self.limits.free_space {
            return Err(UpdateFailure::NotEnoughSpace);
        }

        let (id, staging, active) = self.stage(state, &control)?;
        let before = active
            .as_ref()
            .map(|active| active.record.versions())
            .unwrap_or_default();
        let judgement = self.run_updater(&staging, &before, &control, observer)?;
        let newest = match judgement {
            Judgement::Updated { newest } => newest,
            Judgement::AlreadyCurrent => return Ok(UpdateOutcome::AlreadyCurrent),
            Judgement::StillWaiting => {
                return self
                    .server_wait()
                    .filter(|until| *until > self.clock.now())
                    .map(|until| UpdateOutcome::Waiting { until })
                    .ok_or(UpdateFailure::Unknown);
            }
            Judgement::Failed(failure) => return Err(failure),
        };

        let candidate = candidate_dir(&staging);
        let record = self.verify(&candidate, state, &before, cancellation, observer)?;
        control_check(cancellation)?;
        observer.phase(UpdatePhase::Activating);
        record.write(&candidate).map_err(store_failed)?;
        self.step("record written");
        files::rename(&candidate, &self.generation_dir(id)).map_err(store_failed)?;
        self.step("generation in place");
        self.write_active(Some(id)).map_err(store_failed)?;
        self.step("active replaced");

        // The switch is made. Whatever fails from here on cannot take it back.
        let now = to_seconds(self.clock.now());
        state.raise_highest(&record.versions());
        state.last_id = id.0;
        state.last_success = Some(now);
        if newest {
            state.last_check = Some(now);
        }
        state.own_wait = None;
        self.save_state(state);
        self.step("state saved");
        self.remove_old(state, id);
        self.step("old generation removed");
        Ok(UpdateOutcome::Updated { newest })
    }

    /// Makes a staging directory with a proved copy of the active generation, or an empty one
    /// when there is none.
    fn stage(
        &self,
        state: &mut State,
        control: &Control,
    ) -> Result<(GenerationId, PathBuf, Option<Usable>), UpdateFailure> {
        loop {
            let active = self.repair(state, Depth::Names);
            let id = self.next_id(state);
            let staging = self.staging_dir(id);
            let candidate = candidate_dir(&staging);
            let directory = signature_dir(&candidate);
            files::create_marked(&staging)
                .and_then(|()| files::create_marked(&candidate))
                .and_then(|()| fs::create_dir(&directory))
                .map_err(store_failed)?;
            self.step("staging made");
            if let Some(active) = &active {
                let source = self.generation_dir(active.id);
                match copy_verified(&active.record, &source, &directory, control) {
                    Ok(()) => {}
                    Err(CopyFailure::Altered) => {
                        // Starts again from the next one that verifies.
                        self.mark_altered(active.id);
                        self.tidy();
                        continue;
                    }
                    Err(CopyFailure::Stopped(reason)) => return Err(stopped(&reason)),
                    Err(CopyFailure::Failed) => return Err(UpdateFailure::StoreFailed),
                }
            }
            if let Ok(content) = files::read_small(&self.path(UPDATER_STATE)) {
                fs::write(directory.join(UPDATER_STATE), content).map_err(store_failed)?;
            }
            fs::write(staging.join("updater.conf"), self.source.settings())
                .map_err(store_failed)?;
            self.step("copy made");
            return Ok((id, staging, active));
        }
    }

    fn run_updater(
        &self,
        staging: &Path,
        before: &BTreeMap<String, u32>,
        control: &Control,
        observer: &mut dyn UpdateObserver,
    ) -> Result<Judgement, UpdateFailure> {
        let directory = signature_dir(&candidate_dir(staging));
        let wait_before = self.server_wait();
        let mut downloading = false;
        let run = updater::run(
            &self.config,
            &self.source,
            self.limits.updater_memory,
            &staging.join("updater.conf"),
            &directory,
            control,
            &mut || {
                if !std::mem::replace(&mut downloading, true) {
                    observer.phase(UpdatePhase::Downloading);
                }
            },
        );
        self.step("updater ended");
        self.keep_updater_state(staging).map_err(store_failed)?;
        self.step("updater state kept");
        let (end, answers) = run.map_err(|reason| stopped(&reason))?;
        let wait_after = self.server_wait();
        Ok(updater::judge(&Evidence {
            end: &end,
            answers: &answers,
            expected: &self.source.databases,
            before,
            version_now: &|name| generation::version_of(&directory, name),
            new_server_wait: wait_after != wait_before
                && wait_after.is_some_and(|until| until > self.clock.now()),
        }))
    }

    /// Everything that must hold before a candidate may become a generation.
    fn verify(
        &self,
        candidate: &Path,
        state: &State,
        before: &BTreeMap<String, u32>,
        cancellation: &CancellationToken,
        observer: &mut dyn UpdateObserver,
    ) -> Result<Record, UpdateFailure> {
        let directory = signature_dir(candidate);
        if !files::is_marked(candidate) || !files::is_real_directory(&directory) {
            return Err(UpdateFailure::DamagedData);
        }
        generation::settle(&directory).map_err(store_failed)?;
        let first = generation::stamps(&directory).map_err(store_failed)?;
        let record = generation::describe(
            &directory,
            &self.source.databases,
            &self.control(cancellation),
        )
        .map_err(|reason| stopped(&reason))?
        .ok_or(UpdateFailure::DamagedData)?;
        let lower = |floor: &BTreeMap<String, u32>| {
            record
                .versions()
                .iter()
                .any(|(name, version)| floor.get(name).is_some_and(|floor| version < floor))
        };
        if lower(before) || lower(&state.highest) {
            return Err(UpdateFailure::LowerVersion);
        }
        if state.refused.contains(&record.digest()) {
            return Err(UpdateFailure::RefusedGeneration);
        }
        let permit = wait_for_permit(cancellation, observer)?;
        observer.phase(UpdatePhase::Verifying);
        self.prove(&directory, cancellation)?;
        drop(permit);
        // What was hashed is what the scanner has proved.
        if generation::stamps(&directory).map_err(store_failed)? != first {
            return Err(UpdateFailure::DamagedData);
        }
        self.step("candidate verified");
        Ok(record)
    }

    /// A complete run of the scanner over a harmless sample and one that must be found.
    pub(super) fn prove(
        &self,
        directory: &Path,
        cancellation: &CancellationToken,
    ) -> Result<(), NotProven> {
        let scanner_failed = NotProven::Other(UpdateFailure::ScannerFailed);
        let Ok(engine) = ClamAvEngine::new(ClamAvConfig {
            engine_dir: self.config.engine_dir.clone(),
            signature_dir: directory.to_path_buf(),
            temp_dir: self.config.temp_dir.clone(),
            manifest: self.config.scanner.clone(),
            limits: self.config.scanner_limits.clone(),
        }) else {
            return Err(scanner_failed);
        };
        let Ok(own) = RunDir::create(&self.config.temp_dir) else {
            return Err(scanner_failed);
        };
        let harmless = own.root().join("harmless.txt");
        let marked = own.root().join("marked.txt");
        let rules = own.root().join("nazar-update-check.ndb");
        let written = fs::write(&harmless, HARMLESS_SAMPLE)
            .and_then(|()| fs::write(&marked, MARKED_SAMPLE))
            .and_then(|()| fs::write(&rules, RULE));
        let mut outcomes = vec![Vec::new(); 2];
        let result = written.is_ok().then(|| {
            engine.scan_with(
                &ScanRequest {
                    files: vec![harmless, marked],
                    deadline: Instant::now() + self.limits.time,
                    cancellation: cancellation.clone(),
                },
                Some(&rules),
                &mut |result| outcomes[result.index] = result.outcomes,
            )
        });
        if !own.remove() {
            self.notice(StoreNotice::LeftoversRemain);
        }
        let Some((report, signatures)) = result else {
            return Err(scanner_failed);
        };
        match report.status {
            RunStatus::Complete => {}
            RunStatus::Incomplete(
                IncompleteReason::EngineUnavailable(UnavailableCause::SignatureDirectory)
                | IncompleteReason::NoResult { .. },
            ) => return Err(NotProven::Data),
            RunStatus::Incomplete(IncompleteReason::EngineFailed(failure))
                if failure != EngineFailure::ProcessLost =>
            {
                return Err(NotProven::Data);
            }
            RunStatus::Incomplete(reason) => {
                return Err(NotProven::Other(match stopped(&reason) {
                    UpdateFailure::Unknown => UpdateFailure::ScannerFailed,
                    failure => failure,
                }));
            }
        }
        let expected = [
            vec![FileOutcome::Clean],
            vec![FileOutcome::Finding {
                rule_name: RULE_FOUND.to_owned(),
                inner_path: None,
            }],
        ];
        // Our own rule alone would also give these results.
        if outcomes == expected && signatures.is_some_and(|loaded| loaded > RULES) {
            Ok(())
        } else {
            Err(NotProven::Data)
        }
    }

    /// For the caller whose scan could not load the generation `failed`: proves the previous one
    /// with the scanner, switches to it and never activates the content of the failed one again.
    pub fn go_back(
        &self,
        failed: GenerationId,
        cancellation: &CancellationToken,
        observer: &mut dyn UpdateObserver,
    ) -> GoBackOutcome {
        let _lock = match self.lock() {
            Ok(Some(lock)) => lock,
            Ok(None) => return GoBackOutcome::Failed(UpdateFailure::Busy),
            Err(_) => return GoBackOutcome::Failed(UpdateFailure::StoreFailed),
        };
        let mut state = self.load_state();
        self.tidy();
        let active = match self.repair(&mut state, Depth::Content) {
            Some(active) if active.id == failed => active,
            other => return GoBackOutcome::NotActive(other.map(|other| other.id)),
        };
        self.leave(&mut state, &active, cancellation, observer)
            .unwrap_or_else(GoBackOutcome::Failed)
    }

    fn leave(
        &self,
        state: &mut State,
        failed: &Usable,
        cancellation: &CancellationToken,
        observer: &mut dyn UpdateObserver,
    ) -> Result<GoBackOutcome, UpdateFailure> {
        let permit = wait_for_permit(cancellation, observer)?;
        observer.phase(UpdatePhase::Verifying);
        let prove = |usable: &Usable| {
            let directory = signature_dir(&self.generation_dir(usable.id));
            match self.prove(&directory, cancellation) {
                Ok(()) => Ok(true),
                Err(NotProven::Data) => Ok(false),
                Err(NotProven::Other(failure)) => Err(failure),
            }
        };
        let mut refused = vec![failed.record.digest()];
        let mut chosen = None;
        let previous: Vec<_> = self
            .usable(state, Depth::Content, self.others(failed.id))
            .collect();
        for usable in previous {
            if prove(&usable)? {
                chosen = Some(usable.id);
                break;
            }
            refused.push(usable.record.digest());
        }
        // Before the last generation is given up, it gets a second chance: the scan may have
        // failed for another reason.
        if chosen.is_none() && prove(failed)? {
            return Ok(GoBackOutcome::Kept);
        }
        drop(permit);

        observer.phase(UpdatePhase::Activating);
        for digest in refused {
            state.refuse(digest);
        }
        state.last_failure = Some((
            UpdateFailure::RefusedGeneration,
            to_seconds(self.clock.now()),
        ));
        self.save_state(state);
        self.step("generation refused");
        self.write_active(chosen).map_err(store_failed)?;
        self.step("active replaced");
        self.remove_old(state, chosen.unwrap_or(GenerationId(0)));
        self.step("old generation removed");
        Ok(chosen.map_or(GoBackOutcome::NoneLeft, GoBackOutcome::SwitchedTo))
    }
}

fn control_check(cancellation: &CancellationToken) -> Result<(), UpdateFailure> {
    if cancellation.is_cancelled() {
        return Err(UpdateFailure::Cancelled);
    }
    Ok(())
}

/// Waits without a limit: a scan has its own, and the caller can cancel.
fn wait_for_permit(
    cancellation: &CancellationToken,
    observer: &mut dyn UpdateObserver,
) -> Result<Box<dyn Any>, UpdateFailure> {
    let mut waiting = false;
    loop {
        control_check(cancellation)?;
        if let Some(permit) = observer.verification_permit() {
            return Ok(permit);
        }
        if !std::mem::replace(&mut waiting, true) {
            observer.phase(UpdatePhase::WaitingForScan);
        }
        thread::sleep(PERMIT_INTERVAL);
    }
}
