//! The quick scan: the places where harmful programs usually arrive or start, without a choice of
//! the person. It says of each place what it looked at and what not, and is never more than that.
//! Hızlı tarama: zararlı programların genellikle geldiği ya da başladığı yerler. Her yer için neye
//! bakıldığını ve neye bakılmadığını söyler.
//!
//! First it collects the files of all places; that opens a file only to read a shortcut or the first
//! bytes behind a harmless name, and only when it lies on this computer. Then the files are
//! examined place by place, by the same steps as in every other scan. Every place has its share of
//! the time, for collecting and for examining.
//!
//! A path from the registry or from a shortcut was written by someone else. It is only looked up;
//! a report names the entry it stands in and never its command line, which can hold a password.

mod command;
mod shortcut;
mod system;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) use system::WindowsSurroundings;

use crate::batches::QuickPlan;
use crate::content_engine::check_control;
use crate::display_path;
use crate::examination::{EngineUse, Examination, Stopped, Tally, Waiting, nazar_issue};
use command::{Finder, Found, There};
use nazar_core::{
    FoundFile, ListedFile, Listing, ListingLimit, ScanError, ScanIssueCode as WalkerIssue,
    ThreatLookup,
};
use nazar_coverage::{FIRST_BYTES, has_startable_name, starts_like_startable};
use nazar_protocol::{
    CoverageCounts, CoverageIssueCode, CoverageIssueResponse, ErrorCode, QuickPlace,
    QuickPlaceReport, ResponseEnvelope, ScanNoteCode, ScanNoteResponse, ScanScope,
};
use std::cmp::Reverse;
use std::collections::{HashSet, VecDeque};
use std::fmt::Debug;
use std::path::{Component, Path, PathBuf, Prefix};
use std::time::{Duration, Instant};

/// Where the quick scan learns its places. Tests put their own in place of the system.
pub(crate) trait Surroundings: Debug + Send + Sync {
    /// `None` when the system names no such folder.
    fn folder(&self, folder: Folder) -> Option<PathBuf>;
    /// Where Nazar and its engine keep their own files during a scan.
    fn own_folder(&self) -> Option<PathBuf>;
    fn windows_folder(&self) -> Option<PathBuf>;
    /// Where the system looks for a program that is given by its name alone.
    fn search_folders(&self) -> Vec<PathBuf>;
    fn variable(&self, name: &str) -> Option<String>;
    /// On a network or cloud drive.
    fn is_elsewhere(&self, path: &Path) -> bool;
    /// Characters from bytes in the code page of the system.
    fn text(&self, bytes: &[u8]) -> Option<String>;
    fn startup_entries(&self) -> StartupEntries;
    /// `None` when the system does not say what is running.
    fn programs(&self) -> Option<Programs>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Folder {
    Downloads,
    Desktop,
    Temporary,
    Startup,
    CommonStartup,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct StartupEntries {
    pub(crate) entries: Vec<StartupEntry>,
    /// Keys that exist and could not be read to their end.
    pub(crate) unread: Vec<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct StartupEntry {
    /// Key and name.
    pub(crate) place: String,
    /// `None` when the value is no text.
    pub(crate) command: Option<String>,
    pub(crate) for_32_bit: bool,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct Programs {
    /// One for each running program, so the same file can be there more than once.
    pub(crate) files: Vec<PathBuf>,
    pub(crate) unseen: u64,
}

/// What was collected for one place.
struct Collected {
    report: QuickPlaceReport,
    /// In the order of their examination.
    files: VecDeque<ListedFile>,
}

/// Files that are known by their paths, not by a walk through a folder.
#[derive(Default)]
struct Named {
    files: Vec<ListedFile>,
    /// Paths of files that lie only in the cloud.
    cloud_only: HashSet<PathBuf>,
    issues: Vec<CoverageIssueResponse>,
    /// Entries of the registry that start nothing. They are told, but nothing was missed there.
    without_effect: Vec<String>,
    /// All of them were looked up.
    complete: bool,
    out_of_time: bool,
}

/// What all places have in common while they are collected.
struct Collection {
    places: Vec<Collected>,
    /// Issues and limits of the walks through the folders, together.
    listing: Listing,
    issues: Vec<CoverageIssueResponse>,
    /// Folders that were walked through. What is in one of them has been counted there.
    walked: Vec<PathBuf>,
    chosen: HashSet<PathBuf>,
    /// Files of the later places that are examined whatever their kind and size.
    named: HashSet<PathBuf>,
    entries_without_effect: Vec<String>,
    /// Files in the cloud that were counted one by one, not in a folder.
    cloud_only: Vec<PathBuf>,
    other_gap: bool,
    out_of_time: bool,
    unseen_programs: u64,
}

impl<L: ThreatLookup> Examination<'_, L> {
    pub(crate) fn run_quick(
        &self,
        system: &dyn Surroundings,
        plan: &QuickPlan,
    ) -> Result<ResponseEnvelope, ErrorCode> {
        let mut collection = self.collect(system, plan)?;
        let mut listing = collection.listing;
        // For now only those that have no examination before them.
        let sum = |count: fn(&Collected) -> u64| collection.places.iter().map(count).sum::<u64>();
        listing.files_seen = sum(|place| place.report.counts.not_examined);
        let mut tally = Tally::new(&listing, self.max_reported_entries);
        listing.files_seen += sum(|place| place.files.len() as u64);
        tally.files_seen = listing.files_seen;
        tally.scope = ScanScope::Quick;
        tally.other_gap = collection.other_gap || !collection.issues.is_empty();
        tally.ran_out_of_time |= collection.out_of_time;
        for issue in collection.issues.drain(..) {
            tally.issues.add(issue);
        }
        tally.entries_without_effect = collection.entries_without_effect;
        let mut waiting = Vec::new();
        for place in collection.places {
            tally.not_reached += place.report.not_reached;
            waiting.push((place.report.place, place.files));
            tally.places.push(place.report);
        }
        let sum = |count: fn(&QuickPlaceReport) -> u64| tally.places.iter().map(count).sum();
        tally.more_notes = [
            (ScanNoteCode::TooLarge, sum(|place| place.too_large)),
            (ScanNoteCode::OtherKind, sum(|place| place.other_kind)),
            (ScanNoteCode::UnseenPrograms, collection.unseen_programs),
        ]
        .into_iter()
        .filter(|(_, count)| *count > 0)
        .map(|(code, count)| ScanNoteResponse { code, count })
        .collect();
        self.progress
            .change(|now| now.files_seen = listing.files_seen);

        let mut engine = self.prepare_engine()?;
        self.examine_places(waiting, plan, &mut engine, &mut tally)?;
        self.report(&listing, tally, engine)
    }

    fn collect(
        &self,
        system: &dyn Surroundings,
        plan: &QuickPlan,
    ) -> Result<Collection, ErrorCode> {
        let mut collection = Collection {
            places: Vec::new(),
            listing: Listing::new(PathBuf::new()),
            issues: Vec::new(),
            walked: Vec::new(),
            chosen: HashSet::new(),
            named: HashSet::new(),
            entries_without_effect: Vec::new(),
            cloud_only: Vec::new(),
            other_gap: false,
            out_of_time: false,
            unseen_programs: 0,
        };
        let ends = plan.ends(0, Instant::now(), self.phases.listing);
        // These two first, so that a folder knows which of its files must not be left out.
        let mut startup = self.startup_files(system, self.phases.listing)?;
        let mut programs = match system.programs() {
            Some(programs) => {
                collection.unseen_programs = programs.unseen;
                self.program_files(system, &programs.files, self.phases.listing)?
            }
            // This is not complete.
            None => Named::default(),
        };
        for file in startup.files.iter().chain(&programs.files) {
            collection.named.insert(file.path.clone());
        }

        for ((place, _), end) in plan.shares.iter().zip(ends) {
            self.progress.change(|now| now.place = Some(*place));
            collection.places.push(Collected {
                report: QuickPlaceReport {
                    place: *place,
                    counts: CoverageCounts::default(),
                    not_reached: 0,
                    too_large: 0,
                    other_kind: 0,
                    cloud_only: 0,
                    without_effect: 0,
                    complete: true,
                },
                files: VecDeque::new(),
            });
            let folders: &[Folder] = match place {
                QuickPlace::Downloads => &[Folder::Downloads],
                QuickPlace::Startup => &[Folder::Startup, Folder::CommonStartup],
                QuickPlace::Desktop => &[Folder::Desktop],
                QuickPlace::Temporary => &[Folder::Temporary],
                QuickPlace::Programs => &[],
            };
            for folder in folders {
                self.collect_folder(system, *folder, plan, end, &mut collection)?;
            }
            match place {
                QuickPlace::Startup => collection.add_named(std::mem::take(&mut startup)),
                QuickPlace::Programs => collection.add_named(std::mem::take(&mut programs)),
                QuickPlace::Downloads | QuickPlace::Desktop | QuickPlace::Temporary => {}
            }
        }
        Ok(collection)
    }

    /// Adds the files of a folder to the place that is being collected.
    fn collect_folder(
        &self,
        system: &dyn Surroundings,
        folder: Folder,
        plan: &QuickPlan,
        end: Instant,
        collection: &mut Collection,
    ) -> Result<(), ErrorCode> {
        let Some(given) = system.folder(folder) else {
            collection.last().report.complete = false;
            collection.other_gap = true;
            return Ok(());
        };
        let root = match self.folder_root(system, &given) {
            Ok(root) => root,
            Err(code) => {
                collection.last().report.complete = false;
                collection.issues.push(nazar_issue(&given, code));
                return Ok(());
            }
        };
        // Everything in it is in an earlier place already.
        if collection
            .walked
            .iter()
            .any(|walked| root.starts_with(walked))
        {
            return Ok(());
        }
        // Our own files are not the person's. When the setting names a folder around the place,
        // nothing is left out: that would be the whole place.
        let own = system
            .own_folder()
            .map(|own| real_path(&own).unwrap_or(own));
        let left_out: Vec<PathBuf> = collection
            .walked
            .iter()
            .chain(&own)
            .filter(|inner| inner.starts_with(&root) && **inner != root)
            .cloned()
            .collect();

        let before = self.progress.now().files_seen;
        let listed = self.scanner.list_except(
            &root,
            &left_out,
            self.cancellation,
            end,
            &mut |seen, path| {
                self.progress.change(|now| {
                    now.files_seen = before + seen;
                    now.current_path = Some(display_path(path));
                });
            },
        );
        let mut listing = match listed {
            Ok(listing) => listing,
            Err(ScanError::Cancelled) => return Err(ErrorCode::ScanCancelled),
            Err(ScanError::TimedOut) => {
                collection.last().report.complete = false;
                collection
                    .listing
                    .stopped_by
                    .get_or_insert(ListingLimit::Time);
                collection.out_of_time = true;
                return Ok(());
            }
            Err(error) => {
                collection.last().report.complete = false;
                collection.issues.push(nazar_issue(&root, reason(&error)));
                return Ok(());
            }
        };
        let is_startup = matches!(folder, Folder::Startup | Folder::CommonStartup);
        let counted = collection.cloud_only.iter();
        let counted = counted.filter(|path| is_in_folder(path, &root)).count() as u64;
        listing.cloud_only_files = listing.cloud_only_files.saturating_sub(counted);
        let unnamed = listing.files_seen - listing.files.len() as u64;
        listing.files.sort_by_key(|file| Reverse(file.newest));
        let mut first = Vec::new();
        let mut others = Vec::new();
        for file in std::mem::take(&mut listing.files) {
            check_control(self.cancellation, end).or_else(|code| match code {
                ErrorCode::ScanTimedOut => Ok(()),
                code => Err(code),
            })?;
            if collection.chosen.contains(&file.path) {
                continue;
            }
            if is_startup || collection.named.contains(&file.path) {
                collection.chosen.insert(file.path.clone());
                first.push(file);
                continue;
            }
            let report = &mut collection.last().report;
            let is_startable = has_startable_name(&file.path) || {
                if file.size == 0 {
                    false
                } else if Instant::now() >= end {
                    // Nobody knows what it is.
                    report.counts.not_examined += 1;
                    report.not_reached += 1;
                    collection.out_of_time = true;
                    continue;
                } else {
                    match self.scanner.first_bytes(&file.path, FIRST_BYTES) {
                        Ok(bytes) => starts_like_startable(&bytes),
                        Err(ScanError::CloudOnly) => {
                            report.cloud_only += 1;
                            collection.listing.cloud_only_files += 1;
                            continue;
                        }
                        // What cannot be read here is tried again and gets its reason then.
                        Err(_) => true,
                    }
                }
            };
            if !is_startable {
                report.other_kind += 1;
            } else if file.size > plan.max_folder_file {
                report.too_large += 1;
                report.counts.not_examined += 1;
            } else {
                collection.chosen.insert(file.path.clone());
                others.push(file);
            }
        }

        let place = collection.last();
        place.files.extend(first);
        place.files.extend(others);
        place.report.counts.not_examined += unnamed;
        place.report.cloud_only += listing.cloud_only_files;
        let looked_through =
            |issue: &nazar_core::ScanIssue| matches!(issue.code, WalkerIssue::AdditionalStreams);
        place.report.complete &= listing.stopped_by.is_none()
            && listing.cloud_only_folders == 0
            && !listing.issues_cut
            && listing.issues.iter().all(looked_through);
        let all = &mut collection.listing;
        all.cloud_only_files += listing.cloud_only_files;
        all.cloud_only_folders += listing.cloud_only_folders;
        all.issues.append(&mut listing.issues);
        all.issues_cut |= listing.issues_cut;
        collection.out_of_time |= listing.stopped_by == Some(ListingLimit::Time);
        // The file limit has a note of its own, the time limit is told by `out_of_time`.
        all.stopped_by = match (all.stopped_by, listing.stopped_by) {
            (Some(ListingLimit::Files), _) | (_, Some(ListingLimit::Files)) => {
                Some(ListingLimit::Files)
            }
            (one, other) => one.or(other),
        };
        collection.walked.push(root);
        Ok(())
    }

    /// The folder as the disk writes it, if it lies on this computer and is no link.
    fn folder_root(
        &self,
        system: &dyn Surroundings,
        given: &Path,
    ) -> Result<PathBuf, CoverageIssueCode> {
        if !given.is_absolute() || system.is_elsewhere(given) {
            return Err(CoverageIssueCode::NetworkPlace);
        }
        if !matches!(
            self.scanner.residence_of(given),
            Ok(nazar_core::Residence::Local)
        ) {
            return Err(CoverageIssueCode::EntryUnavailable);
        }
        match std::fs::symlink_metadata(given) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(CoverageIssueCode::LinkOrReparsePointSkipped);
            }
            Ok(_) => {}
            Err(_) => return Err(CoverageIssueCode::EntryUnavailable),
        }
        let root = real_path(given).ok_or(CoverageIssueCode::EntryUnavailable)?;
        // A link on the way to it can lead to another computer.
        if system.is_elsewhere(&root) {
            return Err(CoverageIssueCode::NetworkPlace);
        }
        Ok(root)
    }

    /// The files that the entries of the registry and the shortcuts in the folders lead to.
    fn startup_files(&self, system: &dyn Surroundings, end: Instant) -> Result<Named, ErrorCode> {
        let mut named = Named {
            complete: true,
            ..Named::default()
        };
        let look = |path: &Path| match self.scanner.find_file(path) {
            Ok(_) | Err(ScanError::RootLinkOrReparsePoint) => There::File,
            Err(ScanError::UnsupportedRootType) => There::Folder,
            Err(ScanError::Io { source, .. }) if is_no_such_name(&source) => There::Nothing,
            // The system would look under another name, so it is asked for that one.
            Err(ScanError::UnsupportedRootPath)
                if std::fs::symlink_metadata(path).is_err_and(|error| is_no_such_name(&error)) =>
            {
                There::Nothing
            }
            Err(_) => There::Unknown,
        };
        let finder = Finder {
            system,
            look: &look,
        };
        let entries = system.startup_entries();
        for key in entries.unread {
            named.gap(key, CoverageIssueCode::EntryUnavailable);
        }
        for entry in entries.entries {
            if self.is_over(end, &mut named)? {
                break;
            }
            let mut found = Found::default();
            match &entry.command {
                Some(command) if finder.starts_nothing(command, entry.for_32_bit) => {
                    named.without_effect.push(entry.place);
                    continue;
                }
                Some(command) => finder.follow(command, entry.for_32_bit, &mut found),
                None => found.gap(CoverageIssueCode::StartupEntryUnclear),
            }
            self.add_found(system, entry.place, found, &mut named);
        }
        for folder in [Folder::Startup, Folder::CommonStartup] {
            // What is wrong with the folder itself is told where its files are collected.
            let Some(root) = system
                .folder(folder)
                .and_then(|given| self.folder_root(system, &given).ok())
            else {
                continue;
            };
            let Ok(listing) = self
                .scanner
                .list(&root, self.cancellation, end, &mut |_, _| {})
            else {
                continue;
            };
            for file in listing.files {
                if self.is_over(end, &mut named)? {
                    break;
                }
                let found = match file.path.extension() {
                    Some(ending) if ending.eq_ignore_ascii_case("lnk") => {
                        self.shortcut(system, &finder, &file)
                    }
                    // It opens an address, not a file.
                    Some(ending) if ending.eq_ignore_ascii_case("url") => {
                        let mut found = Found::default();
                        found.gap(CoverageIssueCode::StartupEntryUnclear);
                        found
                    }
                    _ => continue,
                };
                self.add_found(system, display_path(&file.path), found, &mut named);
            }
        }
        named.files.sort_by_key(|file| file.size);
        Ok(named)
    }

    fn shortcut(&self, system: &dyn Surroundings, finder: &Finder<'_>, file: &ListedFile) -> Found {
        let mut found = Found::default();
        let shortcut = (file.size <= shortcut::MAX_BYTES as u64)
            .then(|| {
                self.scanner
                    .first_bytes(&file.path, shortcut::MAX_BYTES)
                    .ok()
            })
            .flatten()
            .and_then(|bytes| shortcut::read(&bytes, &|text| system.text(text)));
        let Some(shortcut) = shortcut else {
            found.gap(CoverageIssueCode::StartupEntryUnclear);
            return found;
        };
        // Its parts can name different places. Gaps count when none of them led to a file.
        let mut gaps = Found::default();
        for target in &shortcut.targets {
            let mut one = Found::default();
            finder.follow_target(target, &shortcut.arguments, &mut one);
            if one.files.is_empty() {
                one.gaps.into_iter().for_each(|code| gaps.gap(code));
            } else {
                found.files.append(&mut one.files);
                one.gaps.into_iter().for_each(|code| found.gap(code));
            }
        }
        if found.files.is_empty() {
            found.gaps = gaps.gaps;
        }
        if shortcut.is_remote {
            found.gap(CoverageIssueCode::NetworkPlace);
        } else if shortcut.targets.is_empty() {
            found.gap(CoverageIssueCode::StartupEntryUnclear);
        }
        found
    }

    fn add_found(&self, system: &dyn Surroundings, entry: String, found: Found, named: &mut Named) {
        for code in found.gaps {
            named.gap(entry.clone(), code);
        }
        for file in found.files {
            self.add_file(system, &file, Some(&entry), named);
        }
    }

    fn program_files(
        &self,
        system: &dyn Surroundings,
        files: &[PathBuf],
        end: Instant,
    ) -> Result<Named, ErrorCode> {
        let mut named = Named {
            complete: true,
            ..Named::default()
        };
        let mut known = HashSet::new();
        for file in files {
            if self.is_over(end, &mut named)? {
                break;
            }
            if known.insert(file) {
                self.add_file(system, file, None, &mut named);
            }
        }
        named.files.sort_by_key(|file| file.size);
        Ok(named)
    }

    /// Adds a file under the name that the disk gives it, so that a file with two names is known
    /// again. A gap is told of the file itself, or of the `entry` that leads to it.
    fn add_file(
        &self,
        system: &dyn Surroundings,
        given: &Path,
        entry: Option<&str>,
        named: &mut Named,
    ) {
        let gap = |code| {
            (
                entry.map_or_else(|| display_path(given), str::to_owned),
                code,
            )
        };
        let find = |path: &Path| {
            if !path.is_absolute() || system.is_elsewhere(path) {
                return Err(CoverageIssueCode::NetworkPlace);
            }
            self.scanner.find_file(path).map_err(|error| reason(&error))
        };
        let found = find(given).and_then(|found| match found {
            FoundFile::CloudOnly => Ok(found),
            // Another look, because the path can lead through a link in the middle.
            FoundFile::Local(_) => real_path(given).map_or(Ok(found), |real| find(&real)),
        });
        match found {
            Ok(FoundFile::Local(file)) => {
                if !named.files.iter().any(|known| known.path == file.path) {
                    named.files.push(file);
                }
            }
            Ok(FoundFile::CloudOnly) => {
                named.cloud_only.insert(given.to_path_buf());
            }
            Err(code) => {
                let (path, code) = gap(code);
                named.gap(path, code);
            }
        }
    }

    /// Whether the time for looking up files is over. Then some have not been looked up.
    fn is_over(&self, end: Instant, named: &mut Named) -> Result<bool, ErrorCode> {
        match check_control(self.cancellation, end) {
            Ok(()) => Ok(false),
            Err(ErrorCode::ScanTimedOut) => {
                named.complete = false;
                named.out_of_time = true;
                Ok(true)
            }
            Err(code) => Err(code),
        }
    }

    fn examine_places(
        &self,
        waiting: Vec<(QuickPlace, VecDeque<ListedFile>)>,
        plan: &QuickPlan,
        engine: &mut EngineUse,
        tally: &mut Tally,
    ) -> Result<(), ErrorCode> {
        let mut queue = Queue {
            waiting,
            plan: *plan,
            engine_limit: self.content_engine.limits().max_file_size,
            batches: self.plan,
            pace: 1.0,
        };
        let start = Instant::now();
        let mut ends = plan.ends(0, start, self.phases.work);
        let mut first_part = Some((ends[0] - start) * plan.first_part / 100);
        for index in 0..ends.len() {
            let now = Instant::now();
            if index > 0 && now > ends[index - 1] {
                // The place before took more than its share. That is missing for all that are left.
                ends = plan.ends(index, now, self.phases.work);
            }
            let end = ends[index];
            let mut had_a_run = false;
            loop {
                check_control(self.cancellation, self.phases.checking).or_else(
                    |code| match code {
                        ErrorCode::ScanTimedOut => Ok(()),
                        code => Err(code),
                    },
                )?;
                let left = end.saturating_duration_since(Instant::now());
                let with_engine = engine.engine.is_some();
                let next = queue.next(index, left, with_engine, first_part, !had_a_run);
                let Some((part, cost)) = next else {
                    break;
                };
                (first_part, had_a_run) = (None, true);
                let start = Instant::now();
                let grace = plan.grace.max(cost.mul_f64(queue.pace));
                let stop = (end + grace).min(self.phases.work);
                match self.examine_part(part, stop, false, false, engine, tally)? {
                    None => queue.learn(cost, start.elapsed()),
                    Some(stopped) => {
                        let rest = queue.take_back(index, stopped, tally);
                        // They will be read again.
                        self.progress
                            .change(|now| now.files_scanned -= rest.min(now.files_scanned));
                    }
                }
            }
            let (place, files) = &mut queue.waiting[index];
            if !files.is_empty() {
                tally.out_of_time(files.len() as u64, Some(*place));
                files.clear();
            }
        }
        // Without any file one run still tells whether the engine works and with what.
        if engine.engine.is_some() && engine.runs == 0 {
            let nothing = Vec::new();
            let end = self.phases.work;
            self.examine_part(nothing, end, false, true, engine, tally)?;
        }
        Ok(())
    }
}

/// The files that wait, per place, and how they are put together to parts.
struct Queue {
    waiting: Vec<(QuickPlace, VecDeque<ListedFile>)>,
    plan: QuickPlan,
    batches: crate::batches::BatchPlan,
    engine_limit: u64,
    /// How many times longer than estimated the last part took.
    pace: f64,
}

impl Queue {
    fn cost(&self, file: &ListedFile) -> Duration {
        self.batches.cost(file.size, self.engine_limit)
    }

    /// The next part for the place at `index`, with its estimated time. `left` is what the place has
    /// left. `None` when it has no file that could be finished in this time.
    ///
    /// The part begins with the first such file; later ones fill it up where they fit, so one large
    /// file does not keep the small ones waiting. When the place has none left, the next places
    /// join in: that saves them a start of the engine and costs no share, because the part is still
    /// planned with the time of this place.
    ///
    /// `at_most` is the time for the whole part. `has_none`: the place had no part yet. After a slow
    /// run the plan can say that nothing fits any more; then it still gets a small one, so that no
    /// place goes away empty because of an estimate.
    fn next(
        &mut self,
        index: usize,
        left: Duration,
        with_engine: bool,
        at_most: Option<Duration>,
        has_none: bool,
    ) -> Option<(Vec<Waiting>, Duration)> {
        let start = if with_engine {
            self.batches.engine_start
        } else {
            Duration::ZERO
        };
        let planned = left
            .mul_f64(f64::from(self.plan.planned) / 100.0 / self.pace)
            .saturating_sub(start);
        let small = at_most.map_or(planned, |time| time.saturating_sub(start).min(planned));
        let least = if has_none {
            self.batches.engine_start.min(left.saturating_sub(start))
        } else {
            Duration::ZERO
        };
        let files = &self.waiting[index].1;
        let (room, lead) = [small, planned, least].into_iter().find_map(|room| {
            let lead = files.iter().position(|file| self.cost(file) <= room)?;
            Some((room.min(small.max(least)), lead))
        })?;
        let mut used = self.cost(&files[lead]);
        let rest: Duration = self.waiting[index..]
            .iter()
            .flat_map(|(_, files)| files)
            .map(|file| self.cost(file))
            .sum();
        let budget = if rest <= self.batches.stretch {
            self.batches.stretch
        } else {
            self.batches.target
        }
        .min(room);

        let mut part = Vec::new();
        for at in index..self.waiting.len() {
            let place = self.waiting[at].0;
            let files = std::mem::take(&mut self.waiting[at].1);
            let mut kept = VecDeque::new();
            for (number, file) in files.into_iter().enumerate() {
                let is_lead = at == index && number == lead;
                let cost = self.cost(&file);
                if !is_lead && used + cost > budget {
                    kept.push_back(file);
                    continue;
                }
                if !is_lead {
                    used += cost;
                }
                part.push(Waiting {
                    file,
                    place: Some(place),
                });
            }
            let is_done = kept.is_empty();
            self.waiting[at].1 = kept;
            if !is_done {
                break;
            }
        }
        Some((part, start + used))
    }

    /// A slow computer, or one with other work, needs smaller parts.
    fn learn(&mut self, estimated: Duration, taken: Duration) {
        if !estimated.is_zero() {
            self.pace = (taken.as_secs_f64() / estimated.as_secs_f64()).clamp(1.0, 10.0);
        }
    }

    /// The time of the place at `index` stopped a part. Its own files are over; the ones of later
    /// places, which only joined in, wait again for their own time. Gives the number of those that
    /// had been read. What was found in them stays.
    fn take_back(&mut self, index: usize, stopped: Stopped, tally: &mut Tally) -> u64 {
        let own = Some(self.waiting[index].0);
        let (own_records, records): (Vec<_>, Vec<_>) = stopped
            .records
            .into_iter()
            .partition(|record| record.place == own);
        let (own_unread, unread): (Vec<_>, Vec<_>) = stopped
            .unread
            .into_iter()
            .partition(|waiting| waiting.place == own);
        tally.stopped(Stopped {
            records: own_records,
            unread: own_unread,
        });
        let read = records.len() as u64;
        let records = records.into_iter().map(|record| {
            tally.keep_findings(&record);
            Waiting {
                file: ListedFile {
                    size: record.file.bytes,
                    newest: record.file.stamp.modified,
                    path: record.file.path,
                },
                place: record.place,
            }
        });
        let returned: Vec<_> = records.chain(unread).collect();
        for waiting in returned.into_iter().rev() {
            if let Some((_, files)) = self
                .waiting
                .iter_mut()
                .find(|(place, _)| Some(*place) == waiting.place)
            {
                files.push_front(waiting.file);
            }
        }
        read
    }
}

impl Collection {
    fn last(&mut self) -> &mut Collected {
        self.places.last_mut().expect("a place was added before")
    }

    /// Adds the files that no earlier place has.
    fn add_named(&mut self, named: Named) {
        let complete = named.complete && named.issues.is_empty();
        let mut cloud_only = 0;
        for path in named.cloud_only {
            let in_folder = |walked: &PathBuf| is_in_folder(&path, walked);
            let known = |known: &PathBuf| is_in_folder(&path, known);
            if !self.walked.iter().any(in_folder) && !self.cloud_only.iter().any(known) {
                self.cloud_only.push(path);
                cloud_only += 1;
            }
        }
        self.issues.extend(named.issues);
        self.listing.cloud_only_files += cloud_only;
        let without_effect = named.without_effect.len() as u64;
        self.entries_without_effect.extend(named.without_effect);
        self.other_gap |= !named.complete;
        self.out_of_time |= named.out_of_time;
        let files: Vec<_> = named
            .files
            .into_iter()
            .filter(|file| self.chosen.insert(file.path.clone()))
            .collect();
        let place = self.last();
        place.report.complete &= complete;
        place.report.cloud_only += cloud_only;
        place.report.without_effect += without_effect;
        place.files.extend(files);
    }
}

impl Named {
    fn gap(&mut self, path: String, code: CoverageIssueCode) {
        self.issues.push(CoverageIssueResponse {
            path,
            source: nazar_protocol::CoverageSource::Nazar,
            code,
        });
    }
}

/// Whether a path that was not asked from the disk names something in this folder.
fn is_in_folder(path: &Path, folder: &Path) -> bool {
    let lower = |path: &Path| PathBuf::from(path.to_string_lossy().to_lowercase());
    lower(path).starts_with(lower(folder))
}

/// The path as the disk writes it: long names, and links on the way followed. This opens the file
/// without any right to read, so only what lies on this computer may be asked for.
fn real_path(path: &Path) -> Option<PathBuf> {
    let real = path.canonicalize().ok()?;
    let mut parts = real.components();
    let Some(Component::Prefix(prefix)) = parts.next() else {
        return Some(real);
    };
    Some(match prefix.kind() {
        Prefix::VerbatimDisk(letter) => {
            let mut plain = PathBuf::from(format!("{}:", char::from(letter)));
            plain.push(parts.as_path());
            plain
        }
        _ => real,
    })
}

/// Only the answers that nothing is there. A network that does not answer, a drive that is not ready
/// or a folder that may not be read give others.
fn is_no_such_name(error: &std::io::Error) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INVALID_NAME, ERROR_PATH_NOT_FOUND,
    };
    [
        ERROR_FILE_NOT_FOUND,
        ERROR_PATH_NOT_FOUND,
        ERROR_INVALID_NAME,
    ]
    .iter()
    .any(|code| error.raw_os_error() == Some(*code as i32))
}

fn reason(error: &ScanError) -> CoverageIssueCode {
    match error {
        ScanError::RootLinkOrReparsePoint => CoverageIssueCode::LinkOrReparsePointSkipped,
        ScanError::UnsupportedRootPath => CoverageIssueCode::UnsupportedPath,
        ScanError::UnsupportedRootType => CoverageIssueCode::UnsupportedFileType,
        _ => CoverageIssueCode::EntryUnavailable,
    }
}
