//! What a scan does with the place it was given: it lists the files, and for one part of the list
//! after the other reads them, checks their structure, has the content engine examine them and
//! compares them with their recorded state. Then it writes the report.
//! Bir taramanın verilen yerde yaptıkları: dosyaları listeler; listenin her parçasını okur, yapısını
//! denetler, içerik motoruna inceletir ve kayıtlı durumla karşılaştırır. Sonra raporu yazar.
//!
//! A file starts as `examined` and every observation can only make it worse. Whatever has no
//! proof of examination ends as `not_examined`; without a content engine that is ready no file is
//! better than `coverage_unverified`. Only a run of the engine that ended properly is a proof: of
//! any other one the findings are kept and nothing else.
//!
//! Files that lie only in the cloud are left alone. That is looked at in the listing, again before
//! every step that opens a file, and once more afterwards. The provider can still take a file away
//! between the last look and the moment when the engine opens it; then the system downloads it.
//!
//! A quick scan works through several places in the same way, see `quick`.

use crate::batches::{BatchPlan, Phases};
use crate::content_engine::{
    Availability, ContentEngine, ScanHold, check_control, identity_response,
};
use crate::{DatabaseIdentity, display_path, hash_engine_report, scan_error_code};
use nazar_core::{
    CancellationToken, ExtraStreams, FileStamp, ListedFile, Listing, ListingLimit, Residence,
    ScanError, ScanIssueCode as WalkerIssue, ScannedFile, Scanner, ThreatLookup,
};
use nazar_coverage::{
    EngineLimits, FileKind, GapReason, InspectError, OtherContainer, ZipCoverage, ZipOptions,
    classify, inspect_zip,
};
use nazar_engine::{
    CoverageCode, EngineFailure, EngineIdentity, FileErrorCode, FileOutcome, IncompleteReason,
    RunReport, RunStatus, ScanEngine, ScanRequest,
};
use nazar_protocol::{
    ActionPolicy, AgentResponse, CoverageCounts, CoverageIssueCode, CoverageIssueResponse,
    CoverageSource, EngineId, EngineReport, EngineStatus, ErrorCode, FindingResponse,
    MAX_FRAME_BYTES, OverallCoverage, PROTOCOL_VERSION, QuickPlace, QuickPlaceReport,
    ResponseEnvelope, ScanNoteCode, ScanNoteResponse, ScanProgressResponse, ScanReportResponse,
    ScanScope,
};
use serde::Serialize;
use std::fs::File;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Room for the fields that change after the size of the empty report was measured.
const FRAME_RESERVE_BYTES: usize = 64;

/// Ordered from best to worst; the worst observation wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum CoverageClass {
    Examined,
    StructureVerified,
    CoverageUnverified,
    PartiallyExamined,
    NotExamined,
}

/// What the connection tells the desktop while the scan runs on its own thread.
pub(crate) struct Progress(Mutex<ScanProgressResponse>);

impl Progress {
    pub(crate) fn new(start: ScanProgressResponse) -> Self {
        Self(Mutex::new(start))
    }

    pub(crate) fn now(&self) -> ScanProgressResponse {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn change(&self, change: impl FnOnce(&mut ScanProgressResponse)) {
        change(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
    }

    fn at(&self, path: &Path, place: Option<QuickPlace>) {
        self.change(|now| {
            now.current_path = Some(display_path(path));
            now.place = place;
        });
    }
}

/// A file that waits for its examination.
#[derive(Debug)]
pub(crate) struct Waiting {
    pub(crate) file: ListedFile,
    /// Only in a quick scan.
    pub(crate) place: Option<QuickPlace>,
}

/// The files of a part that the time was not enough for.
#[derive(Default)]
pub(crate) struct Stopped {
    /// Read, but not examined.
    pub(crate) records: Vec<FileRecord>,
    pub(crate) unread: Vec<Waiting>,
}

pub(crate) struct Examination<'a, L> {
    pub(crate) request_id: &'a str,
    pub(crate) target: &'a Path,
    pub(crate) scanner: &'a Scanner<L>,
    pub(crate) database: &'a DatabaseIdentity,
    pub(crate) content_engine: &'a ContentEngine,
    pub(crate) hold: &'a ScanHold,
    pub(crate) cancellation: &'a CancellationToken,
    pub(crate) phases: Phases,
    pub(crate) plan: BatchPlan,
    pub(crate) max_reported_entries: usize,
    pub(crate) progress: &'a Progress,
}

/// What is known about one file whose content was read.
#[derive(Debug)]
pub(crate) struct FileRecord {
    pub(crate) file: ScannedFile,
    pub(crate) place: Option<QuickPlace>,
    class: CoverageClass,
    issues: Vec<(CoverageSource, CoverageIssueCode)>,
    rules: Vec<(EngineId, String)>,
}

impl FileRecord {
    fn new(file: ScannedFile, place: Option<QuickPlace>) -> Self {
        let rules = file
            .threat
            .iter()
            .map(|threat| (EngineId::NazarHash, threat.threat_name.clone()))
            .collect();
        let mut record = Self {
            class: CoverageClass::Examined,
            issues: Vec::new(),
            rules,
            file,
            place,
        };
        match record.file.extra_streams {
            ExtraStreams::None => {}
            ExtraStreams::Present => record.gap(
                CoverageClass::PartiallyExamined,
                CoverageSource::Nazar,
                CoverageIssueCode::AdditionalStreams,
            ),
            ExtraStreams::Unknown => record.gap(
                CoverageClass::CoverageUnverified,
                CoverageSource::Nazar,
                CoverageIssueCode::InspectionFailed,
            ),
        }
        record
    }

    fn lower(&mut self, class: CoverageClass) {
        self.class = self.class.max(class);
    }

    fn gap(&mut self, class: CoverageClass, source: CoverageSource, code: CoverageIssueCode) {
        self.lower(class);
        if !self.issues.contains(&(source, code)) {
            self.issues.push((source, code));
        }
    }

    fn changed(&mut self) {
        self.gap(
            CoverageClass::NotExamined,
            CoverageSource::Nazar,
            CoverageIssueCode::ChangedDuringScan,
        );
    }

    fn apply(&mut self, outcome: &FileOutcome) {
        use CoverageClass::{NotExamined, PartiallyExamined};
        const ENGINE: CoverageSource = CoverageSource::Clamav;
        match outcome {
            FileOutcome::Clean => {}
            FileOutcome::Finding { rule_name, .. } => {
                self.rules.push((EngineId::Clamav, rule_name.clone()));
            }
            FileOutcome::Coverage(code) => {
                self.gap(PartiallyExamined, ENGINE, coverage_code(code));
            }
            FileOutcome::Error(code) => self.gap(NotExamined, ENGINE, error_code(*code)),
        }
    }
}

/// The content engine as far as this scan has seen it.
pub(crate) struct EngineUse {
    /// Absent when there is none or when it was given up.
    pub(crate) engine: Option<Arc<dyn ScanEngine>>,
    /// The best class of a file that no engine gets.
    without_engine: CoverageClass,
    /// The first thing that kept it from doing its whole work.
    trouble: Option<EngineStatus>,
    /// What the first run proved. A later run has to be the same.
    identity: Option<EngineIdentity>,
    pub(crate) runs: u32,
    failed_runs: u32,
}

impl EngineUse {
    fn give_up(&mut self) {
        self.engine = None;
        self.without_engine = CoverageClass::NotExamined;
    }
}

/// How a run of the engine ended.
enum RunEnd {
    Proven,
    Failed,
    OutOfTime,
    /// Other signatures than before, or they changed meanwhile.
    OtherSignatures,
}

impl<L: ThreatLookup> Examination<'_, L> {
    pub(crate) fn run(&self) -> Result<ResponseEnvelope, ErrorCode> {
        let mut listing = self
            .scanner
            .list(
                self.target,
                self.cancellation,
                self.phases.listing,
                &mut |files_seen, path| {
                    self.progress.change(|now| {
                        now.files_seen = files_seen;
                        now.current_path = Some(display_path(path));
                    });
                },
            )
            .map_err(|error| scan_error_code(&error))?;
        let mut tally = Tally::new(&listing, self.max_reported_entries);
        let files = std::mem::take(&mut listing.files);
        let mut engine = self.prepare_engine()?;
        let left = self.examine_in_parts(files, listing.is_single_file, &mut engine, &mut tally)?;
        if let Some(left) = left {
            tally.out_of_time(left, None);
        }
        self.report(&listing, tally, engine)
    }

    pub(crate) fn prepare_engine(&self) -> Result<EngineUse, ErrorCode> {
        let checked =
            self.content_engine
                .wait_until_checked(self.hold, self.cancellation, self.phases.work);
        let (engine, trouble) = match checked {
            Ok(Availability::Ready(engine)) => (Some(engine), None),
            Ok(Availability::NotConfigured) => (None, Some(EngineStatus::NotConfigured)),
            Ok(Availability::Unavailable) => (None, Some(EngineStatus::Unavailable)),
            Err(ErrorCode::ScanTimedOut) => (None, Some(EngineStatus::TimedOut)),
            Err(code) => return Err(code),
        };
        Ok(EngineUse {
            engine,
            // Comparing a hash says nothing about what is in a file.
            without_engine: CoverageClass::CoverageUnverified,
            trouble,
            identity: None,
            runs: 0,
            failed_runs: 0,
        })
    }

    /// How many files were not begun when the time ran out; `None` when it did not.
    fn examine_in_parts(
        &self,
        files: Vec<ListedFile>,
        is_single_file: bool,
        engine: &mut EngineUse,
        tally: &mut Tally,
    ) -> Result<Option<u64>, ErrorCode> {
        let engine_limit = self.content_engine.limits().max_file_size;
        let cost = |file: &ListedFile| self.plan.cost(file.size, engine_limit);
        let mut rest_cost: Duration = files.iter().map(cost).sum();
        let mut files = files.into_iter();
        let mut is_first = true;
        while is_first || files.len() > 0 {
            check_control(self.cancellation, self.phases.checking).or_else(|code| match code {
                ErrorCode::ScanTimedOut => Ok(()),
                code => Err(code),
            })?;
            let left = self.phases.work.saturating_duration_since(Instant::now());
            // A run that cannot end in time proves nothing, so none is begun. The first one is
            // tried in any case.
            let room = match &engine.engine {
                Some(_) if !is_first => left.saturating_sub(self.plan.engine_start),
                _ => left,
            };
            if room.is_zero() {
                return Ok(Some(files.len() as u64));
            }
            let room = (engine.engine.is_some() && !is_first).then_some(room);
            let count = self
                .plan
                .next(files.as_slice().iter().map(cost), rest_cost, room);
            let batch: Vec<_> = files
                .by_ref()
                .take(count)
                .map(|file| Waiting { file, place: None })
                .collect();
            rest_cost =
                rest_cost.saturating_sub(batch.iter().map(|waiting| cost(&waiting.file)).sum());
            is_first = false;
            let is_last = files.len() == 0;
            let deadline = self.phases.work;
            if let Some(stopped) =
                self.examine_part(batch, deadline, is_single_file, is_last, engine, tally)?
            {
                tally.stopped(stopped);
                return Ok(Some(files.len() as u64));
            }
        }
        Ok(None)
    }

    /// Gives back the files that have no result because the time ran out during this part, and
    /// `None` when it did not.
    pub(crate) fn examine_part(
        &self,
        batch: Vec<Waiting>,
        deadline: Instant,
        is_single_file: bool,
        is_last: bool,
        engine: &mut EngineUse,
        tally: &mut Tally,
    ) -> Result<Option<Stopped>, ErrorCode> {
        let (records, unread) = self.read_part(batch, deadline, is_single_file, tally)?;
        if !unread.is_empty() {
            return Ok(Some(Stopped { records, unread }));
        }

        // Right before the engine opens the files by their names.
        let mut handed = Vec::with_capacity(records.len());
        for mut record in records {
            match self.scanner.residence_of(&record.file.path) {
                Ok(Residence::Local) => handed.push(record),
                Ok(_) => tally.now_only_in_the_cloud(record),
                Err(_) => {
                    record.changed();
                    tally.add(record);
                }
            }
        }

        let given_up =
            engine.engine.is_none() && engine.without_engine == CoverageClass::NotExamined;
        // Without any file one run still tells whether the engine works and with what.
        if engine.engine.is_some() && (!handed.is_empty() || (is_last && engine.runs == 0)) {
            match self.run_content_engine(&mut handed, deadline, engine, tally)? {
                RunEnd::Proven => {}
                RunEnd::OutOfTime => {
                    return Ok(Some(Stopped {
                        records: handed,
                        unread: Vec::new(),
                    }));
                }
                end => {
                    if matches!(end, RunEnd::OtherSignatures) {
                        tally.signatures_changed += handed.len() as u64;
                        tally.saw_other_signatures = true;
                    }
                    for mut record in handed {
                        record.lower(CoverageClass::NotExamined);
                        tally.add(record);
                    }
                    return Ok(None);
                }
            }
        } else {
            if given_up {
                tally.engine_stopped += handed.len() as u64;
            }
            for record in &mut handed {
                record.lower(engine.without_engine);
            }
        }
        self.look_again(handed, tally)
    }

    /// The second value holds the files that the time was not enough for.
    fn read_part(
        &self,
        batch: Vec<Waiting>,
        deadline: Instant,
        is_single_file: bool,
        tally: &mut Tally,
    ) -> Result<(Vec<FileRecord>, Vec<Waiting>), ErrorCode> {
        let mut records = Vec::with_capacity(batch.len());
        let mut batch = batch.into_iter();
        while let Some(waiting) = batch.next() {
            let (path, place) = (&waiting.file.path, waiting.place);
            self.progress.at(path, place);
            let before = self.progress.now().bytes_scanned;
            let result = self
                .scanner
                .read_file(path, self.cancellation, deadline, &mut |bytes| {
                    self.progress
                        .change(|now| now.bytes_scanned = before + bytes)
                });
            match result {
                Ok(file) => {
                    self.progress.change(|now| now.files_scanned += 1);
                    let mut record = FileRecord::new(file, place);
                    self.inspect_structure(&mut record);
                    records.push(record);
                }
                Err(ScanError::Cancelled) => return Err(ErrorCode::ScanCancelled),
                Err(ScanError::TimedOut) => {
                    return Ok((records, std::iter::once(waiting).chain(batch).collect()));
                }
                Err(ScanError::CloudOnly) => tally.only_in_the_cloud(place),
                Err(error) if is_single_file => return Err(scan_error_code(&error)),
                Err(error) => tally.unread(
                    path,
                    place,
                    match error {
                        ScanError::FileTooLarge { .. } => CoverageIssueCode::FileTooLarge,
                        ScanError::FileChanged => CoverageIssueCode::FileChanged,
                        _ => CoverageIssueCode::FileUnavailable,
                    },
                ),
            }
        }
        Ok((records, Vec::new()))
    }

    fn inspect_structure(&self, record: &mut FileRecord) {
        // The file was closed after it was read, and this opens it again.
        if matches!(
            self.scanner.residence_of(&record.file.path),
            Ok(Residence::Local)
        ) {
            inspect_structure(self.content_engine.limits(), record);
        } else {
            // The look before the run of the engine decides what has become of it.
            record.gap(
                CoverageClass::CoverageUnverified,
                CoverageSource::Nazar,
                CoverageIssueCode::InspectionFailed,
            );
        }
    }

    /// Compares the files with their state when they were read.
    fn look_again(
        &self,
        records: Vec<FileRecord>,
        tally: &mut Tally,
    ) -> Result<Option<Stopped>, ErrorCode> {
        let mut stopped = Vec::new();
        for mut record in records {
            match check_control(self.cancellation, self.phases.checking) {
                Ok(()) => {}
                Err(ErrorCode::ScanTimedOut) => {
                    stopped.push(record);
                    continue;
                }
                Err(code) => return Err(code),
            }
            let path = &record.file.path;
            self.progress.at(path, record.place);
            match self.scanner.residence_of(path) {
                Ok(Residence::CloudOnlyFile | Residence::CloudOnlyFolder) => {
                    tally.now_only_in_the_cloud(record);
                    continue;
                }
                Ok(Residence::Local)
                    if FileStamp::read(path).is_ok_and(|now| now == record.file.stamp) => {}
                _ => record.changed(),
            }
            tally.add(record);
        }
        Ok((!stopped.is_empty()).then(|| Stopped {
            records: stopped,
            unread: Vec::new(),
        }))
    }

    fn run_content_engine(
        &self,
        records: &mut [FileRecord],
        deadline: Instant,
        engine_use: &mut EngineUse,
        tally: &mut Tally,
    ) -> Result<RunEnd, ErrorCode> {
        let Some(engine) = engine_use.engine.clone() else {
            return Ok(RunEnd::Failed);
        };
        let request = ScanRequest {
            files: records
                .iter()
                .map(|record| record.file.path.clone())
                .collect(),
            deadline,
            cancellation: self.cancellation.clone(),
        };
        let places: Vec<_> = records.iter().map(|record| record.place).collect();
        let mut outcomes: Vec<Vec<FileOutcome>> = vec![Vec::new(); records.len()];
        let run = engine.scan(&request, &mut |result| {
            if let Some(received) = outcomes.get_mut(result.index) {
                self.progress
                    .at(&request.files[result.index], places[result.index]);
                received.extend(result.outcomes);
            }
        });
        // A cancelled scan has no report, whatever the engine managed to say before.
        if self.cancellation.is_cancelled() {
            return Err(ErrorCode::ScanCancelled);
        }

        for received in &mut outcomes {
            if received.is_empty() {
                received.push(FileOutcome::Error(FileErrorCode::NoResult));
            }
        }
        let status = engine_status(&run, &outcomes);
        self.log_run(&run, status);
        engine_use.runs += 1;
        tally.truncated |= run.findings_cut;
        for (received, record) in outcomes.iter().zip(&mut *records) {
            for outcome in received {
                record.apply(outcome);
            }
        }

        let changed_during_run = matches!(
            &run.status,
            RunStatus::Incomplete(IncompleteReason::EngineFilesChanged)
        );
        let differs =
            |known: &EngineIdentity| run.identity.as_ref().is_some_and(|now| now != known);
        if changed_during_run || engine_use.identity.as_ref().is_some_and(differs) {
            engine_use.trouble.get_or_insert(EngineStatus::Failed);
            engine_use.give_up();
            return Ok(RunEnd::OtherSignatures);
        }
        if engine_use.identity.is_none() {
            engine_use.identity.clone_from(&run.identity);
        }
        if status == EngineStatus::Ran {
            return Ok(RunEnd::Proven);
        }
        engine_use.trouble.get_or_insert(status);
        if status == EngineStatus::TimedOut {
            return Ok(RunEnd::OutOfTime);
        }
        engine_use.failed_runs += 1;
        let signatures_unusable = matches!(
            &run.status,
            RunStatus::Incomplete(reason) if reason.signatures_unusable()
        );
        if signatures_unusable {
            self.content_engine.load_failed(self.hold);
        }
        if signatures_unusable
            || status == EngineStatus::Unavailable
            || engine_use.failed_runs >= self.plan.max_failed_runs
        {
            engine_use.give_up();
        }
        Ok(RunEnd::Failed)
    }

    fn log_run(&self, run: &RunReport, status: EngineStatus) {
        if status != EngineStatus::Ran {
            let reason = match &run.status {
                RunStatus::Incomplete(reason) => reason.to_string(),
                RunStatus::Complete => "missing proof / eksik kanıt".to_owned(),
            };
            self.content_engine.log(&format!(
                "Content engine run did not complete / İçerik motoru çalışması tamamlanmadı: {reason}; files / dosya: {}, without result / sonuçsuz: {}",
                run.files_requested, run.files_without_result
            ));
        }
        if run.temp_cleanup_failed {
            self.content_engine.log(
                "Temporary engine files could not be removed / Geçici motor dosyaları silinemedi",
            );
        }
    }

    fn engine_report(&self, engine: EngineUse) -> EngineReport {
        let status = engine.trouble.unwrap_or(EngineStatus::Ran);
        let identity = engine
            .identity
            .map(|identity| identity_response(&identity, self.hold.generation()));
        match identity {
            Some(identity) => EngineReport {
                id: identity.id,
                program_version: Some(identity.program_version),
                signature_sources: identity.signature_sources,
                signature_generation: identity.signature_generation,
                signatures_built_at: identity.signatures_built_at,
                status,
            },
            None => EngineReport {
                id: EngineId::Clamav,
                program_version: None,
                signature_sources: Vec::new(),
                signature_generation: None,
                signatures_built_at: None,
                status,
            },
        }
    }

    pub(crate) fn report(
        &self,
        listing: &Listing,
        tally: Tally,
        engine: EngineUse,
    ) -> Result<ResponseEnvelope, ErrorCode> {
        let content_engine = self.engine_report(engine);
        let content_status = content_engine.status;
        let scan_notes = tally.notes(listing);
        let mut response = ScanReportResponse {
            target: display_path(&listing.target),
            scope: tally.scope,
            places: tally.places,
            entries_without_effect: Vec::new(),
            database_version: self.database.version.clone(),
            database_release_sequence: self.database.release_sequence,
            database_package_sha256: self.database.package_sha256.clone(),
            signature_count: self.database.signature_count,
            files_seen: tally.files_seen,
            files_scanned: tally.files_scanned,
            bytes_scanned: tally.bytes_scanned,
            engines: vec![hash_engine_report(self.database), content_engine],
            coverage_counts: tally.counts,
            overall_coverage: OverallCoverage::Incomplete,
            findings: Vec::new(),
            coverage_issues: Vec::new(),
            scan_notes,
            file_list_complete: listing.stopped_by.is_none(),
            actions: Vec::new(),
            action_policy: ActionPolicy::ReportOnly,
            report_truncated: false,
        };

        let mut room = Room::for_report(self.request_id, &response, self.max_reported_entries)?;
        // Findings come first: a long list of gaps must not push one out.
        for finding in tally.findings.entries {
            room.add(&mut response.findings, finding);
        }
        for issue in &listing.issues {
            room.add(
                &mut response.coverage_issues,
                nazar_issue(&issue.path, walker_code(issue.code)),
            );
        }
        for issue in tally.issues.entries {
            room.add(&mut response.coverage_issues, issue);
        }
        for entry in tally.entries_without_effect {
            room.add(&mut response.entries_without_effect, entry);
        }
        response.report_truncated = room.truncated
            || tally.truncated
            || tally.findings.cut
            || tally.issues.cut
            || listing.issues_cut;
        response.overall_coverage = overall_coverage(
            &tally.counts,
            content_status,
            &response.scan_notes,
            !listing.issues.is_empty() || tally.other_gap || response.report_truncated,
        );
        // Most of the computer had no part in it, however well the rest went.
        if response.scope == ScanScope::Quick
            && response.overall_coverage == OverallCoverage::NoKnownGap
        {
            response.overall_coverage = OverallCoverage::Unverified;
        }
        Ok(completed(self.request_id, response))
    }
}

/// The counts of the report, and the entries that can still find room in it. The records of a part
/// are dropped when it is done, so a scan of any size needs the memory of its list and of one part.
pub(crate) struct Tally {
    pub(crate) scope: ScanScope,
    /// Of a quick scan.
    pub(crate) places: Vec<QuickPlaceReport>,
    pub(crate) entries_without_effect: Vec<String>,
    /// What only a quick scan has to say.
    pub(crate) more_notes: Vec<ScanNoteResponse>,
    /// Something could not be looked at that is in none of the counts.
    pub(crate) other_gap: bool,
    counts: CoverageCounts,
    pub(crate) files_seen: u64,
    files_scanned: u64,
    bytes_scanned: u64,
    cloud_only_files: u64,
    pub(crate) ran_out_of_time: bool,
    pub(crate) not_reached: u64,
    engine_stopped: u64,
    saw_other_signatures: bool,
    signatures_changed: u64,
    findings: Kept<FindingResponse>,
    pub(crate) issues: Kept<CoverageIssueResponse>,
    truncated: bool,
}

impl Tally {
    pub(crate) fn new(listing: &Listing, max_entries: usize) -> Self {
        // The files that were listed but cannot be opened by their name.
        let unnamed = listing.files_seen - listing.files.len() as u64;
        Self {
            scope: ScanScope::Place,
            places: Vec::new(),
            entries_without_effect: Vec::new(),
            more_notes: Vec::new(),
            other_gap: false,
            counts: CoverageCounts {
                not_examined: unnamed,
                ..CoverageCounts::default()
            },
            files_seen: listing.files_seen,
            files_scanned: 0,
            bytes_scanned: 0,
            cloud_only_files: listing.cloud_only_files,
            ran_out_of_time: listing.stopped_by == Some(ListingLimit::Time),
            not_reached: 0,
            engine_stopped: 0,
            saw_other_signatures: false,
            signatures_changed: 0,
            findings: Kept::new(max_entries),
            issues: Kept::new(max_entries),
            truncated: false,
        }
    }

    fn place(&mut self, place: Option<QuickPlace>) -> Option<&mut QuickPlaceReport> {
        let place = place?;
        self.places.iter_mut().find(|report| report.place == place)
    }

    fn count(&mut self, place: Option<QuickPlace>, class: CoverageClass, files: u64) {
        let add = |counts: &mut CoverageCounts| {
            *match class {
                CoverageClass::Examined => &mut counts.examined,
                CoverageClass::StructureVerified => &mut counts.structure_verified,
                CoverageClass::CoverageUnverified => &mut counts.coverage_unverified,
                CoverageClass::PartiallyExamined => &mut counts.partially_examined,
                CoverageClass::NotExamined => &mut counts.not_examined,
            } += files;
        };
        add(&mut self.counts);
        if let Some(report) = self.place(place) {
            add(&mut report.counts);
        }
    }

    /// A file that is examined a second time has its findings only once.
    pub(crate) fn keep_findings(&mut self, record: &FileRecord) {
        for (engine_id, rule_name) in &record.rules {
            let finding = FindingResponse {
                path: display_path(&record.file.path),
                sha256: record.file.sha256.clone(),
                engine_id: *engine_id,
                rule_name: rule_name.clone(),
            };
            if !self.findings.entries.contains(&finding) {
                self.findings.add(finding);
            }
        }
    }

    fn add(&mut self, record: FileRecord) {
        self.keep_findings(&record);
        self.files_scanned += 1;
        self.bytes_scanned = self.bytes_scanned.saturating_add(record.file.bytes);
        self.count(record.place, record.class, 1);
        for (source, code) in &record.issues {
            self.issues.add(CoverageIssueResponse {
                path: display_path(&record.file.path),
                source: *source,
                code: *code,
            });
        }
    }

    /// Of a part that the time stopped only the findings are worth telling. The files are counted
    /// together, without a line for each.
    pub(crate) fn stopped(&mut self, stopped: Stopped) {
        for mut record in stopped.records {
            record.issues.clear();
            record.lower(CoverageClass::NotExamined);
            self.not_reached(record.place, 1);
            self.add(record);
        }
        for waiting in stopped.unread {
            self.out_of_time(1, waiting.place);
        }
        self.ran_out_of_time = true;
    }

    fn not_reached(&mut self, place: Option<QuickPlace>, files: u64) {
        self.ran_out_of_time = true;
        self.not_reached += files;
        if let Some(report) = self.place(place) {
            report.not_reached += files;
        }
    }

    /// Files that nobody read because the time was over.
    pub(crate) fn out_of_time(&mut self, files: u64, place: Option<QuickPlace>) {
        self.not_reached(place, files);
        self.count(place, CoverageClass::NotExamined, files);
    }

    fn unread(&mut self, path: &Path, place: Option<QuickPlace>, code: CoverageIssueCode) {
        self.count(place, CoverageClass::NotExamined, 1);
        self.issues.add(nazar_issue(path, code));
    }

    /// A listed file that the provider took away since.
    fn only_in_the_cloud(&mut self, place: Option<QuickPlace>) {
        self.files_seen -= 1;
        self.cloud_only_files += 1;
        if let Some(report) = self.place(place) {
            report.cloud_only += 1;
        }
    }

    /// The same after it was read. What was found in it stays true.
    fn now_only_in_the_cloud(&mut self, record: FileRecord) {
        self.keep_findings(&record);
        self.only_in_the_cloud(record.place);
    }

    fn notes(&self, listing: &Listing) -> Vec<ScanNoteResponse> {
        use ScanNoteCode::*;
        let at_limit = listing.stopped_by == Some(ListingLimit::Files);
        let file_limit = at_limit.then_some(listing.files_seen);
        let time_limit = self.ran_out_of_time.then_some(self.not_reached);
        let other_signatures = self.saw_other_signatures.then_some(self.signatures_changed);
        let some = |count: u64| (count > 0).then_some(count);
        [
            (TimeLimit, time_limit),
            (FileLimit, file_limit),
            (EngineStopped, some(self.engine_stopped)),
            (SignaturesChanged, other_signatures),
            (CloudOnlyFiles, some(self.cloud_only_files)),
            (CloudOnlyFolders, some(listing.cloud_only_folders)),
        ]
        .into_iter()
        .filter_map(|(code, count)| count.map(|count| ScanNoteResponse { code, count }))
        .chain(self.more_notes.iter().copied())
        .collect()
    }
}

/// Entries for the report, no more than could fit into it.
pub(crate) struct Kept<T> {
    entries: Vec<T>,
    max_entries: usize,
    bytes: usize,
    cut: bool,
}

impl<T: Serialize> Kept<T> {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: Vec::new(),
            max_entries,
            bytes: MAX_FRAME_BYTES,
            cut: false,
        }
    }

    pub(crate) fn add(&mut self, entry: T) {
        match encoded_size(&entry).and_then(|size| self.bytes.checked_sub(size)) {
            Some(left) if self.entries.len() < self.max_entries => {
                self.bytes = left;
                self.entries.push(entry);
            }
            _ => self.cut = true,
        }
    }
}

pub(crate) fn nazar_issue(path: &Path, code: CoverageIssueCode) -> CoverageIssueResponse {
    CoverageIssueResponse {
        path: display_path(path),
        source: CoverageSource::Nazar,
        code,
    }
}

/// Keeps the report within the entry limit and within one frame.
struct Room {
    bytes: usize,
    entries: usize,
    truncated: bool,
}

impl Room {
    fn for_report(
        request_id: &str,
        empty: &ScanReportResponse,
        entries: usize,
    ) -> Result<Self, ErrorCode> {
        let used = encoded_size(&completed(request_id, empty.clone()))
            .and_then(|size| size.checked_add(FRAME_RESERVE_BYTES))
            .ok_or(ErrorCode::ScanFailed)?;
        Ok(Self {
            bytes: MAX_FRAME_BYTES
                .checked_sub(used)
                .ok_or(ErrorCode::ScanFailed)?,
            entries,
            truncated: false,
        })
    }

    fn add<T: Serialize>(&mut self, list: &mut Vec<T>, entry: T) {
        if self.entries > 0
            // One byte for the comma.
            && let Some(size) = encoded_size(&entry).map(|size| size + 1)
            && size <= self.bytes
        {
            self.bytes -= size;
            self.entries -= 1;
            list.push(entry);
        } else {
            self.truncated = true;
        }
    }
}

fn encoded_size<T: Serialize>(value: &T) -> Option<usize> {
    serde_json::to_vec(value).ok().map(|bytes| bytes.len())
}

fn completed(request_id: &str, report: ScanReportResponse) -> ResponseEnvelope {
    ResponseEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id: request_id.to_owned(),
        response: AgentResponse::ScanCompleted(report),
    }
}

fn overall_coverage(
    counts: &CoverageCounts,
    content_engine: EngineStatus,
    notes: &[ScanNoteResponse],
    other_gap: bool,
) -> OverallCoverage {
    // What was left alone on purpose.
    let is_choice = |note: &ScanNoteResponse| {
        matches!(
            note.code,
            ScanNoteCode::CloudOnlyFiles
                | ScanNoteCode::CloudOnlyFolders
                | ScanNoteCode::OtherKind
                | ScanNoteCode::UnseenPrograms
        )
    };
    let other_gap = other_gap || !notes.iter().all(is_choice);
    let engine_missing = !matches!(
        content_engine,
        EngineStatus::Ran | EngineStatus::NotConfigured
    );
    if counts.not_examined > 0 || counts.partially_examined > 0 || other_gap || engine_missing {
        OverallCoverage::Incomplete
    } else if counts.coverage_unverified > 0
        || content_engine == EngineStatus::NotConfigured
        || !notes.is_empty()
    {
        OverallCoverage::Unverified
    } else {
        OverallCoverage::NoKnownGap
    }
}

/// Judges a run. A properly ended run whose only complaint is about single, named files did its
/// job; anything less than that is not a completed run.
fn engine_status(run: &RunReport, outcomes: &[Vec<FileOutcome>]) -> EngineStatus {
    let accounted = run.identity.is_some()
        && !outcomes
            .iter()
            .flatten()
            .any(|outcome| *outcome == FileOutcome::Error(FileErrorCode::NoResult));
    let complaint_named = outcomes.iter().flatten().any(|outcome| {
        matches!(
            outcome,
            FileOutcome::Coverage(_)
                | FileOutcome::Error(
                    FileErrorCode::Unreadable | FileErrorCode::Skipped | FileErrorCode::EngineError
                )
        )
    });
    match &run.status {
        RunStatus::Complete if accounted => EngineStatus::Ran,
        RunStatus::Incomplete(IncompleteReason::EngineFailed(EngineFailure::ReportedErrors))
            if accounted && complaint_named =>
        {
            EngineStatus::Ran
        }
        RunStatus::Incomplete(IncompleteReason::TimedOut) => EngineStatus::TimedOut,
        RunStatus::Incomplete(
            IncompleteReason::EngineUnavailable(_)
            | IncompleteReason::EngineFilesNotTrusted
            | IncompleteReason::VersionMismatch,
        ) => EngineStatus::Unavailable,
        RunStatus::Complete | RunStatus::Incomplete(_) => EngineStatus::Failed,
    }
}

fn inspect_structure(limits: &EngineLimits, record: &mut FileRecord) {
    use CoverageClass::{CoverageUnverified, PartiallyExamined, StructureVerified};
    const NAZAR: CoverageSource = CoverageSource::Nazar;

    let opened = File::open(&record.file.path).and_then(|file| {
        let length = file.metadata()?.len();
        Ok((file, length))
    });
    let Ok((mut file, length)) = opened else {
        record.gap(
            CoverageUnverified,
            NAZAR,
            CoverageIssueCode::InspectionFailed,
        );
        return;
    };
    match classify(&mut file, length) {
        Ok(FileKind::Plain) => {}
        Ok(FileKind::EmbeddedArchive) => {
            record.gap(
                CoverageUnverified,
                NAZAR,
                CoverageIssueCode::EmbeddedArchive,
            );
        }
        Ok(FileKind::Other(OtherContainer::Rar4 | OtherContainer::Rar5)) => record.gap(
            PartiallyExamined,
            NAZAR,
            CoverageIssueCode::UnsupportedContainer,
        ),
        // No entry in the issue list: ordinary PDF files would fill it and cut the report.
        Ok(FileKind::Other(_)) => record.lower(CoverageUnverified),
        Ok(FileKind::Zip) => {
            let options = ZipOptions {
                limits: limits.clone(),
                ..ZipOptions::default()
            };
            match inspect_zip(&mut file, length, &options) {
                ZipCoverage::NoStructuralGap(_) => record.lower(StructureVerified),
                ZipCoverage::Gaps { gaps, .. } => {
                    for gap in gaps {
                        record.gap(PartiallyExamined, NAZAR, gap_code(gap.reason));
                    }
                }
                ZipCoverage::CouldNotInspect(InspectError::Damaged(_)) => {
                    record.gap(PartiallyExamined, NAZAR, CoverageIssueCode::DamagedArchive);
                }
                ZipCoverage::CouldNotInspect(
                    InspectError::BudgetExceeded(_) | InspectError::Io(_),
                ) => record.gap(
                    CoverageUnverified,
                    NAZAR,
                    CoverageIssueCode::InspectionFailed,
                ),
            }
        }
        Err(_) => record.gap(
            CoverageUnverified,
            NAZAR,
            CoverageIssueCode::InspectionFailed,
        ),
    }
}

fn gap_code(reason: GapReason) -> CoverageIssueCode {
    match reason {
        GapReason::EncryptedEntry | GapReason::EncryptedCentralDirectory => {
            CoverageIssueCode::EncryptedContent
        }
        GapReason::Zip64Entry | GapReason::Zip64EndRecord => CoverageIssueCode::Zip64Entry,
        GapReason::UnsupportedMethod => CoverageIssueCode::UnsupportedCompression,
        GapReason::EntrySizeLimitExceeded
        | GapReason::ArchiveSizeLimitExceeded
        | GapReason::TotalSizeLimitExceeded
        | GapReason::FileCountLimitExceeded => CoverageIssueCode::LimitExceeded,
        GapReason::LocalHeaderMismatch
        | GapReason::EntryOutOfBounds
        | GapReason::OverlappingEntry
        | GapReason::UnaccountedData
        | GapReason::MalformedExtraField
        | GapReason::MultiDisk
        | GapReason::EntryCountMismatch
        | GapReason::CentralDirectoryOffsetMismatch
        | GapReason::AmbiguousEndRecord
        | GapReason::DataBeforeFirstEntry
        | GapReason::DataAfterEndRecord => CoverageIssueCode::InconsistentArchive,
    }
}

fn coverage_code(code: &CoverageCode) -> CoverageIssueCode {
    match code {
        CoverageCode::EncryptedContent { .. } => CoverageIssueCode::EncryptedContent,
        CoverageCode::LimitExceeded { .. } => CoverageIssueCode::LimitExceeded,
        CoverageCode::Interrupted => CoverageIssueCode::EngineInterrupted,
    }
}

fn error_code(code: FileErrorCode) -> CoverageIssueCode {
    match code {
        FileErrorCode::NoResult => CoverageIssueCode::EngineNoResult,
        FileErrorCode::Unreadable => CoverageIssueCode::Unreadable,
        FileErrorCode::NotARegularFile => CoverageIssueCode::UnsupportedFileType,
        FileErrorCode::UnsupportedPath => CoverageIssueCode::UnsupportedPath,
        FileErrorCode::DuplicatePath | FileErrorCode::Skipped => CoverageIssueCode::EngineSkipped,
        FileErrorCode::EngineError => CoverageIssueCode::EngineError,
    }
}

fn walker_code(code: WalkerIssue) -> CoverageIssueCode {
    match code {
        WalkerIssue::AdditionalStreams => CoverageIssueCode::AdditionalStreams,
        WalkerIssue::DepthLimitReached => CoverageIssueCode::DepthLimitReached,
        WalkerIssue::EntryUnavailable => CoverageIssueCode::EntryUnavailable,
        WalkerIssue::LinkOrReparsePointSkipped => CoverageIssueCode::LinkOrReparsePointSkipped,
        WalkerIssue::MetadataUnavailable => CoverageIssueCode::MetadataUnavailable,
        WalkerIssue::UnsupportedFileType => CoverageIssueCode::UnsupportedFileType,
        WalkerIssue::UnsupportedName => CoverageIssueCode::UnsupportedPath,
    }
}
