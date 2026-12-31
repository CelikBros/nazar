//! What happens to the files the walker selected: structure check, content engine, comparison
//! with the recorded state, and the report.
//! Seçilen dosyalara yapılanlar: yapı denetimi, içerik motoru, kayıtlı durumla karşılaştırma, rapor.
//!
//! A file starts as `examined` and every observation can only make it worse. Whatever has no
//! proof of examination ends as `not_examined`; without a content engine that is ready no file is
//! better than `coverage_unverified`.

use crate::content_engine::{
    Availability, ContentEngine, ScanHold, check_control, identity_response,
};
use crate::{DatabaseIdentity, display_path, hash_engine_report};
use nazar_core::{
    CancellationToken, ExtraStreams, FileStamp, ScanIssueCode as WalkerIssue, ScanReport,
    ScannedFile,
};
use nazar_coverage::{
    EngineLimits, FileKind, GapReason, InspectError, OtherContainer, ZipCoverage, ZipOptions,
    classify, inspect_zip,
};
use nazar_engine::{
    CoverageCode, EngineFailure, FileErrorCode, FileOutcome, IncompleteReason, RunReport,
    RunStatus, ScanEngine, ScanRequest,
};
use nazar_protocol::{
    ActionPolicy, AgentResponse, CoverageCounts, CoverageIssueCode, CoverageIssueResponse,
    CoverageSource, EngineId, EngineReport, EngineStatus, ErrorCode, FindingResponse,
    MAX_FRAME_BYTES, OverallCoverage, PROTOCOL_VERSION, ResponseEnvelope, ScanReportResponse,
};
use serde::Serialize;
use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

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

pub(crate) struct Examination<'a> {
    pub(crate) request_id: &'a str,
    pub(crate) database: &'a DatabaseIdentity,
    pub(crate) content_engine: &'a ContentEngine,
    pub(crate) hold: &'a ScanHold,
    pub(crate) cancellation: &'a CancellationToken,
    pub(crate) deadline: Instant,
    pub(crate) max_reported_entries: usize,
    /// Told which file is being worked on.
    pub(crate) on_file: &'a (dyn Fn(&Path) + Sync),
}

/// What is known about one file.
#[derive(Debug)]
struct FileRecord {
    class: CoverageClass,
    issues: Vec<(CoverageSource, CoverageIssueCode)>,
    rules: Vec<(EngineId, String)>,
}

impl FileRecord {
    fn new(file: &ScannedFile) -> Self {
        Self {
            class: CoverageClass::Examined,
            issues: Vec::new(),
            rules: file
                .threat
                .iter()
                .map(|threat| (EngineId::NazarHash, threat.threat_name.clone()))
                .collect(),
        }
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

impl Examination<'_> {
    pub(crate) fn run(&self, mut walked: ScanReport) -> Result<ResponseEnvelope, ErrorCode> {
        let mut records = Vec::with_capacity(walked.files.len());
        for file in &walked.files {
            self.next_file(&file.path)?;
            let mut record = FileRecord::new(file);
            match file.extra_streams {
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
            inspect_structure(&file.path, self.content_engine.limits(), &mut record);
            records.push(record);
        }

        let (engine, findings_cut) = self.run_content_engine(&walked.files, &mut records)?;
        walked.report_truncated |= findings_cut;

        for (file, record) in walked.files.iter().zip(&mut records) {
            self.next_file(&file.path)?;
            if !FileStamp::read(&file.path).is_ok_and(|now| now == file.stamp) {
                record.gap(
                    CoverageClass::NotExamined,
                    CoverageSource::Nazar,
                    CoverageIssueCode::ChangedDuringScan,
                );
            }
        }
        self.report(walked, records, engine)
    }

    fn next_file(&self, path: &Path) -> Result<(), ErrorCode> {
        check_control(self.cancellation, self.deadline)?;
        (self.on_file)(path);
        Ok(())
    }

    /// The second value says that findings of the engine are missing in `records`.
    fn run_content_engine(
        &self,
        files: &[ScannedFile],
        records: &mut [FileRecord],
    ) -> Result<(EngineReport, bool), ErrorCode> {
        let without_run = |status| EngineReport {
            id: EngineId::Clamav,
            program_version: None,
            signature_sources: Vec::new(),
            signature_generation: None,
            signatures_built_at: None,
            status,
        };
        let engine: Arc<dyn ScanEngine> = match self.content_engine.wait_until_checked(
            self.hold,
            self.cancellation,
            self.deadline,
        )? {
            Availability::Ready(engine) => engine,
            missing => {
                // Comparing a hash says nothing about what is in a file.
                for record in records {
                    record.lower(CoverageClass::CoverageUnverified);
                }
                let status = match missing {
                    Availability::NotConfigured => EngineStatus::NotConfigured,
                    _ => EngineStatus::Unavailable,
                };
                return Ok((without_run(status), false));
            }
        };

        let request = ScanRequest {
            files: files.iter().map(|file| file.path.clone()).collect(),
            deadline: self.deadline,
            cancellation: self.cancellation.clone(),
        };
        let mut outcomes: Vec<Vec<FileOutcome>> = vec![Vec::new(); files.len()];
        let run = engine.scan(&request, &mut |result| {
            if let Some(received) = outcomes.get_mut(result.index) {
                (self.on_file)(&files[result.index].path);
                received.extend(result.outcomes);
            }
        });
        // A stopped scan has no report, whatever the engine managed to say before.
        check_control(self.cancellation, self.deadline)?;

        for (received, record) in outcomes.iter_mut().zip(records) {
            if received.is_empty() {
                received.push(FileOutcome::Error(FileErrorCode::NoResult));
            }
            for outcome in received.iter() {
                record.apply(outcome);
            }
        }
        let status = engine_status(&run, &outcomes);
        self.log_run(&run, status);
        if matches!(&run.status, RunStatus::Incomplete(reason) if reason.signatures_unusable()) {
            self.content_engine.load_failed(self.hold);
        }
        let report = match run.identity {
            Some(identity) => {
                let identity = identity_response(&identity, self.hold.generation());
                EngineReport {
                    id: identity.id,
                    program_version: Some(identity.program_version),
                    signature_sources: identity.signature_sources,
                    signature_generation: identity.signature_generation,
                    signatures_built_at: identity.signatures_built_at,
                    status,
                }
            }
            None => without_run(status),
        };
        Ok((report, run.findings_cut))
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

    fn report(
        &self,
        walked: ScanReport,
        records: Vec<FileRecord>,
        content_engine: EngineReport,
    ) -> Result<ResponseEnvelope, ErrorCode> {
        let mut counts = CoverageCounts::default();
        for record in &records {
            *match record.class {
                CoverageClass::Examined => &mut counts.examined,
                CoverageClass::StructureVerified => &mut counts.structure_verified,
                CoverageClass::CoverageUnverified => &mut counts.coverage_unverified,
                CoverageClass::PartiallyExamined => &mut counts.partially_examined,
                CoverageClass::NotExamined => &mut counts.not_examined,
            } += 1;
        }
        // Files the walker saw but could not read completely.
        counts.not_examined += walked.files_seen.saturating_sub(records.len() as u64);

        let content_status = content_engine.status;
        let walker_gap = !walked.issues.is_empty() || walked.report_truncated;
        let mut response = ScanReportResponse {
            target: display_path(&walked.target),
            database_version: self.database.version.clone(),
            database_release_sequence: self.database.release_sequence,
            database_package_sha256: self.database.package_sha256.clone(),
            signature_count: self.database.signature_count,
            files_seen: walked.files_seen,
            files_scanned: walked.files_scanned,
            bytes_scanned: walked.bytes_scanned,
            engines: vec![hash_engine_report(self.database), content_engine],
            coverage_counts: counts,
            overall_coverage: OverallCoverage::Incomplete,
            findings: Vec::new(),
            coverage_issues: Vec::new(),
            actions: Vec::new(),
            action_policy: ActionPolicy::ReportOnly,
            report_truncated: walked.report_truncated,
        };

        let mut room = Room::for_report(self.request_id, &response, self.max_reported_entries)?;
        // Findings come first: a long list of gaps must not push one out.
        for (file, record) in walked.files.iter().zip(&records) {
            for (engine_id, rule_name) in &record.rules {
                room.add(
                    &mut response.findings,
                    FindingResponse {
                        path: display_path(&file.path),
                        sha256: file.sha256.clone(),
                        engine_id: *engine_id,
                        rule_name: rule_name.clone(),
                    },
                );
            }
        }
        for issue in &walked.issues {
            room.add(
                &mut response.coverage_issues,
                CoverageIssueResponse {
                    path: display_path(&issue.path),
                    source: CoverageSource::Nazar,
                    code: walker_code(issue.code),
                },
            );
        }
        for (file, record) in walked.files.iter().zip(&records) {
            for (source, code) in &record.issues {
                room.add(
                    &mut response.coverage_issues,
                    CoverageIssueResponse {
                        path: display_path(&file.path),
                        source: *source,
                        code: *code,
                    },
                );
            }
        }
        response.report_truncated |= room.truncated;
        response.overall_coverage = overall_coverage(
            &counts,
            content_status,
            walker_gap || response.report_truncated,
        );
        Ok(completed(self.request_id, response))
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
    other_gap: bool,
) -> OverallCoverage {
    let engine_missing = !matches!(
        content_engine,
        EngineStatus::Ran | EngineStatus::NotConfigured
    );
    if counts.not_examined > 0 || counts.partially_examined > 0 || other_gap || engine_missing {
        OverallCoverage::Incomplete
    } else if counts.coverage_unverified > 0 || content_engine == EngineStatus::NotConfigured {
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

fn inspect_structure(path: &Path, limits: &EngineLimits, record: &mut FileRecord) {
    use CoverageClass::{CoverageUnverified, PartiallyExamined, StructureVerified};
    const NAZAR: CoverageSource = CoverageSource::Nazar;

    let opened = File::open(path).and_then(|file| {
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
        WalkerIssue::FileChanged => CoverageIssueCode::FileChanged,
        WalkerIssue::FileTooLarge => CoverageIssueCode::FileTooLarge,
        WalkerIssue::FileUnavailable => CoverageIssueCode::FileUnavailable,
        WalkerIssue::LinkOrReparsePointSkipped => CoverageIssueCode::LinkOrReparsePointSkipped,
        WalkerIssue::MetadataUnavailable => CoverageIssueCode::MetadataUnavailable,
        WalkerIssue::UnsupportedFileType => CoverageIssueCode::UnsupportedFileType,
        WalkerIssue::UnsupportedName => CoverageIssueCode::UnsupportedPath,
    }
}
