//! The history of scans on this computer: every end of a scan is written down, unless the person
//! has switched that off.
//! Bu bilgisayardaki taramaların geçmişi: kişi kapatmadıkça taramanın her sonu yazılır.
//!
//! A thread of its own does the writing, so that neither a scan nor its cancellation ever waits
//! for the disk. The records hold file paths. They stay on this computer, and nothing of them,
//! no path and no error that could name one, goes into a log or into an answer about a failure.

mod store;
#[cfg(test)]
pub(crate) mod tests;

use serde::Serialize;
use std::{
    collections::{HashMap, HashSet},
    fmt,
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, mpsc},
    thread,
    time::Duration,
};
use tauri::AppHandle;

use crate::{
    agent_runtime::{ScanCommandResult, ScanTarget},
    database_runtime::{DatabaseTrustModeDto, scan_history_root},
};
use nazar_protocol::{
    EngineId, EngineStatus, OverallCoverage, ScanNoteResponse, ScanReportResponse, ScanScope,
};
pub(crate) use store::clock;
use store::{Claim, Content, Folder, Record, RecordId, RecordState, Removal, Seen};

type Root = Box<dyn Fn() -> Result<PathBuf, String> + Send + Sync>;

/// What became of the record of a scan that has ended.
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HistoryOutcome {
    Saved,
    NotSaved,
    /// Saving is switched off.
    Off,
}

/// Several windows of the program share the folder, so nothing of its content is remembered here.
#[derive(Clone)]
pub struct ScanHistory {
    shared: Arc<Shared>,
    jobs: mpsc::Sender<Job>,
    /// Taken by the writing thread, which starts when the place of the folder is known.
    queue: Arc<Mutex<Option<mpsc::Receiver<Job>>>>,
}

#[derive(Default)]
struct Shared {
    root: OnceLock<Root>,
    /// Switched off here, but the setting could not be written. Counts until it is switched on.
    switched_off: Mutex<bool>,
}

enum Job {
    Begin(Arc<HistoryTicket>),
    End(Arc<HistoryTicket>, Box<Record>),
    /// Answered when everything before it is done.
    Settle(mpsc::Sender<()>),
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One scan on its way into the history.
pub struct HistoryTicket {
    id: RecordId,
    begun: Record,
    jobs: mpsc::Sender<Job>,
    progress: Mutex<Progress>,
    changed: Condvar,
}

#[derive(Default, Clone, Copy)]
struct Progress {
    /// There is a record of this scan.
    recorded: bool,
    outcome: Option<HistoryOutcome>,
}

impl fmt::Debug for HistoryTicket {
    /// Without the path.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "HistoryTicket({})", self.id)
    }
}

impl fmt::Debug for ScanHistory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ScanHistory")
    }
}

impl HistoryTicket {
    /// To be called once, with exactly what the interface is told; `None` for a scan that failed
    /// without a result. `at` is the time of the end in seconds since 1970. Only hands it over.
    pub fn end(self: &Arc<Self>, at: u64, result: Option<ScanCommandResult>) {
        let record = Box::new(self.begun.ended(at, result));
        if self.jobs.send(Job::End(Arc::clone(self), record)).is_err() {
            self.settle(HistoryOutcome::NotSaved);
        }
    }

    pub fn id(&self) -> Option<String> {
        locked(&self.progress).recorded.then(|| self.id.to_string())
    }

    pub fn outcome(&self) -> Option<HistoryOutcome> {
        locked(&self.progress).outcome
    }

    /// Waits until the end is written or `limit` is over.
    pub fn wait(&self, limit: Duration) {
        drop(
            self.changed
                .wait_timeout_while(locked(&self.progress), limit, |progress| {
                    progress.outcome.is_none()
                }),
        );
    }

    fn settle(&self, outcome: HistoryOutcome) {
        *locked(&self.progress) = Progress {
            recorded: outcome == HistoryOutcome::Saved,
            outcome: Some(outcome),
        };
        self.changed.notify_all();
    }
}

impl Default for ScanHistory {
    fn default() -> Self {
        let (jobs, queue) = mpsc::channel();
        Self {
            shared: Arc::default(),
            jobs,
            queue: Arc::new(Mutex::new(Some(queue))),
        }
    }
}

impl ScanHistory {
    /// Only the first call counts.
    pub fn open(&self, app: &AppHandle) {
        let app = app.clone();
        self.open_at(move || scan_history_root(&app));
    }

    /// `root` is asked at every step: it makes the folder when it is missing and refuses a link.
    pub(crate) fn open_at(
        &self,
        root: impl Fn() -> Result<PathBuf, String> + Send + Sync + 'static,
    ) {
        let Some(queue) = locked(&self.queue).take() else {
            return;
        };
        let _ = self.shared.root.set(Box::new(root));
        let shared = Arc::clone(&self.shared);
        // Without the thread nobody takes the jobs, and every scan learns that it is not saved.
        let _ = thread::Builder::new()
            .name("nazar-scan-history".to_owned())
            .spawn(move || shared.write_down(&queue));
    }

    /// A scan starts. Only hands it over.
    pub fn begin(
        &self,
        target: &ScanTarget,
        development_fixture: bool,
    ) -> Option<Arc<HistoryTicket>> {
        let id = RecordId::random()?;
        let ticket = Arc::new(HistoryTicket {
            begun: Record {
                id: id.to_string(),
                program_version: env!("CARGO_PKG_VERSION").to_owned(),
                state: RecordState::Begun,
                started_at: clock(),
                ended_at: None,
                scope: target.scope(),
                selected_path: target.path(),
                development_fixture,
                result: None,
            },
            id,
            jobs: self.jobs.clone(),
            progress: Mutex::default(),
            changed: Condvar::new(),
        });
        let _ = self.jobs.send(Job::Begin(Arc::clone(&ticket)));
        Some(ticket)
    }

    /// Before the program ends: waits for what is still to be written, but not for ever.
    pub fn settle(&self, limit: Duration) {
        let (answer, answered) = mpsc::channel();
        if locked(&self.queue).is_none() && self.jobs.send(Job::Settle(answer)).is_ok() {
            let _ = answered.recv_timeout(limit);
        }
    }
}

impl Shared {
    fn folder(&self) -> Option<Folder> {
        self.root.get()?().ok().map(Folder::new)
    }

    /// The setting is read anew each time: another window may have changed it.
    fn is_saving(&self, folder: &Folder) -> bool {
        !*locked(&self.switched_off) && folder.is_saving()
    }

    fn write_down(&self, jobs: &mpsc::Receiver<Job>) {
        let mut claims = HashMap::new();
        if let Some(folder) = self.folder() {
            folder.tidy();
            folder.prune(clock(), None);
        }
        for job in jobs {
            match job {
                Job::Begin(ticket) => {
                    if let Some(claim) = self.write_begin(&ticket) {
                        claims.insert(ticket.id.clone(), claim);
                        locked(&ticket.progress).recorded = true;
                    }
                }
                Job::End(ticket, record) => {
                    self.write_end(&ticket, &record, claims.remove(&ticket.id));
                }
                Job::Settle(answer) => {
                    let _ = answer.send(());
                }
            }
        }
    }

    /// Without a record of the beginning the end is still written.
    fn write_begin(&self, ticket: &HistoryTicket) -> Option<Claim> {
        let folder = self.folder().filter(|folder| self.is_saving(folder))?;
        let claim = folder.claim(&ticket.id).ok()?;
        if claim.write(&ticket.begun).is_err() {
            claim.withdraw();
            return None;
        }
        Some(claim)
    }

    /// The setting at the end of the scan decides. A scan that is not saved leaves no record of
    /// its beginning either: it would look interrupted.
    fn write_end(&self, ticket: &HistoryTicket, record: &Record, begun: Option<Claim>) {
        let folder = self.folder();
        let (outcome, claim) = match &folder {
            None => (HistoryOutcome::NotSaved, begun),
            Some(folder) if !self.is_saving(folder) => (HistoryOutcome::Off, begun),
            Some(folder) => {
                let claim = begun.or_else(|| folder.claim(&ticket.id).ok());
                let written = claim
                    .as_ref()
                    .is_some_and(|claim| claim.write(record).is_ok());
                let outcome = if written {
                    HistoryOutcome::Saved
                } else {
                    HistoryOutcome::NotSaved
                };
                (outcome, claim)
            }
        };
        ticket.settle(outcome);
        match claim {
            Some(claim) if outcome == HistoryOutcome::Saved => claim.release(),
            Some(claim) => claim.withdraw(),
            None => {}
        }
        if let Some(folder) = folder {
            let written = (outcome == HistoryOutcome::Saved).then_some(&ticket.id);
            folder.prune(clock(), written);
        }
    }

    fn list(&self) -> ScanHistoryDto {
        let folder = self.folder();
        let list = folder.as_ref().and_then(|folder| folder.list(clock()).ok());
        ScanHistoryDto {
            saving: folder.map_or_else(
                || !*locked(&self.switched_off),
                |folder| self.is_saving(&folder),
            ),
            keep_days: store::KEEP_DAYS,
            keep_scans: store::KEEP_SCANS,
            available: list.is_some(),
            entries: list
                .unwrap_or_default()
                .iter()
                .map(ScanHistoryEntry::new)
                .collect(),
        }
    }

    fn record(&self, id: &str) -> Result<ScanRecordDto, ScanHistoryError> {
        let id = RecordId::parse(id).ok_or(ScanHistoryError::NotFound)?;
        let folder = self.folder().ok_or(ScanHistoryError::Unreadable)?;
        let seen = folder.look_at(&id).ok_or(ScanHistoryError::NotFound)?;
        let entry = ScanHistoryEntry::new(&seen);
        match seen.content {
            Content::Record(record) => Ok(ScanRecordDto {
                entry,
                result: record.result,
            }),
            Content::Damaged | Content::Refused => Err(ScanHistoryError::Unreadable),
        }
    }

    fn delete(&self, id: &str) -> Result<(), ScanHistoryError> {
        let id = RecordId::parse(id).ok_or(ScanHistoryError::NotFound)?;
        let folder = self.folder().ok_or(ScanHistoryError::NotDeleted)?;
        match folder.remove(&id) {
            Removal::Removed => Ok(()),
            Removal::NotThere => Err(ScanHistoryError::NotFound),
            Removal::Held => Err(ScanHistoryError::InUse),
            Removal::Failed => Err(ScanHistoryError::NotDeleted),
        }
    }

    fn delete_all(&self) -> Result<ScanHistoryDeletion, ScanHistoryError> {
        self.folder()
            .and_then(|folder| folder.remove_all(clock()).ok())
            .map(|(deleted, remaining)| ScanHistoryDeletion { deleted, remaining })
            .ok_or(ScanHistoryError::NotDeleted)
    }

    /// Switched off counts at once, also when it cannot be written; the error then says that the
    /// next start of the program would find the old setting.
    fn set_saving(&self, saving: bool) -> Result<(), ScanHistoryError> {
        let mut switched_off = locked(&self.switched_off);
        let written = self
            .folder()
            .is_some_and(|folder| folder.set_saving(saving).is_ok());
        if written || !saving {
            *switched_off = !written;
        }
        written
            .then_some(())
            .ok_or(ScanHistoryError::SettingsNotSaved)
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanHistoryError {
    NotFound,
    Unreadable,
    /// The scan still runs.
    InUse,
    NotDeleted,
    SettingsNotSaved,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ScanHistoryState {
    Completed,
    CancelledByUser,
    TimedOut,
    AgentRejected,
    Failed,
    /// The program ended before the scan did.
    Interrupted,
    Running,
    /// Damaged or written by another version; nothing is said about the scan.
    Unreadable,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryDto {
    pub saving: bool,
    pub keep_days: u64,
    pub keep_scans: usize,
    /// `false` when the folder cannot be used; `entries` is then empty.
    pub available: bool,
    /// Newest first.
    pub entries: Vec<ScanHistoryEntry>,
}

/// Every time is in seconds since 1970.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryEntry {
    pub id: String,
    pub state: ScanHistoryState,
    pub started_at: Option<u64>,
    pub ended_at: Option<u64>,
    pub scope: ScanScope,
    /// Absent for a quick scan and for a record that cannot be read.
    pub selected_path: Option<String>,
    pub development_fixture: bool,
    pub database_trust_mode: Option<DatabaseTrustModeDto>,
    /// The version of the desktop that made the scan.
    pub program_version: Option<String>,
    /// Present only with a report.
    pub summary: Option<ScanSummaryDto>,
}

/// Numbers of the Agent's report, none of them judged anew.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanSummaryDto {
    pub scope: ScanScope,
    pub files_seen: u64,
    /// Only the class `examined`, not files whose content was not proven.
    pub examined: u64,
    pub coverage_unverified: u64,
    pub overall_coverage: OverallCoverage,
    pub coverage_issue_count: usize,
    pub finding_count: usize,
    /// Different paths among the findings.
    pub matched_files: usize,
    /// The three counts before this are then only lower limits.
    pub report_truncated: bool,
    /// Tells why nothing is `examined` when only hashes were compared. Absent when the report names
    /// no content engine.
    pub content_engine_status: Option<EngineStatus>,
    /// The limits that ended the scan, and the files that lie only in the cloud.
    pub scan_notes: Vec<ScanNoteResponse>,
    /// Whether `files_seen` are all files of the place.
    pub file_list_complete: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScanRecordDto {
    pub entry: ScanHistoryEntry,
    pub result: Option<ScanCommandResult>,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ScanHistoryDeletion {
    pub deleted: u64,
    pub remaining: u64,
}

impl ScanSummaryDto {
    fn new(report: &ScanReportResponse) -> Self {
        let paths: HashSet<_> = report.findings.iter().map(|it| &it.path).collect();
        Self {
            scope: report.scope,
            files_seen: report.files_seen,
            examined: report.coverage_counts.examined,
            coverage_unverified: report.coverage_counts.coverage_unverified,
            overall_coverage: report.overall_coverage,
            coverage_issue_count: report.coverage_issues.len(),
            finding_count: report.findings.len(),
            matched_files: paths.len(),
            report_truncated: report.report_truncated,
            content_engine_status: report
                .engines
                .iter()
                .find(|engine| engine.id == EngineId::Clamav)
                .map(|engine| engine.status),
            scan_notes: report.scan_notes.clone(),
            file_list_complete: report.file_list_complete,
        }
    }
}

impl ScanHistoryEntry {
    fn new(seen: &Seen) -> Self {
        let id = seen.id.to_string();
        let Content::Record(record) = &seen.content else {
            return Self {
                id,
                state: ScanHistoryState::Unreadable,
                started_at: None,
                ended_at: None,
                scope: ScanScope::Place,
                selected_path: None,
                development_fixture: false,
                database_trust_mode: None,
                program_version: None,
                summary: None,
            };
        };
        let result = record.result.as_ref();
        Self {
            id,
            state: match record.state {
                RecordState::Begun if seen.held => ScanHistoryState::Running,
                RecordState::Begun => ScanHistoryState::Interrupted,
                RecordState::Completed => ScanHistoryState::Completed,
                RecordState::CancelledByUser => ScanHistoryState::CancelledByUser,
                RecordState::TimedOut => ScanHistoryState::TimedOut,
                RecordState::AgentRejected => ScanHistoryState::AgentRejected,
                RecordState::Failed => ScanHistoryState::Failed,
            },
            started_at: Some(record.started_at),
            ended_at: record.ended_at,
            scope: record.scope,
            selected_path: record.selected_path.clone(),
            development_fixture: record.development_fixture,
            database_trust_mode: result.and_then(|result| result.database_trust_mode),
            program_version: Some(record.program_version.clone()),
            summary: result
                .and_then(|result| result.report.as_deref())
                .map(ScanSummaryDto::new),
        }
    }
}

#[tauri::command]
pub async fn get_scan_history(
    app: AppHandle,
    history: tauri::State<'_, ScanHistory>,
) -> Result<ScanHistoryDto, ScanHistoryError> {
    history.open(&app);
    Ok(history.shared.list())
}

#[tauri::command]
pub async fn get_scan_record(
    id: String,
    app: AppHandle,
    history: tauri::State<'_, ScanHistory>,
) -> Result<ScanRecordDto, ScanHistoryError> {
    history.open(&app);
    history.shared.record(&id)
}

#[tauri::command]
pub async fn delete_scan_record(
    id: String,
    app: AppHandle,
    history: tauri::State<'_, ScanHistory>,
) -> Result<(), ScanHistoryError> {
    history.open(&app);
    history.shared.delete(&id)
}

#[tauri::command]
pub async fn delete_scan_history(
    app: AppHandle,
    history: tauri::State<'_, ScanHistory>,
) -> Result<ScanHistoryDeletion, ScanHistoryError> {
    history.open(&app);
    history.shared.delete_all()
}

#[tauri::command]
pub async fn set_scan_history_saving(
    saving: bool,
    app: AppHandle,
    history: tauri::State<'_, ScanHistory>,
) -> Result<(), ScanHistoryError> {
    history.open(&app);
    history.shared.set_saving(saving)
}
