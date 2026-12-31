//! Signature updates: a store of verified generations and the official updater that fills it.
//! İmza güncellemeleri: doğrulanmış kuşakların deposu ve onu dolduran resmî güncelleyici.
//!
//! An update works on a copy. A generation becomes active only after the scanner itself has proved
//! that it can use it, and the switch is the replacement of one small file. Whatever happens
//! before that leaves the active generation as it was.
//!
//! ```text
//! store.lock              held by the one update that may run, also across Agents
//! active                  which generation is used
//! state                   highest versions, times, last failure, pauses, refused generations
//! freshclam.dat           identifier and wait time of the updater
//! locks/ID.lock           held shared by every scan that uses the generation
//! generations/ID/         mark, record (names, sizes, SHA-256, versions) and db/
//! staging-ID/             the same under generation/, while an update prepares it
//! ```
//!
//! No outcome is taken from the updater's word or exit code alone, see the updater module.
//! Nothing here holds the updater's identifier, a network address or a path in an outcome.

#[cfg(all(feature = "test-local-source", not(debug_assertions)))]
compile_error!("test-local-source is for tests only / yalnız testler içindir");

mod files;
mod generation;
mod pauses;
mod run;
mod store;
#[cfg(test)]
mod tests;
mod updater;

pub use generation::{DatabaseInfo, GenerationId};
pub use store::{GenerationGuard, SignatureStore};

use super::{
    ClamAvConfigError, ClamAvLimits, ENGINE_DIR_SETTING, EngineManifest, STORE_DIR_SETTING,
    TEMP_DIR_SETTING, directory_setting,
};
use std::any::Any;
use std::path::PathBuf;
use std::time::SystemTime;
use thiserror::Error;

/// Where the times of the store come from.
pub trait Clock: Send + Sync {
    fn now(&self) -> SystemTime;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Private directory of the store; made when it is missing.
    pub store_dir: PathBuf,
    /// Holds the scanner and, for updates, the updater.
    pub engine_dir: PathBuf,
    /// As in [`super::ClamAvConfig::temp_dir`].
    pub temp_dir: PathBuf,
    pub scanner: EngineManifest,
    /// See [`EngineManifest::pinned_updater`].
    pub updater: EngineManifest,
    pub scanner_limits: ClamAvLimits,
}

impl StoreConfig {
    /// Reads the directories from the environment and uses the manifests pinned in this crate.
    pub fn from_env() -> Result<Self, ClamAvConfigError> {
        let directory = |name| {
            let path = directory_setting(std::env::var_os::<&'static str>, name)?;
            if path.is_absolute() {
                Ok(path)
            } else {
                Err(ClamAvConfigError::NotAbsolute { name })
            }
        };
        let no_manifest = ClamAvConfigError::NoPinnedManifest;
        Ok(Self {
            engine_dir: directory(ENGINE_DIR_SETTING)?,
            store_dir: directory(STORE_DIR_SETTING)?,
            temp_dir: directory(TEMP_DIR_SETTING)?,
            scanner: EngineManifest::pinned().ok_or(no_manifest)?,
            updater: EngineManifest::pinned_updater().ok_or(ClamAvConfigError::NoPinnedManifest)?,
            scanner_limits: ClamAvLimits::default(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StoreError {
    #[error("store paths must be absolute / depo yolları mutlak olmalı")]
    NotAbsolute,
    #[error("signature store is unavailable / imza deposu kullanılamıyor")]
    Unavailable,
}

/// The generation a scan would use now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurrentGeneration {
    pub id: GenerationId,
    /// To be used as signature directory only through [`SignatureStore::acquire`].
    pub signature_dir: PathBuf,
    pub databases: Vec<DatabaseInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreStatus {
    pub current: Option<CurrentGeneration>,
    /// When it was last proved that nothing newer was offered than what is active. A proof for
    /// other signatures, such as those that were left on the way back, does not count.
    pub last_proven_check: Option<SystemTime>,
    /// When a generation was last activated by an update.
    pub last_success: Option<SystemTime>,
    pub last_failure: Option<(UpdateFailure, SystemTime)>,
    pauses: pauses::Pauses,
    /// The latest time the store has recorded, whatever it belongs to.
    latest_record: Option<u64>,
    /// What this instance had to repair or could not do since it was opened.
    pub notices: Vec<StoreNotice>,
}

impl StoreStatus {
    /// No update is started before this time. Counted from `now`, so that a clock that was set
    /// back cannot stop updates for long; that is why the answer is remembered.
    pub fn wait_until(&mut self, now: SystemTime) -> Option<SystemTime> {
        let now = store::to_seconds(now);
        self.pauses.settle(now);
        self.pauses.until(now).and_then(store::from_seconds)
    }

    pub fn clock_problem(&self, now: SystemTime) -> Option<ClockProblem> {
        let newest_build = self
            .current
            .iter()
            .flat_map(|current| &current.databases)
            .map(|database| database.built)
            .max();
        if newest_build.is_some_and(|built| now < built) {
            Some(ClockProblem::BeforeBuildDate)
        } else if self
            .latest_record
            .is_some_and(|time| store::to_seconds(now) < time)
        {
            Some(ClockProblem::RanBackwards)
        } else {
            None
        }
    }
}

/// Times and ages are not to be trusted. Updates still run, because no version is compared by time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockProblem {
    /// The clock is earlier than the time at which an active database was built.
    BeforeBuildDate,
    /// The clock is earlier than a time the store has recorded.
    RanBackwards,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreNotice {
    /// `active` was missing or damaged, or its generation was altered or refused; the newest
    /// other generation that verifies is used, if there is one.
    FellBack,
    /// The recorded times, the own wait and the refused generations are lost. The highest versions
    /// were taken from the generations that are left.
    StateLost,
    /// The state could not be written; the active generation is not affected.
    StateNotSaved,
    /// Something of an earlier run could not be removed.
    LeftoversRemain,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdatePhase {
    Checking,
    Downloading,
    WaitingForScan,
    Verifying,
    Activating,
}

/// What an update tells its caller and asks from it.
pub trait UpdateObserver {
    fn phase(&mut self, phase: UpdatePhase);

    /// Verification loads all signatures, which takes about 1 GB of memory. `None` lets it wait;
    /// it asks again until it gets a permit or is cancelled. The permit is dropped when the
    /// scanner has ended.
    fn verification_permit(&mut self) -> Option<Box<dyn Any>>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateReport {
    pub outcome: UpdateOutcome,
    /// Versions of the generation that is active after the run.
    pub databases: Vec<DatabaseInfo>,
    /// No further update is started before this time.
    pub wait_until: Option<SystemTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateOutcome {
    /// A newer generation was verified and activated.
    Updated {
        /// `false` when the server had announced a still newer version than it delivered.
        newest: bool,
    },
    /// Proved: nothing newer was offered than what is active.
    AlreadyCurrent,
    /// Nothing was asked, because the server or our own rule wants a pause.
    Waiting {
        until: SystemTime,
    },
    Failed(UpdateFailure),
}

/// In every case the active generation stays as it was.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum UpdateFailure {
    #[error("offline or server name not resolved / çevrimdışı veya sunucu adı çözülemedi")]
    Offline,
    #[error("connection failed / bağlantı kurulamadı veya koptu")]
    ConnectionFailed,
    #[error("refused by the server / sunucu reddetti")]
    ServerRefused,
    #[error("unexpected answer of the server / sunucudan beklenmeyen yanıt")]
    ServerError,
    #[error("the server does not have the announced patch / duyurulan yama sunucuda yok")]
    PatchUnavailable,
    #[error("damaged or unverifiable data / bozuk veya doğrulanamayan veri")]
    DamagedData,
    #[error("lower version offered / daha eski sürüm sunuldu")]
    LowerVersion,
    #[error("this generation was refused before / bu kuşak daha önce reddedildi")]
    RefusedGeneration,
    #[error("not enough disk space / yeterli disk alanı yok")]
    NotEnoughSpace,
    #[error("cancelled / iptal edildi")]
    Cancelled,
    #[error("timed out / süre sınırı aşıldı")]
    TimedOut,
    #[error("updater files missing or altered / güncelleyici dosyaları eksik veya değişmiş")]
    UpdaterNotTrusted,
    #[error("the scanner could not verify the data / tarayıcı veriyi doğrulayamadı")]
    ScannerFailed,
    #[error("another update is running / başka bir güncelleme çalışıyor")]
    Busy,
    #[error("signature store failed / imza deposunda hata")]
    StoreFailed,
    #[error("unknown outcome / sonuç bilinmiyor")]
    Unknown,
}

impl UpdateFailure {
    const ALL: [Self; 16] = [
        Self::Offline,
        Self::ConnectionFailed,
        Self::ServerRefused,
        Self::ServerError,
        Self::PatchUnavailable,
        Self::DamagedData,
        Self::LowerVersion,
        Self::RefusedGeneration,
        Self::NotEnoughSpace,
        Self::Cancelled,
        Self::TimedOut,
        Self::UpdaterNotTrusted,
        Self::ScannerFailed,
        Self::Busy,
        Self::StoreFailed,
        Self::Unknown,
    ];

    /// Stable name for records and messages.
    pub fn code(self) -> &'static str {
        match self {
            Self::Offline => "offline",
            Self::ConnectionFailed => "connection_failed",
            Self::ServerRefused => "server_refused",
            Self::ServerError => "server_error",
            Self::PatchUnavailable => "patch_unavailable",
            Self::DamagedData => "damaged_data",
            Self::LowerVersion => "lower_version",
            Self::RefusedGeneration => "refused_generation",
            Self::NotEnoughSpace => "not_enough_space",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
            Self::UpdaterNotTrusted => "updater_not_trusted",
            Self::ScannerFailed => "scanner_failed",
            Self::Busy => "busy",
            Self::StoreFailed => "store_failed",
            Self::Unknown => "unknown",
        }
    }

    fn from_code(code: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|failure| failure.code() == code)
    }
}

/// Result of [`SignatureStore::go_back`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GoBackOutcome {
    /// The failed generation is refused from now on; this verified one is active.
    SwitchedTo(GenerationId),
    /// The failed generation is refused and no other verifies. The next update starts from an
    /// empty directory.
    NoneLeft,
    /// No other generation verifies, but the scanner can use this one after all: it stays.
    Kept,
    /// The named generation is not the active one (any more); nothing was changed.
    NotActive(Option<GenerationId>),
    /// Nothing could be proved, so nothing was changed.
    Failed(UpdateFailure),
}
