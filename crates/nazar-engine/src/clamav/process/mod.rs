//! Starts and confines the scanner process / Tarayıcı sürecini başlatır ve sınırlar

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(super) use unix::{EngineProcess, allow_engine_writes};
#[cfg(windows)]
pub(super) use windows::{EngineProcess, allow_engine_writes};

use std::ffi::OsString;
use std::path::Path;

pub(super) struct LaunchSpec<'a> {
    pub program: &'a Path,
    pub arguments: &'a [OsString],
    pub working_dir: &'a Path,
    #[cfg_attr(unix, allow(dead_code))]
    pub memory_cap: u64,
}
