//! Starts and confines the scanner and the updater / Tarayıcıyı ve güncelleyiciyi başlatır, sınırlar

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(super) use unix::{
    EngineProcess, allow_engine_writes, end_all, free_space, keep_for_this_user,
};
#[cfg(windows)]
pub(super) use windows::{
    EngineProcess, allow_engine_writes, end_all, free_space, keep_for_this_user,
};

use std::ffi::OsString;
use std::path::Path;

pub(super) struct LaunchSpec<'a> {
    pub program: &'a Path,
    pub arguments: &'a [OsString],
    pub working_dir: &'a Path,
    /// On Windows for both programs, on Linux for the updater only.
    #[cfg_attr(
        not(any(windows, target_os = "linux", target_os = "android")),
        allow(dead_code)
    )]
    pub memory_cap: u64,
    pub rights: Rights,
}

/// What a program may do; everything else about its start is the same.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Rights {
    /// Reads the user's files and writes only where [`allow_engine_writes`] was called.
    Scanner,
    /// Runs like an ordinary program without any privilege. It needs this for HTTPS: at the
    /// scanner's level Windows refuses it the user's certificate store.
    Updater,
}
