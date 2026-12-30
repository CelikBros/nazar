//! Finds the `clamscan` process an Agent has started, to watch it or to kill it.
//! Bir Agent'ın başlattığı `clamscan` sürecini bulur; izlemek ya da sonlandırmak için.

use crate::common::{Agent, RealEngine};
use std::ffi::c_void;
use std::fs;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::thread;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject,
};

const TH32CS_SNAPPROCESS: u32 = 2;

/// `PROCESSENTRY32W`. Declared here because the product needs no process list.
#[repr(C)]
struct ProcessEntry {
    size: u32,
    usage: u32,
    process_id: u32,
    default_heap_id: usize,
    module_id: u32,
    threads: u32,
    parent_process_id: u32,
    base_priority: i32,
    flags: u32,
    program: [u16; 260],
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> *mut c_void;
    fn Process32FirstW(snapshot: *mut c_void, entry: *mut ProcessEntry) -> i32;
    fn Process32NextW(snapshot: *mut c_void, entry: *mut ProcessEntry) -> i32;
}

pub struct EngineProcess(OwnedHandle);

impl EngineProcess {
    fn ids(agent: &Agent) -> Vec<u32> {
        let mut ids = Vec::new();
        // SAFETY: the structure is plain data for which all-zero is valid.
        let mut entry: ProcessEntry = unsafe { std::mem::zeroed() };
        entry.size = u32::try_from(size_of::<ProcessEntry>()).unwrap();
        // SAFETY: the snapshot is checked before use and closed by its owner; `entry` is live,
        // writable and carries its size as the call demands.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            assert_ne!(snapshot, INVALID_HANDLE_VALUE);
            let snapshot = OwnedHandle::from_raw_handle(snapshot);
            let mut more = Process32FirstW(snapshot.as_raw_handle(), &mut entry);
            while more != 0 {
                let end = entry.program.iter().position(|unit| *unit == 0).unwrap();
                if entry.parent_process_id == agent.process_id()
                    && String::from_utf16_lossy(&entry.program[..end]) == "clamscan.exe"
                {
                    ids.push(entry.process_id);
                }
                more = Process32NextW(snapshot.as_raw_handle(), &mut entry);
            }
        }
        ids
    }

    /// How many engine processes this Agent has now, version questions included.
    pub fn count(agent: &Agent) -> usize {
        Self::ids(agent).len()
    }

    /// The process that scans. The file list is written after the process that was only asked for
    /// its version has ended.
    pub fn find(agent: &Agent, real: &RealEngine) -> Option<Self> {
        let listed = fs::read_dir(real.root.path().join("temp"))
            .unwrap()
            .flatten()
            .any(|run| run.path().join("files.txt").exists());
        let id = *listed.then(|| Self::ids(agent))?.first()?;
        // SAFETY: no pointers are passed; a non-null result is a new handle that we own.
        unsafe {
            let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, id);
            (!handle.is_null()).then(|| Self(OwnedHandle::from_raw_handle(handle)))
        }
    }

    pub fn wait_for_scan(agent: &Agent, real: &RealEngine) -> Self {
        let limit = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(engine) = Self::find(agent, real) {
                // The process is listed before its start has returned to the Agent. Killed in that
                // moment it counts as "could not be started", which is not what is tested here.
                thread::sleep(Duration::from_millis(300));
                return engine;
            }
            assert!(Instant::now() < limit, "no engine process");
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn is_running(&self) -> bool {
        // SAFETY: the handle is open for the lifetime of `self`.
        unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) == WAIT_TIMEOUT }
    }

    pub fn kill(&self, exit_code: u32) {
        // SAFETY: the handle is open for the lifetime of `self` and allows this.
        let killed = unsafe { TerminateProcess(self.0.as_raw_handle(), exit_code) };
        assert_ne!(killed, 0, "the engine had already ended");
    }
}
