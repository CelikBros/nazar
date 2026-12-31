use super::{LaunchSpec, Rights};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The groups of the programs that run now; `None` once [`end_all`] was called. A number leaves
/// the list under the same lock under which its program is waited for, so that it can never be
/// one that the system has given to somebody else meanwhile.
static RUNNING: Mutex<Option<Vec<libc::pid_t>>> = Mutex::new(Some(Vec::new()));

fn running() -> MutexGuard<'static, Option<Vec<libc::pid_t>>> {
    RUNNING.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Ends every program and lets no new one start; only for the end of the Agent itself.
pub(crate) fn end_all() {
    for group in running().take().into_iter().flatten() {
        kill_group(group);
    }
}

fn kill_group(group: libc::pid_t) {
    // SAFETY: a plain system call. The child leads its own group and has not been waited for, so
    // the number cannot belong to another group.
    unsafe { libc::kill(-group, libc::SIGKILL) };
}

pub(crate) struct EngineProcess {
    child: Child,
    ended: bool,
}

impl EngineProcess {
    pub(crate) fn start(spec: &LaunchSpec<'_>) -> io::Result<(Self, File)> {
        let mut command = Command::new(spec.program);
        command
            .args(spec.arguments)
            .current_dir(spec.working_dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        if spec.rights == Rights::Updater {
            // It would read the settings of a directory for all programs.
            command.env("OPENSSL_CONF", "/dev/null");
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        end_with_agent(
            &mut command,
            (spec.rights == Rights::Updater).then_some(spec.memory_cap),
        );
        let mut running = running();
        let groups = running.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        let mut child = command.spawn()?;
        groups.extend(libc::pid_t::try_from(child.id()));
        drop(running);
        let output = child.stdout.take().map(OwnedFd::from).map(File::from);
        let process = Self {
            child,
            ended: false,
        };
        let output = output.ok_or_else(|| io::Error::other("no output pipe / çıktı borusu yok"))?;
        Ok((process, output))
    }

    /// `Some(None)` means that the process was ended by a signal.
    pub(crate) fn try_wait(&mut self) -> io::Result<Option<Option<i32>>> {
        let mut running = running();
        let status = self.child.try_wait()?;
        if status.is_some() {
            self.ended = true;
            self.forget(&mut running);
        }
        Ok(status.map(|status| status.code()))
    }

    pub(crate) fn kill(&mut self) {
        if self.ended {
            return;
        }
        if let Ok(group) = libc::pid_t::try_from(self.child.id()) {
            let mut running = running();
            self.forget(&mut running);
            kill_group(group);
        }
        self.ended = self.child.wait().is_ok();
    }

    fn forget(&self, running: &mut Option<Vec<libc::pid_t>>) {
        if let Some(groups) = running {
            groups.retain(|group| u32::try_from(*group) != Ok(self.child.id()));
        }
    }
}

/// Lets the system end the program together with the thread that started it, which waits for it
/// until its end, and limits its address space when a cap is given. Other Unix systems offer
/// neither reliably; there [`end_all`] ends the programs, but nothing does when the Agent itself
/// is killed.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn end_with_agent(command: &mut Command, memory_cap: Option<u64>) {
    let agent = std::process::id();
    let limit = memory_cap.map(|cap| {
        let cap = libc::rlim_t::try_from(cap).unwrap_or(libc::rlim_t::MAX);
        libc::rlimit {
            rlim_cur: cap,
            rlim_max: cap,
        }
    });
    let confine = move || {
        // SAFETY: plain system calls on values of this function.
        unsafe {
            if limit.is_some_and(|limit| libc::setrlimit(libc::RLIMIT_AS, &limit) != 0)
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0
            {
                return Err(io::Error::last_os_error());
            }
            // The Agent may have ended before the line above took effect.
            if u32::try_from(libc::getppid()) != Ok(agent) {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
        }
        Ok(())
    };
    // SAFETY: the closure runs in the child before the program starts; it only makes system calls
    // that are allowed there and allocates nothing.
    unsafe { command.pre_exec(confine) };
}

/// What this user may still write on the file system of `directory`.
pub(crate) fn free_space(directory: &Path) -> io::Result<u64> {
    let path = std::ffi::CString::new(directory.as_os_str().as_bytes())?;
    // SAFETY: plain data, filled in by the call below.
    let mut answer: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a terminated string and `answer` a valid place for the answer.
    if unsafe { libc::statvfs(path.as_ptr(), &mut answer) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // The width of these fields differs between systems.
    #[allow(clippy::unnecessary_cast)]
    let space = (answer.f_bavail as u64).saturating_mul(answer.f_frsize as u64);
    Ok(space)
}

impl Drop for EngineProcess {
    fn drop(&mut self) {
        self.kill();
    }
}

/// The directory of a run is made for its owner alone.
pub(crate) fn keep_for_this_user(_directory: &Path) -> io::Result<()> {
    Ok(())
}

/// The scanner runs under the same account and needs no extra permission.
pub(crate) fn allow_engine_writes(_directory: &Path) -> io::Result<()> {
    Ok(())
}
