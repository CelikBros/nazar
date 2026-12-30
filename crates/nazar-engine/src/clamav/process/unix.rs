use super::{LaunchSpec, Rights};
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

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
            #[cfg(any(target_os = "linux", target_os = "android"))]
            confine_updater(&mut command, spec.memory_cap);
        }
        let mut child = command.spawn()?;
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
        let status = self.child.try_wait()?;
        self.ended |= status.is_some();
        Ok(status.map(|status| status.code()))
    }

    pub(crate) fn kill(&mut self) {
        if self.ended {
            return;
        }
        if let Ok(group) = libc::pid_t::try_from(self.child.id()) {
            // SAFETY: a plain system call. The child leads its own group and has not been waited
            // for, so the number cannot belong to another group.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        self.ended = self.child.wait().is_ok();
    }
}

/// Limits the address space and lets the system end the updater together with the thread that
/// started it, which waits for it until its end. Other Unix systems offer neither reliably.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn confine_updater(command: &mut Command, memory_cap: u64) {
    let agent = std::process::id();
    let cap = libc::rlim_t::try_from(memory_cap).unwrap_or(libc::rlim_t::MAX);
    let confine = move || {
        let limit = libc::rlimit {
            rlim_cur: cap,
            rlim_max: cap,
        };
        // SAFETY: plain system calls on values of this function.
        unsafe {
            if libc::setrlimit(libc::RLIMIT_AS, &limit) != 0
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

/// The scanner runs under the same account and needs no extra permission.
pub(crate) fn allow_engine_writes(_directory: &Path) -> io::Result<()> {
    Ok(())
}
