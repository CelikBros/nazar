use super::LaunchSpec;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};

pub(crate) struct EngineProcess {
    child: Child,
    ended: bool,
}

impl EngineProcess {
    pub(crate) fn start(spec: &LaunchSpec<'_>) -> io::Result<(Self, File)> {
        let mut child = Command::new(spec.program)
            .args(spec.arguments)
            .current_dir(spec.working_dir)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()?;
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

impl Drop for EngineProcess {
    fn drop(&mut self) {
        self.kill();
    }
}

/// The scanner runs under the same account and needs no extra permission.
pub(crate) fn allow_engine_writes(_directory: &Path) -> io::Result<()> {
    Ok(())
}
