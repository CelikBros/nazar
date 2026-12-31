use super::{LaunchSpec, Rights};
use std::ffi::{OsStr, OsString, c_void};
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::{size_of, size_of_val, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, LocalFree, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT,
    SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::{
    ACL, CreateRestrictedToken, CreateWellKnownSid, DACL_SECURITY_INFORMATION,
    DISABLE_MAX_PRIVILEGE, DuplicateTokenEx, GetSecurityDescriptorDacl, GetSecurityDescriptorSacl,
    LABEL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_MAX_SID_SIZE,
    SID_AND_ATTRIBUTES, SecurityAnonymous, SetTokenInformation, TOKEN_ADJUST_DEFAULT,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
    TokenPrimary, WELL_KNOWN_SID_TYPE, WinLowLabelSid, WinMediumLabelSid,
};
use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DETACHED_PROCESS,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess,
    GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROCESS_INFORMATION, STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute,
    WaitForSingleObject,
};

const KILLED_EXIT_CODE: u32 = 0x4E5A;
const KILL_WAIT_MS: u32 = 5_000;
/// From `winnt.h`: the attribute of a group entry that carries an integrity level.
const SE_GROUP_INTEGRITY: u32 = 0x20;

/// The process and its Job object. Closing the job ends the process, also when the Agent dies.
pub(crate) struct EngineProcess {
    process: OwnedHandle,
    job: OwnedHandle,
}

impl EngineProcess {
    pub(crate) fn start(spec: &LaunchSpec<'_>) -> io::Result<(Self, File)> {
        let job = create_job(spec.memory_cap)?;
        let token = match spec.rights {
            Rights::Scanner => low_integrity_token()?,
            Rights::Updater => updater_token()?,
        };
        let (output, child_output) = create_output_pipe()?;
        let null_device = OpenOptions::new().read(true).write(true).open("NUL")?;
        make_inheritable(raw(&child_output))?;
        make_inheritable(null_device.as_raw_handle())?;

        let inherited = [raw(&child_output), null_device.as_raw_handle()];
        let jobs = [raw(&job)];
        let mut attributes = AttributeList::new(2)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &inherited)?;
        attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;

        // SAFETY: the structure is plain data for which all-zero is the documented start value.
        let mut startup: STARTUPINFOEXW = unsafe { zeroed() };
        startup.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = null_device.as_raw_handle();
        startup.StartupInfo.hStdOutput = raw(&child_output);
        startup.StartupInfo.hStdError = null_device.as_raw_handle();
        startup.lpAttributeList = attributes.pointer();

        let program = wide(spec.program.as_os_str())?;
        let mut command_line = command_line(spec.program.as_os_str(), spec.arguments)?;
        let environment = environment_block(spec.rights)?;
        let working_dir = wide(spec.working_dir.as_os_str())?;
        // SAFETY: plain data, filled in by the call below.
        let mut created: PROCESS_INFORMATION = unsafe { zeroed() };
        // SAFETY: every pointer refers to a live, terminated buffer; `startup` and the attribute
        // list with the handles it names outlive the call.
        let started = unsafe {
            CreateProcessAsUserW(
                raw(&token),
                program.as_ptr(),
                command_line.as_mut_ptr(),
                null(),
                null(),
                1,
                CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT,
                environment.as_ptr().cast(),
                working_dir.as_ptr(),
                &startup.StartupInfo,
                &mut created,
            )
        };
        check(started)?;
        // SAFETY: the call succeeded, so both handles are valid and owned by us alone.
        let process = unsafe {
            drop(OwnedHandle::from_raw_handle(created.hThread));
            OwnedHandle::from_raw_handle(created.hProcess)
        };
        Ok((Self { process, job }, File::from(output)))
    }

    /// The inner value is always present on Windows; Unix also knows an end by signal.
    pub(crate) fn try_wait(&mut self) -> io::Result<Option<Option<i32>>> {
        // SAFETY: the process handle is open for the lifetime of `self`.
        match unsafe { WaitForSingleObject(raw(&self.process), 0) } {
            WAIT_TIMEOUT => Ok(None),
            WAIT_OBJECT_0 => {
                let mut code = 0_u32;
                // SAFETY: the handle is open and `code` is a valid place for the answer.
                check(unsafe { GetExitCodeProcess(raw(&self.process), &mut code) })?;
                Ok(Some(Some(code.cast_signed())))
            }
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(crate) fn kill(&mut self) {
        // SAFETY: both handles are open for the lifetime of `self`.
        unsafe {
            TerminateJobObject(raw(&self.job), KILLED_EXIT_CODE);
            WaitForSingleObject(raw(&self.process), KILL_WAIT_MS);
        }
    }
}

impl Drop for EngineProcess {
    fn drop(&mut self) {
        self.kill();
    }
}

/// Every program is in a job that ends with the Agent.
pub(crate) fn end_all() {}

/// Full control for the owner, the system and administrators, for nobody else, whatever the
/// directory above allows. Without this the user may lack the right that
/// [`allow_engine_writes`] needs. Only for an empty directory that we have just made: its owner
/// may always set this.
pub(crate) fn keep_for_this_user(directory: &Path) -> io::Result<()> {
    set_security(
        directory,
        "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)",
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
    )
}

/// Lets a low-integrity process write into `directory`; everything else of the user stays
/// readable but not writable for it.
pub(crate) fn allow_engine_writes(directory: &Path) -> io::Result<()> {
    set_security(directory, "S:(ML;OICI;NW;;;LW)", LABEL_SECURITY_INFORMATION)
}

/// `rights` holds one list, of the kind that `kind` names.
fn set_security(directory: &Path, rights: &str, kind: u32) -> io::Result<()> {
    let is_label = kind == LABEL_SECURITY_INFORMATION;
    let rights = wide(OsStr::new(rights))?;
    let path = wide(directory.as_os_str())?;
    let mut descriptor = null_mut();
    // SAFETY: `rights` is a terminated string; the descriptor is freed below.
    check(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            rights.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    })?;
    let mut present = 0;
    let mut defaulted = 0;
    let mut list: *mut ACL = null_mut();
    let read = if is_label {
        GetSecurityDescriptorSacl
    } else {
        GetSecurityDescriptorDacl
    };
    // SAFETY: the descriptor was just made by the system; `list` points into it and is used
    // only before it is freed.
    let result = unsafe {
        check(read(descriptor, &mut present, &mut list, &mut defaulted)).and_then(|()| {
            match SetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                kind,
                null_mut(),
                null_mut(),
                if is_label { null() } else { list },
                if is_label { list } else { null() },
            ) {
                0 => Ok(()),
                code => Err(io::Error::from_raw_os_error(code.cast_signed())),
            }
        })
    };
    // SAFETY: allocated by the conversion call above and not used afterwards.
    unsafe { LocalFree(descriptor) };
    result
}

/// What this user may still write on the volume of `directory`.
pub(crate) fn free_space(directory: &Path) -> io::Result<u64> {
    let path = wide(directory.as_os_str())?;
    let mut available = 0_u64;
    // SAFETY: `path` is a terminated string and `available` a valid place for the answer.
    check(unsafe { GetDiskFreeSpaceExW(path.as_ptr(), &mut available, null_mut(), null_mut()) })?;
    Ok(available)
}

fn raw(handle: &OwnedHandle) -> HANDLE {
    handle.as_raw_handle()
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_job(memory_cap: u64) -> io::Result<OwnedHandle> {
    // SAFETY: no name and no security attributes; a non-null result is a new handle we own.
    let job = unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return Err(io::Error::last_os_error());
        }
        OwnedHandle::from_raw_handle(job)
    };
    // SAFETY: plain data for which all-zero means "no limit".
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    limits.ProcessMemoryLimit = usize::try_from(memory_cap).unwrap_or(usize::MAX);
    // SAFETY: the pointer and size describe `limits`, the structure this class expects.
    check(unsafe {
        SetInformationJobObject(
            raw(&job),
            JobObjectExtendedLimitInformation,
            (&raw const limits).cast(),
            size_of_val(&limits) as u32,
        )
    })?;
    Ok(job)
}

const TOKEN_ACCESS: u32 =
    TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT;

fn own_token() -> io::Result<OwnedHandle> {
    let mut own: HANDLE = null_mut();
    // SAFETY: the pseudo handle needs no closing; `own` receives a new handle on success.
    unsafe {
        check(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ACCESS,
            &mut own,
        ))?;
        Ok(OwnedHandle::from_raw_handle(own))
    }
}

/// A copy of our own token whose integrity level is "low".
fn low_integrity_token() -> io::Result<OwnedHandle> {
    let own = own_token()?;
    let mut copy: HANDLE = null_mut();
    // SAFETY: `own` is an open token; `copy` receives a new handle on success.
    let copy = unsafe {
        check(DuplicateTokenEx(
            raw(&own),
            TOKEN_ACCESS,
            null(),
            SecurityAnonymous,
            TokenPrimary,
            &mut copy,
        ))?;
        OwnedHandle::from_raw_handle(copy)
    };
    set_integrity(&copy, WinLowLabelSid)?;
    Ok(copy)
}

/// Our own token without the privileges that can be removed, at "medium" integrity even when the
/// Agent itself stands higher.
fn updater_token() -> io::Result<OwnedHandle> {
    let own = own_token()?;
    let mut restricted: HANDLE = null_mut();
    // SAFETY: `own` is an open token, every list is empty, and `restricted` receives a new handle
    // on success.
    let restricted = unsafe {
        check(CreateRestrictedToken(
            raw(&own),
            DISABLE_MAX_PRIVILEGE,
            0,
            null(),
            0,
            null(),
            0,
            null(),
            &mut restricted,
        ))?;
        OwnedHandle::from_raw_handle(restricted)
    };
    set_integrity(&restricted, WinMediumLabelSid)?;
    Ok(restricted)
}

fn set_integrity(token: &OwnedHandle, level: WELL_KNOWN_SID_TYPE) -> io::Result<()> {
    let mut sid = [0_u32; (SECURITY_MAX_SID_SIZE as usize).div_ceil(4)];
    let mut sid_size = size_of_val(&sid) as u32;
    // SAFETY: the buffer is aligned and as large as any SID can be.
    check(unsafe {
        CreateWellKnownSid(level, null_mut(), sid.as_mut_ptr().cast(), &mut sid_size)
    })?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: sid.as_mut_ptr().cast(),
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    // SAFETY: `label` and the SID it points to are alive during the call.
    check(unsafe {
        SetTokenInformation(
            raw(token),
            TokenIntegrityLevel,
            (&raw const label).cast(),
            size_of_val(&label) as u32 + sid_size,
        )
    })
}

/// Returns our reading end and the child's writing end.
fn create_output_pipe() -> io::Result<(OwnedHandle, OwnedHandle)> {
    let mut read: HANDLE = null_mut();
    let mut write: HANDLE = null_mut();
    // SAFETY: both places are valid; on success both handles are new and owned by us.
    unsafe {
        check(CreatePipe(&mut read, &mut write, null(), 0))?;
        Ok((
            OwnedHandle::from_raw_handle(read),
            OwnedHandle::from_raw_handle(write),
        ))
    }
}

fn make_inheritable(handle: HANDLE) -> io::Result<()> {
    // SAFETY: callers pass a handle they keep open.
    check(unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })
}

/// Start attributes: only the named handles are inherited, and the process is born in the job.
struct AttributeList<'a> {
    // `usize` items give the alignment the system expects.
    buffer: Vec<usize>,
    values: std::marker::PhantomData<&'a [HANDLE]>,
}

impl<'a> AttributeList<'a> {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0_usize;
        // SAFETY: a null list only asks for the needed size.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        let mut buffer = vec![0_usize; size.div_ceil(size_of::<usize>())];
        // SAFETY: the buffer has the size the system just asked for.
        check(unsafe {
            InitializeProcThreadAttributeList(buffer.as_mut_ptr().cast(), count, 0, &mut size)
        })?;
        Ok(Self {
            buffer,
            values: std::marker::PhantomData,
        })
    }

    fn pointer(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buffer.as_mut_ptr().cast()
    }

    /// The list keeps a pointer to `handles`, hence the lifetime.
    fn set(&mut self, attribute: u32, handles: &'a [HANDLE]) -> io::Result<()> {
        // SAFETY: the list is initialised and `handles` outlives it.
        check(unsafe {
            UpdateProcThreadAttribute(
                self.pointer(),
                0,
                attribute as usize,
                handles.as_ptr().cast::<c_void>(),
                size_of_val(handles),
                null_mut(),
                null(),
            )
        })
    }
}

impl Drop for AttributeList<'_> {
    fn drop(&mut self) {
        // SAFETY: initialised in `new` and not used afterwards.
        unsafe { DeleteProcThreadAttributeList(self.pointer()) };
    }
}

fn wide(text: &OsStr) -> io::Result<Vec<u16>> {
    let mut units: Vec<u16> = text.encode_wide().collect();
    if units.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    units.push(0);
    Ok(units)
}

/// The only variable a Windows program needs to start; everything of ours stays out. The updater
/// is also told to read no OpenSSL settings: it would take them from a directory for all programs.
fn environment_block(rights: Rights) -> io::Result<Vec<u16>> {
    let mut buffer = [0_u16; 512];
    // SAFETY: the pointer and length describe `buffer`.
    let length =
        unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if length == 0 || length >= buffer.len() {
        return Err(io::Error::last_os_error());
    }
    let mut entry = OsString::from("SystemRoot=");
    entry.push(OsString::from_wide(&buffer[..length]));
    let mut block = match rights {
        Rights::Scanner => Vec::new(),
        Rights::Updater => wide(OsStr::new("OPENSSL_CONF=NUL"))?,
    };
    block.extend(wide(&entry)?);
    block.push(0);
    Ok(block)
}

/// Joins the arguments the way Windows programs take them apart again.
fn command_line(program: &OsStr, arguments: &[OsString]) -> io::Result<Vec<u16>> {
    const QUOTE: u16 = b'"' as u16;
    const BACKSLASH: u16 = b'\\' as u16;
    let mut line = Vec::new();
    for argument in std::iter::once(program).chain(arguments.iter().map(OsString::as_os_str)) {
        if !line.is_empty() {
            line.push(u16::from(b' '));
        }
        line.push(QUOTE);
        let mut backslashes = 0;
        let units = wide(argument)?;
        for unit in &units[..units.len() - 1] {
            if *unit == BACKSLASH {
                backslashes += 1;
            } else {
                if *unit == QUOTE {
                    // Backslashes before a quote are doubled and the quote gets its own.
                    line.extend(std::iter::repeat_n(BACKSLASH, backslashes + 1));
                }
                backslashes = 0;
            }
            line.push(*unit);
        }
        // Backslashes before the closing quote would otherwise swallow it.
        line.extend(std::iter::repeat_n(BACKSLASH, backslashes));
        line.push(QUOTE);
    }
    line.push(0);
    Ok(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenPrivileges,
    };

    /// The answer to a question about a token, in units that give the needed alignment.
    fn ask(token: &OwnedHandle, class: i32) -> Vec<usize> {
        let mut answer = vec![0_usize; 1_024];
        let mut length = 0;
        // SAFETY: the pointer and the size describe `answer`.
        check(unsafe {
            GetTokenInformation(
                raw(token),
                class,
                answer.as_mut_ptr().cast(),
                size_of_val(answer.as_slice()) as u32,
                &mut length,
            )
        })
        .unwrap();
        answer
    }

    fn integrity(token: &OwnedHandle) -> u32 {
        let answer = ask(token, TokenIntegrityLevel);
        // SAFETY: the system has written this structure there, and the SID it points to is in the
        // same buffer.
        unsafe {
            let sid = (*answer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
            let last = u32::from(*GetSidSubAuthorityCount(sid)) - 1;
            *GetSidSubAuthority(sid, last)
        }
    }

    #[test]
    fn the_updater_has_medium_integrity_and_only_the_privilege_that_cannot_be_removed() {
        let token = updater_token().unwrap();
        assert_eq!(integrity(&token), 0x2000);
        let privileges = ask(&token, TokenPrivileges);
        // SAFETY: the answer starts with the number of privileges.
        let count = unsafe { *privileges.as_ptr().cast::<u32>() };
        assert!(count <= 1, "{count}");
        assert_eq!(integrity(&low_integrity_token().unwrap()), 0x1000);
    }

    #[test]
    fn quotes_arguments() {
        let line = command_line(
            OsStr::new(r"C:\a b\x.exe"),
            &[r"--d=C:\çğ \".into(), r#"q\"x"#.into()],
        )
        .unwrap();
        assert_eq!(
            String::from_utf16(&line[..line.len() - 1]).unwrap(),
            r#""C:\a b\x.exe" "--d=C:\çğ \\" "q\\\"x""#
        );
    }
}
