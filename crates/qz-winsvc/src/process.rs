//! Low-level child process creation: exact handle inheritance, job assignment at creation,
//! suspended start for image verification, and console control events.
//!
//! # Handle inheritance
//!
//! `CreateProcessW` with `bInheritHandles = TRUE` normally hands the child *every* inheritable
//! handle of the parent. We pass `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` with exactly the three pipe
//! ends the child needs, so nothing else can leak even if some library in the service marked a
//! handle inheritable. The child's pipe ends are created non-inheritable and only flagged
//! inheritable immediately before `CreateProcessW`, under [`PROCESS_LOCK`], and cleared and closed
//! right after. A concurrent `std::process::Command` spawn elsewhere in the same process could
//! still inherit them during that short window (std inherits all inheritable handles); the crate
//! does not use `std::process` for this reason and callers should avoid spawning other processes
//! from the service while a core is starting.
//!
//! # Job object
//!
//! `PROC_THREAD_ATTRIBUTE_JOB_LIST` places the child in our job atomically at creation (no
//! window in which the child, or anything it spawns, runs outside the job). The job has
//! `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and no breakaway flags: when the last handle to the job
//! closes — including because the service process crashed — the kernel kills every process in it.
//!
//! # Graceful stop
//!
//! sing-box (Go) maps both `CTRL_C_EVENT` and `CTRL_BREAK_EVENT` to `SIGINT` and shuts down
//! cleanly on it. The child is created with `CREATE_NEW_PROCESS_GROUP`, so its process ID is
//! also its group ID and `GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid)` reaches exactly that
//! group, never the service. Such an event only reaches processes sharing the caller's console:
//!
//! * [`ConsoleMode::Shared`] — the host process has a console (console/debug mode, tests): the
//!   child inherits it and the event is sent directly.
//! * [`ConsoleMode::Own`] — the host has no console (a real service): the child gets its own
//!   window-less console (`CREATE_NO_WINDOW`); to signal it we briefly attach to that console,
//!   send the event to the child's group and detach, saving and restoring the standard handles
//!   around the attach. A handler that swallows Ctrl+C and Ctrl+Break is installed once for the
//!   process as defence in depth (the event targets only the child's group, so it should never
//!   reach us).
//!
//! # One lock for spawning and signalling
//!
//! Attaching to a child's console changes which console *this* process has. A child created in
//! that moment would inherit the wrong console, and the console-mode decision of a concurrent
//! spawn would be wrong too. Therefore [`PROCESS_LOCK`] covers both critical sections: the
//! spawn path from the console-mode decision through `CreateProcessW` (including the inherit-flag
//! window), and the whole attach → signal → detach sequence. They can never overlap. Processes
//! created outside this crate (e.g. by `std::process` elsewhere in the service) are not covered;
//! the service should create processes only through this crate.

use std::ffi::{OsStr, OsString};
use std::io;
use std::os::windows::io::OwnedHandle;
use std::path::Path;
use std::ptr;
use std::sync::{Mutex, Once};

use windows_sys::Win32::Foundation::{
    HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Console::{
    AttachConsole, CTRL_BREAK_EVENT, CTRL_C_EVENT, FreeConsole, GenerateConsoleCtrlEvent,
    GetConsoleProcessList, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    SetConsoleCtrlHandler, SetStdHandle,
};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT,
    CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, INFINITE, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION,
    ResumeThread, STARTF_USESHOWWINDOW, STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::integrity::{IntegrityError, VerifiedImage};
use crate::win::{check_bool, owned_handle, raw, to_wide};

/// Serializes everything that depends on or changes this process's console and handle
/// inheritance state: console-mode decision + `CreateProcessW` on the spawn path, and
/// attach → `GenerateConsoleCtrlEvent` → detach on the stop path.
static PROCESS_LOCK: Mutex<()> = Mutex::new(());
static SWALLOW_HANDLER: Once = Once::new();

/// Size hint for the stdio pipes; config payloads larger than this simply block until read.
const PIPE_BUFFER: u32 = 64 * 1024;

/// How the child relates to consoles; decided once at spawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleMode {
    /// The child shares the host's console.
    Shared,
    /// The child has its own hidden console.
    Own,
}

/// True when the current process is attached to a console.
pub fn process_has_console() -> bool {
    let mut list = [0u32; 1];
    // SAFETY: list has room for one entry; the call only reports how many processes exist.
    unsafe { GetConsoleProcessList(list.as_mut_ptr(), 1) != 0 }
}

/// A job object that kills all its processes when its last handle closes.
#[derive(Debug)]
pub(crate) struct Job(OwnedHandle);

impl Job {
    pub(crate) fn new_kill_on_close() -> io::Result<Job> {
        // SAFETY: NULL attributes (non-inheritable handle) and an anonymous job.
        let handle = unsafe { owned_handle(CreateJobObjectW(ptr::null(), ptr::null())) }?;
        // SAFETY: an all-zero JOBOBJECT_EXTENDED_LIMIT_INFORMATION is a valid plain C value.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags =
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
        // SAFETY: handle is a job handle; info is a valid struct of the size passed.
        check_bool(unsafe {
            SetInformationJobObject(
                raw(&handle),
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        })?;
        Ok(Job(handle))
    }

    /// Kills every process in the job.
    pub(crate) fn terminate(&self, exit_code: u32) -> io::Result<()> {
        // SAFETY: self.0 is a valid job handle.
        check_bool(unsafe { TerminateJobObject(raw(&self.0), exit_code) })
    }

    fn raw(&self) -> HANDLE {
        raw(&self.0)
    }
}

/// Result of a successful spawn: the running (resumed) child and our pipe ends.
pub(crate) struct Spawned {
    pub(crate) process: OwnedHandle,
    pub(crate) pid: u32,
    pub(crate) stdin: std::fs::File,
    pub(crate) stdout: std::fs::File,
    pub(crate) stderr: std::fs::File,
    pub(crate) console: ConsoleMode,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum SpawnError {
    #[error(transparent)]
    Integrity(#[from] IntegrityError),
    #[error("{0}")]
    Io(#[from] io::Error),
}

struct Pipe {
    read: OwnedHandle,
    write: OwnedHandle,
}

fn anonymous_pipe() -> io::Result<Pipe> {
    let mut read: HANDLE = ptr::null_mut();
    let mut write: HANDLE = ptr::null_mut();
    // SAFETY: out pointers are valid; NULL attributes make both ends non-inheritable.
    check_bool(unsafe { CreatePipe(&mut read, &mut write, ptr::null(), PIPE_BUFFER) })?;
    // SAFETY: both handles were just created and are owned by nobody else.
    let read = unsafe { owned_handle(read) };
    // SAFETY: as above.
    let write = unsafe { owned_handle(write) };
    Ok(Pipe {
        read: read?,
        write: write?,
    })
}

fn set_inheritable(handle: &OwnedHandle, inherit: bool) -> io::Result<()> {
    let flags = if inherit { HANDLE_FLAG_INHERIT } else { 0 };
    // SAFETY: handle is valid; only the inherit flag is changed.
    check_bool(unsafe { SetHandleInformation(raw(handle), HANDLE_FLAG_INHERIT, flags) })
}

/// Owned `PROC_THREAD_ATTRIBUTE_LIST`; deleted on drop. Values referenced by the list must
/// outlive it (they are borrowed by the caller for the whole spawn).
struct AttributeList {
    buf: Vec<u64>,
    initialized: bool,
}

impl AttributeList {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: a size query with a NULL list is documented; it fails with
        // ERROR_INSUFFICIENT_BUFFER and reports the size.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut size) };
        if size == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut list = Self {
            buf: vec![0u64; size.div_ceil(8)],
            initialized: false,
        };
        // SAFETY: buf provides at least `size` writable, 8-aligned bytes.
        check_bool(unsafe { InitializeProcThreadAttributeList(list.ptr(), count, 0, &mut size) })?;
        list.initialized = true;
        Ok(list)
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }

    /// # Safety
    ///
    /// `value` must point to `size` readable bytes that stay valid and unchanged until the list
    /// is dropped.
    unsafe fn set(
        &mut self,
        attribute: u32,
        value: *const std::ffi::c_void,
        size: usize,
    ) -> io::Result<()> {
        // SAFETY: the list is initialized; the caller guarantees `value` outlives the list.
        check_bool(unsafe {
            UpdateProcThreadAttribute(
                self.ptr(),
                0,
                attribute as usize,
                value,
                size,
                ptr::null_mut(),
                ptr::null(),
            )
        })
    }
}

impl Drop for AttributeList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: the list was initialized by InitializeProcThreadAttributeList.
            unsafe { DeleteProcThreadAttributeList(self.ptr()) };
        }
    }
}

/// Quotes one argument so that `CommandLineToArgvW` (and Go's identical parser) reads it back
/// unchanged.
pub(crate) fn quote_arg(arg: &OsStr, out: &mut Vec<u16>) {
    let wide: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(arg).collect();
    let needs_quotes = wide.is_empty()
        || wide
            .iter()
            .any(|&c| c == u16::from(b' ') || c == u16::from(b'\t') || c == u16::from(b'"'));
    if !needs_quotes {
        out.extend_from_slice(&wide);
        return;
    }
    out.push(u16::from(b'"'));
    let mut backslashes = 0usize;
    for &c in &wide {
        if c == u16::from(b'\\') {
            backslashes += 1;
        } else if c == u16::from(b'"') {
            // Escape the run of backslashes and the quote itself.
            out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes * 2 + 1));
            out.push(c);
            backslashes = 0;
        } else {
            out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes));
            out.push(c);
            backslashes = 0;
        }
    }
    // Backslashes before the closing quote must be doubled.
    out.extend(std::iter::repeat_n(u16::from(b'\\'), backslashes * 2));
    out.push(u16::from(b'"'));
}

/// Builds the full NUL-terminated command line (`argv[0]` is the program path).
pub(crate) fn command_line(program: &Path, args: &[OsString]) -> io::Result<Vec<u16>> {
    let mut line = Vec::new();
    let program_os = program.as_os_str();
    if std::os::windows::ffi::OsStrExt::encode_wide(program_os).any(|c| c == u16::from(b'"')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "program path contains a quote",
        ));
    }
    // argv[0] is parsed with simpler rules: always wrap it in quotes, no escapes.
    line.push(u16::from(b'"'));
    line.extend(std::os::windows::ffi::OsStrExt::encode_wide(program_os));
    line.push(u16::from(b'"'));
    for arg in args {
        line.push(u16::from(b' '));
        quote_arg(arg, &mut line);
    }
    if line.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "argument contains a NUL character",
        ));
    }
    if line.len() >= 32_767 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "command line too long",
        ));
    }
    line.push(0);
    Ok(line)
}

/// Creates the child suspended inside `job`, verifies that it maps `image`, then resumes it.
/// Blocking. On any failure after creation the suspended child is terminated before returning.
pub(crate) fn spawn(
    image: &VerifiedImage,
    args: &[OsString],
    working_dir: &Path,
    job: &Job,
) -> Result<Spawned, SpawnError> {
    let application = to_wide(image.path().as_os_str())?;
    let mut cmdline = command_line(image.path(), args)?;
    let cwd = to_wide(working_dir.as_os_str())?;

    let stdin = anonymous_pipe()?;
    let stdout = anonymous_pipe()?;
    let stderr = anonymous_pipe()?;
    // Child ends: stdin.read, stdout.write, stderr.write.
    let child_handles: [HANDLE; 3] = [raw(&stdin.read), raw(&stdout.write), raw(&stderr.write)];
    let job_handles: [HANDLE; 1] = [job.raw()];

    let mut attrs = AttributeList::new(2)?;
    // SAFETY: child_handles and job_handles live on this stack frame until after the list is
    // dropped below.
    unsafe {
        attrs.set(
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            child_handles.as_ptr().cast(),
            std::mem::size_of_val(&child_handles),
        )?;
        attrs.set(
            PROC_THREAD_ATTRIBUTE_JOB_LIST,
            job_handles.as_ptr().cast(),
            std::mem::size_of_val(&job_handles),
        )?;
    }

    // SAFETY: an all-zero STARTUPINFOEXW is valid; the fields we need are set below.
    let mut startup: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
    startup.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    startup.StartupInfo.wShowWindow = SW_HIDE as u16;
    startup.StartupInfo.hStdInput = child_handles[0];
    startup.StartupInfo.hStdOutput = child_handles[1];
    startup.StartupInfo.hStdError = child_handles[2];
    startup.lpAttributeList = attrs.ptr();

    // SAFETY: an all-zero PROCESS_INFORMATION is a valid out value.
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let (created, console) = {
        let _guard = PROCESS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        // Decided under the lock: no attach to a child's console can be in progress.
        let console = if process_has_console() {
            ConsoleMode::Shared
        } else {
            ConsoleMode::Own
        };
        let mut flags = CREATE_SUSPENDED
            | CREATE_NEW_PROCESS_GROUP
            | CREATE_UNICODE_ENVIRONMENT
            | EXTENDED_STARTUPINFO_PRESENT;
        if console == ConsoleMode::Own {
            flags |= CREATE_NO_WINDOW;
        }
        let flagged = set_inheritable(&stdin.read, true)
            .and_then(|_| set_inheritable(&stdout.write, true))
            .and_then(|_| set_inheritable(&stderr.write, true));
        let result = flagged.and_then(|_| {
            // SAFETY: all string buffers are NUL-terminated and alive; startup points at a fully
            // initialized STARTUPINFOEXW whose attribute list and handles are alive; the command
            // line buffer is mutable as CreateProcessW requires.
            check_bool(unsafe {
                CreateProcessW(
                    application.as_ptr(),
                    cmdline.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    1,
                    flags,
                    ptr::null(),
                    cwd.as_ptr(),
                    (&startup as *const STARTUPINFOEXW).cast::<STARTUPINFOW>(),
                    &mut info,
                )
            })
        });
        // Best effort: the child ends are closed right below anyway.
        let _ = set_inheritable(&stdin.read, false);
        let _ = set_inheritable(&stdout.write, false);
        let _ = set_inheritable(&stderr.write, false);
        (result, console)
    };
    drop(attrs);
    // Our copies of the child's ends must be closed so that EOF is seen when the child exits.
    drop(stdin.read);
    drop(stdout.write);
    drop(stderr.write);
    created?;

    // SAFETY: CreateProcessW succeeded, so both handles are valid and owned by us.
    let process = unsafe { owned_handle(info.hProcess) };
    // SAFETY: as above.
    let thread = unsafe { owned_handle(info.hThread) };
    let (process, thread) = match (process, thread) {
        (Ok(p), Ok(t)) => (p, t),
        (Ok(p), Err(e)) => {
            kill_suspended(&p);
            return Err(e.into());
        }
        (Err(e), _) => return Err(e.into()),
    };

    if let Err(e) = image.matches_process(raw(&process)) {
        kill_suspended(&process);
        return Err(e.into());
    }
    // SAFETY: thread is the child's primary thread handle with THREAD_SUSPEND_RESUME access.
    if unsafe { ResumeThread(raw(&thread)) } == u32::MAX {
        let err = io::Error::last_os_error();
        kill_suspended(&process);
        return Err(err.into());
    }
    drop(thread);

    Ok(Spawned {
        process,
        pid: info.dwProcessId,
        stdin: std::fs::File::from(stdin.write),
        stdout: std::fs::File::from(stdout.read),
        stderr: std::fs::File::from(stderr.read),
        console,
    })
}

fn kill_suspended(process: &OwnedHandle) {
    // SAFETY: process is a valid process handle with PROCESS_TERMINATE and SYNCHRONIZE access.
    unsafe {
        TerminateProcess(raw(process), 1);
        WaitForSingleObject(raw(process), 5_000);
    }
}

/// Blocks until the process exits and returns its exit code.
pub(crate) fn wait_exit(process: &OwnedHandle) -> io::Result<u32> {
    // SAFETY: process is a valid handle with SYNCHRONIZE access.
    let r = unsafe { WaitForSingleObject(raw(process), INFINITE) };
    if r != WAIT_OBJECT_0 {
        return Err(io::Error::last_os_error());
    }
    let mut code = 0u32;
    // SAFETY: process is valid; code is a writable u32.
    check_bool(unsafe { GetExitCodeProcess(raw(process), &mut code) })?;
    Ok(code)
}

unsafe extern "system" fn swallow_ctrl(ctrl_type: u32) -> windows_sys::core::BOOL {
    // Claim Ctrl+C / Ctrl+Break so the default handler (ExitProcess) never runs in the service;
    // pass every other event (close, logoff, shutdown) on.
    if ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT {
        1
    } else {
        0
    }
}

/// Sends `CTRL_BREAK_EVENT` to the child's process group.
pub(crate) fn send_ctrl_break(pid: u32, console: ConsoleMode) -> io::Result<()> {
    match console {
        ConsoleMode::Shared => {
            let _guard = PROCESS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            // SAFETY: plain call; the event targets only the child's process group.
            check_bool(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) })
        }
        ConsoleMode::Own => {
            let _guard = PROCESS_LOCK.lock().unwrap_or_else(|p| p.into_inner());
            if process_has_console() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "host acquired a console after the core was started",
                ));
            }
            SWALLOW_HANDLER.call_once(|| {
                // SAFETY: registering a valid handler function; it is never removed.
                unsafe { SetConsoleCtrlHandler(Some(swallow_ctrl), 1) };
            });
            // SAFETY: GetStdHandle has no preconditions; values are restored below.
            let saved = unsafe {
                [
                    GetStdHandle(STD_INPUT_HANDLE),
                    GetStdHandle(STD_OUTPUT_HANDLE),
                    GetStdHandle(STD_ERROR_HANDLE),
                ]
            };
            // SAFETY: attaching to the child's console; we are not attached to any console.
            check_bool(unsafe { AttachConsole(pid) })?;
            // SAFETY: plain call while attached; targets only the child's group.
            let sent = check_bool(unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) });
            // SAFETY: detach from the console we attached to and restore the std handles we had.
            unsafe {
                FreeConsole();
                SetStdHandle(STD_INPUT_HANDLE, saved[0]);
                SetStdHandle(STD_OUTPUT_HANDLE, saved[1]);
                SetStdHandle(STD_ERROR_HANDLE, saved[2]);
            }
            sent
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use std::os::windows::ffi::OsStringExt;

    /// Reference implementation of the documented `CommandLineToArgvW` rules, for the
    /// round-trip check.
    fn parse(line: &[u16]) -> Vec<String> {
        let s: Vec<u16> = line.iter().copied().take_while(|&c| c != 0).collect();
        let s = String::from_utf16(&s).unwrap();
        let mut args = Vec::new();
        let chars: Vec<char> = s.chars().collect();
        let mut i = 0;
        // argv[0]: quoted, no escapes.
        if chars.first() == Some(&'"') {
            i = 1;
            let mut a = String::new();
            while i < chars.len() && chars[i] != '"' {
                a.push(chars[i]);
                i += 1;
            }
            i += 1;
            args.push(a);
        }
        loop {
            while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                i += 1;
            }
            if i >= chars.len() {
                break;
            }
            let mut a = String::new();
            let mut in_quotes = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '\\' {
                    let mut n = 0;
                    while i < chars.len() && chars[i] == '\\' {
                        n += 1;
                        i += 1;
                    }
                    if i < chars.len() && chars[i] == '"' {
                        a.extend(std::iter::repeat_n('\\', n / 2));
                        if n % 2 == 1 {
                            a.push('"');
                            i += 1;
                        }
                    } else {
                        a.extend(std::iter::repeat_n('\\', n));
                    }
                    continue;
                }
                if c == '"' {
                    if in_quotes && chars.get(i + 1) == Some(&'"') {
                        a.push('"');
                        i += 2;
                        continue;
                    }
                    in_quotes = !in_quotes;
                    i += 1;
                    continue;
                }
                if !in_quotes && (c == ' ' || c == '\t') {
                    break;
                }
                a.push(c);
                i += 1;
            }
            args.push(a);
        }
        args
    }

    #[test]
    fn command_line_round_trips() {
        let cases: Vec<&str> = vec![
            "run",
            "-c",
            "stdin",
            "",
            "with space",
            "quote\"inside",
            "trailing\\",
            "trail space\\",
            "\\\\server\\share",
            "a\\\\\"b",
            "中文 参数",
            "tab\there",
        ];
        let args: Vec<OsString> = cases.iter().map(OsString::from).collect();
        let line = command_line(Path::new(r"C:\Program Files\x\core.exe"), &args).unwrap();
        let parsed = parse(&line);
        assert_eq!(parsed[0], r"C:\Program Files\x\core.exe");
        assert_eq!(&parsed[1..], cases.as_slice());
    }

    #[test]
    fn command_line_rejects_nul_and_quotes_in_program() {
        let nul = OsString::from_wide(&[u16::from(b'a'), 0, u16::from(b'b')]);
        assert!(command_line(Path::new("x.exe"), &[nul]).is_err());
        assert!(command_line(Path::new("x\".exe"), &[]).is_err());
    }

    #[test]
    fn job_can_be_created_and_terminated_when_empty() {
        let job = Job::new_kill_on_close().unwrap();
        job.terminate(1).unwrap();
    }
}
