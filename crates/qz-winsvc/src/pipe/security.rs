//! Security of the control pipe: who may open it, how a client recognises the real service, and
//! how the service learns who a client is.
//!
//! # The pipe's security descriptor
//!
//! [`service_pipe_sddl`] produces, for a service running as SYSTEM:
//!
//! ```text
//! O:SY D:P (D;;FA;;;NU) (A;;FA;;;SY) (A;;FA;;;BA) (A;;0x120083;;;IU) S:(ML;;NW;;;ME)
//! ```
//!
//! (spaces added for reading; owner is `O:BA` when the service runs as an elevated administrator
//! instead of SYSTEM). Item by item:
//!
//! | Part | Meaning | Why |
//! |---|---|---|
//! | `O:SY` / `O:BA` | Owner is SYSTEM or BUILTIN\Administrators, set explicitly | Clients check the owner to recognise the real service (see below). A non-elevated process cannot create an object owned by SY or BA (`ERROR_INVALID_OWNER`), so a squatter cannot fake it. |
//! | `D:P` | Protected DACL | Nothing is inherited or merged in. |
//! | `(D;;FA;;;NU)` | Deny NETWORK logons everything | Network logon sessions (SMB etc.) never get in; combined with `PIPE_REJECT_REMOTE_CLIENTS`, which refuses remote clients at the transport level. Deny ACEs come first so they win. |
//! | `(A;;FA;;;SY)` | SYSTEM: full access | The service itself, including creating further instances. |
//! | `(A;;FA;;;BA)` | Administrators (elevated tokens only; filtered admin tokens carry BA as deny-only): full access | Admin tooling; administrators can control the service anyway. |
//! | `(A;;0x120083;;;IU)` | INTERACTIVE users (console and RDP sessions): `FILE_READ_DATA` (0x1), `FILE_WRITE_DATA` (0x2), `FILE_READ_ATTRIBUTES` (0x80), `READ_CONTROL` (0x20000), `SYNCHRONIZE` (0x100000) | Exactly what a client needs: read, write, read the owner for the server check, wait. Deliberately **not** `GENERIC_WRITE`/`FILE_GENERIC_WRITE`: those include `FILE_APPEND_DATA`, which for pipes *is* `FILE_CREATE_PIPE_INSTANCE`; granting it would let any user add an instance of our pipe and impersonate the service to other clients. Not `FILE_WRITE_ATTRIBUTES` either (only needed for `SetNamedPipeHandleState`, which byte-mode clients do not call). Service accounts (LocalService, NetworkService), batch logons and anonymous are not INTERACTIVE and get nothing. |
//! | `S:(ML;;NW;;;ME)` | Mandatory label Medium, no-write-up | Low-integrity (sandboxed) processes of an interactive user cannot write to the pipe, so they cannot drive the service. This is also the implicit default, stated explicitly. |
//!
//! **Constraint for the service layer:** the DACL admits *every* interactive user. On a machine
//! where several users are logged on at once (fast user switching, RDP), any of them can connect.
//! Whether a given client may do anything is the service's decision, based on the
//! [`ClientIdentity`] (session, user SID, elevation) that this module reports truthfully; this
//! crate makes no authorization decision of its own.
//!
//! The pipe is created with `FILE_FLAG_FIRST_PIPE_INSTANCE` for the first instance (fails if the
//! name already exists — a squatter makes the service fail loudly instead of sharing the name) and
//! with `PIPE_REJECT_REMOTE_CLIENTS` for every instance.
//!
//! # Recognising the real service (client side)
//!
//! Before sending anything, the client reads the owner of the pipe object through its own handle
//! (`GetSecurityInfo`, needs only `READ_CONTROL`) and accepts it only if the owner is in the
//! policy's list — SYSTEM or Administrators for [`ServerPolicy::privileged`]. Optionally it also
//! requires the server process's session to be 0 (services) and/or its PID to equal the service's
//! PID as reported by the service control manager. Rejected alternatives:
//!
//! * checking the server process's token owner: a standard user cannot open a SYSTEM process's
//!   token, so it would not work for the main use case;
//! * checking the server's image path only: an attacker can run a copy of the real binary.
//!
//! The owner check works for any client, and only a process that is already elevated can pass it.
//!
//! # Learning who the client is (server side)
//!
//! The server takes the client's PID and session from the pipe (`GetNamedPipeClientProcessId`,
//! `GetNamedPipeClientSessionId`) and its user SID and elevation by impersonating the client
//! (`ImpersonateNamedPipeClient` after the first message has been read — the documented
//! requirement — then `OpenThreadToken`, then `RevertToSelf`). Clients connect with
//! `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`, which allows exactly this identification
//! and nothing more. If `RevertToSelf` ever failed the thread would keep running as the client;
//! the process aborts in that case rather than continue with a foreign identity.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::Security::Authorization::SE_KERNEL_OBJECT;
use windows_sys::Win32::Security::{RevertToSelf, TOKEN_QUERY};
use windows_sys::Win32::System::Pipes::{
    GetNamedPipeClientProcessId, GetNamedPipeClientSessionId, GetNamedPipeServerProcessId,
    GetNamedPipeServerSessionId, ImpersonateNamedPipeClient,
};
use windows_sys::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

use crate::win::{
    Sid, check_bool, current_user_sid, object_security, owned_handle, raw, token_elevated,
    token_user,
};

/// Access mask granted to interactive users on the pipe (see module docs).
pub const CLIENT_ACCESS_MASK: u32 = 0x0012_0083;

/// The SDDL of the service's control pipe, with the owner chosen for the current process:
/// `SY` when running as SYSTEM, `BA` otherwise (requires an elevated administrator token).
pub fn service_pipe_sddl() -> io::Result<String> {
    let owner = if current_user_sid()? == Sid::local_system()? {
        "SY"
    } else {
        "BA"
    };
    Ok(service_pipe_sddl_with_owner(owner))
}

/// The SDDL of the service pipe with an explicit owner (SDDL alias or SID string).
pub fn service_pipe_sddl_with_owner(owner: &str) -> String {
    format!(
        "O:{owner}D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x{CLIENT_ACCESS_MASK:x};;;IU)S:(ML;;NW;;;ME)"
    )
}

/// Which servers a client is willing to talk to.
#[derive(Clone, Debug)]
pub struct ServerPolicy {
    /// Accepted owners of the pipe object.
    pub allowed_owners: Vec<Sid>,
    /// Required session of the server process (`Some(0)` for a Windows service).
    pub required_session: Option<u32>,
    /// Required PID of the server process (e.g. from the service control manager).
    pub expected_process_id: Option<u32>,
}

impl ServerPolicy {
    /// Owner must be SYSTEM or Administrators — only an elevated process can create such a pipe.
    pub fn privileged() -> io::Result<Self> {
        Ok(Self {
            allowed_owners: vec![Sid::local_system()?, Sid::administrators()?],
            required_session: None,
            expected_process_id: None,
        })
    }

    /// Owner must be exactly `sid` (tests and per-user setups).
    pub fn owned_by(sid: Sid) -> Self {
        Self {
            allowed_owners: vec![sid],
            required_session: None,
            expected_process_id: None,
        }
    }
}

/// What the client learned about the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerInfo {
    /// Server process ID.
    pub process_id: u32,
    /// Server session ID.
    pub session_id: u32,
    /// Owner of the pipe object.
    pub owner: Sid,
}

/// What the server learned about a client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientIdentity {
    /// Client process ID (as of connection time).
    pub process_id: u32,
    /// Client session ID.
    pub session_id: u32,
    /// User the client runs as (from the impersonation token).
    pub user: Sid,
    /// Whether the client's token is elevated.
    pub elevated: bool,
}

/// Checks the server end of a freshly opened client handle against `policy`.
pub(crate) fn verify_server(pipe: HANDLE, policy: &ServerPolicy) -> Result<ServerInfo, String> {
    let security =
        object_security(pipe, SE_KERNEL_OBJECT).map_err(|e| format!("无法读取管道所有者：{e}"))?;
    let mut pid = 0u32;
    let mut session = 0u32;
    // SAFETY: pipe is a valid client handle; out values are writable locals.
    check_bool(unsafe { GetNamedPipeServerProcessId(pipe, &mut pid) })
        .map_err(|e| format!("无法读取服务端进程：{e}"))?;
    // SAFETY: as above.
    check_bool(unsafe { GetNamedPipeServerSessionId(pipe, &mut session) })
        .map_err(|e| format!("无法读取服务端会话：{e}"))?;
    if !policy.allowed_owners.contains(&security.owner) {
        return Err(format!("管道所有者 {} 不可信", security.owner));
    }
    if let Some(required) = policy.required_session
        && required != session
    {
        return Err(format!("服务端会话 {session} 不符合要求"));
    }
    if let Some(expected) = policy.expected_process_id
        && expected != pid
    {
        return Err(format!("服务端进程 {pid} 不是预期的服务进程"));
    }
    Ok(ServerInfo {
        process_id: pid,
        session_id: session,
        owner: security.owner,
    })
}

/// PID and session of the client end; available right after connection.
pub(crate) fn client_process(pipe: HANDLE) -> io::Result<(u32, u32)> {
    let mut pid = 0u32;
    let mut session = 0u32;
    // SAFETY: pipe is a valid, connected server handle; out values are writable locals.
    check_bool(unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) })?;
    // SAFETY: as above.
    check_bool(unsafe { GetNamedPipeClientSessionId(pipe, &mut session) })?;
    Ok((pid, session))
}

/// User SID and elevation of a process, read from its primary token. Used to charge a pending
/// connection to an account *before* the handshake frame (impersonation needs a read first).
/// The connection's authoritative identity is still taken by impersonation after the handshake
/// and must match; see `server.rs`.
pub(crate) fn process_identity(pid: u32) -> io::Result<(Sid, bool)> {
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: query-only access to a process; the handle is owned and closed on drop.
    let process = unsafe { owned_handle(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid)) }?;
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: process is a valid handle; token receives a new handle we own.
    check_bool(unsafe { OpenProcessToken(raw(&process), TOKEN_QUERY, &mut token) })?;
    // SAFETY: the call succeeded, so token is valid and owned by us.
    let token = unsafe { owned_handle(token) }?;
    Ok((token_user(raw(&token))?, token_elevated(raw(&token))?))
}

/// Reverts impersonation on drop; aborts the process if that is impossible.
struct RevertGuard;

impl Drop for RevertGuard {
    fn drop(&mut self) {
        // SAFETY: plain call on the current thread.
        if unsafe { RevertToSelf() } == 0 {
            // Continuing would run service code under the client's identity.
            std::process::abort();
        }
    }
}

/// User SID and elevation of the client, by impersonation. Call only after at least one
/// message has been read from the pipe. Synchronous: no `.await` may happen while impersonating.
pub(crate) fn client_token(pipe: HANDLE) -> io::Result<(Sid, bool)> {
    // SAFETY: pipe is a valid server handle with data already read.
    check_bool(unsafe { ImpersonateNamedPipeClient(pipe) })?;
    let guard = RevertGuard;
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: opening the impersonation token of the current thread; OpenAsSelf = TRUE performs
    // the access check against the service's own identity.
    let opened =
        check_bool(unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) });
    drop(guard);
    opened?;
    // SAFETY: the call succeeded, so token is a valid handle we own.
    let token = unsafe { owned_handle(token) }?;
    let user = token_user(raw(&token))?;
    let elevated = token_elevated(raw(&token))?;
    Ok((user, elevated))
}

/// Validates a local pipe name: must be `\\.\pipe\<name>` (never a remote `\\host\pipe\…`).
pub fn validate_pipe_name(name: &str) -> Result<(), String> {
    const PREFIX: &str = r"\\.\pipe\";
    let Some(rest) = name.strip_prefix(PREFIX) else {
        return Err(format!("管道名必须以 {PREFIX} 开头"));
    };
    if rest.is_empty() || name.len() > 256 || name.contains('\0') || rest.contains('/') {
        return Err("管道名无效".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::win::SecurityDescriptor;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    };

    #[test]
    fn service_sddl_parses_and_contains_each_ace() {
        let sddl = service_pipe_sddl_with_owner("SY");
        let sd = SecurityDescriptor::from_sddl(&sddl).unwrap();
        let back = sd
            .to_sddl(
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
            )
            .unwrap();
        assert!(back.starts_with("O:SY"), "{back}");
        assert!(back.contains("D:P"), "{back}");
        assert!(back.contains("(D;;FA;;;NU)"), "{back}");
        assert!(back.contains("(A;;FA;;;SY)"), "{back}");
        assert!(back.contains("(A;;FA;;;BA)"), "{back}");
        assert!(back.contains("(A;;0x120083;;;IU)"), "{back}");
        assert!(back.contains("S:(ML;;NW;;;ME)"), "{back}");
        // Deny precedes allows.
        let deny = back.find("(D;").unwrap();
        let first_allow = back.find("(A;").unwrap();
        assert!(deny < first_allow);
    }

    #[test]
    fn client_mask_excludes_instance_creation_and_attribute_writes() {
        const FILE_CREATE_PIPE_INSTANCE: u32 = 0x4;
        const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
        const WRITE_DAC: u32 = 0x40000;
        const WRITE_OWNER: u32 = 0x80000;
        const DELETE: u32 = 0x10000;
        for forbidden in [
            FILE_CREATE_PIPE_INSTANCE,
            FILE_WRITE_ATTRIBUTES,
            WRITE_DAC,
            WRITE_OWNER,
            DELETE,
        ] {
            assert_eq!(CLIENT_ACCESS_MASK & forbidden, 0, "{forbidden:#x}");
        }
        assert_eq!(CLIENT_ACCESS_MASK, 0x1 | 0x2 | 0x80 | 0x20000 | 0x100000);
    }

    #[test]
    fn pipe_names() {
        assert!(validate_pipe_name(r"\\.\pipe\Qingzhou.Svc.Control.v1").is_ok());
        assert!(validate_pipe_name(r"\\host\pipe\x").is_err());
        assert!(validate_pipe_name(r"\\.\pipe\").is_err());
        assert!(validate_pipe_name("x").is_err());
    }

    #[test]
    fn privileged_policy_lists_system_and_admins() {
        let p = ServerPolicy::privileged().unwrap();
        let names: Vec<String> = p.allowed_owners.iter().map(|s| s.to_sddl()).collect();
        assert_eq!(names, vec!["S-1-5-18", "S-1-5-32-544"]);
    }
}
