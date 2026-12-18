//! Read-only check that the service's installation directory can only be modified by trusted
//! accounts.
//!
//! The service runs as SYSTEM. If an ordinary user could replace the service executable, the
//! core (`core\sing-box.exe`) or the rule files it loads, that user would effectively run code
//! or steer traffic as SYSTEM. The installer tightens the ACLs; this module lets the service
//! verify them itself at start-up instead of trusting that the installer did its job.
//!
//! # How to call it
//!
//! ```no_run
//! # use std::path::Path;
//! let install_dir = Path::new(r"C:\Program Files\Qingzhou");
//! let files = [Path::new("qz-service.exe"), Path::new(r"core\sing-box.exe"), Path::new(r"rules\geoip-cn.srs")];
//! match qz_winsvc::installdir::verify_install_dir(install_dir, &files) {
//!     Ok(()) => { /* safe to continue */ }
//!     Err(rejected) => {
//!         // Refuse to start the core; log every finding (path + reason).
//!         for finding in &rejected.findings {
//!             eprintln!("{}: {}", finding.path.display(), finding.problem);
//!         }
//!     }
//! }
//! ```
//!
//! `files` are paths *relative to the installation directory* (no `..`, no absolute paths).
//! `Ok(())` means every checked object passed. `Err` carries **all** findings, one per
//! offending object and reason, so the log shows everything that needs fixing at once. The
//! function never changes any ACL.
//!
//! # What is checked
//!
//! *Checked objects*: the installation directory, every directory between it and each listed
//! file (e.g. `core` for `core\sing-box.exe`), and each listed file. For each:
//!
//! * it exists and is **not a reparse point** (junction / symbolic link — opened without
//!   following it);
//! * the **owner** is a trusted account (the owner implicitly may change the DACL);
//! * the DACL is not NULL (a NULL DACL grants everyone everything);
//! * no **allow** entry grants [`WRITE_LIKE_RIGHTS`] to an untrusted trustee. Inherit-only
//!   entries count too (they decide what new files in the directory will allow). Deny entries
//!   are ignored (they only take rights away). `CREATOR OWNER` is ignored (it is only a
//!   template that is replaced by the actual creator, whose rights then appear explicitly on
//!   the created object, where they are checked). Allow entries of an unknown layout (object or
//!   compound ACEs, which file systems do not use) are reported as unsupported rather than
//!   guessed at.
//!
//! *Ancestors* of the installation directory (its parent up to the volume root): a directory
//! can be renamed away and recreated with other content by whoever may delete or rename it, so
//! for each ancestor the owner must be trusted and no effective (non-inherit-only) allow entry
//! may grant [`REPLACE_RIGHTS`] to an untrusted trustee.
//!
//! **Volume-root exemption.** The root directory of a volume (`C:\`, `D:\`, `\\?\D:\`, a UNC
//! share root; see [`is_volume_root`]) can be neither renamed nor deleted, so `DELETE` on it
//! means nothing; for the root only [`ROOT_REPLACE_RIGHTS`] (delete children, change DACL, take
//! ownership, GENERIC_ALL, MAXIMUM_ALLOWED) count. This matters because the root of a data
//! volume by default grants Authenticated Users "Modify", which includes `DELETE` but not
//! "delete children"; without the exemption an install at `D:\Qingzhou` would be rejected
//! although nobody but administrators can touch it. Other ancestors keep the full rule.
//!
//! **The ancestor rule in short (for installer pre-checks):** every directory above the
//! installation directory must be owned by SYSTEM, Administrators or TrustedInstaller, and none
//! of its non-inherit-only allow entries may give any other account `DELETE`, "delete
//! subfolders and files", "change permissions", "take ownership", full control (GENERIC_ALL)
//! or MAXIMUM_ALLOWED — except that on the volume root `DELETE` is allowed.
//!
//! Trusted accounts by default ([`default_trusted_accounts`]): SYSTEM, BUILTIN\Administrators
//! and `NT SERVICE\TrustedInstaller`. [`verify_install_dir_with`] takes an [`InstallDirPolicy`]
//! with the list (and an optional highest ancestor to check) as a parameter
//! (used by the tests, whose temporary directories are owned by the current user).

use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE};
use windows_sys::Win32::Security::Authorization::SE_FILE_OBJECT;
use windows_sys::Win32::Security::INHERIT_ONLY_ACE;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO,
    FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileAttributeTagInfo,
    GetFileInformationByHandleEx, OPEN_EXISTING, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::SystemServices::MAXIMUM_ALLOWED;

use crate::win::{AceEntry, Sid, check_bool, object_dacl, owned_handle, raw, to_wide};

/// SID of `NT SERVICE\TrustedInstaller`.
pub const TRUSTED_INSTALLER_SID: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// SID of `CREATOR OWNER`.
const CREATOR_OWNER_SID: &str = "S-1-3-0";

/// Rights that let a trustee change a checked object: write or append data (for directories:
/// add files or subdirectories), write extended attributes or attributes, delete, delete
/// children, change the DACL, take ownership, and the generic/maximum forms that include them.
pub const WRITE_LIKE_RIGHTS: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | FILE_DELETE_CHILD
    | DELETE
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL
    | MAXIMUM_ALLOWED;

/// Rights on an ancestor directory that allow renaming or deleting it (and so replacing the
/// whole tree below): delete it, delete its children, or gain those via DACL / ownership.
pub const REPLACE_RIGHTS: u32 =
    DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | MAXIMUM_ALLOWED;

/// [`REPLACE_RIGHTS`] without `DELETE`: what counts on a volume root, which cannot be renamed
/// or deleted.
pub const ROOT_REPLACE_RIGHTS: u32 = REPLACE_RIGHTS & !DELETE;

/// True when `path` is the root directory of a volume: a drive or UNC prefix followed by the
/// root separator and nothing else (`C:\`, `\\?\C:\`, `\\server\share\`). Pure; does not touch
/// the file system. A directory used as a mount point for another volume is *not* treated as a
/// root here (it can be renamed like any other directory on its parent volume).
pub fn is_volume_root(path: &Path) -> bool {
    let mut components = path.components();
    matches!(
        (components.next(), components.next(), components.next()),
        (Some(Component::Prefix(_)), Some(Component::RootDir), None)
    )
}

/// Why one object failed the check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InstallDirProblem {
    /// The installation directory is not absolute, or a listed path is absolute or contains
    /// `..` / `.` / a drive prefix.
    InvalidPath,
    /// The object does not exist.
    Missing,
    /// The object could not be opened or its security could not be read.
    Unreadable(String),
    /// The object is a junction or symbolic link.
    ReparsePoint,
    /// The owner is not a trusted account.
    UntrustedOwner {
        /// Owner SID.
        owner: String,
    },
    /// The DACL is NULL: everyone has full access.
    NullDacl,
    /// An allow entry grants write-like rights to an untrusted trustee.
    WritableByUntrusted {
        /// Trustee SID.
        trustee: String,
        /// The offending rights (subset of [`WRITE_LIKE_RIGHTS`]).
        rights: u32,
    },
    /// An ancestor directory may be renamed or deleted by an untrusted trustee.
    AncestorReplaceable {
        /// Trustee SID.
        trustee: String,
        /// The offending rights (subset of [`REPLACE_RIGHTS`]).
        rights: u32,
    },
    /// An allow entry of a layout this check does not decode.
    UnsupportedAce {
        /// `ACE_HEADER.AceType`.
        ace_type: u8,
    },
    /// An executable-type file (or `.local` / `.manifest` / `.config` redirection entry) that is
    /// not on the allow list sits in a checked directory. See [`verify_install_contents`].
    UnexpectedExecutable {
        /// Path relative to the installation directory, made safe for logs and messages
        /// (see [`safe_display_name`]).
        name: String,
    },
    /// A named alternate data stream with an executable-type name.
    UnexpectedStream {
        /// `relative-path:stream`, made safe for display.
        name: String,
    },
    /// A checked directory holds more entries than [`MAX_SCANNED_ENTRIES`]; treated as unsafe
    /// rather than scanned without bound.
    TooManyEntries {
        /// The limit that was exceeded.
        limit: usize,
    },
}

impl fmt::Display for InstallDirProblem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPath => f.write_str("路径无效"),
            Self::Missing => f.write_str("文件或目录不存在"),
            Self::Unreadable(e) => write!(f, "无法读取安全信息：{e}"),
            Self::ReparsePoint => f.write_str("是链接（重解析点），不允许"),
            Self::UntrustedOwner { owner } => write!(f, "所有者 {owner} 不可信"),
            Self::NullDacl => f.write_str("没有访问控制列表，任何人都可修改"),
            Self::WritableByUntrusted { trustee, rights } => {
                write!(f, "不可信账户 {trustee} 有修改权限（{rights:#x}）")
            }
            Self::AncestorReplaceable { trustee, rights } => {
                write!(
                    f,
                    "不可信账户 {trustee} 可以改名或删除上级目录（{rights:#x}）"
                )
            }
            Self::UnsupportedAce { ace_type } => write!(f, "无法识别的访问项类型 {ace_type}"),
            Self::UnexpectedExecutable { name } => {
                write!(f, "安装目录里有清单以外的可执行类文件：{name}")
            }
            Self::UnexpectedStream { name } => write!(f, "文件带有可执行类的附加数据流：{name}"),
            Self::TooManyEntries { limit } => {
                write!(f, "目录里的条目超过 {limit} 个，无法完整检查")
            }
        }
    }
}

/// One finding: which object, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallDirFinding {
    /// Full path of the object.
    pub path: PathBuf,
    /// The reason.
    pub problem: InstallDirProblem,
}

/// The installation directory failed the check; `findings` lists every problem found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallDirRejected {
    /// All findings (never empty).
    pub findings: Vec<InstallDirFinding>,
}

impl fmt::Display for InstallDirRejected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "安装目录的权限不安全（{} 处问题）", self.findings.len())?;
        for finding in &self.findings {
            write!(f, "；{}：{}", finding.path.display(), finding.problem)?;
        }
        Ok(())
    }
}

impl std::error::Error for InstallDirRejected {}

/// SYSTEM, BUILTIN\Administrators and `NT SERVICE\TrustedInstaller`.
pub fn default_trusted_accounts() -> io::Result<Vec<Sid>> {
    Ok(vec![
        Sid::local_system()?,
        Sid::administrators()?,
        Sid::parse(TRUSTED_INSTALLER_SID)?,
    ])
}

/// What [`verify_install_dir_with`] treats as trusted and how far up it looks.
#[derive(Clone, Debug)]
pub struct InstallDirPolicy {
    /// Accounts that may own and modify the checked objects.
    pub trusted: Vec<Sid>,
    /// Highest ancestor to check. `None` (production) checks every ancestor up to the volume
    /// root. `Some(dir)` stops after `dir`; meant for tests whose temporary directories live
    /// below a user profile that the test does not control.
    pub ancestor_limit: Option<PathBuf>,
}

impl InstallDirPolicy {
    /// Production policy: [`default_trusted_accounts`], all ancestors.
    pub fn production() -> io::Result<Self> {
        Ok(Self {
            trusted: default_trusted_accounts()?,
            ancestor_limit: None,
        })
    }
}

/// Checks `install_dir` and `files` (relative to it) with [`InstallDirPolicy::production`].
/// See the module documentation. Read-only.
pub fn verify_install_dir(install_dir: &Path, files: &[&Path]) -> Result<(), InstallDirRejected> {
    match InstallDirPolicy::production() {
        Ok(policy) => verify_install_dir_with(install_dir, files, &policy),
        Err(e) => Err(InstallDirRejected {
            findings: vec![InstallDirFinding {
                path: install_dir.to_path_buf(),
                problem: InstallDirProblem::Unreadable(e.to_string()),
            }],
        }),
    }
}

/// Like [`verify_install_dir`] with an explicit policy.
pub fn verify_install_dir_with(
    install_dir: &Path,
    files: &[&Path],
    policy: &InstallDirPolicy,
) -> Result<(), InstallDirRejected> {
    let trusted = policy.trusted.as_slice();
    let mut findings = Vec::new();
    let mut add = |path: &Path, problem| {
        findings.push(InstallDirFinding {
            path: path.to_path_buf(),
            problem,
        })
    };
    if !install_dir.is_absolute() {
        add(install_dir, InstallDirProblem::InvalidPath);
        return Err(InstallDirRejected { findings });
    }
    let creator_owner = Sid::parse(CREATOR_OWNER_SID).ok();

    // Objects that must not be writable: the directory, intermediate directories, the files.
    let mut targets: Vec<PathBuf> = vec![install_dir.to_path_buf()];
    for rel in files {
        if rel.as_os_str().is_empty()
            || !rel.components().all(|c| matches!(c, Component::Normal(_)))
        {
            add(&install_dir.join(rel), InstallDirProblem::InvalidPath);
            continue;
        }
        let mut current = install_dir.to_path_buf();
        for component in rel.components() {
            current.push(component);
            if !targets.contains(&current) {
                targets.push(current.clone());
            }
        }
    }
    for target in &targets {
        for problem in check_object(target, trusted, creator_owner.as_ref(), Rule::Target) {
            add(target, problem);
        }
    }
    findings.extend(ancestor_findings(
        install_dir,
        policy,
        creator_owner.as_ref(),
    ));
    if findings.is_empty() {
        Ok(())
    } else {
        Err(InstallDirRejected { findings })
    }
}

/// Checks only the ancestors of `install_dir` (its parent up to the volume root), with the
/// same rule as [`verify_install_dir_with`]. The installation directory itself need not exist:
/// this is the check an installer runs before creating it. Read-only.
pub fn verify_install_ancestors(
    install_dir: &Path,
    policy: &InstallDirPolicy,
) -> Result<(), InstallDirRejected> {
    if !install_dir.is_absolute() {
        return Err(InstallDirRejected {
            findings: vec![InstallDirFinding {
                path: install_dir.to_path_buf(),
                problem: InstallDirProblem::InvalidPath,
            }],
        });
    }
    let creator_owner = Sid::parse(CREATOR_OWNER_SID).ok();
    let findings = ancestor_findings(install_dir, policy, creator_owner.as_ref());
    if findings.is_empty() {
        Ok(())
    } else {
        Err(InstallDirRejected { findings })
    }
}

/// Ancestors must not be renameable or deletable by untrusted accounts.
fn ancestor_findings(
    install_dir: &Path,
    policy: &InstallDirPolicy,
    creator_owner: Option<&Sid>,
) -> Vec<InstallDirFinding> {
    let mut findings = Vec::new();
    for ancestor in install_dir.ancestors().skip(1) {
        let rule = if is_volume_root(ancestor) {
            Rule::VolumeRoot
        } else {
            Rule::Ancestor
        };
        for problem in check_object(ancestor, &policy.trusted, creator_owner, rule) {
            findings.push(InstallDirFinding {
                path: ancestor.to_path_buf(),
                problem,
            });
        }
        if policy.ancestor_limit.as_deref() == Some(ancestor) {
            break;
        }
    }
    findings
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rule {
    /// Installation directory, intermediate directories, listed files: must not be writable.
    Target,
    /// Ancestor directory: must not be replaceable.
    Ancestor,
    /// Ancestor that is the volume root (`DELETE` exempt).
    VolumeRoot,
}

fn check_object(
    path: &Path,
    trusted: &[Sid],
    creator_owner: Option<&Sid>,
    rule: Rule,
) -> Vec<InstallDirProblem> {
    let mut problems = Vec::new();
    let wide = match to_wide(path.as_os_str()) {
        Ok(w) => w,
        Err(_) => return vec![InstallDirProblem::InvalidPath],
    };
    // SAFETY: wide is NUL-terminated; read-only access; the reparse point itself is opened,
    // never its target.
    let handle = unsafe {
        owned_handle(CreateFileW(
            wide.as_ptr(),
            READ_CONTROL | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        ))
    };
    let handle = match handle {
        Ok(h) => h,
        Err(e) if matches!(e.raw_os_error(), Some(2) | Some(3)) => {
            return vec![InstallDirProblem::Missing];
        }
        Err(e) => return vec![InstallDirProblem::Unreadable(e.to_string())],
    };
    let mut tag = FILE_ATTRIBUTE_TAG_INFO {
        FileAttributes: 0,
        ReparseTag: 0,
    };
    // SAFETY: handle is open; tag is a writable struct of the size passed.
    let attrs = check_bool(unsafe {
        GetFileInformationByHandleEx(
            raw(&handle),
            FileAttributeTagInfo,
            (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
            std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    });
    match attrs {
        Ok(()) if tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
            problems.push(InstallDirProblem::ReparsePoint);
        }
        Ok(()) => {}
        Err(e) => return vec![InstallDirProblem::Unreadable(e.to_string())],
    }
    let security = match object_dacl(raw(&handle), SE_FILE_OBJECT) {
        Ok(s) => s,
        Err(e) => {
            problems.push(InstallDirProblem::Unreadable(e.to_string()));
            return problems;
        }
    };
    if !trusted.contains(&security.owner) {
        problems.push(InstallDirProblem::UntrustedOwner {
            owner: security.owner.to_sddl(),
        });
    }
    let Some(entries) = security.dacl else {
        problems.push(InstallDirProblem::NullDacl);
        return problems;
    };
    problems.extend(ace_problems(&entries, trusted, creator_owner, rule));
    problems
}

/// Evaluates DACL entries against a rule. Pure (no system calls besides SID formatting).
fn ace_problems(
    entries: &[AceEntry],
    trusted: &[Sid],
    creator_owner: Option<&Sid>,
    rule: Rule,
) -> Vec<InstallDirProblem> {
    let mut problems = Vec::new();
    let watched = match rule {
        Rule::Target => WRITE_LIKE_RIGHTS,
        Rule::Ancestor => REPLACE_RIGHTS,
        Rule::VolumeRoot => ROOT_REPLACE_RIGHTS,
    };
    for ace in entries {
        let is_allow = matches!(ace.ace_type, 0 | 4 | 5 | 9 | 11);
        if !is_allow {
            continue; // deny and audit/other entries never grant anything
        }
        let inherit_only = u32::from(ace.flags) & INHERIT_ONLY_ACE != 0;
        if rule != Rule::Target && inherit_only {
            continue; // does not apply to the ancestor itself
        }
        let rights = ace.mask & watched;
        if rights == 0 {
            continue;
        }
        let Some(sid) = &ace.sid else {
            problems.push(InstallDirProblem::UnsupportedAce {
                ace_type: ace.ace_type,
            });
            continue;
        };
        if trusted.contains(sid) || creator_owner == Some(sid) {
            continue;
        }
        let trustee = sid.to_sddl();
        problems.push(match rule {
            Rule::Target => InstallDirProblem::WritableByUntrusted { trustee, rights },
            Rule::Ancestor | Rule::VolumeRoot => {
                InstallDirProblem::AncestorReplaceable { trustee, rights }
            }
        });
    }
    problems
}

// ---- Contents: no unexpected executables -------------------------------------------------------

/// File-name extensions treated as executable or as changing how programs load code (compared
/// case-insensitively, after removing trailing dots and spaces). `.manifest` and `.config` next
/// to a program change its activation context or runtime configuration; `.local` (file or
/// directory) redirects its DLL search.
pub const EXECUTABLE_EXTENSIONS: &[&str] = &[
    "dll", "exe", "sys", "ocx", "cpl", "drv", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs",
    "vbe", "js", "jse", "wsf", "wsh", "hta", "msi", "msp", "msc", "pif", "lnk", "mui", "efi",
    "manifest", "config", "local",
];

/// Upper bound on directory entries (and alternate streams) examined by
/// [`verify_install_contents`]; beyond it the directory is reported as unsafe.
pub const MAX_SCANNED_ENTRIES: usize = 10_000;

/// Longest name kept in a finding, in characters.
const MAX_DISPLAY_CHARS: usize = 120;

/// True when `name` (a file, directory or stream name) has an executable-type extension.
/// Trailing dots and spaces are ignored, because Windows strips them when a name is opened
/// through the normal path rules (so `version.dll.` can masquerade as `version.dll`).
pub fn is_executable_name(name: &str) -> bool {
    let trimmed = name.trim_end_matches(['.', ' ']);
    let Some((_, ext)) = trimmed.rsplit_once('.') else {
        return false;
    };
    let ext = ext.to_lowercase();
    EXECUTABLE_EXTENSIONS.iter().any(|e| *e == ext)
}

/// Makes an attacker-controlled name safe for logs and user-facing text: control characters
/// and invisible formatting characters (bidirectional overrides, zero-width characters, byte
/// order mark) become `?`, and the result is cut to 120 characters with `…`.
pub fn safe_display_name(name: &str) -> String {
    let mut out = String::new();
    for (count, c) in name.chars().enumerate() {
        if count == MAX_DISPLAY_CHARS {
            out.push('…');
            break;
        }
        let invisible = c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{202A}'..='\u{202E}'
                    | '\u{2060}'..='\u{2069}'
                    | '\u{FEFF}'
                    | '\u{FFF9}'..='\u{FFFB}'
            );
        out.push(if invisible { '?' } else { c });
    }
    out
}

/// Checks that the installation directory, and every directory holding a file of `allowed`
/// (relative paths), contains no executable-type entry other than the allowed files. Read-only.
///
/// What counts: any file or directory whose long name **or 8.3 short name** has an extension
/// from [`EXECUTABLE_EXTENSIONS`] (trailing dots and spaces ignored) and whose long name is not
/// on the allow list (compared case-insensitively); and any named alternate data stream with
/// such a name on any entry or on the directory itself. Other extra files (documents, licences,
/// icons) are fine. Subdirectories that hold no allowed file are not entered: Windows does not
/// load code from them on its own.
///
/// At most [`MAX_SCANNED_ENTRIES`] entries and streams are examined in total; a directory with
/// more is reported as [`InstallDirProblem::TooManyEntries`]. Entries that cannot be read are
/// reported as [`InstallDirProblem::Unreadable`]. This check does not look at owners and ACLs;
/// [`verify_install_dir_strict`] combines both.
pub fn verify_install_contents(
    install_dir: &Path,
    allowed: &[&Path],
) -> Result<(), InstallDirRejected> {
    reject_if_any(scan_contents(install_dir, allowed, MAX_SCANNED_ENTRIES))
}

/// [`verify_install_dir`] plus [`verify_install_contents`] with the same list (the listed files
/// are both checked and the only executables allowed). All findings of both are returned.
pub fn verify_install_dir_strict(
    install_dir: &Path,
    files: &[&Path],
) -> Result<(), InstallDirRejected> {
    match InstallDirPolicy::production() {
        Ok(policy) => verify_install_dir_strict_with(install_dir, files, &policy),
        Err(e) => Err(InstallDirRejected {
            findings: vec![InstallDirFinding {
                path: install_dir.to_path_buf(),
                problem: InstallDirProblem::Unreadable(e.to_string()),
            }],
        }),
    }
}

/// Like [`verify_install_dir_strict`] with an explicit policy.
pub fn verify_install_dir_strict_with(
    install_dir: &Path,
    files: &[&Path],
    policy: &InstallDirPolicy,
) -> Result<(), InstallDirRejected> {
    let mut findings = match verify_install_dir_with(install_dir, files, policy) {
        Ok(()) => Vec::new(),
        Err(rejected) => rejected.findings,
    };
    if install_dir.is_absolute() {
        findings.extend(scan_contents(install_dir, files, MAX_SCANNED_ENTRIES));
    }
    reject_if_any(findings)
}

fn reject_if_any(findings: Vec<InstallDirFinding>) -> Result<(), InstallDirRejected> {
    if findings.is_empty() {
        Ok(())
    } else {
        Err(InstallDirRejected { findings })
    }
}

/// `\\?\` form of an absolute path, so names with trailing dots or spaces are addressed exactly.
fn verbatim(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    if text.starts_with(r"\\?\") {
        path.to_path_buf()
    } else if let Some(unc) = text.strip_prefix(r"\\") {
        PathBuf::from(format!(r"\\?\UNC\{unc}"))
    } else {
        PathBuf::from(format!(r"\\?\{text}"))
    }
}

fn wide_to_string(wide: &[u16]) -> String {
    let len = wide.iter().position(|&c| c == 0).unwrap_or(wide.len());
    String::from_utf16_lossy(wide.get(..len).unwrap_or_default())
}

/// Owns a handle from `FindFirstFileExW` / `FindFirstStreamW` (closed with `FindClose`).
struct FindHandle(windows_sys::Win32::Foundation::HANDLE);

impl Drop for FindHandle {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful FindFirst* call and is closed exactly once.
        unsafe {
            windows_sys::Win32::Storage::FileSystem::FindClose(self.0);
        }
    }
}

struct DirEntry {
    long: String,
    short: String,
    is_dir: bool,
}

/// Lists a directory (no recursion), at most `budget` entries; `Err(None)` when over budget.
fn list_dir(dir: &Path, budget: &mut usize) -> Result<Vec<DirEntry>, Option<io::Error>> {
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FIND_FIRST_EX_LARGE_FETCH, FindExInfoStandard,
        FindExSearchNameMatch, FindFirstFileExW, FindNextFileW, WIN32_FIND_DATAW,
    };
    let pattern = to_wide(verbatim(&dir.join("*")).as_os_str()).map_err(Some)?;
    // SAFETY: an all-zero WIN32_FIND_DATAW is a valid out value.
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    // SAFETY: pattern is NUL-terminated; data is a writable WIN32_FIND_DATAW (standard info
    // level, which includes the 8.3 short name).
    let handle = unsafe {
        FindFirstFileExW(
            pattern.as_ptr(),
            FindExInfoStandard,
            (&mut data as *mut WIN32_FIND_DATAW).cast(),
            FindExSearchNameMatch,
            ptr::null(),
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(Some(io::Error::last_os_error()));
    }
    let handle = FindHandle(handle);
    let mut entries = Vec::new();
    loop {
        let long = wide_to_string(&data.cFileName);
        if long != "." && long != ".." {
            if *budget == 0 {
                return Err(None);
            }
            *budget -= 1;
            entries.push(DirEntry {
                long,
                short: wide_to_string(&data.cAlternateFileName),
                is_dir: data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0,
            });
        }
        // SAFETY: handle is a live find handle; data is writable.
        if unsafe { FindNextFileW(handle.0, &mut data) } == 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                break;
            }
            return Err(Some(err));
        }
    }
    Ok(entries)
}

/// Names of the named alternate data streams of `path` (without the `:$DATA` suffix), at most
/// `budget` in total; `Err(None)` when over budget.
fn list_streams(path: &Path, budget: &mut usize) -> Result<Vec<String>, Option<io::Error>> {
    use windows_sys::Win32::Foundation::{ERROR_HANDLE_EOF, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{
        FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, WIN32_FIND_STREAM_DATA,
    };
    let wide = to_wide(verbatim(path).as_os_str()).map_err(Some)?;
    // SAFETY: an all-zero WIN32_FIND_STREAM_DATA is a valid out value.
    let mut data: WIN32_FIND_STREAM_DATA = unsafe { std::mem::zeroed() };
    // SAFETY: wide is NUL-terminated; data is a writable WIN32_FIND_STREAM_DATA.
    let handle = unsafe {
        FindFirstStreamW(
            wide.as_ptr(),
            FindStreamInfoStandard,
            (&mut data as *mut WIN32_FIND_STREAM_DATA).cast(),
            0,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        let err = io::Error::last_os_error();
        // No streams at all (e.g. a directory without named streams).
        if err.raw_os_error() == Some(ERROR_HANDLE_EOF as i32) {
            return Ok(Vec::new());
        }
        return Err(Some(err));
    }
    let handle = FindHandle(handle);
    let mut names = Vec::new();
    loop {
        // ":name:$DATA"; the unnamed default stream is "::$DATA".
        let full = wide_to_string(&data.cStreamName);
        let name = full
            .strip_prefix(':')
            .and_then(|rest| rest.rsplit_once(':'))
            .map(|(name, _kind)| name.to_owned())
            .unwrap_or_default();
        if !name.is_empty() {
            if *budget == 0 {
                return Err(None);
            }
            *budget -= 1;
            names.push(name);
        }
        // SAFETY: handle is a live stream-find handle; data is writable.
        if unsafe { FindNextStreamW(handle.0, (&mut data as *mut WIN32_FIND_STREAM_DATA).cast()) }
            == 0
        {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(ERROR_HANDLE_EOF as i32) {
                break;
            }
            return Err(Some(err));
        }
    }
    Ok(names)
}

fn scan_contents(
    install_dir: &Path,
    allowed: &[&Path],
    max_entries: usize,
) -> Vec<InstallDirFinding> {
    use std::collections::{BTreeMap, BTreeSet};
    let mut findings = Vec::new();
    if !install_dir.is_absolute() {
        findings.push(InstallDirFinding {
            path: install_dir.to_path_buf(),
            problem: InstallDirProblem::InvalidPath,
        });
        return findings;
    }
    // Directory (relative) → allowed names in it (lower case).
    let mut dirs: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
    dirs.insert(PathBuf::new(), BTreeSet::new());
    for rel in allowed {
        if rel.as_os_str().is_empty()
            || !rel.components().all(|c| matches!(c, Component::Normal(_)))
        {
            findings.push(InstallDirFinding {
                path: install_dir.join(rel),
                problem: InstallDirProblem::InvalidPath,
            });
            continue;
        }
        let mut parent = PathBuf::new();
        for component in rel.components() {
            let name = component.as_os_str().to_string_lossy().to_lowercase();
            dirs.entry(parent.clone()).or_default().insert(name);
            parent.push(component);
        }
    }
    // Only directories that hold allowed files (and the root) are scanned; the last component
    // pushed above for each file is the file itself, whose own entry must not be scanned.
    let files: BTreeSet<PathBuf> = allowed.iter().map(|p| p.to_path_buf()).collect();
    let mut budget = max_entries;
    for (rel_dir, names) in &dirs {
        if files.contains(rel_dir) {
            continue;
        }
        let dir = install_dir.join(rel_dir);
        let over = |findings: &mut Vec<InstallDirFinding>| {
            findings.push(InstallDirFinding {
                path: dir.clone(),
                problem: InstallDirProblem::TooManyEntries { limit: max_entries },
            });
        };
        // Streams on the directory itself.
        match list_streams(&dir, &mut budget) {
            Ok(streams) => {
                for stream in streams.iter().filter(|s| is_executable_name(s)) {
                    let shown = format!("{}:{stream}", rel_dir.display());
                    findings.push(InstallDirFinding {
                        path: dir.clone(),
                        problem: InstallDirProblem::UnexpectedStream {
                            name: safe_display_name(&shown),
                        },
                    });
                }
            }
            Err(None) => {
                over(&mut findings);
                return findings;
            }
            Err(Some(e)) if matches!(e.raw_os_error(), Some(2) | Some(3)) => continue, // reported by the ACL check
            Err(Some(e)) => {
                findings.push(InstallDirFinding {
                    path: dir.clone(),
                    problem: InstallDirProblem::Unreadable(e.to_string()),
                });
                continue;
            }
        }
        let entries = match list_dir(&dir, &mut budget) {
            Ok(entries) => entries,
            Err(None) => {
                over(&mut findings);
                return findings;
            }
            Err(Some(e)) => {
                findings.push(InstallDirFinding {
                    path: dir.clone(),
                    problem: InstallDirProblem::Unreadable(e.to_string()),
                });
                continue;
            }
        };
        for entry in entries {
            let rel = rel_dir.join(&entry.long);
            let full = install_dir.join(&rel);
            let is_allowed = names.contains(&entry.long.to_lowercase());
            if !is_allowed
                && (is_executable_name(&entry.long)
                    || (!entry.short.is_empty() && is_executable_name(&entry.short)))
            {
                findings.push(InstallDirFinding {
                    path: full.clone(),
                    problem: InstallDirProblem::UnexpectedExecutable {
                        name: safe_display_name(&rel.display().to_string()),
                    },
                });
            }
            if entry.is_dir {
                continue; // a directory's own streams are checked when (if) it is scanned
            }
            match list_streams(&full, &mut budget) {
                Ok(streams) => {
                    for stream in streams.iter().filter(|s| is_executable_name(s)) {
                        let shown = format!("{}:{stream}", rel.display());
                        findings.push(InstallDirFinding {
                            path: full.clone(),
                            problem: InstallDirProblem::UnexpectedStream {
                                name: safe_display_name(&shown),
                            },
                        });
                    }
                }
                Err(None) => {
                    over(&mut findings);
                    return findings;
                }
                Err(Some(e)) => findings.push(InstallDirFinding {
                    path: full.clone(),
                    problem: InstallDirProblem::Unreadable(e.to_string()),
                }),
            }
        }
    }
    findings
}
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use crate::win::{SecurityDescriptor, check_win32, current_user_sid};
    use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };

    use crate::testutil::ScratchDir;

    /// Replaces the DACL of a path the test created itself (protected, i.e. no inheritance).
    fn set_dacl(path: &Path, dacl_sddl: &str) {
        let sd = SecurityDescriptor::from_sddl(dacl_sddl).unwrap();
        let wide = to_wide(path.as_os_str()).unwrap();
        // SAFETY: test helper on a path it created; the DACL lives in `sd`.
        check_win32(unsafe {
            SetNamedSecurityInfoW(
                wide.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                sd.dacl().unwrap(),
                ptr::null(),
            )
        })
        .unwrap();
    }

    /// Production-like DACL with the test user standing in for the trusted installer account;
    /// Users get read and execute only. Plus CREATOR OWNER and a deny entry, which must be
    /// ignored.
    fn good_dacl(me: &Sid) -> String {
        format!(
            "D:PAI(D;;WD;;;WD)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)"
        )
    }

    /// A scratch directory with a clean protected DACL. The scratch base would otherwise inherit
    /// the user's temp directory ACL, which the test does not control (it is the highest
    /// ancestor the tests check).
    fn clean_scratch(name: &str, me: &Sid) -> ScratchDir {
        let base = ScratchDir::new("inst", name);
        set_dacl(
            base.path(),
            &format!("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})"),
        );
        base
    }

    /// Install tree: svc.exe, core\sing-box.exe, rules\a.srs, all inheriting `good_dacl`. The
    /// returned guard removes everything when the test passes.
    fn tree(name: &str, me: &Sid) -> (ScratchDir, PathBuf) {
        let base = clean_scratch(name, me);
        let dir = base.path().join("app");
        std::fs::create_dir(&dir).unwrap();
        set_dacl(&dir, &good_dacl(me));
        std::fs::write(dir.join("svc.exe"), b"svc").unwrap();
        std::fs::create_dir(dir.join("core")).unwrap();
        std::fs::write(dir.join("core").join("sing-box.exe"), b"core").unwrap();
        std::fs::create_dir(dir.join("rules")).unwrap();
        std::fs::write(dir.join("rules").join("a.srs"), b"rules").unwrap();
        (base, dir)
    }

    fn files() -> Vec<&'static Path> {
        vec![
            Path::new("svc.exe"),
            Path::new(r"core\sing-box.exe"),
            Path::new(r"rules\a.srs"),
        ]
    }

    /// Trusted list for tests: the defaults plus the test user (owner of the temp tree and of
    /// the user's own temp directory chain).
    fn trusted(me: &Sid, dir: &Path) -> InstallDirPolicy {
        let mut trusted = default_trusted_accounts().unwrap();
        trusted.push(me.clone());
        InstallDirPolicy {
            trusted,
            // Ancestors are checked up to the test's own scratch directory: the user's temp
            // directory chain above it is outside the test's control (and on some machines
            // grants Everyone full control, which the production policy rightly rejects).
            ancestor_limit: Some(dir.parent().unwrap().to_path_buf()),
        }
    }

    fn problems_for(rejected: &InstallDirRejected, path: &Path) -> Vec<InstallDirProblem> {
        rejected
            .findings
            .iter()
            .filter(|f| f.path == path)
            .map(|f| f.problem.clone())
            .collect()
    }

    #[test]
    fn default_accounts_are_system_admins_trustedinstaller() {
        let names: Vec<String> = default_trusted_accounts()
            .unwrap()
            .iter()
            .map(Sid::to_sddl)
            .collect();
        assert_eq!(
            names,
            vec!["S-1-5-18", "S-1-5-32-544", TRUSTED_INSTALLER_SID]
        );
    }

    #[test]
    fn well_protected_tree_passes() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("good", &me);
        let result = verify_install_dir_with(&dir, &files(), &trusted(&me, &dir));
        assert_eq!(result, Ok(()));
    }

    #[test]
    fn user_writable_file_and_directory_are_reported() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("writable", &me);
        // Users may modify the core; Everyone may add files to rules\; Authenticated Users get
        // GENERIC_WRITE on the service executable.
        set_dacl(
            &dir.join(r"core\sing-box.exe"),
            &format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})(A;;0x1301bf;;;BU)"),
        );
        set_dacl(
            &dir.join("rules"),
            &format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{me})(A;;0x2;;;WD)"),
        );
        set_dacl(
            &dir.join("svc.exe"),
            &format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})(A;;GW;;;AU)"),
        );
        let rejected = verify_install_dir_with(&dir, &files(), &trusted(&me, &dir)).unwrap_err();
        let core = problems_for(&rejected, &dir.join(r"core\sing-box.exe"));
        let rules = problems_for(&rejected, &dir.join("rules"));
        let svc = problems_for(&rejected, &dir.join("svc.exe"));
        assert!(
            matches!(core.as_slice(), [InstallDirProblem::WritableByUntrusted { trustee, .. }] if trustee == "S-1-5-32-545"),
            "{core:?}"
        );
        assert!(
            matches!(rules.as_slice(), [InstallDirProblem::WritableByUntrusted { trustee, rights }] if trustee == "S-1-1-0" && *rights == 0x2),
            "{rules:?}"
        );
        assert!(
            matches!(svc.as_slice(), [InstallDirProblem::WritableByUntrusted { trustee, .. }] if trustee == "S-1-5-11"),
            "{svc:?}"
        );
        assert_eq!(rejected.findings.len(), 3, "{rejected}");
        assert!(rejected.to_string().contains("不可信账户"));
    }

    #[test]
    fn untrusted_owner_is_reported() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("owner", &me);
        // Without the test user in the trusted list, every object it owns is reported.
        let only_defaults = default_trusted_accounts().unwrap();
        let rejected = verify_install_dir_with(
            &dir,
            &files(),
            &InstallDirPolicy {
                trusted: only_defaults,
                ancestor_limit: Some(dir.parent().unwrap().to_path_buf()),
            },
        )
        .unwrap_err();
        let svc = problems_for(&rejected, &dir.join("svc.exe"));
        assert!(
            svc.contains(&InstallDirProblem::UntrustedOwner {
                owner: me.to_sddl()
            }),
            "{svc:?}"
        );
    }

    #[test]
    fn junction_and_missing_files_and_bad_paths_are_reported() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("junction", &me);
        let elsewhere = dir.parent().unwrap().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("a.srs"), b"x").unwrap();
        std::fs::remove_dir_all(dir.join("rules")).unwrap();
        // `mklink /J` needs no privilege; the child process is waited for.
        let status = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(dir.join("rules"))
            .arg(&elsewhere)
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
        let mut list = files();
        list.push(Path::new("missing.dll"));
        list.push(Path::new(r"..\escape.exe"));
        list.push(Path::new(r"C:\abs.exe"));
        let rejected = verify_install_dir_with(&dir, &list, &trusted(&me, &dir)).unwrap_err();
        let rules = problems_for(&rejected, &dir.join("rules"));
        let missing = problems_for(&rejected, &dir.join("missing.dll"));
        let invalid = rejected
            .findings
            .iter()
            .filter(|f| f.problem == InstallDirProblem::InvalidPath)
            .count();
        std::fs::remove_dir(dir.join("rules")).unwrap(); // removes the link, not the target
        assert!(
            rules.contains(&InstallDirProblem::ReparsePoint),
            "{rules:?}"
        );
        assert_eq!(missing, vec![InstallDirProblem::Missing]);
        assert_eq!(invalid, 2, "{rejected}");
    }

    #[test]
    fn replaceable_ancestor_is_reported() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("ancestor", &me);
        let parent = dir.parent().unwrap().to_path_buf();
        // Users may delete children of the parent: they could rename `app` away.
        set_dacl(
            &parent,
            &format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})(A;;0x1200e9;;;BU)"),
        );
        let rejected = verify_install_dir_with(&dir, &files(), &trusted(&me, &dir)).unwrap_err();
        let found = problems_for(&rejected, &parent);
        // Inherit-only entries on an ancestor do not apply to it: not reported.
        set_dacl(
            &parent,
            &format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})(A;OICIIO;FA;;;BU)"),
        );
        let after = verify_install_dir_with(&dir, &files(), &trusted(&me, &dir));
        assert!(
            matches!(found.as_slice(), [InstallDirProblem::AncestorReplaceable { trustee, rights }] if trustee == "S-1-5-32-545" && *rights == FILE_DELETE_CHILD),
            "{found:?}"
        );
        assert_eq!(after, Ok(()));
    }

    #[test]
    fn relative_install_dir_is_invalid() {
        let rejected = verify_install_dir_with(
            Path::new("relative"),
            &files(),
            &InstallDirPolicy {
                trusted: Vec::new(),
                ancestor_limit: None,
            },
        )
        .unwrap_err();
        assert_eq!(rejected.findings[0].problem, InstallDirProblem::InvalidPath);
    }

    /// Read-only probe of a real, system-protected location with the production defaults.
    #[test]
    fn system_directory_passes_with_production_defaults() {
        let windows = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap();
        let result = verify_install_dir(&windows.join("System32"), &[Path::new("cmd.exe")]);
        assert_eq!(
            result,
            Ok(()),
            "{:?}",
            result.as_ref().err().map(ToString::to_string)
        );
    }

    #[test]
    fn volume_root_detection_is_pure_and_exact() {
        for root in [
            r"C:\",
            r"D:\",
            r"\\?\D:\",
            r"\\server\share\",
            r"\\?\UNC\server\share\",
        ] {
            assert!(is_volume_root(Path::new(root)), "{root}");
        }
        for not_root in [
            r"C:\Program Files",
            r"D:\Qingzhou",
            r"\\server\share\dir",
            "C:",
            "relative",
            r"\",
            "",
        ] {
            assert!(!is_volume_root(Path::new(not_root)), "{not_root}");
        }
        // The ancestor walk ends at the root, which is the one exempted.
        let last = Path::new(r"D:\Qingzhou").ancestors().nth(1).unwrap();
        assert!(is_volume_root(last));
    }

    fn ace(mask: u32, sid: &Sid) -> AceEntry {
        AceEntry {
            ace_type: 0,
            flags: 0,
            mask,
            sid: Some(sid.clone()),
        }
    }

    #[test]
    fn volume_root_exempts_delete_only() {
        let users = Sid::parse("S-1-5-32-545").unwrap();
        let trusted = default_trusted_accounts().unwrap();
        // Data-volume default: Authenticated-Users-style "Modify" (includes DELETE, no delete
        // children) on the root is not a problem…
        let modify = ace(0x0013_01bf, &users);
        assert!(
            ace_problems(
                std::slice::from_ref(&modify),
                &trusted,
                None,
                Rule::VolumeRoot
            )
            .is_empty()
        );
        // …but on any other ancestor DELETE still counts.
        assert_eq!(
            ace_problems(&[modify], &trusted, None, Rule::Ancestor),
            vec![InstallDirProblem::AncestorReplaceable {
                trustee: "S-1-5-32-545".into(),
                rights: DELETE
            }]
        );
        // Delete-children, change-permissions, take-ownership, full control still count on the
        // root.
        for right in [
            FILE_DELETE_CHILD,
            WRITE_DAC,
            WRITE_OWNER,
            GENERIC_ALL,
            MAXIMUM_ALLOWED,
        ] {
            assert_eq!(
                ace_problems(&[ace(right, &users)], &trusted, None, Rule::VolumeRoot),
                vec![InstallDirProblem::AncestorReplaceable {
                    trustee: "S-1-5-32-545".into(),
                    rights: right
                }],
                "{right:#x}"
            );
        }
        assert_eq!(ROOT_REPLACE_RIGHTS & DELETE, 0);
        assert_eq!(ROOT_REPLACE_RIGHTS | DELETE, REPLACE_RIGHTS);
    }

    /// The same distinction on a real directory ACL (a scratch directory standing in for the
    /// root, since the test must not touch a real volume root).
    #[test]
    fn root_rule_on_real_acl() {
        let me = current_user_sid().unwrap();
        let base = clean_scratch("rootrule", &me);
        let dir = base.path().join("stand-in");
        std::fs::create_dir(&dir).unwrap();
        let trusted = vec![me.clone(), Sid::local_system().unwrap()];
        set_dacl(&dir, &format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})(A;;SD;;;BU)"));
        assert!(check_object(&dir, &trusted, None, Rule::VolumeRoot).is_empty());
        assert!(matches!(
            check_object(&dir, &trusted, None, Rule::Ancestor).as_slice(),
            [InstallDirProblem::AncestorReplaceable { rights, .. }] if *rights == DELETE
        ));
        set_dacl(
            &dir,
            &format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})(A;;0x40;;;BU)"),
        );
        assert!(matches!(
            check_object(&dir, &trusted, None, Rule::VolumeRoot).as_slice(),
            [InstallDirProblem::AncestorReplaceable { rights, .. }] if *rights == FILE_DELETE_CHILD
        ));
    }

    #[test]
    fn ancestors_only_check_accepts_a_directory_that_does_not_exist_yet() {
        let me = current_user_sid().unwrap();
        let base = clean_scratch("ancestors-only", &me);
        let not_yet = base.path().join("not-created");
        let policy = trusted(&me, &not_yet);
        assert_eq!(verify_install_ancestors(&not_yet, &policy), Ok(()));
        // The full check needs the directory itself and reports it missing.
        let full = verify_install_dir_with(&not_yet, &[], &policy).unwrap_err();
        assert_eq!(
            full.findings,
            vec![InstallDirFinding {
                path: not_yet.clone(),
                problem: InstallDirProblem::Missing
            }]
        );
        // Ancestor problems are found the same way by both.
        set_dacl(
            base.path(),
            &format!("D:P(A;;FA;;;SY)(A;;FA;;;{me})(A;;SD;;;BU)"),
        );
        let only = verify_install_ancestors(&not_yet, &policy).unwrap_err();
        assert!(matches!(
            only.findings.as_slice(),
            [InstallDirFinding { problem: InstallDirProblem::AncestorReplaceable { rights, .. }, .. }] if *rights == DELETE
        ));
        assert!(!not_yet.exists(), "the check never creates anything");
    }

    fn unexpected(rejected: &InstallDirRejected) -> Vec<String> {
        let mut names: Vec<String> = rejected
            .findings
            .iter()
            .filter_map(|f| match &f.problem {
                InstallDirProblem::UnexpectedExecutable { name }
                | InstallDirProblem::UnexpectedStream { name } => Some(name.clone()),
                _ => None,
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn executable_names_and_safe_display() {
        for name in [
            "version.dll",
            "VERSION.DLL",
            "version.dll.",
            "version.dll ",
            "version.dll. . ",
            "x.Manifest",
            "QingzhouService.exe.local",
            "a.config",
            "PAYLOA~1.DLL",
            "s.ps1",
        ] {
            assert!(is_executable_name(name), "{name}");
        }
        for name in [
            "readme.txt",
            "licence",
            "icon.ico",
            "dll",
            "a.dllx",
            "geoip-cn.srs",
            "",
        ] {
            assert!(!is_executable_name(name), "{name}");
        }
        assert_eq!(safe_display_name("a\u{202E}gpj.exe\n"), "a?gpj.exe?");
        assert_eq!(safe_display_name("x\u{200B}\u{FEFF}y"), "x??y");
        let long = "x".repeat(500);
        let shown = safe_display_name(&long);
        assert_eq!(shown.chars().count(), MAX_DISPLAY_CHARS + 1);
        assert!(shown.ends_with('…'));
    }

    #[test]
    fn allowed_files_only_pass_the_contents_check() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("contents-ok", &me);
        // Non-executable extras are fine.
        std::fs::write(dir.join("readme.txt"), b"doc").unwrap();
        std::fs::write(dir.join("icon.ico"), b"ico").unwrap();
        std::fs::create_dir(dir.join("licenses")).unwrap();
        std::fs::write(dir.join("licenses").join("x.dll"), b"not scanned").unwrap();
        assert_eq!(verify_install_contents(&dir, &files()), Ok(()));
        // The strict check combines ACLs and contents.
        assert_eq!(
            verify_install_dir_strict_with(&dir, &files(), &trusted(&me, &dir)),
            Ok(())
        );
    }

    #[test]
    fn unexpected_executables_are_found_with_bypass_spellings() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("contents-bad", &me);
        std::fs::write(dir.join("version.dll"), b"x").unwrap();
        std::fs::write(dir.join("CRYPTBASE.DLL"), b"x").unwrap();
        std::fs::write(dir.join("svc.exe.local"), b"x").unwrap();
        std::fs::write(dir.join("svc.exe.manifest"), b"x").unwrap();
        // Trailing dot and space: only creatable through the verbatim path form.
        std::fs::write(verbatim(&dir.join("dbghelp.dll.")), b"x").unwrap();
        std::fs::write(verbatim(&dir.join("winmm.dll ")), b"x").unwrap();
        // In the core directory too.
        std::fs::write(dir.join("core").join("extra.exe"), b"x").unwrap();
        // An executable-named alternate data stream on an allowed file.
        std::fs::write(dir.join("svc.exe:evil.dll"), b"x").unwrap();
        let rejected = verify_install_contents(&dir, &files()).unwrap_err();
        let found = unexpected(&rejected);
        let expected: Vec<String> = {
            let mut v: Vec<String> = [
                "CRYPTBASE.DLL",
                "core\\extra.exe",
                "dbghelp.dll.",
                "svc.exe.local",
                "svc.exe.manifest",
                "svc.exe:evil.dll",
                "version.dll",
                "winmm.dll ",
            ]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
            v.sort();
            v
        };
        assert_eq!(found, expected, "{rejected}");
        // Clean up the names normal deletion cannot address.
        std::fs::remove_file(verbatim(&dir.join("dbghelp.dll."))).unwrap();
        std::fs::remove_file(verbatim(&dir.join("winmm.dll "))).unwrap();
    }

    #[test]
    fn short_name_with_executable_extension_is_found() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("contents-short", &me);
        std::fs::write(dir.join("payload.dllx"), b"x").unwrap();
        let mut budget = 100;
        let entries = list_dir(&dir, &mut budget).ok().unwrap();
        let short = entries
            .iter()
            .find(|e| e.long == "payload.dllx")
            .map(|e| e.short.clone())
            .unwrap();
        let result = verify_install_contents(&dir, &files());
        if short.to_lowercase().ends_with(".dll") {
            // 8.3 names are generated on this volume: the short alias is loadable and caught.
            let rejected = result.unwrap_err();
            assert_eq!(unexpected(&rejected), vec!["payload.dllx".to_owned()]);
        } else {
            // 8.3 names are disabled here; the long name alone is not executable.
            eprintln!("8.3 short names disabled on this volume (short = {short:?})");
            assert_eq!(result, Ok(()));
        }
    }

    #[test]
    fn many_entries_are_bounded_and_reported() {
        let me = current_user_sid().unwrap();
        let (_scratch, dir) = tree("contents-many", &me);
        for i in 0..60 {
            std::fs::write(dir.join(format!("note-{i}.txt")), b"x").unwrap();
        }
        let findings = scan_contents(&dir, &files(), 50);
        assert!(
            findings
                .iter()
                .any(|f| f.problem == InstallDirProblem::TooManyEntries { limit: 50 }),
            "{findings:?}"
        );
        // With the production limit the same directory passes.
        assert_eq!(verify_install_contents(&dir, &files()), Ok(()));
    }
}
