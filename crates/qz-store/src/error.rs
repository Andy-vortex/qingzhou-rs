//! Errors and notices.
//!
//! Neither type ever carries a secret, a file path or file content: messages are built from
//! fixed texts, file kinds, counts and system error codes only. The `Display` text is simplified
//! Chinese and can be shown to the user as is.

use std::fmt;

/// The files the store keeps in its data directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FileKind {
    /// `lines.json`: lines, subscriptions, the selected line and program routing.
    Lines,
    /// `secrets.bin`: per-line secret bags and subscription URLs (DPAPI-sealed).
    Secrets,
    /// `prefs.json`: preferences.
    Preferences,
    /// `memory.json`: what the exit check remembers per line.
    Memory,
    /// `labelkey.bin`: the key of the diagnostics labeler (DPAPI-sealed).
    LabelKey,
    /// `servers.json`: the last address each line server name resolved to.
    Servers,
}

impl FileKind {
    /// All kinds.
    pub const ALL: [FileKind; 6] = [
        FileKind::Lines,
        FileKind::Secrets,
        FileKind::Preferences,
        FileKind::Memory,
        FileKind::LabelKey,
        FileKind::Servers,
    ];

    /// File name inside the data directory.
    pub const fn file_name(self) -> &'static str {
        match self {
            FileKind::Lines => "lines.json",
            FileKind::Secrets => "secrets.bin",
            FileKind::Preferences => "prefs.json",
            FileKind::Memory => "memory.json",
            FileKind::LabelKey => "labelkey.bin",
            FileKind::Servers => "servers.json",
        }
    }

    /// What the file holds, for messages.
    pub const fn description(self) -> &'static str {
        match self {
            FileKind::Lines => "线路库",
            FileKind::Secrets => "密钥库",
            FileKind::Preferences => "偏好设置",
            FileKind::Memory => "出口核对记录",
            FileKind::LabelKey => "诊断脱敏密钥",
            FileKind::Servers => "服务器地址记录",
        }
    }
}

/// Why an operation failed. `Display` is a user-facing Chinese sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// Another service instance holds the data directory lock.
    AlreadyInUse,
    /// No line with this id.
    LineNotFound,
    /// No subscription with this id.
    SubscriptionNotFound,
    /// The secrets of a line or the URL of a subscription are missing (the secrets file was
    /// damaged, unreadable or lost). The user has to import the line or the subscription again.
    SecretMissing,
    /// The stored line cannot be used: its profile and secrets do not fit together or break a
    /// rule. The text never contains secret values.
    Unusable(String),
    /// Input refused by validation.
    Invalid(String),
    /// A count or size limit would be exceeded.
    LimitExceeded(String),
    /// The preferences changed since the revision the caller based its change on.
    Conflict,
    /// The file was written by a newer version; this version does not modify it.
    NewerFormat(FileKind),
    /// The file was damaged and could not be renamed aside, so it is not overwritten.
    Unavailable(FileKind),
    /// A file-system operation failed.
    Io {
        /// Which file, when the failure concerns one.
        file: Option<FileKind>,
        /// Kind of failure.
        kind: std::io::ErrorKind,
        /// Raw operating-system error code, when there is one.
        code: Option<i32>,
    },
    /// Encryption or decryption failed.
    Crypto {
        /// Which file.
        file: FileKind,
        /// Kind of failure reported by the DPAPI wrapper.
        kind: qz_winsys::ErrorKind,
    },
    /// The system random number generator failed.
    Random,
}

impl StoreError {
    pub(crate) fn io(file: Option<FileKind>, err: &std::io::Error) -> Self {
        StoreError::Io {
            file,
            kind: err.kind(),
            code: err.raw_os_error(),
        }
    }

    pub(crate) fn invalid(message: impl Into<String>) -> Self {
        StoreError::Invalid(message.into())
    }

    pub(crate) fn limit(message: impl Into<String>) -> Self {
        StoreError::LimitExceeded(message.into())
    }
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StoreError::AlreadyInUse => f.write_str("数据目录正被另一个轻舟服务实例使用"),
            StoreError::LineNotFound => f.write_str("找不到这条线路"),
            StoreError::SubscriptionNotFound => f.write_str("找不到这个订阅"),
            StoreError::SecretMissing => {
                f.write_str("保存的密钥缺失（密钥库损坏或无法解密），请重新导入")
            }
            StoreError::Unusable(m) => write!(f, "这条线路的保存数据不可用：{m}"),
            StoreError::Invalid(m) | StoreError::LimitExceeded(m) => f.write_str(m),
            StoreError::Conflict => f.write_str("设置已在别处被修改，请刷新后重试"),
            StoreError::NewerFormat(k) => write!(
                f,
                "{}是由更新版本的轻舟保存的，当前版本不能修改它（文件原样保留）；请把轻舟更新到最新版本",
                k.description()
            ),
            StoreError::Unavailable(k) => write!(
                f,
                "{}文件已损坏且无法改名留存，为免覆盖已暂停保存",
                k.description()
            ),
            StoreError::Io { file, code, .. } => {
                let what = file.map_or("数据目录", FileKind::description);
                match code {
                    Some(c) => write!(f, "读写{what}失败（系统错误 {c}）"),
                    None => write!(f, "读写{what}失败"),
                }
            }
            StoreError::Crypto { file, .. } => {
                write!(f, "加密或解密{}失败", file.description())
            }
            StoreError::Random => f.write_str("无法取得系统随机数"),
        }
    }
}

impl std::error::Error for StoreError {}

/// What a notice is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum NoticeCode {
    /// A damaged file was renamed aside; the store continued with empty contents.
    FileReset,
    /// A sealed file could not be decrypted on this machine or account; it was renamed aside.
    FileUnreadable,
    /// The secrets file was renamed aside because the line library it belongs to was lost.
    SecretsSetAside,
    /// A file was written by a newer version; it is not loaded and not modified.
    NewerFormat,
    /// A damaged file could not be renamed aside; writing it is suspended.
    PreserveFailed,
    /// Some lines have no saved secrets and cannot be used until imported again.
    IncompleteLines,
    /// Some subscriptions have no saved URL and cannot be refreshed until it is entered again.
    IncompleteSubscriptions,
    /// References to missing lines or subscriptions were removed.
    DanglingRemoved,
    /// Lines with an id other than 1 to 32 lower-case letters and digits, or a reserved tag (hand
    /// edits), were kept as unusable; they can only be removed.
    InvalidLineIds,
    /// Exit-check settings held entries this version refuses (such as IPv6 fixed exits); they
    /// were dropped, and a fixed list left empty became the learn mode.
    ExitChecksRepaired,
}

/// Something the caller should show to the user once (typically in the activity log).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Notice {
    /// Stable code.
    pub code: NoticeCode,
    /// The file concerned, if any.
    pub file: Option<FileKind>,
    /// User-facing Chinese sentence.
    pub message: String,
}

impl Notice {
    pub(crate) fn new(
        code: NoticeCode,
        file: Option<FileKind>,
        message: impl Into<String>,
    ) -> Self {
        Notice {
            code,
            file,
            message: message.into(),
        }
    }
}

impl fmt::Display for Notice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
