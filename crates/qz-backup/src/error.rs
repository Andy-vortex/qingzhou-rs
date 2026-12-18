//! Errors. Every error has a sentence for the user (plain Chinese, no technical terms) and, where
//! it concerns one field, the field's path (`lines[3].verification.exits[0]`) for developers and
//! logs. Nothing here ever contains a secret.

use std::fmt;

/// A field of a backup that is missing, has the wrong type or a value that is not acceptable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    /// Where, as a path from the top of the part it was found in: the outer document
    /// (`encryption.salt`) or the content object (`lines[3].name`). Array indices count from 0.
    pub path: String,
    /// One sentence for the user, in plain Chinese. Never contains a secret.
    pub message: String,
    /// Technical detail for logs and the diagnostics package (may name protocols or fields);
    /// never contains a secret.
    pub detail: Option<String>,
}

impl FieldError {
    pub(crate) fn new(path: impl Into<String>, message: impl Into<String>) -> Self {
        FieldError {
            path: path.into(),
            message: message.into(),
            detail: None,
        }
    }

    pub(crate) fn with_detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

impl fmt::Display for FieldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for FieldError {}

/// Why a backup could not be written or read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupError {
    /// The text is larger than [`crate::limits::MAX_BACKUP_BYTES`] (reading), or the backup would
    /// be (writing).
    TooLarge {
        /// The limit, in bytes.
        max: usize,
        /// The size found, in bytes.
        actual: usize,
    },
    /// The text is not a Qingzhou backup at all (not a JSON object, or `format` is not
    /// `qingzhou-backup`).
    NotBackup,
    /// `version` is a version this build does not know; the whole file is refused.
    UnsupportedVersion(u64),
    /// The outer layer is damaged: a field is missing or has the wrong type or shape.
    Damaged(FieldError),
    /// The file uses a key derivation, cipher or parameter this build does not support.
    UnsupportedEncryption(FieldError),
    /// The file is encrypted and no passphrase was given.
    PassphraseRequired,
    /// The passphrase given for writing is empty or longer than
    /// [`crate::limits::MAX_PASSPHRASE_BYTES`].
    BadPassphrase,
    /// Decryption failed: the passphrase is wrong, or the ciphertext or the authenticated outer
    /// fields were changed. The two cannot be told apart, on purpose.
    WrongPassphraseOrDamaged,
    /// The content breaks a rule (count, range, reference, a line that cannot be read).
    Invalid(FieldError),
    /// The system's random number generator failed.
    Random,
    /// Encryption failed inside the cryptographic library.
    Crypto,
}

impl BackupError {
    /// The sentence for the user.
    pub fn message(&self) -> String {
        match self {
            BackupError::TooLarge { .. } => {
                "备份文件太大，超出了轻舟能处理的大小。如果它确实是轻舟的备份，可能已经损坏。"
                    .to_owned()
            }
            BackupError::NotBackup => "这个文件不是轻舟的备份文件。".to_owned(),
            BackupError::UnsupportedVersion(_) => {
                "这个备份文件来自更新版本的轻舟，请先把轻舟更新到最新版本再恢复。".to_owned()
            }
            BackupError::Damaged(_) => "备份文件已损坏，无法读取。".to_owned(),
            BackupError::UnsupportedEncryption(_) => {
                "这个备份文件用了本版轻舟不认识的加密方式，请先把轻舟更新到最新版本再恢复。"
                    .to_owned()
            }
            BackupError::PassphraseRequired => "这个备份文件设了口令，请输入口令。".to_owned(),
            BackupError::BadPassphrase => {
                "口令不能为空，也不能太长（最多一千多个字母或三百多个汉字）。".to_owned()
            }
            BackupError::WrongPassphraseOrDamaged => "口令不对，或者备份文件已损坏。".to_owned(),
            BackupError::Invalid(e) => e.message.clone(),
            BackupError::Random => "系统没能生成随机数，备份没有完成，请重试。".to_owned(),
            BackupError::Crypto => "加密时出错，备份没有完成，请重试。".to_owned(),
        }
    }

    /// The field concerned, when the error is about one field.
    pub fn field(&self) -> Option<&FieldError> {
        match self {
            BackupError::Damaged(e)
            | BackupError::UnsupportedEncryption(e)
            | BackupError::Invalid(e) => Some(e),
            _ => None,
        }
    }
}

impl fmt::Display for BackupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message())
    }
}

impl std::error::Error for BackupError {}

impl From<FieldError> for BackupError {
    fn from(e: FieldError) -> Self {
        BackupError::Invalid(e)
    }
}
