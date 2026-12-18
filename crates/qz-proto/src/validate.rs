//! Field-by-field validation of decoded messages.
//!
//! Serde only checks the shape of a message. [`Validate`] checks everything else: string
//! lengths, list sizes, forbidden characters, identifier syntax, cross references and the rule
//! that no message carries a raw core configuration. Both peers validate every message they
//! decode; the service additionally treats every message from the interface as untrusted.

use std::collections::HashSet;
use std::fmt;

use crate::error::{ErrorCode, ErrorInfo};

/// Implemented by every protocol type.
pub trait Validate {
    /// Checks the value against the protocol limits.
    ///
    /// # Errors
    /// Returns the first problem found, with the path of the offending field.
    fn validate(&self) -> Result<(), ValidationError>;
}

/// A value broke a protocol limit.
///
/// The error never contains the offending value itself, only its location and the kind of
/// problem, so it is safe to log even when the value was a secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{path}: {problem}")]
pub struct ValidationError {
    /// Location of the field, such as `request.lines[3].name`.
    pub path: String,
    /// What is wrong with it.
    pub problem: Problem,
}

/// The kind of problem found by [`Validate`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Problem {
    /// The text is longer than allowed.
    #[error("longer than {max} (got {actual})")]
    TooLong {
        /// Limit (characters, or bytes for import text).
        max: usize,
        /// Actual length in the same unit.
        actual: usize,
    },
    /// The text is empty or only whitespace, or the list is empty, where a value is required.
    #[error("must not be empty")]
    Empty,
    /// The list has more items than allowed.
    #[error("more than {max} items (got {actual})")]
    TooMany {
        /// Limit.
        max: usize,
        /// Actual number of items.
        actual: usize,
    },
    /// The text contains a character that is not allowed here.
    #[error("forbidden character U+{0:04X}")]
    ForbiddenChar(u32),
    /// The text looks like a raw sing-box configuration, which no message may carry.
    #[error("looks like a raw core configuration")]
    LooksLikeCoreConfig,
    /// The identifier does not match `[A-Za-z0-9_-]{1,32}`.
    #[error("not a valid identifier")]
    InvalidId,
    /// The code does not match `[A-Z0-9_]{1,48}`.
    #[error("not a valid code")]
    InvalidCode,
    /// A number is outside its allowed range.
    #[error("out of range")]
    OutOfRange,
    /// The same entry appears twice.
    #[error("duplicate entry")]
    Duplicate,
    /// The value refers to an entry that does not exist in the same message.
    #[error("refers to a missing entry")]
    DanglingReference,
    /// A subscription URL uses `http://`, which would send its access token in clear text.
    #[error("URL must use https")]
    InsecureUrl,
    /// A subscription URL carries a user name or password before the host.
    #[error("URL must not contain user information")]
    UrlCredentials,
    /// A subscription URL is not an `https://` URL at all (other scheme, no host, spaces).
    #[error("not a supported URL")]
    UnsupportedUrl,
    /// Not an IP address or CIDR block.
    #[error("not an IP address or CIDR block")]
    InvalidAddress,
    /// Not a domain name.
    #[error("not a domain name")]
    InvalidDomain,
    /// The text or file handed over for import is empty or only whitespace.
    #[error("nothing to import")]
    EmptyImport,
    /// The text or file handed over for import is larger than
    /// [`MAX_IMPORT_TEXT_BYTES`](crate::limits::MAX_IMPORT_TEXT_BYTES).
    #[error("import content longer than {max} bytes (got {actual})")]
    ImportTooLarge {
        /// Limit in bytes.
        max: usize,
        /// Actual length in bytes.
        actual: usize,
    },
    /// The backup file handed over for restoring is larger than
    /// [`MAX_IMPORT_TEXT_BYTES`](crate::limits::MAX_IMPORT_TEXT_BYTES).
    #[error("backup file longer than {max} bytes (got {actual})")]
    BackupTooLarge {
        /// Limit in bytes.
        max: usize,
        /// Actual length in bytes.
        actual: usize,
    },
    /// The backup file handed over for restoring is empty or only whitespace.
    #[error("empty backup file")]
    EmptyBackup,
    /// Not standard padded base64, or the wrong amount of data.
    #[error("not valid base64 data")]
    InvalidBase64,
    /// The value breaks a rule specific to its type.
    #[error("{0}")]
    Invalid(&'static str),
}

impl ValidationError {
    /// Creates an error at the root path.
    #[must_use]
    pub fn new(problem: Problem) -> Self {
        Self {
            path: String::new(),
            problem,
        }
    }

    /// The error to report to the peer or show to the user.
    ///
    /// Problems with a subscription URL get the `unsafe_url` code and a specific message;
    /// everything else is `invalid_argument` with the path and problem as detail.
    #[must_use]
    pub fn to_error_info(&self) -> ErrorInfo {
        let specific = match self.problem {
            Problem::InsecureUrl => Some((
                ErrorCode::UnsafeUrl,
                "订阅地址必须以 https:// 开头。http 地址以明文传输，订阅里的令牌可能被人截获。",
            )),
            Problem::UrlCredentials => Some((
                ErrorCode::UnsafeUrl,
                "订阅地址里不能带用户名或密码（形如 user:pass@host）。请使用把令牌放在路径或查询参数里的地址。",
            )),
            Problem::UnsupportedUrl => Some((
                ErrorCode::InvalidArgument,
                "订阅地址格式不正确，只支持以 https:// 开头的地址。",
            )),
            Problem::EmptyImport => Some((
                ErrorCode::ImportEmpty,
                ErrorCode::ImportEmpty.default_message(),
            )),
            Problem::ImportTooLarge { .. } => Some((
                ErrorCode::ImportTooLarge,
                ErrorCode::ImportTooLarge.default_message(),
            )),
            Problem::BackupTooLarge { .. } => Some((
                ErrorCode::ImportTooLarge,
                "备份文件太大，不是轻舟做的备份。",
            )),
            Problem::EmptyBackup => Some((ErrorCode::InvalidArgument, "备份文件是空的。")),
            _ => None,
        };
        let info = match specific {
            Some((code, message)) => ErrorInfo::with_message(code, message),
            None => ErrorInfo::new(ErrorCode::InvalidArgument),
        };
        info.detail(self.to_string())
    }

    /// Prefixes the path with a field name.
    #[must_use]
    pub fn at(mut self, field: &str) -> Self {
        self.path = if self.path.is_empty() {
            field.to_owned()
        } else if self.path.starts_with('[') {
            format!("{field}{}", self.path)
        } else {
            format!("{field}.{}", self.path)
        };
        self
    }

    /// Prefixes the path with a list index.
    #[must_use]
    pub fn at_index(mut self, index: usize) -> Self {
        self.path = if self.path.is_empty() || self.path.starts_with('[') {
            format!("[{index}]{}", self.path)
        } else {
            format!("[{index}].{}", self.path)
        };
        self
    }
}

/// How a text field is checked.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TextRule {
    /// Largest length in characters.
    pub max_chars: usize,
    /// Whether an empty or whitespace-only value is rejected.
    pub required: bool,
    /// Whether line feed, carriage return and tab are allowed.
    pub multiline: bool,
}

impl TextRule {
    pub(crate) const fn line(max_chars: usize) -> Self {
        Self {
            max_chars,
            required: false,
            multiline: false,
        }
    }

    pub(crate) const fn required(max_chars: usize) -> Self {
        Self {
            max_chars,
            required: true,
            multiline: false,
        }
    }

    pub(crate) const fn multiline(max_chars: usize) -> Self {
        Self {
            max_chars,
            required: false,
            multiline: true,
        }
    }
}

/// Bidirectional formatting characters, which can make a name display differently from
/// what it is (for example to disguise a file extension).
pub(crate) fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
    )
}

/// Characters rejected in every text field: control characters (other than line feed,
/// carriage return and tab where multi-line text is allowed) and bidirectional controls.
pub(crate) fn check_chars(value: &str, multiline: bool) -> Result<(), ValidationError> {
    for c in value.chars() {
        let allowed_control = multiline && matches!(c, '\n' | '\r' | '\t');
        if (c.is_control() && !allowed_control) || is_bidi_control(c) {
            return Err(ValidationError::new(Problem::ForbiddenChar(u32::from(c))));
        }
    }
    Ok(())
}

/// Heuristic for "this string is a sing-box configuration document".
///
/// Configurations are JSON objects whose top level has `inbounds`, `outbounds` or `endpoints`.
/// No display text legitimately starts with `{` and names one of those keys.
pub(crate) fn looks_like_core_config(value: &str) -> bool {
    let trimmed = value.trim_start();
    trimmed.starts_with('{')
        && ["\"inbounds\"", "\"outbounds\"", "\"endpoints\""]
            .iter()
            .any(|key| trimmed.contains(key))
}

/// Checks one text field.
pub(crate) fn text(field: &str, value: &str, rule: TextRule) -> Result<(), ValidationError> {
    check_text(value, rule).map_err(|e| e.at(field))
}

fn check_text(value: &str, rule: TextRule) -> Result<(), ValidationError> {
    // Strings are bounded by the frame size, so counting is cheap enough.
    let chars = value.chars().count();
    if chars > rule.max_chars {
        return Err(ValidationError::new(Problem::TooLong {
            max: rule.max_chars,
            actual: chars,
        }));
    }
    if rule.required && value.trim().is_empty() {
        return Err(ValidationError::new(Problem::Empty));
    }
    check_chars(value, rule.multiline)?;
    if looks_like_core_config(value) {
        return Err(ValidationError::new(Problem::LooksLikeCoreConfig));
    }
    Ok(())
}

/// Checks an optional text field.
pub(crate) fn opt_text(
    field: &str,
    value: Option<&String>,
    rule: TextRule,
) -> Result<(), ValidationError> {
    match value {
        Some(v) => text(field, v, rule),
        None => Ok(()),
    }
}

/// Checks a machine-readable code: `[A-Z0-9_]{1,48}`.
pub(crate) fn code(field: &str, value: &str) -> Result<(), ValidationError> {
    let ok = !value.is_empty()
        && value.len() <= crate::limits::MAX_CODE_CHARS
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(ValidationError::new(Problem::InvalidCode).at(field))
    }
}

/// Checks a list size and every item.
pub(crate) fn list<T: Validate>(
    field: &str,
    items: &[T],
    max: usize,
) -> Result<(), ValidationError> {
    if items.len() > max {
        return Err(ValidationError::new(Problem::TooMany {
            max,
            actual: items.len(),
        })
        .at(field));
    }
    for (index, item) in items.iter().enumerate() {
        item.validate().map_err(|e| e.at_index(index).at(field))?;
    }
    Ok(())
}

/// Checks a nested value.
pub(crate) fn nested<T: Validate>(field: &str, value: &T) -> Result<(), ValidationError> {
    value.validate().map_err(|e| e.at(field))
}

/// Checks an optional nested value.
pub(crate) fn opt_nested<T: Validate>(
    field: &str,
    value: Option<&T>,
) -> Result<(), ValidationError> {
    match value {
        Some(v) => nested(field, v),
        None => Ok(()),
    }
}

/// Rejects duplicate keys in a list, reporting the index of the second occurrence.
pub(crate) fn unique<K, I>(field: &str, keys: I) -> Result<(), ValidationError>
where
    K: Eq + std::hash::Hash,
    I: IntoIterator<Item = K>,
{
    let mut seen = HashSet::new();
    for (index, key) in keys.into_iter().enumerate() {
        if !seen.insert(key) {
            return Err(ValidationError::new(Problem::Duplicate)
                .at_index(index)
                .at(field));
        }
    }
    Ok(())
}

/// Checks that a number lies in an inclusive range.
pub(crate) fn range<T: PartialOrd + fmt::Debug>(
    field: &str,
    value: T,
    min: T,
    max: T,
) -> Result<(), ValidationError> {
    if value < min || value > max {
        Err(ValidationError::new(Problem::OutOfRange).at(field))
    } else {
        Ok(())
    }
}

impl<T: Validate + ?Sized> Validate for Box<T> {
    fn validate(&self) -> Result<(), ValidationError> {
        (**self).validate()
    }
}

impl<T: Validate> Validate for Option<T> {
    fn validate(&self) -> Result<(), ValidationError> {
        match self {
            Some(v) => v.validate(),
            None => Ok(()),
        }
    }
}
