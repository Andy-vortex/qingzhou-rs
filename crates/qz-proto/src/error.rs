//! Errors reported to the peer.

use serde::{Deserialize, Serialize};

use crate::limits::{MAX_DETAIL_CHARS, MAX_TEXT_CHARS};
use crate::validate::{TextRule, Validate, ValidationError, opt_text, text};

/// Stable, machine-readable error codes. The interface may branch on them; the text shown to
/// the user comes from [`ErrorInfo::message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The frame could not be read (bad length, not UTF-8).
    BadFrame,
    /// The frame was not a well-formed message.
    BadMessage,
    /// The request type is unknown to this service.
    UnsupportedRequest,
    /// A field broke a protocol limit or a request argument is invalid.
    InvalidArgument,
    /// The peers speak incompatible protocol versions.
    VersionMismatch,
    /// A request arrived before the handshake finished.
    HandshakeRequired,
    /// The referenced line, subscription or entry does not exist.
    NotFound,
    /// Another operation is in progress; try again when it has finished.
    Busy,
    /// The request can only be carried out while connected (for example `update_rules`).
    NotConnected,
    /// There is no usable line to connect with.
    NoUsableLine,
    /// Another sing-box process is running and holds the network.
    ForeignCore,
    /// Another VPN client is controlling the network.
    OtherVpnActive,
    /// The generated configuration did not pass validation.
    ConfigRejected,
    /// The network core failed to start.
    CoreStartFailed,
    /// The text or file handed over for import is empty.
    ImportEmpty,
    /// The text or file handed over for import is too large.
    ImportTooLarge,
    /// Nothing importable was found in the given text, file or subscription.
    NothingToImport,
    /// Downloading a subscription failed.
    FetchFailed,
    /// A subscription URL is refused because it would expose its credentials
    /// (`http://`, or a user name or password before the host).
    UnsafeUrl,
    /// The preferences or routing changed since the interface read them.
    Conflict,
    /// A file could not be read or written.
    IoError,
    /// The service is shutting down.
    ShuttingDown,
    /// An unexpected internal error.
    Internal,
    /// Another Windows account manages Qingzhou on this computer; this interface may only read
    /// the connection stage (see [`crate::AccessLevel::Guest`]).
    NotAuthorized,
    /// The line came from a subscription; its parameters follow the subscription and cannot be
    /// changed here.
    SubscriptionLine,
}

impl ErrorCode {
    /// Default user-facing message, in Simplified Chinese.
    #[must_use]
    pub fn default_message(self) -> &'static str {
        match self {
            Self::BadFrame => "收到的数据无法读取，连接已重置。",
            Self::BadMessage => "收到的消息格式不正确。",
            Self::UnsupportedRequest => "后台服务不支持这个操作，请把轻舟更新到同一版本。",
            Self::InvalidArgument => "填写的内容不符合要求。",
            Self::VersionMismatch => "界面和后台服务的版本不一致，请重新安装轻舟。",
            Self::HandshakeRequired => "尚未与后台服务建立连接。",
            Self::NotFound => "找不到这一项，它可能已被删除。",
            Self::Busy => "正在处理上一个操作，请稍候再试。",
            Self::NotConnected => "连接后才能进行这项操作。",
            Self::NoUsableLine => "还没有可用的线路，请先导入线路。",
            Self::ForeignCore => "检测到另一个 sing-box 正在运行，请先关闭它。",
            Self::OtherVpnActive => "其他 VPN 正在接管网络，请先断开它。",
            Self::ConfigRejected => "生成的配置没有通过检查，未做任何网络改动。",
            Self::CoreStartFailed => "网络核心没有启动成功。",
            Self::ImportEmpty => "没有要导入的内容。",
            Self::ImportTooLarge => "内容太大，请改用订阅地址导入，或删掉文件里与线路无关的部分。",
            Self::NothingToImport => "没有找到可以导入的线路。",
            Self::FetchFailed => "订阅更新失败。",
            Self::UnsafeUrl => {
                "这个订阅地址会暴露令牌，请使用以 https:// 开头、不带用户名密码的地址。"
            }
            Self::Conflict => "设置已在别处更改，请刷新后再试。",
            Self::IoError => "读写文件失败。",
            Self::ShuttingDown => "后台服务正在退出。",
            Self::Internal => "后台服务出现意外错误。",
            Self::NotAuthorized => "这台电脑上的轻舟由另一个 Windows 账户管理。",
            Self::SubscriptionLine => "这条线路来自订阅，参数以订阅为准，不能在这里修改。",
        }
    }
}

/// An error as sent to the peer: stable code, user-facing message and optional technical detail.
///
/// The detail is meant for the diagnostics view and logs. It must already be sanitized by the
/// sender (no secrets, no raw configuration).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[error("{code:?}: {message}")]
pub struct ErrorInfo {
    /// Stable code.
    pub code: ErrorCode,
    /// Message for the user, in Simplified Chinese.
    pub message: String,
    /// Technical detail for diagnostics.
    pub detail: Option<String>,
}

impl ErrorInfo {
    /// An error with the code's default message.
    #[must_use]
    pub fn new(code: ErrorCode) -> Self {
        Self {
            code,
            message: code.default_message().to_owned(),
            detail: None,
        }
    }

    /// An error with a specific message.
    #[must_use]
    pub fn with_message(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            detail: None,
        }
    }

    /// Attaches technical detail.
    #[must_use]
    pub fn detail(mut self, detail: impl Into<String>) -> Self {
        self.detail = Some(detail.into());
        self
    }
}

impl Validate for ErrorInfo {
    fn validate(&self) -> Result<(), ValidationError> {
        text("message", &self.message, TextRule::required(MAX_TEXT_CHARS))?;
        opt_text(
            "detail",
            self.detail.as_ref(),
            TextRule::multiline(MAX_DETAIL_CHARS),
        )
    }
}
