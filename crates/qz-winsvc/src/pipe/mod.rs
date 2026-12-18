//! Local named-pipe transport between the user interface and the service.
//!
//! The transport provides reliable byte streams cut into frames by a caller-supplied
//! [`FrameCodec`]; it knows nothing about message meaning. See [`security`] for the access
//! control design, which is the important part of this module.

pub mod client;
pub mod codec;
pub mod framed;
pub mod security;
pub mod server;

pub use client::{ClientConnection, PipeClientConfig, connect};
pub use codec::{FrameCodec, FrameError, LengthPrefixed};
pub use framed::{ConnectionLimits, Framed};
pub use security::{ClientIdentity, ServerInfo, ServerPolicy};
pub use server::{
    AccountKeyFn, PipeSecurity, PipeServer, PipeServerConfig, PipeServerHardening, ServerConnection,
};

/// Transport errors.
#[derive(Debug, thiserror::Error)]
pub enum PipeError {
    /// The pipe name is not a local pipe name.
    #[error("{0}")]
    InvalidName(String),
    /// No pipe with that name exists (service not running).
    #[error("后台服务没有运行（找不到管道）")]
    NotFound,
    /// All instances stayed busy until the connect timeout.
    #[error("后台服务繁忙，连接超时")]
    Busy,
    /// Access to the pipe was denied.
    #[error("没有权限连接后台服务")]
    AccessDenied,
    /// The pipe exists but its server failed the identity check.
    #[error("拒绝连接：对端不是可信的后台服务（{0}）")]
    ServerRejected(String),
    /// Another process already owns the pipe name.
    #[error("管道名已被占用")]
    NameInUse,
    /// Setting up security for the pipe failed.
    #[error("设置管道安全属性失败：{0}")]
    Security(std::io::Error),
    /// A framing error (too long, malformed).
    #[error(transparent)]
    Frame(#[from] FrameError),
    /// No new frame started within the idle timeout.
    #[error("连接空闲超时")]
    IdleTimeout,
    /// A started frame or a write did not complete within the I/O timeout.
    #[error("读写超时")]
    IoTimeout,
    /// The peer closed in the middle of a frame.
    #[error("连接在消息中途断开")]
    UnexpectedEof,
    /// The peer went away.
    #[error("连接已断开")]
    Disconnected,
    /// Other I/O errors.
    #[error("管道读写出错：{0}")]
    Io(#[from] std::io::Error),
}
