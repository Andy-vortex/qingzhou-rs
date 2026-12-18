//! Opening TCP connections to already-checked addresses.

use std::io;
use std::net::SocketAddr;

use tokio::net::TcpStream;

use crate::dns::BoxFuture;

/// Opens a TCP connection to an address that has already passed the address policy. Production code uses
/// [`DirectConnector`]; tests map the documentation addresses their resolver hands out onto loopback listeners.
pub(crate) trait Connect: Send + Sync + std::fmt::Debug {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>>;
}

/// Connects straight to the address, with no proxy.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DirectConnector;

impl Connect for DirectConnector {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            let stream = TcpStream::connect(addr).await?;
            stream.set_nodelay(true)?;
            Ok(stream)
        })
    }
}
