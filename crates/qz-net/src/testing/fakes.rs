//! A resolver and a connector for tests. They change where names and documentation addresses point; the address
//! checks run on whatever they return, exactly as in production.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::TcpStream;

use crate::connect::Connect;
use crate::dns::{BoxFuture, LookupError, Resolve, Slot};

#[derive(Debug, Clone)]
enum Answer {
    Addrs(Vec<IpAddr>),
    Error(&'static str),
}

/// Answers from a table. A name with several queued answers gives them in turn (the last one repeats). Each
/// lookup holds its slot while it runs (as the system resolver's thread does) and records how many run at once.
#[derive(Debug, Default)]
pub struct FakeResolver {
    table: Mutex<HashMap<String, VecDeque<Answer>>>,
    delay: Mutex<Option<Duration>>,
    pub lookups: Mutex<Vec<String>>,
    running: Arc<AtomicUsize>,
    most_running: AtomicUsize,
}

/// Counts a running lookup; uncounted when the lookup ends or is dropped.
struct Running(Arc<AtomicUsize>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl FakeResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(self, name: &str, addrs: &[&str]) -> Self {
        let addrs = addrs.iter().map(|a| a.parse().unwrap()).collect();
        self.table
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .push_back(Answer::Addrs(addrs));
        self
    }

    pub fn failing(self, name: &str, error: &'static str) -> Self {
        self.table
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .push_back(Answer::Error(error));
        self
    }

    pub fn slow(self, delay: Duration) -> Self {
        *self.delay.lock().unwrap() = Some(delay);
        self
    }

    pub fn lookup_count(&self) -> usize {
        self.lookups.lock().unwrap().len()
    }

    /// Lookups running right now.
    pub fn running(&self) -> usize {
        self.running.load(Ordering::SeqCst)
    }

    /// Most lookups that ran at the same time.
    pub fn most_running(&self) -> usize {
        self.most_running.load(Ordering::SeqCst)
    }
}

impl Resolve for FakeResolver {
    fn lookup<'a>(
        &'a self,
        host: &'a str,
        slot: Slot,
    ) -> BoxFuture<'a, Result<Vec<IpAddr>, LookupError>> {
        Box::pin(async move {
            let _slot = slot;
            let now = self.running.fetch_add(1, Ordering::SeqCst) + 1;
            let _running = Running(Arc::clone(&self.running));
            self.most_running.fetch_max(now, Ordering::SeqCst);
            self.lookups.lock().unwrap().push(host.to_owned());
            let delay = *self.delay.lock().unwrap();
            if let Some(d) = delay {
                tokio::time::sleep(d).await;
            }
            let answer = {
                let mut table = self.table.lock().unwrap();
                match table.get_mut(host) {
                    None => Answer::Error("HostNotFound"),
                    Some(queue) if queue.len() > 1 => queue.pop_front().unwrap(),
                    Some(queue) => queue.front().cloned().unwrap(),
                }
            };
            match answer {
                Answer::Addrs(a) => Ok(a),
                Answer::Error(name) => Err(LookupError { name }),
            }
        })
    }
}

/// Maps addresses (any port) to loopback ports; everything else is refused. Records every attempt.
#[derive(Debug, Default)]
pub struct FakeConnector {
    routes: Mutex<HashMap<IpAddr, u16>>,
    pub attempts: Mutex<Vec<SocketAddr>>,
}

impl FakeConnector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn route(self, ip: &str, port: u16) -> Self {
        self.routes
            .lock()
            .unwrap()
            .insert(ip.parse().unwrap(), port);
        self
    }

    pub fn attempts(&self) -> Vec<SocketAddr> {
        self.attempts.lock().unwrap().clone()
    }
}

impl Connect for FakeConnector {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, io::Result<TcpStream>> {
        Box::pin(async move {
            self.attempts.lock().unwrap().push(addr);
            let port = self.routes.lock().unwrap().get(&addr.ip()).copied();
            match port {
                Some(port) => TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await,
                None => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
            }
        })
    }
}
