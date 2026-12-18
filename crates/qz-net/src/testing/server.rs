//! A scripted HTTP(S) server on 127.0.0.1 with a system-assigned port, run on plain threads (so the client's
//! runtime holds no task of the server). Dropping it stops the listener and joins every thread.

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

/// A request as received.
#[derive(Clone, Debug)]
pub struct Seen {
    /// Request line and headers.
    pub head: String,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn request_line(&self) -> &str {
        self.head.lines().next().unwrap_or_default()
    }

    /// Value of a header (case-insensitive name), first occurrence.
    pub fn header(&self, name: &str) -> Option<String> {
        self.head.lines().skip(1).find_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
    }
}

/// What the server does after reading a request.
pub enum Reply {
    /// Write these bytes, then close.
    Raw(Vec<u8>),
    /// Write `head`, then `count` single bytes, one every `every`.
    Drip {
        head: Vec<u8>,
        every: Duration,
        count: usize,
    },
    /// Say nothing; keep reading until the client goes away.
    Stall,
    /// Abort the connection with a TCP reset.
    Reset,
}

/// A complete response with a `Content-Length` body.
pub fn response(status: &str, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let mut out = format!("HTTP/1.1 {status}\r\n");
    for (n, v) in headers {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    ));
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(body);
    Reply::Raw(bytes)
}

/// A redirect.
pub fn redirect(location: &str) -> Reply {
    response("302 Found", &[("Location", location)], b"")
}

type Responder = dyn Fn(&Seen) -> Reply + Send + Sync;

enum Conn {
    Plain(TcpStream),
    Tls(Box<StreamOwned<ServerConnection, TcpStream>>),
}

impl Conn {
    fn tcp(&self) -> &TcpStream {
        match self {
            Conn::Plain(s) => s,
            Conn::Tls(s) => &s.sock,
        }
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.read(buf),
            Conn::Tls(s) => s.read(buf),
        }
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Conn::Plain(s) => s.write(buf),
            Conn::Tls(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Conn::Plain(s) => s.flush(),
            Conn::Tls(s) => s.flush(),
        }
    }
}

struct Shared {
    stop: AtomicBool,
    accepted: AtomicUsize,
    active: AtomicUsize,
    seen: Mutex<Vec<Seen>>,
    handlers: Mutex<Vec<JoinHandle<()>>>,
    tls: Option<Arc<ServerConfig>>,
    responder: Box<Responder>,
}

pub struct FakeServer {
    pub port: u16,
    shared: Arc<Shared>,
    accept: Option<JoinHandle<()>>,
}

impl FakeServer {
    pub fn plain(responder: impl Fn(&Seen) -> Reply + Send + Sync + 'static) -> FakeServer {
        Self::start(None, Box::new(responder))
    }

    pub fn tls(
        config: Arc<ServerConfig>,
        responder: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
    ) -> FakeServer {
        Self::start(Some(config), Box::new(responder))
    }

    fn start(tls: Option<Arc<ServerConfig>>, responder: Box<Responder>) -> FakeServer {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            stop: AtomicBool::new(false),
            accepted: AtomicUsize::new(0),
            active: AtomicUsize::new(0),
            seen: Mutex::new(Vec::new()),
            handlers: Mutex::new(Vec::new()),
            tls,
            responder,
        });
        let s = Arc::clone(&shared);
        let accept = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if s.stop.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                s.accepted.fetch_add(1, Ordering::SeqCst);
                s.active.fetch_add(1, Ordering::SeqCst);
                let s2 = Arc::clone(&s);
                let handle = std::thread::spawn(move || {
                    handle(&s2, stream);
                    s2.active.fetch_sub(1, Ordering::SeqCst);
                });
                s.handlers.lock().unwrap().push(handle);
            }
        });
        FakeServer {
            port,
            shared,
            accept: Some(accept),
        }
    }

    /// Connections accepted so far.
    pub fn accepted(&self) -> usize {
        self.shared.accepted.load(Ordering::SeqCst)
    }

    /// Connections whose handler is still running.
    pub fn active(&self) -> usize {
        self.shared.active.load(Ordering::SeqCst)
    }

    pub fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeServer {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // Wake the accept loop.
        let _ = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port));
        if let Some(t) = self.accept.take() {
            let _ = t.join();
        }
        let handlers: Vec<_> = self.shared.handlers.lock().unwrap().drain(..).collect();
        for h in handlers {
            let _ = h.join();
        }
    }
}

fn would_block(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn handle(shared: &Shared, stream: TcpStream) {
    if shared.stop.load(Ordering::SeqCst) {
        return;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(50)));
    let mut conn = match &shared.tls {
        None => Conn::Plain(stream),
        Some(config) => match ServerConnection::new(Arc::clone(config)) {
            Ok(c) => Conn::Tls(Box::new(StreamOwned::new(c, stream))),
            Err(_) => return,
        },
    };
    // Request head, then a Content-Length body.
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if shared.stop.load(Ordering::SeqCst) || buf.len() > 64 * 1024 {
            return;
        }
        match conn.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if would_block(&e) => continue,
            Err(_) => return,
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut seen = Seen {
        head,
        body: buf[head_end..].to_vec(),
    };
    let want = seen
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    while seen.body.len() < want {
        if shared.stop.load(Ordering::SeqCst) {
            return;
        }
        match conn.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => seen.body.extend_from_slice(&chunk[..n]),
            Err(e) if would_block(&e) => continue,
            Err(_) => return,
        }
    }
    shared.seen.lock().unwrap().push(seen.clone());

    match (shared.responder)(&seen) {
        Reply::Raw(bytes) => {
            if conn.write_all(&bytes).is_err() || conn.flush().is_err() {
                return;
            }
            if let Conn::Tls(s) = &mut conn {
                s.conn.send_close_notify();
                let _ = s.flush();
            }
            let _ = conn.tcp().shutdown(Shutdown::Write);
            // Wait (briefly) for the client to close, so the client sees a clean end.
            for _ in 0..40 {
                if shared.stop.load(Ordering::SeqCst) {
                    break;
                }
                match conn.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if would_block(&e) => {}
                    Err(_) => break,
                }
            }
        }
        Reply::Drip { head, every, count } => {
            if conn.write_all(&head).and_then(|()| conn.flush()).is_err() {
                return;
            }
            for _ in 0..count {
                if shared.stop.load(Ordering::SeqCst) {
                    return;
                }
                std::thread::sleep(every);
                if conn.write_all(b"x").and_then(|()| conn.flush()).is_err() {
                    return;
                }
            }
        }
        Reply::Stall => loop {
            if shared.stop.load(Ordering::SeqCst) {
                return;
            }
            match conn.read(&mut chunk) {
                Ok(0) => return,
                Ok(_) => {}
                Err(e) if would_block(&e) => {}
                Err(_) => return,
            }
        },
        Reply::Reset => {
            let _ = socket2::SockRef::from(conn.tcp()).set_linger(Some(Duration::ZERO));
        }
    }
}
