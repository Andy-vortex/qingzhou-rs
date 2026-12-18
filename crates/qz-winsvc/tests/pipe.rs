//! Named-pipe transport tests, all with the current (unprivileged) user and random pipe names.

#![cfg(windows)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use qz_winsvc::pipe::security::{CLIENT_ACCESS_MASK, service_pipe_sddl_with_owner};
use qz_winsvc::pipe::{
    ClientConnection, ClientIdentity, ConnectionLimits, LengthPrefixed, PipeClientConfig,
    PipeError, PipeSecurity, PipeServer, PipeServerConfig, PipeServerHardening, ServerConnection,
    ServerPolicy, connect,
};
use qz_winsvc::{Sid, current_user_sid};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn pipe_name() -> String {
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    format!(
        r"\\.\pipe\qz-winsvc-test-{}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// Production DACL plus full control for the test user (who must be able to create further
/// instances, as SYSTEM can in production), owner = test user.
fn test_sddl(me: &Sid) -> String {
    format!(
        "O:{me}D:P(D;;FA;;;NU)(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})(A;;0x{CLIENT_ACCESS_MASK:x};;;IU)S:(ML;;NW;;;ME)"
    )
}

/// Generous limits: tests that are not about timeouts must not trip them on a loaded machine.
fn limits(max: usize) -> ConnectionLimits {
    ConnectionLimits {
        max_frame_len: max,
        idle_timeout: Some(Duration::from_secs(120)),
        io_timeout: Duration::from_secs(60),
    }
}

fn server_config(name: &str, me: &Sid) -> PipeServerConfig {
    PipeServerConfig {
        name: name.into(),
        security: PipeSecurity::Sddl(test_sddl(me)),
        max_connections: 4,
        limits: limits(1024),
        handshake_timeout: Duration::from_secs(60),
        shutdown_grace: Duration::from_millis(500),
    }
}

fn client_config(name: &str, me: &Sid) -> PipeClientConfig {
    PipeClientConfig {
        name: name.into(),
        policy: ServerPolicy::owned_by(me.clone()),
        connect_timeout: Duration::from_secs(30),
        limits: limits(64 * 1024),
    }
}

enum Seen {
    Client(ClientIdentity),
    #[allow(dead_code)]
    Frame(Vec<u8>),
    End(Result<(), String>),
}

type Echo = (
    CancellationToken,
    mpsc::UnboundedReceiver<Seen>,
    tokio::task::JoinHandle<()>,
);

/// Starts an echo server that reports what it sees. All test clients run as the same user, so
/// tests that are not about the per-account limit let one account use every slot.
fn start_echo(config: PipeServerConfig) -> Echo {
    let hardening = PipeServerHardening {
        max_connections_per_account: config.max_connections,
        ..PipeServerHardening::defaults_for(&config)
    };
    start_echo_with(config, hardening)
}

/// Like `start_echo` with explicit protection settings.
fn start_echo_with(config: PipeServerConfig, hardening: PipeServerHardening) -> Echo {
    let server = PipeServer::bind_with(config, Arc::new(LengthPrefixed), hardening).unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    let token = CancellationToken::new();
    let stop = token.clone();
    let task = tokio::spawn(async move {
        server
            .serve(
                move |mut conn: ServerConnection| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(Seen::Client(conn.client().clone()));
                        let end = loop {
                            match conn.recv().await {
                                Ok(Some(frame)) => {
                                    let _ = tx.send(Seen::Frame(frame.to_vec()));
                                    if let Err(e) = conn.send(&frame).await {
                                        break Err(format!("{e:?}"));
                                    }
                                }
                                Ok(None) => break Ok(()),
                                Err(e) => break Err(format!("{e:?}")),
                            }
                        };
                        let _ = tx.send(Seen::End(end));
                    }
                },
                stop,
            )
            .await
            .unwrap();
    });
    (token, rx, task)
}

async fn client(name: &str, me: &Sid) -> ClientConnection {
    connect(&client_config(name, me), Arc::new(LengthPrefixed))
        .await
        .unwrap()
}

/// True if the connection is closed by the server (clean EOF or broken pipe).
async fn closed_by_server(conn: &mut ClientConnection, within: Duration) -> bool {
    matches!(
        tokio::time::timeout(within, conn.recv()).await,
        Ok(Ok(None))
            | Ok(Err(PipeError::Disconnected))
            | Ok(Err(PipeError::UnexpectedEof))
            | Ok(Err(PipeError::Io(_)))
    )
}

async fn next_end(rx: &mut mpsc::UnboundedReceiver<Seen>) -> Result<(), String> {
    loop {
        match tokio::time::timeout(Duration::from_secs(60), rx.recv()).await {
            Ok(Some(Seen::End(r))) => return r,
            Ok(Some(_)) => {}
            _ => panic!("no end reported"),
        }
    }
}

fn session_of(pid: u32) -> u32 {
    let mut s = 0u32;
    // SAFETY: test helper; valid out pointer.
    let ok =
        unsafe { windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(pid, &mut s) };
    assert_ne!(ok, 0);
    s
}

fn is_elevated_or_system() -> bool {
    let me = current_user_sid().unwrap();
    if me == Sid::local_system().unwrap() {
        return true;
    }
    // A probe that only an elevated token passes: setting owner BA.
    let name = pipe_name();
    let rt_probe = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            PipeServer::bind(
                PipeServerConfig {
                    security: PipeSecurity::Sddl(service_pipe_sddl_with_owner("BA")),
                    ..PipeServerConfig::new(name)
                },
                Arc::new(LengthPrefixed),
            )
            .is_ok()
        })
    });
    rt_probe.join().unwrap()
}

fn has_interactive_sid() -> bool {
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, WinInteractiveSid,
    };
    let mut buf = [0u8; 68];
    let mut size = buf.len() as u32;
    let mut member = 0;
    // SAFETY: test helper; buffers sized per SECURITY_MAX_SID_SIZE.
    unsafe {
        assert_ne!(
            CreateWellKnownSid(
                WinInteractiveSid,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size
            ),
            0
        );
        assert_ne!(
            CheckTokenMembership(std::ptr::null_mut(), buf.as_mut_ptr().cast(), &mut member),
            0
        );
    }
    member != 0
}

#[tokio::test(flavor = "multi_thread")]
async fn loopback_with_identities() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, mut seen, task) = start_echo(server_config(&name, &me));
    let mut c = client(&name, &me).await;
    assert_eq!(c.server().process_id, std::process::id());
    assert_eq!(c.server().owner, me);
    assert_eq!(c.server().session_id, session_of(std::process::id()));
    for msg in [&b"ping"[..], b"", &[0u8; 1024][..]] {
        c.send(msg).await.unwrap();
        assert_eq!(c.recv().await.unwrap().unwrap(), msg);
    }
    match seen.recv().await.unwrap() {
        Seen::Client(id) => {
            assert_eq!(id.process_id, std::process::id());
            assert_eq!(id.session_id, session_of(std::process::id()));
            assert_eq!(id.user, me);
        }
        _ => panic!("identity first"),
    }
    drop(c);
    assert_eq!(next_end(&mut seen).await, Ok(()));
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_frame_closes_connection() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, mut seen, _task) = start_echo(server_config(&name, &me));
    let mut c = client(&name, &me).await;
    c.send(b"hello").await.unwrap();
    assert_eq!(c.recv().await.unwrap().unwrap(), &b"hello"[..]);
    c.send(&vec![1u8; 4096]).await.unwrap(); // server limit is 1024
    assert!(closed_by_server(&mut c, Duration::from_secs(30)).await);
    let end = next_end(&mut seen).await;
    assert!(end.unwrap_err().contains("TooLong"));
    // The client side enforces its own limit before sending anything.
    let mut small = connect(
        &PipeClientConfig {
            limits: limits(8),
            ..client_config(&name, &me)
        },
        Arc::new(LengthPrefixed),
    )
    .await
    .unwrap();
    assert!(matches!(
        small.send(&[0u8; 9]).await,
        Err(PipeError::Frame(_))
    ));
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn oversized_first_frame_never_reaches_handler() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, mut seen, _task) = start_echo(server_config(&name, &me));
    let mut c = client(&name, &me).await;
    c.send(&vec![1u8; 4096]).await.unwrap();
    assert!(closed_by_server(&mut c, Duration::from_secs(30)).await);
    assert!(
        tokio::time::timeout(Duration::from_millis(300), seen.recv())
            .await
            .is_err(),
        "handler must not run for a client that failed the handshake"
    );
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn connection_limit_is_enforced() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, _seen, _task) = start_echo(PipeServerConfig {
        max_connections: 2,
        ..server_config(&name, &me)
    });
    let mut a = client(&name, &me).await;
    let mut b = client(&name, &me).await;
    for c in [&mut a, &mut b] {
        c.send(b"x").await.unwrap();
        c.recv().await.unwrap().unwrap();
    }
    let mut extra = client(&name, &me).await;
    let _ = extra.send(b"x").await;
    assert!(
        closed_by_server(&mut extra, Duration::from_secs(30)).await,
        "third is rejected"
    );
    drop(a);
    // A slot frees up; a new client gets in (retry while the server notices the close).
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let mut c = client(&name, &me).await;
        if c.send(b"y").await.is_ok()
            && let Ok(Ok(Some(f))) = tokio::time::timeout(Duration::from_secs(10), c.recv()).await
        {
            assert_eq!(f, &b"y"[..]);
            break;
        }
        assert!(Instant::now() < deadline, "slot never freed");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    b.send(b"still").await.unwrap();
    assert_eq!(b.recv().await.unwrap().unwrap(), &b"still"[..]);
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn handshake_timeout() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, mut seen, _task) = start_echo(PipeServerConfig {
        handshake_timeout: Duration::from_millis(300),
        ..server_config(&name, &me)
    });
    // Started before connecting, so it never starts later than the server's handshake timer.
    let t = Instant::now();
    let mut silent = client(&name, &me).await;
    assert!(closed_by_server(&mut silent, Duration::from_secs(30)).await);
    assert!(t.elapsed() >= Duration::from_millis(300));
    // The handler never ran for the silent client.
    assert!(
        tokio::time::timeout(Duration::from_millis(200), seen.recv())
            .await
            .is_err()
    );
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_timeout() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, mut seen, _task) = start_echo(PipeServerConfig {
        limits: ConnectionLimits {
            idle_timeout: Some(Duration::from_millis(300)),
            ..limits(1024)
        },
        ..server_config(&name, &me)
    });
    // One exchange, then silence.
    let mut idle = client(&name, &me).await;
    idle.send(b"hi").await.unwrap();
    idle.recv().await.unwrap().unwrap();
    assert!(closed_by_server(&mut idle, Duration::from_secs(30)).await);
    let end = next_end(&mut seen).await;
    assert!(end.unwrap_err().contains("IdleTimeout"));
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn half_frame_then_disconnect_or_stall() {
    let frame = |payload: &[u8]| {
        let mut v = (payload.len() as u32).to_le_bytes().to_vec();
        v.extend_from_slice(payload);
        v
    };
    let me = current_user_sid().unwrap();
    let mut echo = vec![0u8; 9];

    // Disconnect in the middle of a frame (generous I/O timeout, so only the EOF can end it).
    let name = pipe_name();
    let (stop, mut seen, _task) = start_echo(server_config(&name, &me));
    let mut raw = ClientOptions::new().open(&name).unwrap();
    raw.write_all(&frame(b"first")).await.unwrap();
    raw.read_exact(&mut echo).await.unwrap();
    let mut partial = 100u32.to_le_bytes().to_vec();
    partial.extend_from_slice(b"partial");
    raw.write_all(&partial).await.unwrap();
    drop(raw);
    let end = next_end(&mut seen).await;
    assert!(end.unwrap_err().contains("UnexpectedEof"));
    stop.cancel();

    // Stall in the middle of a frame (short I/O timeout; the client never sends the rest).
    let name = pipe_name();
    let (stop, mut seen, _task) = start_echo(PipeServerConfig {
        limits: ConnectionLimits {
            io_timeout: Duration::from_millis(300),
            ..limits(1024)
        },
        ..server_config(&name, &me)
    });
    let mut raw = ClientOptions::new().open(&name).unwrap();
    raw.write_all(&frame(b"first")).await.unwrap();
    raw.read_exact(&mut echo).await.unwrap();
    raw.write_all(&100u32.to_le_bytes()).await.unwrap();
    let end = next_end(&mut seen).await;
    assert!(end.unwrap_err().contains("IoTimeout"));
    drop(raw);
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_clients() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, _seen, _task) = start_echo(PipeServerConfig {
        max_connections: 8,
        ..server_config(&name, &me)
    });
    let done = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for i in 0..8 {
        let name = name.clone();
        let me = me.clone();
        let done = done.clone();
        tasks.push(tokio::spawn(async move {
            let mut c = client(&name, &me).await;
            for j in 0..50 {
                let msg = format!("client {i} message {j}");
                c.send(msg.as_bytes()).await.unwrap();
                assert_eq!(c.recv().await.unwrap().unwrap(), msg.as_bytes());
            }
            done.fetch_add(1, Ordering::SeqCst);
        }));
    }
    for t in tasks {
        tokio::time::timeout(Duration::from_secs(120), t)
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(done.load(Ordering::SeqCst), 8);
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn impostor_server_is_rejected_before_any_data_is_sent() {
    let name = pipe_name();
    // A low-privilege "attacker" creates the pipe first (default security, owned by this user).
    let impostor = ServerOptions::new()
        .first_pipe_instance(true)
        .create(&name)
        .unwrap();
    let err = connect(
        &PipeClientConfig {
            policy: ServerPolicy::privileged().unwrap(),
            ..client_config(&name, &current_user_sid().unwrap())
        },
        Arc::new(LengthPrefixed),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, PipeError::ServerRejected(_)), "{err:?}");
    // The impostor got a connection but not a single byte.
    impostor.connect().await.unwrap();
    let mut buf = [0u8; 16];
    let mut impostor = impostor;
    let n = tokio::time::timeout(Duration::from_secs(30), impostor.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn wrong_session_or_pid_policy_is_rejected() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, _seen, _task) = start_echo(server_config(&name, &me));
    let mut cfg = client_config(&name, &me);
    cfg.policy.required_session = Some(session_of(std::process::id()) + 1);
    assert!(matches!(
        connect(&cfg, Arc::new(LengthPrefixed)).await,
        Err(PipeError::ServerRejected(_))
    ));
    let mut cfg = client_config(&name, &me);
    cfg.policy.expected_process_id = Some(std::process::id().wrapping_add(4));
    assert!(matches!(
        connect(&cfg, Arc::new(LengthPrefixed)).await,
        Err(PipeError::ServerRejected(_))
    ));
    stop.cancel();
}

#[tokio::test(flavor = "multi_thread")]
async fn squatted_name_fails_bind() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let _squatter = ServerOptions::new().create(&name).unwrap();
    let err = PipeServer::bind(server_config(&name, &me), Arc::new(LengthPrefixed)).unwrap_err();
    assert!(matches!(err, PipeError::NameInUse), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn missing_server_is_not_found_and_remote_names_are_refused() {
    let me = current_user_sid().unwrap();
    assert!(matches!(
        connect(&client_config(&pipe_name(), &me), Arc::new(LengthPrefixed)).await,
        Err(PipeError::NotFound)
    ));
    assert!(matches!(
        connect(
            &client_config(r"\\otherhost\pipe\x", &me),
            Arc::new(LengthPrefixed)
        )
        .await,
        Err(PipeError::InvalidName(_))
    ));
}

/// With the production DACL (owner swapped to the test user, who is *not* granted full control),
/// an ordinary interactive user can connect with the client mask, but can neither open the pipe
/// with GENERIC_WRITE (which includes FILE_CREATE_PIPE_INSTANCE) nor add a pipe instance.
#[tokio::test(flavor = "multi_thread")]
async fn production_dacl_blocks_instance_creation_by_users() {
    if is_elevated_or_system() || !has_interactive_sid() {
        eprintln!("skipped: needs a non-elevated interactive token");
        return;
    }
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let server = PipeServer::bind(
        PipeServerConfig {
            security: PipeSecurity::Sddl(service_pipe_sddl_with_owner(&me.to_string())),
            ..server_config(&name, &me)
        },
        Arc::new(LengthPrefixed),
    )
    .unwrap();
    // GENERIC_READ | GENERIC_WRITE is refused.
    let generic = ClientOptions::new().open(&name).unwrap_err();
    assert_eq!(generic.raw_os_error(), Some(5), "{generic:?}");
    // Creating another instance (what an impostor would do) is refused.
    let instance = ServerOptions::new().create(&name).unwrap_err();
    assert_eq!(instance.raw_os_error(), Some(5), "{instance:?}");
    // The client mask works via the INTERACTIVE ACE.
    let token = CancellationToken::new();
    let stop = token.clone();
    let task = tokio::spawn(server.serve(
        |mut conn: ServerConnection| async move {
            while let Ok(Some(f)) = conn.recv().await {
                if conn.send(&f).await.is_err() {
                    break;
                }
            }
        },
        stop,
    ));
    let mut c = client(&name, &me).await;
    c.send(b"ok").await.unwrap();
    assert_eq!(c.recv().await.unwrap().unwrap(), &b"ok"[..]);
    drop(c);
    token.cancel();
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn service_security_requires_elevation() {
    if is_elevated_or_system() {
        eprintln!("skipped: running elevated");
        return;
    }
    let err =
        PipeServer::bind(PipeServerConfig::new(pipe_name()), Arc::new(LengthPrefixed)).unwrap_err();
    assert!(matches!(err, PipeError::Security(_)), "{err:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn shutdown_ends_serve_and_connections() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let (stop, _seen, task) = start_echo(server_config(&name, &me));
    let mut c = client(&name, &me).await;
    c.send(b"x").await.unwrap();
    c.recv().await.unwrap().unwrap();
    stop.cancel();
    tokio::time::timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    assert!(closed_by_server(&mut c, Duration::from_secs(30)).await);
}

fn raw_frame(payload: &[u8]) -> Vec<u8> {
    let mut v = (payload.len() as u32).to_le_bytes().to_vec();
    v.extend_from_slice(payload);
    v
}

/// A client that announces a frame and then drips one byte every 100 ms is cut off when the
/// total handshake deadline passes (not kept alive by the per-read timeout), and its slot is
/// released for the next client.
#[tokio::test(flavor = "multi_thread")]
async fn slow_drip_handshake_is_cut_at_the_total_deadline_and_the_slot_released() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let config = PipeServerConfig {
        max_connections: 1,
        handshake_timeout: Duration::from_millis(800),
        ..server_config(&name, &me)
    };
    let hardening = PipeServerHardening {
        max_connections_per_account: 1,
        ..PipeServerHardening::defaults_for(&config)
    };
    let (stop, mut seen, _task) = start_echo_with(config, hardening);
    let started = Instant::now();
    let mut raw = ClientOptions::new().open(&name).unwrap();
    raw.write_all(&100u32.to_le_bytes()).await.unwrap();
    let mut cut_after = None;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if raw.write_all(b"x").await.is_err() {
            cut_after = Some(started.elapsed());
            break;
        }
    }
    let cut_after = cut_after.expect("the server never cut the dripping client");
    assert!(cut_after >= Duration::from_millis(700), "{cut_after:?}");
    assert!(cut_after < Duration::from_secs(5), "{cut_after:?}");
    drop(raw);
    // The only slot is free again.
    let mut c = client(&name, &me).await;
    c.send(b"after").await.unwrap();
    assert_eq!(c.recv().await.unwrap().unwrap(), &b"after"[..]);
    // The dripping client never reached the handler.
    assert!(matches!(seen.recv().await.unwrap(), Seen::Client(_)));
    stop.cancel();
}

/// A handshake header announcing more than the handshake limit is rejected at once, long
/// before the handshake deadline.
#[tokio::test(flavor = "multi_thread")]
async fn oversized_handshake_header_is_rejected_at_once() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let config = PipeServerConfig {
        limits: limits(1024 * 1024),
        handshake_timeout: Duration::from_secs(60),
        ..server_config(&name, &me)
    };
    let (stop, mut seen, _task) = start_echo(config);
    let announced = PipeServerHardening::DEFAULT_HANDSHAKE_MAX_FRAME_LEN as u32 + 1;
    let started = Instant::now();
    let mut raw = ClientOptions::new().open(&name).unwrap();
    raw.write_all(&announced.to_le_bytes()).await.unwrap();
    let mut buf = [0u8; 8];
    let n = tokio::time::timeout(Duration::from_secs(30), raw.read(&mut buf))
        .await
        .unwrap()
        .unwrap_or(0);
    assert_eq!(n, 0, "closed without an answer");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(
        tokio::time::timeout(Duration::from_millis(200), seen.recv())
            .await
            .is_err()
    );
    // A handshake of normal size on the same server works.
    let mut c = client(&name, &me).await;
    c.send(&[7u8; 2048]).await.unwrap();
    assert_eq!(c.recv().await.unwrap().unwrap().len(), 2048);
    stop.cancel();
}

/// After the handshake, a frame must complete within the whole-frame deadline even if every
/// single read is quick.
#[tokio::test(flavor = "multi_thread")]
async fn slow_frame_after_handshake_hits_the_frame_deadline() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let config = server_config(&name, &me);
    let hardening = PipeServerHardening {
        frame_deadline: Duration::from_millis(600),
        max_connections_per_account: config.max_connections,
        ..PipeServerHardening::defaults_for(&config)
    };
    let (stop, mut seen, _task) = start_echo_with(config, hardening);
    let mut raw = ClientOptions::new().open(&name).unwrap();
    raw.write_all(&raw_frame(b"hello")).await.unwrap();
    let mut echo = vec![0u8; 9];
    raw.read_exact(&mut echo).await.unwrap();
    let started = Instant::now();
    raw.write_all(&100u32.to_le_bytes()).await.unwrap();
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if raw.write_all(b"x").await.is_err() {
            break;
        }
    }
    let end = next_end(&mut seen).await;
    assert!(end.unwrap_err().contains("IoTimeout"));
    assert!(started.elapsed() < Duration::from_secs(5));
    stop.cancel();
}

/// One account at its limit cannot take slots from another account. The account key is
/// injected (all test clients share one user): the first three connections count as "A", the
/// rest as "B".
#[tokio::test(flavor = "multi_thread")]
async fn per_account_limit_rejects_only_that_account() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let config = PipeServerConfig {
        max_connections: 8,
        ..server_config(&name, &me)
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let counter = calls.clone();
    let hardening = PipeServerHardening {
        max_connections_per_account: 2,
        account_key: Arc::new(move |_: &ClientIdentity| {
            if counter.fetch_add(1, Ordering::SeqCst) < 3 {
                "A".to_owned()
            } else {
                "B".to_owned()
            }
        }),
        ..PipeServerHardening::defaults_for(&config)
    };
    let (stop, _seen, _task) = start_echo_with(config, hardening);
    let mut a1 = client(&name, &me).await;
    a1.send(b"a1").await.unwrap();
    a1.recv().await.unwrap().unwrap();
    let mut a2 = client(&name, &me).await;
    a2.send(b"a2").await.unwrap();
    a2.recv().await.unwrap().unwrap();
    // Third connection of account A: rejected.
    let mut a3 = client(&name, &me).await;
    let _ = a3.send(b"a3").await;
    assert!(closed_by_server(&mut a3, Duration::from_secs(30)).await);
    // Account B still gets in (twice), while A's connections keep working.
    for _ in 0..2 {
        let mut b = client(&name, &me).await;
        b.send(b"b").await.unwrap();
        assert_eq!(b.recv().await.unwrap().unwrap(), &b"b"[..]);
        drop(b);
    }
    a1.send(b"still").await.unwrap();
    assert_eq!(a1.recv().await.unwrap().unwrap(), &b"still"[..]);
    assert_eq!(calls.load(Ordering::SeqCst), 5);
    stop.cancel();
}

/// With the default key (user SID), the limit applies to the real account and a closed
/// connection gives its slot back.
#[tokio::test(flavor = "multi_thread")]
async fn default_account_key_is_the_user_sid() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let config = PipeServerConfig {
        max_connections: 8,
        ..server_config(&name, &me)
    };
    let hardening = PipeServerHardening {
        max_connections_per_account: 2,
        ..PipeServerHardening::defaults_for(&config)
    };
    let (stop, _seen, _task) = start_echo_with(config, hardening);
    let mut c1 = client(&name, &me).await;
    c1.send(b"1").await.unwrap();
    c1.recv().await.unwrap().unwrap();
    let mut c2 = client(&name, &me).await;
    c2.send(b"2").await.unwrap();
    c2.recv().await.unwrap().unwrap();
    let mut c3 = client(&name, &me).await;
    let _ = c3.send(b"3").await;
    assert!(closed_by_server(&mut c3, Duration::from_secs(30)).await);
    drop(c1);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let mut c = client(&name, &me).await;
        if c.send(b"4").await.is_ok()
            && let Ok(Ok(Some(f))) = tokio::time::timeout(Duration::from_secs(10), c.recv()).await
        {
            assert_eq!(f, &b"4"[..]);
            break;
        }
        assert!(Instant::now() < deadline, "slot never released");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    stop.cancel();
}

/// The session idle timeout closes a connection on which no complete frame arrives, and every
/// received frame renews it.
#[tokio::test(flavor = "multi_thread")]
async fn session_idle_timeout_closes_quiet_connections_and_frames_renew_it() {
    let me = current_user_sid().unwrap();
    let name = pipe_name();
    let config = server_config(&name, &me);
    // Timing design (no reliance on lucky scheduling):
    // * Renewal: frames go out every 50 ms against a 1 s idle limit, a 20:1 margin; the loop
    //   runs for three idle periods, so without renewal the connection would certainly have
    //   been closed.
    // * Expiry: measured from the moment the *last frame was sent*. The server can only have
    //   received it afterwards, so its idle deadline is at least `IDLE` after that instant, and
    //   the client observes the close later still. The lower bound is therefore causal, not a
    //   guess about how long the client's own sleeps took.
    const IDLE: Duration = Duration::from_millis(1000);
    let hardening = PipeServerHardening {
        session_idle_timeout: Some(IDLE),
        max_connections_per_account: config.max_connections,
        ..PipeServerHardening::defaults_for(&config)
    };
    let (stop, mut seen, _task) = start_echo_with(config, hardening);
    let mut c = client(&name, &me).await;
    let busy = Instant::now();
    let mut last_sent = Instant::now();
    while busy.elapsed() < IDLE * 3 {
        last_sent = Instant::now();
        c.send(b"beat").await.unwrap();
        assert_eq!(c.recv().await.unwrap().unwrap(), &b"beat"[..]);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    // Silence: the server closes, never earlier than IDLE after the last frame was sent.
    assert!(closed_by_server(&mut c, Duration::from_secs(30)).await);
    let silent_for = last_sent.elapsed();
    assert!(
        silent_for >= IDLE,
        "closed after only {silent_for:?} of silence"
    );
    let end = next_end(&mut seen).await;
    assert!(end.unwrap_err().contains("IdleTimeout"));
    stop.cancel();
}

#[test]
fn recommended_and_default_hardening_values() {
    let config = PipeServerConfig::new(r"\\.\pipe\unused");
    let d = PipeServerHardening::defaults_for(&config);
    assert_eq!(d.handshake_max_frame_len, 4096);
    assert_eq!(d.frame_deadline, config.limits.io_timeout);
    assert_eq!(d.max_connections_per_account, config.max_connections - 1);
    assert_eq!(d.session_idle_timeout, None);
    let r = PipeServerHardening::recommended(&config);
    assert_eq!(r.max_connections_per_account, 4);
    assert_eq!(r.session_idle_timeout, Some(Duration::from_secs(90)));
    assert_eq!(PipeServerHardening::RECOMMENDED_MAX_CONNECTIONS, 16);
}
