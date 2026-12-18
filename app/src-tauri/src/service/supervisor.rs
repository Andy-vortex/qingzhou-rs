//! Keeps the link to the service alive: connects, refreshes the shell's own view of the
//! service after every (re)connect, forwards pushed events, and reconnects with backoff.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qz_proto::{
    AccessInfo, AccessLevel, ErrorCode, Event, LineList, PreferencesView, Request, Response,
    StatusSnapshot,
};
use tokio::sync::{Notify, mpsc, watch};

use super::session::{LinkConfig, Session, open};
use super::{RequestError, ShellErrorCode};
use crate::link::{AttemptFailure, Backoff, JitterSource, LinkMachine, LinkState, LinkView};

/// What the shell reads for itself after every (re)connect.
#[derive(Debug, Clone)]
pub struct Synced {
    pub status: StatusSnapshot,
    pub lines: LineList,
    pub preferences: PreferencesView,
}

/// Receives what the supervisor learns. Implemented by the shell and by tests.
pub trait LinkSink: Send + Sync + 'static {
    /// The link changed, including its access level (see `LinkView::access`).
    fn link_changed(&self, view: LinkView);
    /// Full access: status, lines and preferences were read.
    fn synced(&self, synced: Synced);
    /// Guest access: only the status may be read (stage and failure reason; everything else
    /// empty). Lines, routing and preferences are not available.
    fn guest_synced(&self, _status: StatusSnapshot) {}
    fn event(&self, event: Event);
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Shared handle to the link: requests go through it, the supervisor keeps it current.
#[derive(Debug)]
pub struct Link {
    current: Mutex<Option<Arc<Session>>>,
    view: Mutex<LinkView>,
    kick: Notify,
    stop: watch::Sender<bool>,
}

impl Link {
    pub fn new() -> Arc<Self> {
        let (stop, _) = watch::channel(false);
        Arc::new(Self {
            current: Mutex::new(None),
            view: Mutex::new(LinkView {
                state: LinkState::Connecting,
                service_version: None,
                access: None,
            }),
            kick: Notify::new(),
            stop,
        })
    }

    pub fn view(&self) -> LinkView {
        lock(&self.view).clone()
    }

    /// Sends a request over the current link.
    pub async fn request(
        &self,
        request: Request,
        limit: Duration,
    ) -> Result<Response, RequestError> {
        let session = lock(&self.current).clone();
        match session {
            Some(session) => session.request(request, limit).await,
            None => Err(RequestError::shell(
                if self.view().state == LinkState::Incompatible {
                    ShellErrorCode::IncompatibleService
                } else {
                    ShellErrorCode::ServiceUnavailable
                },
            )),
        }
    }

    /// Retry immediately; when the link is up, re-read the service state instead.
    pub fn retry_now(&self) {
        self.kick.notify_one();
    }

    /// Ends the supervisor and closes the link. Idempotent.
    ///
    /// From here on the view is [`stopped_view`] (`unavailable`, no version): the link is gone
    /// and will not come back, so it must not keep claiming to be ready. Requests made after this
    /// fail with `service_unavailable`; requests in flight end the same way at once.
    pub fn stop(&self) {
        self.stop.send_replace(true);
        // Taken under the lock after the flag is set, so `set_session` cannot slip one in.
        let session = lock(&self.current).take();
        if let Some(session) = session {
            session.close();
        }
        *lock(&self.view) = stopped_view();
    }

    fn is_stopped(&self) -> bool {
        *self.stop.borrow()
    }

    /// Stores the current session; refused (and the session closed) once stopped.
    fn set_session(&self, session: Option<Arc<Session>>) {
        let mut current = lock(&self.current);
        match session {
            Some(session) if self.is_stopped() => session.close(),
            other => *current = other,
        }
    }
}

/// The view after [`Link::stop`]. `unavailable` rather than `connecting` because no attempt
/// follows; an existing value, so the contract with the frontend does not change.
pub fn stopped_view() -> LinkView {
    LinkView {
        state: LinkState::Unavailable,
        service_version: None,
        access: None,
    }
}

enum Served {
    Lost,
    Stopped,
}

/// Runs until [`Link::stop`]. Spawn it on the runtime that should own the pipe I/O.
pub async fn run(link: Arc<Link>, config: LinkConfig, sink: Arc<dyn LinkSink>, backoff: Backoff) {
    let mut machine = LinkMachine::new(backoff);
    let mut jitter = JitterSource::new(seed());
    let mut stop = link.stop.subscribe();
    publish(&link, &*sink, machine.view());
    loop {
        if *stop.borrow() {
            break;
        }
        let delay = match open(&config).await {
            Ok((session, events)) => {
                let session = Arc::new(session);
                // The access level decides what may be read, so it comes first; the link is
                // announced as ready only together with it.
                match read_access(&session, config.sync_timeout).await {
                    Err(error) => {
                        log::info!("reading the access level failed: {error:?}");
                        session.close();
                        machine.attempt_failed(AttemptFailure::Unavailable, jitter.sample())
                    }
                    Ok(access) => {
                        machine.ready(session.service_version().to_owned(), access);
                        link.set_session(Some(session.clone()));
                        publish(&link, &*sink, machine.view());
                        let served = serve(
                            &link,
                            &config,
                            &session,
                            events,
                            &*sink,
                            &mut stop,
                            &mut machine,
                        )
                        .await;
                        link.set_session(None);
                        // Requests other tasks still have in flight end as unavailable right away.
                        session.close();
                        drop(session);
                        match served {
                            Served::Stopped => break,
                            Served::Lost => {
                                log::info!("service link lost");
                                machine.link_lost()
                            }
                        }
                    }
                }
            }
            Err(failure) => machine.attempt_failed(failure, jitter.sample()),
        };
        publish(&link, &*sink, machine.view());
        tokio::select! {
            _ = tokio::time::sleep(delay) => {}
            _ = link.kick.notified() => machine.retry_now(),
            _ = stop.changed() => break,
        }
    }
    link.set_session(None);
    // Every way out of the loop is a stop: make sure the view and the sink agree on it.
    *lock(&link.view) = stopped_view();
    sink.link_changed(stopped_view());
    log::info!("service supervisor stopped");
}

#[allow(clippy::too_many_arguments)]
async fn serve(
    link: &Link,
    config: &LinkConfig,
    session: &Session,
    mut events: mpsc::Receiver<Event>,
    sink: &dyn LinkSink,
    stop: &mut watch::Receiver<bool>,
    machine: &mut LinkMachine,
) -> Served {
    let mut access = machine.view().access;
    sync(session, config, sink, access).await;
    loop {
        let heartbeat_due = session.quiet_since() + config.heartbeat_interval;
        tokio::select! {
            event = events.recv() => match event {
                Some(event) => {
                    // The service announces access changes itself (only to connections whose
                    // access really changed): follow the event, no polling.
                    let changed = match &event {
                        Event::AccessChanged { access } => Some(*access),
                        _ => None,
                    };
                    sink.event(event);
                    if let Some(fresh) = changed {
                        apply_access(link, config, session, sink, machine, &mut access, fresh)
                            .await;
                    }
                }
                None => return Served::Lost,
            },
            _ = link.kick.notified() => {
                recheck_access(link, config, session, sink, machine, &mut access).await;
                sync(session, config, sink, access).await;
            }
            _ = stop.changed() => return Served::Stopped,
            _ = tokio::time::sleep_until(heartbeat_due) => {
                // Traffic in both directions since the deadline was computed pushes the ping back.
                if session.quiet_since() + config.heartbeat_interval > tokio::time::Instant::now() {
                    continue;
                }
                tokio::select! {
                    alive = heartbeat(session, config.heartbeat_timeout) => {
                        if !alive {
                            log::info!("service did not answer the heartbeat");
                            return Served::Lost;
                        }
                    }
                    _ = stop.changed() => return Served::Stopped,
                }
            }
        }
    }
}

/// True when the service answered the ping. A failure answer also proves it is alive.
async fn heartbeat(session: &Session, limit: Duration) -> bool {
    !matches!(
        session.request(Request::Ping, limit).await,
        Err(RequestError::Shell { .. })
    )
}

/// The access level of this interface. A service from before access levels existed answers
/// `unsupported_request`; it gives everyone full access.
async fn read_access(session: &Session, limit: Duration) -> Result<AccessInfo, RequestError> {
    match session.request(Request::GetAccess, limit).await {
        Ok(Response::Access { access }) => Ok(access),
        Ok(_) => Err(RequestError::shell(ShellErrorCode::IncompatibleService)),
        Err(RequestError::Service { error }) if error.code == ErrorCode::UnsupportedRequest => {
            Ok(AccessInfo {
                level: AccessLevel::Full,
                managed: false,
                shared_control: false,
            })
        }
        Err(error) => Err(error),
    }
}

/// Reads the access level again (after a resume or a retry request); see [`apply_access`].
async fn recheck_access(
    link: &Link,
    config: &LinkConfig,
    session: &Session,
    sink: &dyn LinkSink,
    machine: &mut LinkMachine,
    access: &mut Option<AccessInfo>,
) {
    let fresh = match read_access(session, config.sync_timeout).await {
        Ok(fresh) => fresh,
        Err(error) => {
            log::info!("re-reading the access level failed: {error:?}");
            return;
        }
    };
    apply_access(link, config, session, sink, machine, access, fresh).await;
}

/// Takes a (possibly) new access level: announces it with the link and syncs what the new level
/// may read when the level itself changed (a guest that became full gets the complete sync; a
/// full interface that became a guest drops to the status only).
#[allow(clippy::too_many_arguments)]
async fn apply_access(
    link: &Link,
    config: &LinkConfig,
    session: &Session,
    sink: &dyn LinkSink,
    machine: &mut LinkMachine,
    access: &mut Option<AccessInfo>,
    fresh: AccessInfo,
) {
    if *access == Some(fresh) {
        return;
    }
    let level_changed = access.map(|a| a.level) != Some(fresh.level);
    *access = Some(fresh);
    machine.access_changed(fresh);
    publish(link, sink, machine.view());
    if level_changed {
        sync(session, config, sink, *access).await;
    }
}

/// Reads what the access level allows: everything for full access, the status only for a
/// guest (whose other requests the service refuses).
async fn sync(
    session: &Session,
    config: &LinkConfig,
    sink: &dyn LinkSink,
    access: Option<AccessInfo>,
) {
    if access.is_some_and(|a| a.level == AccessLevel::Guest) {
        match session
            .request(Request::GetStatus, config.sync_timeout)
            .await
        {
            Ok(Response::Status { snapshot }) => sink.guest_synced(*snapshot),
            Ok(_) => log::info!("unexpected answer to get_status"),
            Err(error) => log::info!("refreshing the guest status failed: {error:?}"),
        }
        return;
    }
    match read_state(session, config.sync_timeout).await {
        Ok(synced) => sink.synced(synced),
        // A broken link also ends the event stream or fails the heartbeat, which triggers
        // the reconnect.
        Err(error) => log::info!("refreshing service state failed: {error:?}"),
    }
}

async fn read_state(session: &Session, limit: Duration) -> Result<Synced, RequestError> {
    let unexpected = || RequestError::shell(ShellErrorCode::IncompatibleService);
    let status = match session.request(Request::GetStatus, limit).await? {
        Response::Status { snapshot } => *snapshot,
        _ => return Err(unexpected()),
    };
    let lines = match session.request(Request::ListLines, limit).await? {
        Response::Lines { list } => list,
        _ => return Err(unexpected()),
    };
    let preferences = match session.request(Request::GetPreferences, limit).await? {
        Response::Preferences { preferences } => preferences,
        _ => return Err(unexpected()),
    };
    Ok(Synced {
        status,
        lines,
        preferences,
    })
}

fn publish(link: &Link, sink: &dyn LinkSink, view: LinkView) {
    let changed = {
        let mut current = lock(&link.view);
        // After a stop the view stays "stopped"; a late update must not revive it.
        if link.is_stopped() {
            return;
        }
        let changed = *current != view;
        *current = view.clone();
        changed
    };
    if changed {
        sink.link_changed(view);
    }
}

fn seed() -> u64 {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    u64::from(nanos) ^ u64::from(std::process::id()).rotate_left(32)
}
