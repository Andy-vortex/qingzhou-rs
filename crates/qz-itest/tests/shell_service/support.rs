//! The interface side: link configuration, a recording sink, supervisor start-up and the
//! helpers that read what the interface ended up seeing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use qingzhou_app_lib::link::{Backoff, LinkState, LinkView};
use qingzhou_app_lib::service::session::LinkConfig;
use qingzhou_app_lib::service::supervisor::{Link, LinkSink, Synced, run};
use qingzhou_app_lib::service::{RequestError, request_timeout};
use qz_proto::{
    ErrorInfo, Event, ImportConfirmation, ImportResult, ImportSource, LineId, LineList, Request,
    Response, SecretText, Stage, StatusSnapshot,
};
use qz_winsvc::pipe::ServerPolicy;
use qz_winsvc::{Sid, current_user_sid};

use crate::common::Harness;

/// Generous limit for anything that should happen promptly.
pub const PATIENCE: Duration = Duration::from_secs(15);

pub fn me() -> Sid {
    current_user_sid().unwrap()
}

/// The interface's link configuration, pointed at a test pipe. Production trusts only pipes
/// owned by SYSTEM or Administrators (`LinkConfig::service`); here the injectable policy
/// trusts exactly the test user, who owns the test pipes. The identity check stays active.
pub fn shell_config(pipe: &str) -> LinkConfig {
    LinkConfig {
        pipe_name: pipe.to_owned(),
        policy: ServerPolicy::owned_by(me()),
        connect_timeout: Duration::from_secs(2),
        handshake_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(10),
        client_version: "0.0.0-itest".to_owned(),
        // Far beyond any scenario that is not about the heartbeat.
        heartbeat_interval: Duration::from_secs(600),
        heartbeat_timeout: Duration::from_secs(5),
        sync_timeout: Duration::from_secs(5),
    }
}

/// A heartbeat that fires after a fraction of a second of silence.
pub fn quick_heartbeat(pipe: &str) -> LinkConfig {
    LinkConfig {
        heartbeat_interval: Duration::from_millis(200),
        heartbeat_timeout: Duration::from_millis(400),
        ..shell_config(pipe)
    }
}

pub fn fast_backoff() -> Backoff {
    Backoff {
        initial: Duration::from_millis(50),
        max: Duration::from_millis(250),
        jitter_percent: 0,
    }
}

/// What the interface's sink received, in order.
#[derive(Debug)]
pub enum Seen {
    Link(LinkView),
    Synced(Box<Synced>),
    /// Guest access: the status only.
    GuestSynced(Box<StatusSnapshot>),
    Event(Box<Event>),
}

/// Records everything the supervisor hands to the shell. With `stall` set, `event` blocks
/// (like a shell that stopped taking events) until it is cleared.
#[derive(Default)]
pub struct Recorder {
    pub seen: Mutex<Vec<Seen>>,
    pub stall: AtomicBool,
}

impl LinkSink for Recorder {
    fn link_changed(&self, view: LinkView) {
        self.seen.lock().unwrap().push(Seen::Link(view));
    }
    fn synced(&self, synced: Synced) {
        self.seen
            .lock()
            .unwrap()
            .push(Seen::Synced(Box::new(synced)));
    }
    fn guest_synced(&self, status: StatusSnapshot) {
        self.seen
            .lock()
            .unwrap()
            .push(Seen::GuestSynced(Box::new(status)));
    }
    fn event(&self, event: Event) {
        while self.stall.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        self.seen.lock().unwrap().push(Seen::Event(Box::new(event)));
    }
}

impl Recorder {
    pub fn states(&self) -> Vec<LinkState> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|s| match s {
                Seen::Link(v) => Some(v.state),
                _ => None,
            })
            .collect()
    }

    pub fn views(&self) -> Vec<LinkView> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|s| match s {
                Seen::Link(v) => Some(v.clone()),
                _ => None,
            })
            .collect()
    }

    /// The link was published twice, both times ready: before and after the first change made
    /// this account the manager (`access.managed` false, then true).
    pub fn assert_ready_then_managed(&self) {
        let views = self.views();
        assert_eq!(
            views.iter().map(|v| v.state).collect::<Vec<_>>(),
            vec![LinkState::Ready, LinkState::Ready],
            "{views:?}"
        );
        let managed: Vec<Option<bool>> =
            views.iter().map(|v| v.access.map(|a| a.managed)).collect();
        assert_eq!(managed, vec![Some(false), Some(true)]);
    }

    pub fn last_view(&self) -> Option<LinkView> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find_map(|s| match s {
                Seen::Link(v) => Some(v.clone()),
                _ => None,
            })
    }

    pub fn last_state(&self) -> Option<LinkState> {
        self.last_view().map(|v| v.state)
    }

    pub fn synced(&self) -> Vec<Synced> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|s| match s {
                Seen::Synced(s) => Some((**s).clone()),
                _ => None,
            })
            .collect()
    }

    /// Status snapshots of guest syncs, in order.
    pub fn guest_synced(&self) -> Vec<StatusSnapshot> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|s| match s {
                Seen::GuestSynced(s) => Some((**s).clone()),
                _ => None,
            })
            .collect()
    }

    pub fn synced_count(&self) -> usize {
        self.synced().len()
    }

    pub fn events(&self) -> Vec<Event> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter_map(|s| match s {
                Seen::Event(e) => Some((**e).clone()),
                _ => None,
            })
            .collect()
    }

    pub fn event_count(&self) -> usize {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|s| matches!(s, Seen::Event(_)))
            .count()
    }

    /// Stages of the status events, in arrival order, with repeats folded.
    pub fn stages(&self) -> Vec<Stage> {
        let mut out: Vec<Stage> = Vec::new();
        for s in self.statuses() {
            if out.last() != Some(&s.stage) {
                out.push(s.stage);
            }
        }
        out
    }

    pub fn statuses(&self) -> Vec<StatusSnapshot> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Event::Status { snapshot } => Some(*snapshot),
                _ => None,
            })
            .collect()
    }

    pub fn last_status(&self) -> Option<StatusSnapshot> {
        self.statuses().pop()
    }

    pub fn line_lists(&self) -> Vec<LineList> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Event::LinesChanged { list } => Some(list),
                _ => None,
            })
            .collect()
    }

    pub fn alerts(&self, code: &str) -> usize {
        self.events()
            .iter()
            .filter(|e| matches!(e, Event::Alert { alert } if alert.code == code))
            .count()
    }

    /// Forgets everything recorded so far.
    pub fn clear(&self) {
        self.seen.lock().unwrap().clear();
    }
}

/// One running interface: its link handle and what its sink saw.
pub struct Shell {
    pub link: Arc<Link>,
    pub rec: Arc<Recorder>,
}

impl Shell {
    pub fn start(config: LinkConfig) -> Shell {
        Self::start_with(config, Arc::new(Recorder::default()))
    }

    pub fn start_with(config: LinkConfig, rec: Arc<Recorder>) -> Shell {
        let link = Link::new();
        tokio::spawn(run(link.clone(), config, rec.clone(), fast_backoff()));
        Shell { link, rec }
    }

    /// Starts the supervisor and waits for the first sync.
    pub async fn ready(config: LinkConfig) -> Shell {
        let shell = Self::start(config);
        shell.wait_synced(1).await;
        shell
    }

    pub async fn wait_synced(&self, count: usize) {
        assert!(
            wait_until(PATIENCE, || self.rec.synced_count() >= count).await,
            "no sync #{count}; link states {:?}",
            self.rec.states()
        );
    }

    /// Sends a request through the link with the interface's own time limit.
    pub async fn request(&self, request: Request) -> Result<Response, RequestError> {
        let limit = request_timeout(&request);
        self.link.request(request, limit).await
    }

    pub async fn ok(&self, request: Request) -> Response {
        match self.request(request.clone()).await {
            Ok(r) => r,
            Err(e) => panic!("{request:?} failed: {e:?}"),
        }
    }

    /// The service's own failure for `request`; panics on success or a shell-made failure.
    pub async fn refused(&self, request: Request) -> ErrorInfo {
        match self.request(request.clone()).await {
            Err(RequestError::Service { error }) => error,
            other => panic!("{request:?}: expected a service failure, got {other:?}"),
        }
    }

    pub async fn status(&self) -> StatusSnapshot {
        match self.ok(Request::GetStatus).await {
            Response::Status { snapshot } => *snapshot,
            other => panic!("{other:?}"),
        }
    }

    pub async fn lines(&self) -> LineList {
        match self.ok(Request::ListLines).await {
            Response::Lines { list } => list,
            other => panic!("{other:?}"),
        }
    }

    /// Imports `text` in the two protocol steps, accepting every entry.
    pub async fn import(&self, text: &str) -> ImportResult {
        let preview = match self
            .ok(Request::PreviewImport {
                source: ImportSource::Text {
                    text: SecretText::new(text),
                },
            })
            .await
        {
            Response::ImportPreview { preview } => preview,
            other => panic!("{other:?}"),
        };
        let accept = preview
            .entries
            .iter()
            .filter(|e| e.rejection.is_none())
            .map(|e| e.index)
            .collect();
        let allow_insecure = preview
            .entries
            .iter()
            .filter(|e| e.insecure_tls)
            .map(|e| e.index)
            .collect();
        match self
            .ok(Request::ConfirmImport(ImportConfirmation {
                preview_id: preview.preview_id,
                accept,
                allow_insecure,
                group_name: None,
            }))
            .await
        {
            Response::ImportResult { result } => result,
            other => panic!("{other:?}"),
        }
    }

    /// Imports one line and selects it.
    pub async fn import_and_select(&self, text: &str) -> LineId {
        let result = self.import(text).await;
        assert_eq!(result.added.len(), 1, "{result:?}");
        let id = result.added[0].clone();
        self.ok(Request::SelectLine {
            line_id: id.clone(),
        })
        .await;
        id
    }

    /// Waits until a status event the interface received satisfies `pred`.
    pub async fn wait_status_event(
        &self,
        what: &str,
        pred: impl Fn(&StatusSnapshot) -> bool,
    ) -> StatusSnapshot {
        let mut found = None;
        let ok = wait_until(PATIENCE, || {
            found = self.rec.statuses().into_iter().find(|s| pred(s));
            found.is_some()
        })
        .await;
        assert!(
            ok,
            "no status event: {what}; stages {:?}",
            self.rec.stages()
        );
        found.unwrap()
    }

    pub async fn wait_state(&self, state: LinkState) {
        assert!(
            wait_until(PATIENCE, || self.rec.last_state() == Some(state)).await,
            "link never became {state:?}; states {:?}",
            self.rec.states()
        );
    }
}

impl Drop for Shell {
    fn drop(&mut self) {
        self.rec.stall.store(false, Ordering::SeqCst);
        self.link.stop();
    }
}

/// Polls `check` until it holds or `limit` passes.
pub async fn wait_until(limit: Duration, mut check: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + limit;
    while tokio::time::Instant::now() < deadline {
        if check() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    check()
}

/// Share links of three kinds (fake credentials, documentation addresses).
pub fn trojan_link() -> String {
    crate::common::link_one()
}

pub fn shadowsocks_link() -> String {
    // base64url of "aes-256-gcm:fake-password-ss-0123456"
    "ss://YWVzLTI1Ni1nY206ZmFrZS1wYXNzd29yZC1zcy0wMTIzNDU2@203.0.113.20:8388#LineSs".to_owned()
}

pub fn vless_link() -> String {
    "vless://11111111-2222-4333-8444-555555555555@203.0.113.21:443?encryption=none&security=tls&sni=line-vless.example.com&type=tcp#LineVless".to_owned()
}

/// Stops the service in order and starts a new instance on the same pipe name and data
/// directory, with the same fake world.
pub async fn restart_on_same_pipe(h: &mut Harness) {
    if let Some(svc) = h.svc.take() {
        svc.stop().await;
    }
    let mut cfg = crate::common::config(&h.dir, &h.pipe, &h.me);
    cfg.data_dir = h.data();
    // The old instance's pipe handles may take a moment to close.
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        match qz_service::start(cfg.clone(), crate::common::deps(&h.world)).await {
            Ok(svc) => {
                h.svc = Some(svc);
                return;
            }
            Err(e) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "service did not restart: {e:?}"
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}
