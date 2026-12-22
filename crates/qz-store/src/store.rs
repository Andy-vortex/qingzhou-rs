//! The store: loading with recovery, and every operation.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use qz_engine::time::{Clock, Timestamp};
use qz_engine::verify::{LineMemory, LineMemoryStore};
use qz_node::{DedupKey, DisplayName, Node, NodeId, Origin, SecretBag, SecretSlot, SubscriptionId};
use zeroize::Zeroizing;

use crate::env::{RandomSource, StoreOptions, random_id};
use crate::error::{FileKind, Notice, NoticeCode, StoreError};
use crate::files::{
    self, Decoded, LINES_FORMAT, LineRecord, LinesState, MEMORY_FORMAT, MemoryEntry, MemoryFile,
    PREFS_FORMAT, PrefsFile, SERVERS_FORMAT, Secrets, ServerRecord, ServersFile,
    SubscriptionRecord,
};
use crate::fsio::{DirLock, Disk, PlainRead, SealedRead, lock_dir};
use crate::limits::{
    MAX_EXTRA_SECRET_BYTES, MAX_LINE_SECRET_BYTES, MAX_LINE_SECRET_BYTES_WITH_KEYS, MAX_LINES,
    MAX_LINES_FILE_BYTES, MAX_MEMORY_FILE_BYTES, MAX_PREFS_FILE_BYTES, MAX_RAW_NAME_BYTES,
    MAX_SERVER_RECORDS, MAX_SERVERS_FILE_BYTES, MAX_SUBSCRIPTIONS, MAX_UNKNOWN_PREFERENCES,
};
use crate::model::{
    ExitCheckSetting, LabelKey, LineStatus, LineView, NewLine, Preferences, PreferencesSnapshot,
    RefreshOutcome, Removal, Routing, RoutingSnapshot, SubscriptionErrorCode, SubscriptionFailure,
    SubscriptionUrl, SubscriptionView,
};
use crate::validate::{
    BAD_LINE_ID, check_routing, clean_message, json_escaped_len, line_id_usable, memory_ok,
    normalise_exit_check, repair_exit_check, timestamp_in_range,
};

/// Whether a file may be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    /// Written by a newer version: not loaded, never written.
    Newer,
    /// Damaged and could not be renamed aside: not written, so the damaged copy survives.
    Unavailable,
}

struct Inner {
    lines: LinesState,
    secrets: Secrets,
    prefs: PrefsFile,
    /// Exit-check memory; an entry counts only while its epoch equals the line's.
    memory: BTreeMap<NodeId, MemoryEntry>,
    /// Last successful resolution per server name, only for names lines use.
    servers: BTreeMap<String, ServerRecord>,
    label_key: Option<LabelKey>,
    /// Files that must not be written (absent: writable).
    blocked: BTreeMap<FileKind, Access>,
    notices: Vec<Notice>,
    memory_error: Option<StoreError>,
}

impl Inner {
    fn require(&self, kinds: &[FileKind]) -> Result<(), StoreError> {
        for kind in kinds {
            match self.blocked.get(kind) {
                None => {}
                Some(Access::Newer) => return Err(StoreError::NewerFormat(*kind)),
                Some(Access::Unavailable) => return Err(StoreError::Unavailable(*kind)),
            }
        }
        Ok(())
    }

    fn writable(&self, kind: FileKind) -> bool {
        !self.blocked.contains_key(&kind)
    }

    fn line(&self, id: &NodeId) -> Result<&LineRecord, StoreError> {
        self.lines
            .lines
            .iter()
            .find(|r| &r.profile.id == id)
            .ok_or(StoreError::LineNotFound)
    }

    fn subscription(&self, id: &SubscriptionId) -> Result<&SubscriptionRecord, StoreError> {
        self.lines
            .subscriptions
            .iter()
            .find(|s| &s.id == id)
            .ok_or(StoreError::SubscriptionNotFound)
    }

    fn bag(&self, rec: &LineRecord) -> Option<&SecretBag> {
        self.secrets
            .lines
            .get(&(rec.profile.id.clone(), rec.secret_rev))
    }

    fn merged(&self, rec: &LineRecord) -> Result<Node, StoreError> {
        // Checked first: such a line is unusable whatever its secrets.
        if !line_id_usable(rec.profile.id.as_str()) {
            return Err(StoreError::Unusable(BAD_LINE_ID.to_owned()));
        }
        let bag = self.bag(rec).ok_or(StoreError::SecretMissing)?;
        let node = rec
            .profile
            .merge(bag)
            .map_err(|e| StoreError::Unusable(e.to_string()))?;
        if node.skips_certificate_check() && !rec.insecure_confirmed {
            return Err(StoreError::Unusable(
                "这条线路不校验证书，但没有用户确认的记录".to_owned(),
            ));
        }
        Ok(node)
    }

    fn view(&self, rec: &LineRecord) -> LineView {
        let status = match self.merged(rec) {
            Ok(node) if node.spec.missing_login() => LineStatus::MissingLogin,
            Ok(_) => LineStatus::Ready,
            Err(StoreError::SecretMissing) => LineStatus::MissingSecrets,
            Err(StoreError::Unusable(m)) => LineStatus::Invalid(m),
            Err(other) => LineStatus::Invalid(other.to_string()),
        };
        LineView {
            id: rec.profile.id.clone(),
            profile: rec.profile.clone(),
            pinned: rec.pinned,
            name_edited: rec.name_edited,
            exit_check: rec.exit_check.clone(),
            insecure_confirmed: rec.insecure_confirmed,
            created_at: rec.created_at,
            status,
        }
    }

    fn taken_ids(&self) -> BTreeSet<String> {
        self.lines
            .lines
            .iter()
            .map(|r| r.profile.id.as_str().to_owned())
            .chain(
                self.lines
                    .subscriptions
                    .iter()
                    .map(|s| s.id.as_str().to_owned()),
            )
            .collect()
    }
}

/// The service's persistent state. See the crate documentation for files, formats, recovery
/// rules and concurrency.
pub struct Store {
    disk: Disk,
    clock: Arc<dyn Clock>,
    random: Arc<dyn RandomSource>,
    inner: Mutex<Inner>,
    // Declared last so it is released last.
    _lock: DirLock,
}

impl fmt::Debug for Store {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let g = self.lock();
        f.debug_struct("Store")
            .field("lines", &g.lines.lines.len())
            .field("subscriptions", &g.lines.subscriptions.len())
            .field("revision", &g.lines.revision)
            .field("secrets", &g.secrets)
            .finish_non_exhaustive()
    }
}

enum Load<T> {
    Missing,
    Ok(T),
    Corrupt,
    Newer,
}

fn load_plain<T: serde::de::DeserializeOwned>(
    disk: &Disk,
    kind: FileKind,
    max: usize,
    format: u32,
) -> Result<Load<T>, StoreError> {
    Ok(match disk.read_plain(kind, max)? {
        PlainRead::Missing => Load::Missing,
        PlainRead::TooLarge => Load::Corrupt,
        PlainRead::Bytes(bytes) => match files::decode(&bytes, format) {
            Decoded::Ok(v) => Load::Ok(v),
            Decoded::Corrupt => Load::Corrupt,
            Decoded::Newer => Load::Newer,
        },
    })
}

enum SecretsLoad {
    Missing,
    Ok(Secrets),
    Corrupt,
    Unreadable,
    Newer,
}

fn load_secrets(disk: &Disk) -> Result<SecretsLoad, StoreError> {
    Ok(match disk.read_sealed(FileKind::Secrets)? {
        SealedRead::Missing => SecretsLoad::Missing,
        SealedRead::Corrupt => SecretsLoad::Corrupt,
        SealedRead::KeyUnavailable => SecretsLoad::Unreadable,
        SealedRead::Plain(plain) => match Secrets::decode(plain.expose()) {
            Decoded::Ok(s) => SecretsLoad::Ok(s),
            Decoded::Corrupt => SecretsLoad::Corrupt,
            Decoded::Newer => SecretsLoad::Newer,
        },
    })
}

/// Structural checks of a loaded `lines.json`. Hard violations (duplicates, limits, invalid
/// routing) make the file count as damaged; dangling references are repaired and counted, and
/// so are exit checks with entries this version refuses (such as IPv6 fixed exits).
fn check_loaded_lines(state: &mut LinesState) -> Option<LoadRepairs> {
    if state.lines.len() > MAX_LINES || state.subscriptions.len() > MAX_SUBSCRIPTIONS {
        return None;
    }
    let mut ids = BTreeSet::new();
    for rec in &state.lines {
        if !ids.insert(rec.profile.id.as_str().to_owned()) {
            return None;
        }
    }
    for sub in &state.subscriptions {
        if !ids.insert(sub.id.as_str().to_owned()) {
            return None;
        }
    }
    let subs: BTreeSet<SubscriptionId> = state.subscriptions.iter().map(|s| s.id.clone()).collect();
    let mut fixes = 0usize;
    let mut exit_checks = 0usize;
    for rec in &mut state.lines {
        if let Origin::Subscription { id } = &rec.profile.source.origin
            && !subs.contains(id)
        {
            rec.profile.source.origin = Origin::Manual;
            fixes += 1;
        }
        let (repaired, changed) = repair_exit_check(&rec.exit_check);
        if changed {
            rec.exit_check = repaired;
            exit_checks += 1;
        }
    }
    for sub in &mut state.subscriptions {
        if let Some(e) = &mut sub.last_error
            && let Some(d) = &e.detail
        {
            let cleaned = clean_message(d);
            e.detail = (!cleaned.is_empty()).then_some(cleaned);
        }
    }
    // Lines with an unusable id stay, but nothing may point at them: their selection and
    // program assignments count as dangling.
    let bad_ids = state
        .lines
        .iter()
        .filter(|r| !line_id_usable(r.profile.id.as_str()))
        .count();
    let line_ids: BTreeSet<NodeId> = state
        .lines
        .iter()
        .map(|r| r.profile.id.clone())
        .filter(|id| line_id_usable(id.as_str()))
        .collect();
    if let Some(sel) = &state.selected
        && !line_ids.contains(sel)
    {
        state.selected = None;
        fixes += 1;
    }
    let before = state.routing.program_lines.len();
    state
        .routing
        .program_lines
        .retain(|p| line_ids.contains(&p.line_id));
    fixes += before - state.routing.program_lines.len();
    let refs: BTreeSet<&NodeId> = line_ids.iter().collect();
    if check_routing(&state.routing, &refs).is_err() {
        return None;
    }
    Some(LoadRepairs {
        fixes,
        exit_checks,
        bad_ids,
    })
}

/// What [`check_loaded_lines`] repaired or found.
#[derive(Default)]
struct LoadRepairs {
    /// Dangling references removed.
    fixes: usize,
    /// Lines whose exit check lost entries this version refuses.
    exit_checks: usize,
    /// Lines kept with an unusable id.
    bad_ids: usize,
}

struct Loader<'a> {
    disk: &'a Disk,
    now: Timestamp,
    blocked: BTreeMap<FileKind, Access>,
    notices: Vec<Notice>,
}

impl Loader<'_> {
    /// Renames a damaged file aside; when that fails, blocks writing it.
    fn preserve(&mut self, kind: FileKind, reason: &str) -> bool {
        match self.disk.preserve(kind, reason, self.now) {
            Ok(name) => {
                let (code, message) = match reason {
                    "unreadable" => (
                        NoticeCode::FileUnreadable,
                        format!(
                            "{}无法在本机解密（可能来自另一台电脑或另一个账户），已改名为 {name} 留存，并以空白状态继续",
                            kind.description()
                        ),
                    ),
                    "set-aside" => (
                        NoticeCode::SecretsSetAside,
                        format!("线路库缺失或损坏，与之配套的密钥库已改名为 {name} 留存"),
                    ),
                    _ => (
                        NoticeCode::FileReset,
                        format!(
                            "{}文件已损坏，已改名为 {name} 留存，并以空白状态继续",
                            kind.description()
                        ),
                    ),
                };
                self.notices.push(Notice::new(code, Some(kind), message));
                true
            }
            Err(_) => {
                self.block(kind, Access::Unavailable);
                false
            }
        }
    }

    fn block(&mut self, kind: FileKind, access: Access) {
        if self.blocked.insert(kind, access).is_some() {
            return;
        }
        let (code, message) = match access {
            Access::Newer => (
                NoticeCode::NewerFormat,
                format!(
                    "{}是由更新版本的轻舟保存的，当前版本读不懂它，因此不会读取也不会改动它（文件原样保留）。请把轻舟更新到最新版本，数据会恢复显示。",
                    kind.description()
                ),
            ),
            Access::Unavailable => (
                NoticeCode::PreserveFailed,
                format!(
                    "{0}文件已损坏，但无法改名留存；为免覆盖，暂停保存{0}",
                    kind.description()
                ),
            ),
        };
        self.notices.push(Notice::new(code, Some(kind), message));
    }

    /// Loads `lines.json` and `secrets.bin`, which must stay consistent with each other.
    fn lines_and_secrets(&mut self) -> Result<(LinesState, Secrets), StoreError> {
        let mut id_repairs = files::IdRepairs::default();
        let mut lines_load = match self
            .disk
            .read_plain(FileKind::Lines, MAX_LINES_FILE_BYTES)?
        {
            PlainRead::Missing => Load::Missing,
            PlainRead::TooLarge => Load::Corrupt,
            PlainRead::Bytes(bytes) => {
                let (decoded, r) = files::decode_lines(&bytes);
                id_repairs = r;
                match decoded {
                    Decoded::Ok(v) => Load::Ok(v),
                    Decoded::Corrupt => Load::Corrupt,
                    Decoded::Newer => Load::Newer,
                }
            }
        };
        let mut repairs = LoadRepairs::default();
        if let Load::Ok(state) = &mut lines_load {
            match check_loaded_lines(state) {
                Some(mut r) => {
                    r.fixes += id_repairs.dropped_refs;
                    repairs = r;
                }
                None => lines_load = Load::Corrupt,
            }
        }
        let secrets_load = load_secrets(self.disk)?;
        let (lines, secrets) = match lines_load {
            Load::Newer => {
                self.block(FileKind::Lines, Access::Newer);
                self.block(FileKind::Secrets, Access::Newer);
                (LinesState::default(), Secrets::default())
            }
            Load::Ok(lines) => {
                let secrets = match secrets_load {
                    SecretsLoad::Ok(s) => s,
                    SecretsLoad::Missing => Secrets::default(),
                    SecretsLoad::Corrupt => {
                        self.preserve(FileKind::Secrets, "corrupt");
                        Secrets::default()
                    }
                    SecretsLoad::Unreadable => {
                        self.preserve(FileKind::Secrets, "unreadable");
                        Secrets::default()
                    }
                    SecretsLoad::Newer => {
                        // The pair is coupled: writing lines without their secrets would let
                        // this version drop secrets it cannot see.
                        self.block(FileKind::Secrets, Access::Newer);
                        self.block(FileKind::Lines, Access::Newer);
                        Secrets::default()
                    }
                };
                (lines, secrets)
            }
            Load::Missing | Load::Corrupt => {
                let lines_ok = match lines_load {
                    Load::Corrupt => self.preserve(FileKind::Lines, "corrupt"),
                    _ => true,
                };
                if !lines_ok {
                    // Keep the secrets untouched too, so the pair can still be recovered. (No
                    // extra notice: the one about the line library explains it.)
                    self.blocked.insert(FileKind::Secrets, Access::Unavailable);
                } else {
                    // The secrets of a lost line library are set aside rather than silently
                    // dropped as orphans.
                    match secrets_load {
                        SecretsLoad::Missing => {}
                        SecretsLoad::Ok(s) if s.is_empty() => {}
                        SecretsLoad::Ok(_) => {
                            self.preserve(FileKind::Secrets, "set-aside");
                        }
                        SecretsLoad::Corrupt => {
                            self.preserve(FileKind::Secrets, "corrupt");
                        }
                        SecretsLoad::Unreadable => {
                            self.preserve(FileKind::Secrets, "unreadable");
                        }
                        SecretsLoad::Newer => {
                            self.block(FileKind::Secrets, Access::Newer);
                            self.block(FileKind::Lines, Access::Newer);
                        }
                    }
                }
                (LinesState::default(), Secrets::default())
            }
        };
        if repairs.fixes > 0 {
            self.notices.push(Notice::new(
                NoticeCode::DanglingRemoved,
                Some(FileKind::Lines),
                format!(
                    "线路库中有 {} 处引用了不存在的线路或订阅，已清除",
                    repairs.fixes
                ),
            ));
        }
        if repairs.bad_ids > 0 {
            self.notices.push(Notice::new(
                NoticeCode::InvalidLineIds,
                Some(FileKind::Lines),
                format!(
                    "线路库中有 {} 条线路的编号不合法（文件可能被手动改过），这些线路已标为不可用，不能选用或指定给程序，只能删除",
                    repairs.bad_ids
                ),
            ));
        }
        if repairs.exit_checks > 0 {
            self.notices.push(Notice::new(
                NoticeCode::ExitChecksRepaired,
                Some(FileKind::Lines),
                format!(
                    "有 {} 条线路的出口核对设置含有当前版本不支持的内容（例如 IPv6 固定出口），已删除这些条目；没有剩余地址的改为记住首次出口",
                    repairs.exit_checks
                ),
            ));
        }
        Ok((lines, secrets))
    }

    fn prefs(&mut self) -> Result<PrefsFile, StoreError> {
        let load = load_plain::<PrefsFile>(
            self.disk,
            FileKind::Preferences,
            MAX_PREFS_FILE_BYTES,
            PREFS_FORMAT,
        )?;
        let load = match load {
            Load::Ok(p)
                if p.preferences.unknown.len() > MAX_UNKNOWN_PREFERENCES
                    || p.troubleshoot_until.is_some_and(|t| !timestamp_in_range(t)) =>
            {
                Load::Corrupt
            }
            other => other,
        };
        Ok(match load {
            Load::Ok(p) => p,
            Load::Missing => PrefsFile::default(),
            Load::Corrupt => {
                self.preserve(FileKind::Preferences, "corrupt");
                PrefsFile::default()
            }
            Load::Newer => {
                self.block(FileKind::Preferences, Access::Newer);
                PrefsFile::default()
            }
        })
    }

    fn servers(
        &mut self,
        lines: &LinesState,
    ) -> Result<BTreeMap<String, ServerRecord>, StoreError> {
        let load = load_plain::<ServersFile>(
            self.disk,
            FileKind::Servers,
            MAX_SERVERS_FILE_BYTES,
            SERVERS_FORMAT,
        )?;
        Ok(match load {
            Load::Ok(f) => {
                // Records of names no line uses, or that are not IPv4 addresses, are dropped.
                let used = server_names(lines);
                f.servers
                    .into_iter()
                    .filter(|(name, r)| {
                        used.contains(name) && r.ip.parse::<std::net::Ipv4Addr>().is_ok()
                    })
                    .take(MAX_SERVER_RECORDS)
                    .collect()
            }
            Load::Missing => BTreeMap::new(),
            Load::Corrupt => {
                self.preserve(FileKind::Servers, "corrupt");
                BTreeMap::new()
            }
            Load::Newer => {
                self.block(FileKind::Servers, Access::Newer);
                BTreeMap::new()
            }
        })
    }

    fn memory(&mut self, lines: &LinesState) -> Result<BTreeMap<NodeId, MemoryEntry>, StoreError> {
        let load = load_plain::<MemoryFile>(
            self.disk,
            FileKind::Memory,
            MAX_MEMORY_FILE_BYTES,
            MEMORY_FORMAT,
        )?;
        Ok(match load {
            Load::Ok(m) => {
                // Entries under keys that are not ids, of removed lines, saved before the line's
                // exit check changed (older epoch) or out of bounds are dropped.
                let epochs: BTreeMap<&str, (&NodeId, u64)> = lines
                    .lines
                    .iter()
                    .map(|r| (r.profile.id.as_str(), (&r.profile.id, r.memory_epoch)))
                    .collect();
                m.lines
                    .into_iter()
                    .filter_map(|(key, e)| {
                        let (id, epoch) = epochs.get(key.as_str())?;
                        (*epoch == e.epoch && memory_ok(&e.memory)).then(|| ((*id).clone(), e))
                    })
                    .collect()
            }
            Load::Missing => BTreeMap::new(),
            Load::Corrupt => {
                self.preserve(FileKind::Memory, "corrupt");
                BTreeMap::new()
            }
            Load::Newer => {
                self.block(FileKind::Memory, Access::Newer);
                BTreeMap::new()
            }
        })
    }
}

/// Server names (lower-case domains) used by the lines.
fn server_names(lines: &LinesState) -> BTreeSet<String> {
    lines
        .lines
        .iter()
        .filter_map(|r| match &r.profile.spec.server().host {
            qz_node::Host::Domain(d) => Some(d.as_str().to_owned()),
            qz_node::Host::Ip(_) => None,
        })
        .collect()
}

/// Keeps only the secrets `lines` references.
fn referenced(pool: &Secrets, lines: &LinesState) -> Secrets {
    let line_keys: BTreeSet<(NodeId, u64)> = lines
        .lines
        .iter()
        .map(|r| (r.profile.id.clone(), r.secret_rev))
        .collect();
    let url_keys: BTreeSet<(SubscriptionId, u64)> = lines
        .subscriptions
        .iter()
        .map(|s| (s.id.clone(), s.url_rev))
        .collect();
    Secrets {
        lines: pool
            .lines
            .iter()
            .filter(|(k, _)| line_keys.contains(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        urls: pool
            .urls
            .iter()
            .filter(|(k, _)| url_keys.contains(*k))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }
}

/// Removes lines and everything that points at them from `next`.
fn drop_lines(next: &mut LinesState, ids: &[NodeId]) -> Removal {
    let set: BTreeSet<&NodeId> = ids.iter().collect();
    next.lines.retain(|r| !set.contains(&r.profile.id));
    let mut cleared_programs = Vec::new();
    next.routing.program_lines.retain(|p| {
        if set.contains(&p.line_id) {
            cleared_programs.push(p.program.clone());
            false
        } else {
            true
        }
    });
    let selected_cleared = next.selected.as_ref().is_some_and(|s| set.contains(s));
    if selected_cleared {
        next.selected = None;
    }
    Removal {
        removed_lines: ids.to_vec(),
        cleared_programs,
        selected_cleared,
    }
}

fn display_name(raw: &str) -> Result<DisplayName, StoreError> {
    if raw.len() > MAX_RAW_NAME_BYTES {
        return Err(StoreError::invalid("名称过长"));
    }
    DisplayName::new(raw).map_err(|_| StoreError::invalid("名称为空"))
}

/// Bytes the values of a bag take in `secrets.bin`.
fn secret_bytes(bag: &SecretBag) -> usize {
    bag.slots()
        .filter_map(|s| bag.get(s))
        .map(|v| json_escaped_len(v.expose()))
        .sum()
}

fn same_bag(a: Option<&SecretBag>, b: &SecretBag) -> bool {
    a.is_some_and(|a| a == b)
}

impl Store {
    /// Opens the store in `dir`, which the caller has already created and secured (ACL).
    ///
    /// Takes the directory lock first ([`StoreError::AlreadyInUse`] when another instance holds
    /// it), removes leftover temporary files, loads every file and applies the recovery rules.
    /// Damaged files never make this fail; they are renamed aside and reported in the returned
    /// notices. It fails only when a file cannot be read at all (access denied, I/O error),
    /// so that nothing is reset because of a transient error.
    pub fn open(dir: &Path, options: StoreOptions) -> Result<(Store, Vec<Notice>), StoreError> {
        let lock = lock_dir(dir)?;
        let disk = Disk::new(dir, options.scope);
        disk.remove_stale_temps();
        let mut loader = Loader {
            disk: &disk,
            now: options.clock.now(),
            blocked: BTreeMap::new(),
            notices: Vec::new(),
        };
        let (lines, pool) = loader.lines_and_secrets()?;
        let prefs = loader.prefs()?;
        let memory = loader.memory(&lines)?;
        let servers = loader.servers(&lines)?;
        // Orphans (secrets no line or subscription refers to) are dropped here and so vanish
        // from the file at the next write of it.
        let secrets = referenced(&pool, &lines);
        drop(pool);
        let mut notices = loader.notices;
        let blocked = loader.blocked;
        let missing_lines = lines
            .lines
            .iter()
            .filter(|r| {
                !secrets
                    .lines
                    .contains_key(&(r.profile.id.clone(), r.secret_rev))
            })
            .count();
        if missing_lines > 0 {
            notices.push(Notice::new(
                NoticeCode::IncompleteLines,
                Some(FileKind::Secrets),
                format!("有 {missing_lines} 条线路的密钥缺失，需要重新导入后才能使用"),
            ));
        }
        let missing_urls = lines
            .subscriptions
            .iter()
            .filter(|s| !secrets.urls.contains_key(&(s.id.clone(), s.url_rev)))
            .count();
        if missing_urls > 0 {
            notices.push(Notice::new(
                NoticeCode::IncompleteSubscriptions,
                Some(FileKind::Secrets),
                format!("有 {missing_urls} 个订阅的地址缺失，需要重新填写后才能更新"),
            ));
        }
        let store = Store {
            disk,
            clock: options.clock,
            random: options.random,
            inner: Mutex::new(Inner {
                lines,
                secrets,
                prefs: prefs.clone(),
                memory,
                servers,
                label_key: None,
                blocked,
                notices: Vec::new(),
                memory_error: None,
            }),
            _lock: lock,
        };
        notices.shrink_to_fit();
        Ok((store, notices))
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // The lock is never held across a panic point (library code does not panic); if it
        // were poisoned anyway, the state is still the last committed one.
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notices that arose after [`Store::open`] (for example while loading the label key).
    pub fn take_notices(&self) -> Vec<Notice> {
        std::mem::take(&mut self.lock().notices)
    }

    // -----------------------------------------------------------------------------------------
    // Writing
    // -----------------------------------------------------------------------------------------

    fn write_secrets(&self, secrets: &Secrets) -> Result<(), StoreError> {
        let plain = secrets.encode()?;
        self.disk.write_sealed(FileKind::Secrets, &plain)
    }

    /// Commits a new line library.
    ///
    /// 1. If `added` holds new secrets, `secrets.bin` is written first with the old *and* the
    ///    new secrets (nothing refers to the new ones yet).
    /// 2. `lines.json` is written: the commit point. If it fails, nothing visible changed.
    /// 3. Secrets no longer referenced are purged from `secrets.bin`, and exit-check memory of
    ///    removed lines or of lines whose exit check changed (their `memory_epoch` moved on)
    ///    from `memory.json`. Failures here are ignored: the leftovers are unreferenced,
    ///    dropped at the next load and purged by the next write.
    ///
    /// The line list `revision` increases when lines, subscriptions or the selection change;
    /// `routing_revision` when the routing changes (also when removing lines clears program
    /// assignments). Neither moves for a change that only touches the other.
    fn commit(
        &self,
        g: &mut Inner,
        mut next: LinesState,
        added: Secrets,
    ) -> Result<(), StoreError> {
        g.require(&[FileKind::Lines])?;
        let has_new = !added.is_empty();
        if has_new {
            g.require(&[FileKind::Secrets])?;
        }
        let lines_changed = next.lines != g.lines.lines
            || next.subscriptions != g.lines.subscriptions
            || next.selected != g.lines.selected;
        let routing_changed = next.routing != g.lines.routing;
        next.revision = g.lines.revision.saturating_add(u64::from(lines_changed));
        next.routing_revision = g
            .lines
            .routing_revision
            .saturating_add(u64::from(routing_changed));
        next.format = LINES_FORMAT;
        let lines_bytes = files::encode(&next, FileKind::Lines, MAX_LINES_FILE_BYTES)?;
        let mut pool = g.secrets.clone();
        pool.lines.extend(added.lines);
        pool.urls.extend(added.urls);
        if has_new {
            let extra: usize = referenced(&pool, &next)
                .lines
                .values()
                .map(|bag| secret_bytes(bag).saturating_sub(MAX_LINE_SECRET_BYTES))
                .sum();
            if extra > MAX_EXTRA_SECRET_BYTES {
                return Err(StoreError::limit(
                    "带证书密钥的 OpenVPN 线路太多，存不下了。请先删掉一些用不到的 OpenVPN 线路"
                        .to_owned(),
                ));
            }
            self.write_secrets(&pool)?;
        }
        self.disk.write_plain(FileKind::Lines, &lines_bytes)?;
        g.lines = next;
        let kept = referenced(&pool, &g.lines);
        let purge = kept.lines.len() + kept.urls.len() < pool.lines.len() + pool.urls.len();
        g.secrets = kept;
        drop(pool);
        if purge && g.writable(FileKind::Secrets) {
            let _ = self.write_secrets(&g.secrets);
        }
        let before = g.memory.len();
        let epochs: BTreeMap<NodeId, u64> = g
            .lines
            .lines
            .iter()
            .map(|r| (r.profile.id.clone(), r.memory_epoch))
            .collect();
        g.memory.retain(|id, e| epochs.get(id) == Some(&e.epoch));
        if g.memory.len() < before && g.writable(FileKind::Memory) {
            let _ = self.write_memory(&g.memory);
        }
        let used = server_names(&g.lines);
        let before = g.servers.len();
        g.servers.retain(|name, _| used.contains(name));
        if g.servers.len() < before && g.writable(FileKind::Servers) {
            let _ = self.write_servers(&g.servers);
        }
        Ok(())
    }

    fn write_servers(&self, servers: &BTreeMap<String, ServerRecord>) -> Result<(), StoreError> {
        let file = ServersFile {
            format: SERVERS_FORMAT,
            servers: servers.clone(),
        };
        let bytes = files::encode(&file, FileKind::Servers, MAX_SERVERS_FILE_BYTES)?;
        self.disk.write_plain(FileKind::Servers, &bytes)
    }

    fn write_memory(&self, memory: &BTreeMap<NodeId, MemoryEntry>) -> Result<(), StoreError> {
        let file = MemoryFile {
            format: MEMORY_FORMAT,
            lines: memory
                .iter()
                .map(|(id, e)| (id.as_str().to_owned(), e.clone()))
                .collect(),
        };
        let bytes = files::encode(&file, FileKind::Memory, MAX_MEMORY_FILE_BYTES)?;
        self.disk.write_plain(FileKind::Memory, &bytes)
    }

    fn fresh_id(&self, taken: &mut BTreeSet<String>) -> Result<String, StoreError> {
        for _ in 0..16 {
            let id = random_id(&*self.random)?;
            if taken.insert(id.clone()) {
                return Ok(id);
            }
        }
        Err(StoreError::Random)
    }

    fn fresh_line_id(&self, taken: &mut BTreeSet<String>) -> Result<NodeId, StoreError> {
        NodeId::parse(&self.fresh_id(taken)?).map_err(|_| StoreError::Random)
    }

    /// Validates a new line and splits it into a record and its secrets. `confirmed_before`:
    /// the line it replaces had the user's consent to skip certificate checks.
    fn prepare(
        &self,
        line: NewLine,
        id: NodeId,
        now: Timestamp,
        confirmed_before: bool,
    ) -> Result<(LineRecord, SecretBag), StoreError> {
        let NewLine {
            draft,
            insecure_confirmed,
        } = line;
        draft
            .spec
            .check()
            .map_err(|e| StoreError::invalid(e.to_string()))?;
        let insecure = draft.spec.skips_certificate_check();
        let confirmed = insecure_confirmed || confirmed_before;
        if insecure && !confirmed {
            return Err(StoreError::invalid(
                "这条线路不校验证书，需要用户确认后才能保存",
            ));
        }
        let mut node = draft.into_node(id);
        node.source.dedup_key = node.spec.dedup_key();
        let (profile, bag) = node.split();
        let has_key_files = bag
            .slots()
            .any(|s| matches!(s, SecretSlot::ClientKey | SecretSlot::ControlKey));
        let limit = if has_key_files {
            MAX_LINE_SECRET_BYTES_WITH_KEYS
        } else {
            MAX_LINE_SECRET_BYTES
        };
        if secret_bytes(&bag) > limit {
            return Err(StoreError::limit(format!(
                "这条线路的密码、密钥等凭据合计过长（超过 {limit} 字节），无法保存。请确认导入的内容是否完整正确"
            )));
        }
        Ok((
            LineRecord {
                profile,
                pinned: false,
                name_edited: false,
                exit_check: ExitCheckSetting::default(),
                insecure_confirmed: insecure && confirmed,
                created_at: now,
                secret_rev: 1,
                memory_epoch: 0,
            },
            bag,
        ))
    }

    /// Puts a freshly prepared record in place of `old`, keeping what belongs to the line rather
    /// than to its parameters. Returns `None` when nothing changes.
    fn carry_over(
        g: &Inner,
        old: &LineRecord,
        mut rec: LineRecord,
        bag: SecretBag,
        origin: Origin,
    ) -> Option<(LineRecord, SecretBag)> {
        rec.profile.source.origin = origin;
        if old.name_edited {
            rec.profile.name = old.profile.name.clone();
            rec.name_edited = true;
        }
        rec.pinned = old.pinned;
        rec.exit_check = old.exit_check.clone();
        // Same duplicate key, so the same server: the exit-check memory stays valid.
        rec.memory_epoch = old.memory_epoch;
        rec.created_at = old.created_at;
        rec.secret_rev = old.secret_rev;
        if rec == *old && same_bag(g.bag(old), &bag) {
            return None;
        }
        rec.secret_rev = old.secret_rev.saturating_add(1);
        Some((rec, bag))
    }

    // -----------------------------------------------------------------------------------------
    // Lines
    // -----------------------------------------------------------------------------------------

    /// Revision of the line list (the protocol's `LineList::revision`): increases with every
    /// change of lines, subscriptions or the selection; routing has its own
    /// ([`Store::routing`]).
    pub fn revision(&self) -> u64 {
        self.lock().lines.revision
    }

    /// All lines in display order.
    pub fn lines(&self) -> Vec<LineView> {
        let g = self.lock();
        g.lines.lines.iter().map(|r| g.view(r)).collect()
    }

    /// One line.
    pub fn line(&self, id: &NodeId) -> Option<LineView> {
        let g = self.lock();
        g.line(id).ok().map(|r| g.view(r))
    }

    /// Lines whose parameters have this duplicate key (normally at most one).
    pub fn find_by_dedup_key(&self, key: &DedupKey) -> Vec<NodeId> {
        let g = self.lock();
        g.lines
            .lines
            .iter()
            .filter(|r| &r.profile.spec.dedup_key() == key)
            .map(|r| r.profile.id.clone())
            .collect()
    }

    /// The complete line with its secrets, re-validated, for building the configuration.
    pub fn node(&self, id: &NodeId) -> Result<Node, StoreError> {
        let g = self.lock();
        let rec = g.line(id)?;
        g.merged(rec)
    }

    /// Adds manually imported lines (origin manual or file) at the end of the list, in order.
    /// All or nothing. Returns the new ids.
    pub fn add_lines(&self, lines: Vec<NewLine>) -> Result<Vec<NodeId>, StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines, FileKind::Secrets])?;
        if g.lines.lines.len().saturating_add(lines.len()) > MAX_LINES {
            return Err(StoreError::limit(format!("线路最多保存 {MAX_LINES} 条")));
        }
        let now = self.clock.now();
        let mut taken = g.taken_ids();
        let mut next = g.lines.clone();
        let mut added = Secrets::default();
        let mut ids = Vec::with_capacity(lines.len());
        for line in lines {
            if matches!(line.draft.source.origin, Origin::Subscription { .. }) {
                return Err(StoreError::invalid("订阅里的线路只能随订阅更新保存"));
            }
            let id = self.fresh_line_id(&mut taken)?;
            let (rec, bag) = self.prepare(line, id.clone(), now, false)?;
            added.lines.insert((id.clone(), rec.secret_rev), bag);
            next.lines.push(rec);
            ids.push(id);
        }
        if ids.is_empty() {
            return Ok(ids);
        }
        self.commit(&mut g, next, added)?;
        Ok(ids)
    }

    /// Replaces the parameters and secrets of an existing line (re-import of the same line).
    /// Keeps the id, origin, position, pin, exit check and its memory (the duplicate key, so the
    /// server, is the caller's match criterion), creation time, a user-edited name and an
    /// earlier consent to skip certificate checks.
    pub fn replace_line(&self, id: &NodeId, line: NewLine) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines, FileKind::Secrets])?;
        let old = g.line(id)?.clone();
        let (rec, bag) =
            self.prepare(line, id.clone(), self.clock.now(), old.insecure_confirmed)?;
        let origin = old.profile.source.origin.clone();
        let Some((rec, bag)) = Self::carry_over(&g, &old, rec, bag, origin) else {
            return Ok(());
        };
        let mut next = g.lines.clone();
        let mut added = Secrets::default();
        added.lines.insert((id.clone(), rec.secret_rev), bag);
        if let Some(slot) = next.lines.iter_mut().find(|r| &r.profile.id == id) {
            *slot = rec;
        }
        self.commit(&mut g, next, added)
    }

    /// Removes lines with their secrets, exit-check memory, program assignments and selection.
    /// All ids must exist.
    pub fn remove_lines(&self, ids: &[NodeId]) -> Result<Removal, StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        let mut unique = Vec::new();
        for id in ids {
            g.line(id)?;
            if !unique.contains(id) {
                unique.push(id.clone());
            }
        }
        if unique.is_empty() {
            return Ok(Removal::default());
        }
        let mut next = g.lines.clone();
        let removal = drop_lines(&mut next, &unique);
        self.commit(&mut g, next, Secrets::default())?;
        Ok(removal)
    }

    fn edit_line(&self, id: &NodeId, edit: impl FnOnce(&mut LineRecord)) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        g.line(id)?;
        let mut next = g.lines.clone();
        let mut changed = false;
        if let Some(rec) = next.lines.iter_mut().find(|r| &r.profile.id == id) {
            let before = rec.clone();
            edit(rec);
            changed = *rec != before;
        }
        if !changed {
            return Ok(());
        }
        self.commit(&mut g, next, Secrets::default())
    }

    /// Renames a line. The name is cleaned (control and invisible characters removed, at most
    /// 64 characters); subscription refreshes keep it from now on.
    pub fn rename_line(&self, id: &NodeId, name: &str) -> Result<(), StoreError> {
        let name = display_name(name)?;
        self.edit_line(id, |r| {
            r.profile.name = name;
            r.name_edited = true;
        })
    }

    /// Sets the display order. `order` must contain every line exactly once.
    pub fn reorder_lines(&self, order: &[NodeId]) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        let current: BTreeSet<&NodeId> = g.lines.lines.iter().map(|r| &r.profile.id).collect();
        let wanted: BTreeSet<&NodeId> = order.iter().collect();
        if order.len() != current.len() || wanted != current {
            return Err(StoreError::invalid("新的顺序必须恰好包含现有的每条线路"));
        }
        let mut next = g.lines.clone();
        let mut by_id: BTreeMap<NodeId, LineRecord> = next
            .lines
            .drain(..)
            .map(|r| (r.profile.id.clone(), r))
            .collect();
        next.lines = order.iter().filter_map(|id| by_id.remove(id)).collect();
        if next.lines == g.lines.lines {
            return Ok(());
        }
        self.commit(&mut g, next, Secrets::default())
    }

    /// Stars or unstars a line (the protocol's `pinned`).
    pub fn set_pinned(&self, id: &NodeId, pinned: bool) -> Result<(), StoreError> {
        self.edit_line(id, |r| r.pinned = pinned)
    }

    /// Sets how the exit of a line is checked. When the setting really changes (mode, fixed
    /// exits, followed domain or `via_relay`), the line's exit-check memory is cleared in the
    /// same commit: the line's `memory_epoch` moves on in `lines.json`, which voids the old
    /// entry even if the process dies before `memory.json` is rewritten. An unchanged setting
    /// keeps the memory.
    pub fn set_exit_check(
        &self,
        id: &NodeId,
        setting: &ExitCheckSetting,
    ) -> Result<(), StoreError> {
        let setting = normalise_exit_check(setting)?;
        self.edit_line(id, |r| {
            if r.exit_check != setting {
                r.exit_check = setting;
                r.memory_epoch = r.memory_epoch.saturating_add(1);
            }
        })
    }

    /// Changes the settings of several lines in one commit: all of them or, on any error, none.
    /// Each setting behaves as its own setter ([`Store::set_pinned`], [`Store::rename_line`],
    /// [`Store::set_exit_check`], which clears the exit-check memory when the setting really
    /// changes); nothing is written when nothing changes.
    pub fn set_line_settings(
        &self,
        items: &[(NodeId, crate::model::LineSettings)],
    ) -> Result<(), StoreError> {
        let mut prepared = Vec::with_capacity(items.len());
        for (id, s) in items {
            let name = s.name.as_deref().map(display_name).transpose()?;
            let check = s
                .exit_check
                .as_ref()
                .map(normalise_exit_check)
                .transpose()?;
            prepared.push((id, s.pinned, name, check));
        }
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        for (id, ..) in &prepared {
            g.line(id)?;
        }
        let mut next = g.lines.clone();
        let mut changed = false;
        for (id, pinned, name, check) in prepared {
            let Some(rec) = next.lines.iter_mut().find(|r| &r.profile.id == id) else {
                continue;
            };
            let before = rec.clone();
            if let Some(p) = pinned {
                rec.pinned = p;
            }
            if let Some(n) = name {
                rec.profile.name = n;
                rec.name_edited = true;
            }
            if let Some(c) = check
                && rec.exit_check != c
            {
                rec.exit_check = c;
                rec.memory_epoch = rec.memory_epoch.saturating_add(1);
            }
            changed |= *rec != before;
        }
        if !changed {
            return Ok(());
        }
        self.commit(&mut g, next, Secrets::default())
    }

    /// The line used for the next connection.
    pub fn selected_line(&self) -> Option<NodeId> {
        self.lock().lines.selected.clone()
    }

    /// Selects a line (or nothing).
    pub fn select_line(&self, id: Option<&NodeId>) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        if let Some(id) = id {
            g.line(id)?;
            if !line_id_usable(id.as_str()) {
                return Err(StoreError::invalid(BAD_LINE_ID));
            }
        }
        if g.lines.selected.as_ref() == id {
            return Ok(());
        }
        let mut next = g.lines.clone();
        next.selected = id.cloned();
        self.commit(&mut g, next, Secrets::default())
    }

    // -----------------------------------------------------------------------------------------
    // Subscriptions
    // -----------------------------------------------------------------------------------------

    /// All subscriptions in the order they were added.
    pub fn subscriptions(&self) -> Vec<SubscriptionView> {
        let g = self.lock();
        g.lines
            .subscriptions
            .iter()
            .map(|s| {
                let url = g.secrets.urls.get(&(s.id.clone(), s.url_rev));
                let count = g
                    .lines
                    .lines
                    .iter()
                    .filter(|r| {
                        matches!(&r.profile.source.origin, Origin::Subscription { id } if id == &s.id)
                    })
                    .count();
                SubscriptionView {
                    id: s.id.clone(),
                    name: s.name.as_str().to_owned(),
                    host: url.map(SubscriptionUrl::host),
                    line_count: u32::try_from(count).unwrap_or(u32::MAX),
                    created_at: s.created_at,
                    updated_at: s.updated_at,
                    last_error: s.last_error.clone(),
                    has_url: url.is_some(),
                }
            })
            .collect()
    }

    /// Adds a subscription (without lines; fill it with
    /// [`Store::replace_subscription_lines`]). Returns its id.
    pub fn add_subscription(
        &self,
        name: &str,
        url: SubscriptionUrl,
    ) -> Result<SubscriptionId, StoreError> {
        let name = display_name(name)?;
        let mut g = self.lock();
        g.require(&[FileKind::Lines, FileKind::Secrets])?;
        if g.lines.subscriptions.len() >= MAX_SUBSCRIPTIONS {
            return Err(StoreError::limit(format!(
                "订阅最多保存 {MAX_SUBSCRIPTIONS} 个"
            )));
        }
        let mut taken = g.taken_ids();
        let id =
            SubscriptionId::parse(&self.fresh_id(&mut taken)?).map_err(|_| StoreError::Random)?;
        let mut next = g.lines.clone();
        next.subscriptions.push(SubscriptionRecord {
            id: id.clone(),
            name,
            created_at: self.clock.now(),
            updated_at: None,
            last_error: None,
            url_rev: 1,
        });
        let mut added = Secrets::default();
        added.urls.insert((id.clone(), 1), url);
        self.commit(&mut g, next, added)?;
        Ok(id)
    }

    /// The URL of a subscription, for downloading it.
    pub fn subscription_url(&self, id: &SubscriptionId) -> Result<SubscriptionUrl, StoreError> {
        let g = self.lock();
        let sub = g.subscription(id)?;
        g.secrets
            .urls
            .get(&(sub.id.clone(), sub.url_rev))
            .cloned()
            .ok_or(StoreError::SecretMissing)
    }

    /// Replaces the URL of a subscription (a new token, or a URL that was lost).
    pub fn set_subscription_url(
        &self,
        id: &SubscriptionId,
        url: SubscriptionUrl,
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines, FileKind::Secrets])?;
        let sub = g.subscription(id)?;
        if g.secrets.urls.get(&(sub.id.clone(), sub.url_rev)) == Some(&url) {
            return Ok(());
        }
        let rev = sub.url_rev.saturating_add(1);
        let mut next = g.lines.clone();
        if let Some(s) = next.subscriptions.iter_mut().find(|s| &s.id == id) {
            s.url_rev = rev;
        }
        let mut added = Secrets::default();
        added.urls.insert((id.clone(), rev), url);
        self.commit(&mut g, next, added)
    }

    /// Renames a subscription.
    pub fn rename_subscription(&self, id: &SubscriptionId, name: &str) -> Result<(), StoreError> {
        let name = display_name(name)?;
        self.edit_subscription(id, |s| s.name = name)
    }

    /// Records that the latest refresh failed (the protocol's `SubscriptionError`), at the
    /// current time. `detail` should already be sanitized (for example the HTTP status); it is
    /// made single-line and cut to 256 characters, the subscription's own URL is replaced if
    /// it occurs in it, and an empty detail is stored as `None`. A successful refresh
    /// ([`Store::replace_subscription_lines`]) clears it.
    pub fn record_subscription_error(
        &self,
        id: &SubscriptionId,
        code: SubscriptionErrorCode,
        detail: Option<&str>,
    ) -> Result<(), StoreError> {
        let detail = {
            let g = self.lock();
            let sub = g.subscription(id)?;
            detail.and_then(|d| {
                let mut text = Zeroizing::new(d.to_owned());
                if let Some(url) = g.secrets.urls.get(&(sub.id.clone(), sub.url_rev))
                    && text.contains(url.expose())
                {
                    text = Zeroizing::new(text.replace(url.expose(), "<订阅地址>"));
                }
                let cleaned = clean_message(&text);
                (!cleaned.is_empty()).then_some(cleaned)
            })
        };
        let failure = SubscriptionFailure {
            code,
            at: self.clock.now(),
            detail,
        };
        self.edit_subscription(id, |s| s.last_error = Some(failure))
    }

    fn edit_subscription(
        &self,
        id: &SubscriptionId,
        edit: impl FnOnce(&mut SubscriptionRecord),
    ) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        g.subscription(id)?;
        let mut next = g.lines.clone();
        let mut changed = false;
        if let Some(s) = next.subscriptions.iter_mut().find(|s| &s.id == id) {
            let before = s.clone();
            edit(s);
            changed = *s != before;
        }
        if !changed {
            return Ok(());
        }
        self.commit(&mut g, next, Secrets::default())
    }

    /// Replaces the lines of a subscription with a freshly downloaded set (all or nothing) and
    /// marks the refresh successful.
    ///
    /// Matching: a new entry takes over the existing line of this subscription with the same
    /// duplicate key ([`qz_node::NodeSpecG::dedup_key`]: protocol, server, port, TLS name,
    /// transport; never secrets), first come first served. A matched line keeps its id,
    /// position, pin, exit check and its memory, creation time, a user-edited name
    /// and an earlier consent to skip certificate checks; its parameters and secrets are
    /// replaced. Unmatched entries become new lines at the end of the list. Lines of the
    /// subscription that nothing matched are removed like [`Store::remove_lines`] does.
    /// The entries' origin is set to this subscription.
    pub fn replace_subscription_lines(
        &self,
        id: &SubscriptionId,
        lines: Vec<NewLine>,
    ) -> Result<RefreshOutcome, StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        g.subscription(id)?;
        let origin = Origin::Subscription { id: id.clone() };
        let mut by_key: BTreeMap<DedupKey, VecDeque<usize>> = BTreeMap::new();
        for (i, rec) in g.lines.lines.iter().enumerate() {
            // A line with an unusable id is never matched: it is removed and its entry comes
            // back as a new line with a generated id.
            if rec.profile.source.origin == origin && line_id_usable(rec.profile.id.as_str()) {
                by_key
                    .entry(rec.profile.spec.dedup_key())
                    .or_default()
                    .push_back(i);
            }
        }
        let mut plan = Vec::with_capacity(lines.len());
        let mut matched_count = 0usize;
        for line in lines {
            let key = line.draft.spec.dedup_key();
            let m = by_key.get_mut(&key).and_then(VecDeque::pop_front);
            matched_count += usize::from(m.is_some());
            plan.push((m, line));
        }
        let sub_total = g
            .lines
            .lines
            .iter()
            .filter(|r| r.profile.source.origin == origin)
            .count();
        let new_count = plan.len() - matched_count;
        let total = g.lines.lines.len() - (sub_total - matched_count) + new_count;
        if total > MAX_LINES {
            return Err(StoreError::limit(format!(
                "更新后线路将超过 {MAX_LINES} 条上限"
            )));
        }
        let now = self.clock.now();
        let mut taken = g.taken_ids();
        let mut added = Secrets::default();
        let mut replaced: BTreeMap<usize, LineRecord> = BTreeMap::new();
        let mut kept: BTreeSet<usize> = BTreeSet::new();
        let mut appended = Vec::new();
        let mut outcome = RefreshOutcome::default();
        for (m, mut line) in plan {
            line.draft.source.origin = origin.clone();
            match m.and_then(|i| g.lines.lines.get(i).map(|r| (i, r))) {
                Some((i, old)) => {
                    kept.insert(i);
                    let (rec, bag) =
                        self.prepare(line, old.profile.id.clone(), now, old.insecure_confirmed)?;
                    match Self::carry_over(&g, old, rec, bag, origin.clone()) {
                        None => outcome.unchanged.push(old.profile.id.clone()),
                        Some((rec, bag)) => {
                            outcome.updated.push(old.profile.id.clone());
                            added
                                .lines
                                .insert((old.profile.id.clone(), rec.secret_rev), bag);
                            replaced.insert(i, rec);
                        }
                    }
                }
                None => {
                    let new_id = self.fresh_line_id(&mut taken)?;
                    let (rec, bag) = self.prepare(line, new_id.clone(), now, false)?;
                    added.lines.insert((new_id.clone(), rec.secret_rev), bag);
                    appended.push(rec);
                    outcome.added.push(new_id);
                }
            }
        }
        let removed: Vec<NodeId> = g
            .lines
            .lines
            .iter()
            .enumerate()
            .filter(|(i, r)| r.profile.source.origin == origin && !kept.contains(i))
            .map(|(_, r)| r.profile.id.clone())
            .collect();
        let mut next = g.lines.clone();
        next.lines = g
            .lines
            .lines
            .iter()
            .enumerate()
            .map(|(i, r)| replaced.remove(&i).unwrap_or_else(|| r.clone()))
            .collect();
        next.lines.extend(appended);
        outcome.removal = drop_lines(&mut next, &removed);
        if let Some(s) = next.subscriptions.iter_mut().find(|s| &s.id == id) {
            s.updated_at = Some(now);
            s.last_error = None;
        }
        self.commit(&mut g, next, added)?;
        Ok(outcome)
    }

    /// Removes a subscription with its URL and all its lines (and what points at them).
    pub fn remove_subscription(&self, id: &SubscriptionId) -> Result<Removal, StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        g.subscription(id)?;
        let ids: Vec<NodeId> = g
            .lines
            .lines
            .iter()
            .filter(
                |r| matches!(&r.profile.source.origin, Origin::Subscription { id: s } if s == id),
            )
            .map(|r| r.profile.id.clone())
            .collect();
        let mut next = g.lines.clone();
        let removal = drop_lines(&mut next, &ids);
        next.subscriptions.retain(|s| &s.id != id);
        self.commit(&mut g, next, Secrets::default())?;
        Ok(removal)
    }

    // -----------------------------------------------------------------------------------------
    // Routing and preferences
    // -----------------------------------------------------------------------------------------

    /// Per-program routing with its own revision (the protocol's `get_routing`).
    pub fn routing(&self) -> RoutingSnapshot {
        let g = self.lock();
        RoutingSnapshot {
            revision: g.lines.routing_revision,
            routing: g.lines.routing.clone(),
        }
    }

    /// Replaces the per-program routing (the protocol's `set_routing`). With `base_revision`,
    /// fails with [`StoreError::Conflict`] unless the stored routing revision equals it.
    /// Program names are bare file names, compared without regard to case; a program is either
    /// direct or pinned; pinned lines must exist. Returns the routing revision afterwards
    /// (unchanged when the content is the same).
    pub fn set_routing(
        &self,
        base_revision: Option<u64>,
        routing: Routing,
    ) -> Result<u64, StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Lines])?;
        if base_revision.is_some_and(|b| b != g.lines.routing_revision) {
            return Err(StoreError::Conflict);
        }
        let ids: BTreeSet<&NodeId> = g.lines.lines.iter().map(|r| &r.profile.id).collect();
        check_routing(&routing, &ids)?;
        if routing
            .program_lines
            .iter()
            .any(|p| !line_id_usable(p.line_id.as_str()))
        {
            return Err(StoreError::invalid(BAD_LINE_ID));
        }
        if g.lines.routing == routing {
            return Ok(g.lines.routing_revision);
        }
        let mut next = g.lines.clone();
        next.routing = routing;
        self.commit(&mut g, next, Secrets::default())?;
        Ok(g.lines.routing_revision)
    }

    /// The preferences, the troubleshooting end time and their revision.
    pub fn preferences(&self) -> PreferencesSnapshot {
        let g = self.lock();
        PreferencesSnapshot {
            revision: g.prefs.revision,
            preferences: g.prefs.preferences.clone(),
            troubleshoot_until: g.prefs.troubleshoot_until,
        }
    }

    /// Saves preferences. With `base_revision`, fails with [`StoreError::Conflict`] unless the
    /// stored revision equals it. Unknown fields kept from the file are preserved whatever
    /// `preferences` holds. Returns the revision afterwards.
    pub fn set_preferences(
        &self,
        base_revision: Option<u64>,
        preferences: Preferences,
    ) -> Result<u64, StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Preferences])?;
        if base_revision.is_some_and(|b| b != g.prefs.revision) {
            return Err(StoreError::Conflict);
        }
        let mut preferences = preferences;
        preferences.unknown = g.prefs.preferences.unknown.clone();
        if preferences == g.prefs.preferences {
            return Ok(g.prefs.revision);
        }
        let mut next = g.prefs.clone();
        next.preferences = preferences;
        self.write_prefs(&mut g, next)
    }

    /// Sets when troubleshooting mode ends (`None`: off). The service chooses the time when the
    /// user turns it on. Shares the preferences' revision. Returns the revision afterwards.
    pub fn set_troubleshoot_until(&self, until: Option<Timestamp>) -> Result<u64, StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Preferences])?;
        if until.is_some_and(|t| !timestamp_in_range(t)) {
            return Err(StoreError::invalid("排查模式的结束时间无效"));
        }
        if until == g.prefs.troubleshoot_until {
            return Ok(g.prefs.revision);
        }
        let mut next = g.prefs.clone();
        next.troubleshoot_until = until;
        self.write_prefs(&mut g, next)
    }

    fn write_prefs(&self, g: &mut Inner, mut next: PrefsFile) -> Result<u64, StoreError> {
        next.format = PREFS_FORMAT;
        next.revision = g.prefs.revision.saturating_add(1);
        let bytes = files::encode(&next, FileKind::Preferences, MAX_PREFS_FILE_BYTES)?;
        self.disk.write_plain(FileKind::Preferences, &bytes)?;
        g.prefs = next;
        Ok(g.prefs.revision)
    }
    // -----------------------------------------------------------------------------------------
    // Exit-check memory
    // -----------------------------------------------------------------------------------------

    /// What the exit check remembers about a line (default when nothing, or when the line's
    /// exit check changed since it was saved).
    pub fn line_memory(&self, id: &NodeId) -> LineMemory {
        let g = self.lock();
        let Ok(rec) = g.line(id) else {
            return LineMemory::default();
        };
        g.memory
            .get(id)
            .filter(|e| e.epoch == rec.memory_epoch)
            .map(|e| e.memory.clone())
            .unwrap_or_default()
    }

    /// Saves what the exit check remembers about an existing line.
    pub fn save_line_memory(&self, id: &NodeId, memory: &LineMemory) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Memory])?;
        let epoch = g.line(id)?.memory_epoch;
        if !memory_ok(memory) {
            return Err(StoreError::invalid("出口核对记录的内容无效"));
        }
        let entry = MemoryEntry {
            epoch,
            memory: memory.clone(),
        };
        if g.memory.get(id) == Some(&entry) {
            return Ok(());
        }
        let mut next = g.memory.clone();
        next.insert(id.clone(), entry);
        self.write_memory(&next)?;
        g.memory = next;
        Ok(())
    }

    /// Forgets what the exit check remembers about a line.
    pub fn clear_line_memory(&self, id: &NodeId) -> Result<(), StoreError> {
        let mut g = self.lock();
        g.require(&[FileKind::Memory])?;
        if !g.memory.contains_key(id) {
            return Ok(());
        }
        let mut next = g.memory.clone();
        next.remove(id);
        self.write_memory(&next)?;
        g.memory = next;
        Ok(())
    }
    /// The address `name` (a line server name) last resolved to, if recorded. It is the
    /// fallback when resolving fails; it is not a secret but, like the lines, never logged.
    pub fn server_address(&self, name: &str) -> Option<std::net::Ipv4Addr> {
        let key = name.to_ascii_lowercase();
        self.lock()
            .servers
            .get(&key)
            .and_then(|r| r.ip.parse().ok())
    }

    /// Records that `name` resolved to `ip` now. Ignored for names no line uses. At most
    /// [`MAX_SERVER_RECORDS`] names are kept (the oldest go first); a record goes when no line
    /// uses its name any more.
    pub fn save_server_address(
        &self,
        name: &str,
        ip: std::net::Ipv4Addr,
    ) -> Result<(), StoreError> {
        let key = name.to_ascii_lowercase();
        let mut g = self.lock();
        g.require(&[FileKind::Servers])?;
        if !server_names(&g.lines).contains(&key) {
            return Ok(());
        }
        let record = ServerRecord {
            ip: ip.to_string(),
            at: self.clock.now(),
        };
        if g.servers.get(&key).is_some_and(|r| r.ip == record.ip) {
            // Same address: keep the file as it is (the time only matters for the limit).
            return Ok(());
        }
        let mut next = g.servers.clone();
        next.insert(key, record);
        while next.len() > MAX_SERVER_RECORDS {
            let oldest = next
                .iter()
                .min_by_key(|(_, r)| r.at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    next.remove(&k);
                }
                None => break,
            }
        }
        self.write_servers(&next)?;
        g.servers = next;
        Ok(())
    }

    /// Number of recorded server addresses (for tests and diagnostics).
    pub fn server_address_count(&self) -> usize {
        self.lock().servers.len()
    }

    /// The error of the most recent failed save through [`LineMemoryStore::save`] (which cannot
    /// return one), if any; cleared by this call. The service should call it once after every
    /// completed exit check and log what it returns.
    pub fn take_memory_error(&self) -> Option<StoreError> {
        self.lock().memory_error.take()
    }

    // -----------------------------------------------------------------------------------------
    // Label key
    // -----------------------------------------------------------------------------------------

    /// The 32-byte key of the diagnostics labeler, generated (and sealed to disk) on first use.
    /// A damaged or undecryptable key file is renamed aside and a new key generated, with a
    /// notice ([`Store::take_notices`]): labels in earlier diagnostics no longer match.
    pub fn label_key(&self) -> Result<LabelKey, StoreError> {
        let mut g = self.lock();
        if let Some(k) = &g.label_key {
            return Ok(k.clone());
        }
        g.require(&[FileKind::LabelKey])?;
        let reason = match self.disk.read_sealed(FileKind::LabelKey)? {
            SealedRead::Missing => None,
            SealedRead::Corrupt => Some("corrupt"),
            SealedRead::KeyUnavailable => Some("unreadable"),
            SealedRead::Plain(plain) => match files::decode_label_key(plain.expose()) {
                Decoded::Ok(key) => {
                    let key = LabelKey(key);
                    g.label_key = Some(key.clone());
                    return Ok(key);
                }
                Decoded::Newer => {
                    g.blocked.insert(FileKind::LabelKey, Access::Newer);
                    return Err(StoreError::NewerFormat(FileKind::LabelKey));
                }
                Decoded::Corrupt => Some("corrupt"),
            },
        };
        if let Some(reason) = reason {
            match self.disk.preserve(FileKind::LabelKey, reason, self.clock.now()) {
                Ok(name) => g.notices.push(Notice::new(
                    if reason == "unreadable" {
                        NoticeCode::FileUnreadable
                    } else {
                        NoticeCode::FileReset
                    },
                    Some(FileKind::LabelKey),
                    format!(
                        "诊断脱敏密钥已损坏或无法解密，已改名为 {name} 留存并重新生成；此前诊断包里的标签与今后的不再对应"
                    ),
                )),
                Err(_) => {
                    g.blocked.insert(FileKind::LabelKey, Access::Unavailable);
                    return Err(StoreError::Unavailable(FileKind::LabelKey));
                }
            }
        }
        let mut key = Zeroizing::new([0u8; 32]);
        self.random
            .fill(&mut *key)
            .map_err(|_| StoreError::Random)?;
        let plain = files::encode_label_key(&key);
        self.disk.write_sealed(FileKind::LabelKey, &plain)?;
        let key = LabelKey(key);
        g.label_key = Some(key.clone());
        Ok(key)
    }

    #[cfg(test)]
    pub(crate) fn disk(&self) -> &Disk {
        &self.disk
    }
}

impl LineMemoryStore for Store {
    fn load(&self, line: &qz_engine::LineId) -> LineMemory {
        match NodeId::parse(line.as_str()) {
            Ok(id) => self.line_memory(&id),
            Err(_) => LineMemory::default(),
        }
    }

    fn save(&self, line: &qz_engine::LineId, memory: &LineMemory) {
        let result = NodeId::parse(line.as_str())
            .map_err(|_| StoreError::LineNotFound)
            .and_then(|id| self.save_line_memory(&id, memory));
        if let Err(e) = result {
            self.lock().memory_error = Some(e);
        }
    }
}
