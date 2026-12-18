//! Checks a backup file written outside this crate. Set `QZ_BACKUP_CHECK_FILE` to its path (and
//! `QZ_BACKUP_CHECK_PASSPHRASE` when it is encrypted); without it the test passes and says so.
//!
//! The file is read and checked (`read_backup`, `open`, `validate_content`), its restore plan
//! against an empty store is made and written into a temporary store the way the service would
//! (the same order as `tests/store.rs`), and the store is read back: the lines (count, order,
//! parameters and secrets, names, stars, exit checks), the selected line, the routing and the
//! settings must equal what the file holds. The temporary store is removed afterwards. Nothing
//! from the file is printed.
//!
//! Secrets are also checked against the file itself, not only against a second reading of it:
//! for `outbound` and `config` parameters each secret held after restoring is compared, in
//! memory, with the string the parameters' JSON writes for it. A free-form secret (password,
//! ShadowTLS password, obfuscation password) must be the very same bytes; a secret of a fixed
//! form (user id, WireGuard private and pre-shared key) must be the usual spelling of what the
//! file writes (surrounding whitespace and one pair of matching quotes tidied away, then read as
//! that form). A failure names the line and the field and gives both lengths in bytes, never the
//! values. `link` parameters are not parsed here; they are covered by the comparisons above.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use base64::Engine;
use base64::alphabet;
use base64::engine::general_purpose::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use common::TempDir;
use qz_backup::store::{
    LineAction, RestorePlan, SelectionChange, StoreLine, StoreSnapshot, StoreSubscription,
    apply_settings, exit_check_from_backup, preview, restore_plan, routing_to_store,
};
use qz_backup::{LineBody, draft_from_line, read_backup, validate_content};
use qz_node::{DisplayName, NodeId, Secret, SecretSlot};
use qz_store::{Store, StoreOptions};
use serde_json::Value;
use zeroize::Zeroizing;

/// Base64 as keys are read on import: padding optional, trailing bits tolerated.
const LENIENT: GeneralPurposeConfig = GeneralPurposeConfig::new()
    .with_decode_padding_mode(DecodePaddingMode::Indifferent)
    .with_decode_allow_trailing_bits(true);
const STANDARD_LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::STANDARD, LENIENT);
const URL_LENIENT: GeneralPurpose = GeneralPurpose::new(&alphabet::URL_SAFE, LENIENT);

/// One secret as the file writes it.
struct Written {
    slot: SecretSlot,
    /// Where it sits in the line's parameters, for failure messages.
    field: String,
    text: Zeroizing<String>,
}

/// The secrets one sing-box object writes, with the slot each fills.
fn written_secrets(object: &Value, at: &str, out: &mut Vec<Written>) {
    let mut add = |slot: SecretSlot, field: &str, value: Option<&Value>| {
        // An empty string is read as no secret at all.
        if let Some(text) = value.and_then(Value::as_str).filter(|t| !t.is_empty()) {
            out.push(Written {
                slot,
                field: format!("{at}.{field}"),
                text: Zeroizing::new(text.to_owned()),
            });
        }
    };
    let field = |key: &str| object.get(key);
    match object.get("type").and_then(Value::as_str) {
        Some("shadowsocks" | "trojan") => add(SecretSlot::Password, "password", field("password")),
        Some("shadowtls") => add(SecretSlot::ShadowTlsPassword, "password", field("password")),
        Some("hysteria2") => {
            add(SecretSlot::Password, "password", field("password"));
            add(
                SecretSlot::ObfsPassword,
                "obfs.password",
                field("obfs").and_then(|o| o.get("password")),
            );
        }
        Some("tuic") => {
            add(SecretSlot::Uuid, "uuid", field("uuid"));
            add(SecretSlot::Password, "password", field("password"));
        }
        Some("vmess" | "vless") => add(SecretSlot::Uuid, "uuid", field("uuid")),
        Some("wireguard") => {
            add(SecretSlot::PrivateKey, "private_key", field("private_key"));
            add(
                SecretSlot::PreSharedKey,
                "peers[0].pre_shared_key",
                field("peers")
                    .and_then(|p| p.get(0))
                    .and_then(|p| p.get("pre_shared_key")),
            );
            add(
                SecretSlot::PreSharedKey,
                "pre_shared_key",
                field("pre_shared_key"),
            );
        }
        _ => {}
    }
}

/// Secrets of a fixed form: read in their usual spelling rather than kept as written.
fn has_fixed_form(slot: SecretSlot) -> bool {
    matches!(
        slot,
        SecretSlot::Uuid | SecretSlot::PrivateKey | SecretSlot::PreSharedKey
    )
}

/// Surrounding whitespace and then one pair of matching quotes removed, then trimmed again.
fn tidied(text: &str) -> &str {
    let v = text.trim();
    let inner = v
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| v.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')));
    match inner {
        Some(inner) if v.len() >= 2 => inner.trim(),
        _ => v,
    }
}

/// The usual spelling of a secret of a fixed form, or `None` when the text is not of that form:
/// a user id in lower-case hyphenated form, a WireGuard key as standard base64 with padding.
fn usual_spelling(slot: SecretSlot, text: &str) -> Option<Zeroizing<String>> {
    let text = tidied(text);
    if slot == SecretSlot::Uuid {
        let digits: Zeroizing<String> = Zeroizing::new(match text.len() {
            32 => text.to_owned(),
            36 => {
                let hyphens = text
                    .char_indices()
                    .filter(|(_, c)| *c == '-')
                    .map(|(i, _)| i);
                if !hyphens.eq([8, 13, 18, 23]) {
                    return None;
                }
                text.replace('-', "")
            }
            _ => return None,
        });
        if !digits.chars().all(|c| c.is_ascii_hexdigit()) {
            return None;
        }
        let lower = Zeroizing::new(digits.to_ascii_lowercase());
        let mut out = Zeroizing::new(String::with_capacity(36));
        for (i, c) in lower.chars().enumerate() {
            if matches!(i, 8 | 12 | 16 | 20) {
                out.push('-');
            }
            out.push(c);
        }
        return Some(out);
    }
    if text.len() > 64 {
        return None;
    }
    let engine = if text.contains(['-', '_']) {
        &URL_LENIENT
    } else {
        &STANDARD_LENIENT
    };
    let bytes = Zeroizing::new(engine.decode(text).ok()?);
    (bytes.len() == 32).then(|| Zeroizing::new(STANDARD.encode(bytes.as_slice())))
}

/// Compares the secrets held after restoring line `i` with what its parameters write, in memory.
/// Returns how many were compared (none for `link` parameters).
fn compare_secrets(i: usize, body: &LineBody, held: &[(SecretSlot, Secret)]) -> usize {
    let mut written = Vec::new();
    match body {
        LineBody::Link(_) => return 0,
        LineBody::Outbound(object) => written_secrets(object, "outbound", &mut written),
        LineBody::Config(config) => {
            for key in ["outbounds", "endpoints"] {
                if let Some(Value::Array(items)) = config.get(key) {
                    for (k, object) in items.iter().enumerate() {
                        written_secrets(object, &format!("config.{key}[{k}]"), &mut written);
                    }
                }
            }
        }
    }
    for w in &written {
        assert!(
            held.iter().any(|(slot, _)| *slot == w.slot),
            "line {i}: {}: written in the file, not held after restoring",
            w.field
        );
    }
    for (slot, value) in held {
        let mut matching = written.iter().filter(|w| w.slot == *slot);
        let (Some(w), None) = (matching.next(), matching.next()) else {
            panic!(
                "line {i}: {}: not written exactly once in the parameters",
                slot.key()
            );
        };
        let fixed = has_fixed_form(*slot);
        let want = if fixed {
            usual_spelling(*slot, &w.text).unwrap_or_else(|| {
                panic!(
                    "line {i}: {}: not of its fixed form ({} byte(s) in the file)",
                    w.field,
                    w.text.len()
                )
            })
        } else {
            Zeroizing::new(w.text.as_str().to_owned())
        };
        assert!(
            value.expose().as_bytes() == want.as_bytes(),
            "line {i}: {}: {} byte(s) after restoring, {} byte(s) {}",
            w.field,
            value.len(),
            want.len(),
            if fixed {
                "in the usual spelling of the file's value"
            } else {
                "in the file"
            }
        );
    }
    held.len()
}

fn snapshot(store: &Store) -> StoreSnapshot {
    StoreSnapshot {
        lines: store
            .lines()
            .into_iter()
            .map(|view| {
                let node = store.node(&view.id).ok();
                StoreLine { view, node }
            })
            .collect(),
        subscriptions: store
            .subscriptions()
            .into_iter()
            .map(|view| {
                let url = store.subscription_url(&view.id).ok();
                StoreSubscription { view, url }
            })
            .collect(),
        selected: store.selected_line(),
        routing: store.routing().routing,
        preferences: store.preferences().preferences,
    }
}

/// Writes a restore plan into the store in the order the README gives. Returns the ids of the
/// backup's lines (`None` for a line that was skipped).
fn apply(store: &Store, plan: &RestorePlan) -> Vec<Option<NodeId>> {
    let existing: Vec<NodeId> = store.lines().into_iter().map(|l| l.id).collect();
    let subs: Vec<qz_node::SubscriptionId> = plan
        .subscriptions
        .iter()
        .flatten()
        .map(|s| match &s.action {
            qz_backup::store::SubscriptionAction::Add => {
                store.add_subscription(&s.name, s.url.clone()).unwrap()
            }
            qz_backup::store::SubscriptionAction::Existing(id) => id.clone(),
        })
        .collect();
    let lines = plan.lines.clone().unwrap_or_default();
    let mut ids: Vec<Option<NodeId>> = vec![None; lines.len()];
    for (i, line) in lines.iter().enumerate() {
        if let LineAction::Update(id) = &line.action {
            store.replace_line(id, line.new_line.clone()).unwrap();
            ids[i] = Some(id.clone());
        }
    }
    let added = |sub: Option<usize>| -> Vec<usize> {
        (0..lines.len())
            .filter(|i| lines[*i].action == LineAction::Add && lines[*i].subscription == sub)
            .collect()
    };
    let manual = added(None);
    let new_ids = store
        .add_lines(manual.iter().map(|i| lines[*i].new_line.clone()).collect())
        .unwrap();
    for (i, id) in manual.iter().zip(new_ids) {
        ids[*i] = Some(id);
    }
    for (s, sub_id) in subs.iter().enumerate() {
        let members = added(Some(s));
        if members.is_empty() {
            continue;
        }
        let outcome = store
            .replace_subscription_lines(
                sub_id,
                members.iter().map(|i| lines[*i].new_line.clone()).collect(),
            )
            .unwrap();
        for (i, id) in members.iter().zip(outcome.added) {
            ids[*i] = Some(id);
        }
    }
    store
        .reorder_lines(&plan.final_order(&existing, &ids))
        .unwrap();
    for (line, id) in lines.iter().zip(&ids) {
        let Some(id) = id else { continue };
        if let Some(pinned) = line.pinned {
            store.set_pinned(id, pinned).unwrap();
        }
        if let Some(name) = &line.rename {
            store.rename_line(id, name).unwrap();
        }
        if let Some(check) = &line.exit_check {
            store.set_exit_check(id, check).unwrap();
        }
    }
    match plan.selection {
        SelectionChange::Unchanged => {}
        SelectionChange::Clear => store.select_line(None).unwrap(),
        SelectionChange::Select(i) => store.select_line(ids[i].as_ref()).unwrap(),
    }
    if let Some(routing) = &plan.routing {
        store
            .set_routing(None, routing_to_store(routing, &ids))
            .unwrap();
    }
    if let Some(settings) = &plan.settings {
        let current = store.preferences().preferences;
        store
            .set_preferences(None, apply_settings(settings, &current))
            .unwrap();
    }
    ids
}

#[test]
fn an_external_backup_file_restores_into_an_empty_store() {
    let Some(path) = std::env::var_os("QZ_BACKUP_CHECK_FILE") else {
        println!("QZ_BACKUP_CHECK_FILE is not set: no external backup file to check.");
        return;
    };
    let passphrase = std::env::var("QZ_BACKUP_CHECK_PASSPHRASE").ok();
    let text = std::fs::read_to_string(&path).expect("the backup file can be read");
    let file = read_backup(&text).expect("the outer layer is valid");
    assert_eq!(file.is_encrypted(), passphrase.is_some(), "encryption");
    let content = file
        .open(passphrase.as_deref())
        .expect("the content opens and passes every rule");
    validate_content(&content).expect("the content passes every rule");

    let dir = TempDir::new("qz-backup-external");
    let (store, _) = Store::open(dir.path(), StoreOptions::default()).unwrap();
    let before = store.preferences().preferences;
    let plan = restore_plan(&content, &snapshot(&store)).expect("a restore plan");
    assert!(
        plan.skipped.is_empty(),
        "{} item(s) would be skipped",
        plan.skipped.len()
    );
    // Every line is restored exactly as the file says: nothing replaced or dropped on the way.
    let changed = plan
        .lines
        .iter()
        .flatten()
        .filter(|l| !l.notices.is_empty())
        .count();
    assert_eq!(
        changed, 0,
        "{changed} line(s) would be restored differently from the file"
    );
    let lines = content.lines.clone().unwrap_or_default();
    let p = preview(&file, &plan);
    assert_eq!(p.lines_added, content.lines.as_ref().map(Vec::len));
    assert_eq!(p.lines_updated, content.lines.as_ref().map(|_| 0));
    let ids = apply(&store, &plan);

    // Lines: count, order, parameters with secrets, names, stars, exit checks.
    let views = store.lines();
    assert_eq!(views.len(), lines.len(), "line count");
    let mut secrets_compared = 0;
    for (i, (line, view)) in lines.iter().zip(&views).enumerate() {
        assert_eq!(Some(&view.id), ids[i].as_ref(), "line {i}: order");
        let draft = draft_from_line(line, i).unwrap();
        let node = store.node(&view.id).unwrap();
        assert_eq!(node.spec, draft.spec, "line {i}: parameters");
        assert!(node.spec.same_credentials(&draft.spec), "line {i}: secrets");
        // The secrets as stored, against the text the file writes rather than another reading.
        secrets_compared += compare_secrets(i, &line.body, &qz_node::secret_values(&node.spec));
        if let Some(name) = &line.name {
            assert_eq!(
                view.name(),
                DisplayName::new(name).unwrap().as_str(),
                "line {i}: name"
            );
        }
        assert_eq!(view.pinned, line.pinned.unwrap_or(false), "line {i}: star");
        assert_eq!(
            view.exit_check,
            exit_check_from_backup(line.verification.as_ref(), line.via_relay),
            "line {i}: exit check"
        );
        assert_eq!(
            view.insecure_confirmed,
            line.insecure_confirmed.unwrap_or(false),
            "line {i}: certificate consent"
        );
    }

    // The selected line.
    match content.selected {
        None => assert_eq!(store.selected_line(), None),
        Some(None) => assert_eq!(store.selected_line(), None),
        Some(Some(i)) => assert_eq!(store.selected_line(), ids[i].clone(), "selected line"),
    }

    // Routing.
    let routing = store.routing().routing;
    match &content.routing {
        None => {
            assert!(routing.direct_programs.is_empty());
            assert!(routing.program_lines.is_empty());
        }
        Some(r) => {
            assert_eq!(
                routing.direct_programs, r.direct_programs,
                "direct programs"
            );
            assert_eq!(routing.program_lines.len(), r.program_lines.len());
            for (got, want) in routing.program_lines.iter().zip(&r.program_lines) {
                assert_eq!(got.program, want.program, "program");
                assert_eq!(Some(&got.line_id), ids[want.line].as_ref(), "program line");
            }
        }
    }

    // Settings.
    let after = store.preferences().preferences;
    match &content.settings {
        None => assert_eq!(after, before),
        Some(s) => assert_eq!(after, apply_settings(s, &before), "settings"),
    }

    println!(
        "External backup checked: {} line(s), {} secret(s) compared with the file, selection {}, {} direct program(s), {} program line(s), {} setting(s).",
        lines.len(),
        secrets_compared,
        match content.selected {
            Some(Some(_)) => "restored",
            Some(None) => "cleared",
            None => "unchanged",
        },
        routing.direct_programs.len(),
        routing.program_lines.len(),
        content.settings.map_or(0, |s| s.count()),
    );
}
