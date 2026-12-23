//! Reading and changing the parameters of one line, and the fingerprints of its secrets.
//!
//! A change is checked exactly as an import of the changed line would be (qz-node's
//! `edit_node` goes through the import's own validation), then by the configuration builder,
//! then, when the installation is safe, by the core's own `check`. Only then is it stored, in
//! the same way a repeated import updates a line; until all of that passed the line stays as it
//! was. Lines from a subscription cannot be changed: the next refresh would undo it.
//!
//! Fingerprints are computed on request only and never logged, stored or sent anywhere else:
//! the first 4 bytes of SHA-256 over the secret's text, as lower-case hex (what earlier versions
//! of Qingzhou showed). For WireGuard the public key derived from the private key is given too.

use std::sync::Arc;

use qz_diag::EventLevel;
use qz_node::{
    AddressPolicy, EditField, Host, NodeDraft, NodeEdits, NodeSource, Origin, Secret, SecretSlot,
};
use qz_proto::{
    ErrorCode, ErrorInfo, LineFingerprints, LineId, LineParam, LineParamKey, LineParams,
    LineParamsUpdate, Response, SecretFingerprint, SecretSlotName, SecretSlotState,
};
use qz_store::NewLine;
use zeroize::Zeroizing;

use crate::activity::kinds;
use crate::deps::Lookup;
use crate::hub::Hub;
use crate::requests::{err, err_msg, node_id, store_error};
use crate::text;
use crate::util::one_line;

fn key_of(field: EditField) -> LineParamKey {
    use EditField as E;
    use LineParamKey as K;
    match field {
        E::Server => K::Server,
        E::Port => K::Port,
        E::ServerName => K::ServerName,
        E::Alpn => K::Alpn,
        E::Fingerprint => K::Fingerprint,
        E::CertCheck => K::CertCheck,
        E::CertPins => K::CertPins,
        E::Method => K::Method,
        E::RealityPublicKey => K::RealityPublicKey,
        E::RealityShortId => K::RealityShortId,
        E::Path => K::Path,
        E::HostHeader => K::HostHeader,
        E::ServiceName => K::ServiceName,
        E::PortHopping => K::PortHopping,
        E::HopInterval => K::HopInterval,
        E::Obfs => K::Obfs,
        E::HandshakeServer => K::HandshakeServer,
        E::PeerPublicKey => K::PeerPublicKey,
        E::LocalAddress => K::LocalAddress,
        E::Mtu => K::Mtu,
        E::Keepalive => K::Keepalive,
        E::Username => K::Username,
    }
}

fn field_of(key: LineParamKey) -> EditField {
    use EditField as E;
    use LineParamKey as K;
    match key {
        K::Server => E::Server,
        K::Port => E::Port,
        K::ServerName => E::ServerName,
        K::Alpn => E::Alpn,
        K::Fingerprint => E::Fingerprint,
        K::CertCheck => E::CertCheck,
        K::CertPins => E::CertPins,
        K::Method => E::Method,
        K::RealityPublicKey => E::RealityPublicKey,
        K::RealityShortId => E::RealityShortId,
        K::Path => E::Path,
        K::HostHeader => E::HostHeader,
        K::ServiceName => E::ServiceName,
        K::PortHopping => E::PortHopping,
        K::HopInterval => E::HopInterval,
        K::Obfs => E::Obfs,
        K::HandshakeServer => E::HandshakeServer,
        K::PeerPublicKey => E::PeerPublicKey,
        K::LocalAddress => E::LocalAddress,
        K::Mtu => E::Mtu,
        K::Keepalive => E::Keepalive,
        K::Username => E::Username,
    }
}

pub(crate) fn slot_name(slot: SecretSlot) -> SecretSlotName {
    match slot {
        SecretSlot::Password => SecretSlotName::Password,
        SecretSlot::Uuid => SecretSlotName::Uuid,
        SecretSlot::ShadowTlsPassword => SecretSlotName::ShadowtlsPassword,
        SecretSlot::ObfsPassword => SecretSlotName::ObfsPassword,
        SecretSlot::PrivateKey => SecretSlotName::PrivateKey,
        SecretSlot::PreSharedKey => SecretSlotName::PreSharedKey,
        SecretSlot::ClientKey => SecretSlotName::ClientKey,
        SecretSlot::ControlKey => SecretSlotName::ControlKey,
    }
}

fn slot_of(name: SecretSlotName) -> SecretSlot {
    match name {
        SecretSlotName::Password => SecretSlot::Password,
        SecretSlotName::Uuid => SecretSlot::Uuid,
        SecretSlotName::ShadowtlsPassword => SecretSlot::ShadowTlsPassword,
        SecretSlotName::ObfsPassword => SecretSlot::ObfsPassword,
        SecretSlotName::PrivateKey => SecretSlot::PrivateKey,
        SecretSlotName::PreSharedKey => SecretSlot::PreSharedKey,
        SecretSlotName::ClientKey => SecretSlot::ClientKey,
        SecretSlotName::ControlKey => SecretSlot::ControlKey,
    }
}

/// The WireGuard public key (standard base64) for a private key given as standard base64.
pub(crate) fn wireguard_public_key(private_key: &str) -> Option<String> {
    use aws_lc_rs::agreement::{PrivateKey, X25519};
    use base64::Engine;
    let bytes = Zeroizing::new(
        base64::engine::general_purpose::STANDARD
            .decode(private_key.trim())
            .ok()?,
    );
    let key = PrivateKey::from_private_key(&X25519, &bytes).ok()?;
    let public = key.compute_public_key().ok()?;
    Some(base64::engine::general_purpose::STANDARD.encode(public.as_ref()))
}

fn from_subscription(origin: &Origin) -> bool {
    matches!(origin, Origin::Subscription { .. })
}

impl Hub {
    fn params_view(&self, id: &qz_node::NodeId) -> Result<LineParams, ErrorInfo> {
        let view = self
            .store
            .line(id)
            .ok_or_else(|| err(ErrorCode::NotFound))?;
        let spec = &view.profile.spec;
        let locked = from_subscription(&view.profile.source.origin);
        Ok(LineParams {
            line_id: LineId::new(id.as_str()).map_err(|_| err(ErrorCode::NotFound))?,
            protocol: spec.protocol().id().to_owned(),
            editable: !locked,
            locked_reason: locked.then(|| ErrorCode::SubscriptionLine.default_message().to_owned()),
            params: qz_node::edit_fields(spec)
                .into_iter()
                .map(|(f, value)| LineParam {
                    key: key_of(f),
                    value: one_line(&value, qz_proto::params::MAX_PARAM_CHARS, ""),
                })
                .collect(),
            secrets: qz_node::secret_slots(spec)
                .into_iter()
                .map(|slot| SecretSlotState {
                    slot: slot_name(slot),
                    // Only an OpenVPN password can be missing: files do not hold it.
                    set: !(slot == SecretSlot::Password && spec.missing_password()),
                })
                .collect(),
        })
    }

    /// `get_line_params`.
    pub(crate) fn line_params(&self, line_id: &LineId) -> Result<Response, ErrorInfo> {
        let id = node_id(line_id)?;
        Ok(Response::LineParams {
            params: self.params_view(&id)?,
        })
    }

    /// `get_line_fingerprints`.
    pub(crate) fn line_fingerprints(&self, line_id: &LineId) -> Result<Response, ErrorInfo> {
        let id = node_id(line_id)?;
        let node = self.store.node(&id).map_err(|e| store_error(&e))?;
        let values = qz_node::secret_values(&node.spec);
        let wireguard_public_key = values
            .iter()
            .find(|(slot, _)| *slot == SecretSlot::PrivateKey)
            .and_then(|(_, key)| wireguard_public_key(key.expose()));
        let secrets = values
            .iter()
            .map(|(slot, value)| SecretFingerprint {
                slot: slot_name(*slot),
                fingerprint: value.fingerprint(),
            })
            .collect();
        drop(values);
        drop(node);
        Ok(Response::LineFingerprints {
            fingerprints: LineFingerprints {
                line_id: line_id.clone(),
                secrets,
                wireguard_public_key,
            },
        })
    }

    /// `set_line_params`.
    pub(crate) async fn set_line_params(
        self: &Arc<Self>,
        update: LineParamsUpdate,
    ) -> Result<Response, ErrorInfo> {
        let id = node_id(&update.line_id)?;
        let view = self
            .store
            .line(&id)
            .ok_or_else(|| err(ErrorCode::NotFound))?;
        if from_subscription(&view.profile.source.origin) {
            return Err(err(ErrorCode::SubscriptionLine));
        }
        let node = self.store.node(&id).map_err(|e| store_error(&e))?;
        let mut edits = NodeEdits::default();
        for p in update.params {
            edits.fields.push((field_of(p.key), p.value));
        }
        for s in update.secrets {
            let value = s.value.into_exposed();
            let secret = Secret::from_input((*value).clone())
                .map_err(|_| err_msg(ErrorCode::InvalidArgument, text::SECRET_INVALID))?;
            edits.secrets.push((slot_of(s.slot), secret));
        }
        let policy = AddressPolicy::default();
        let edited = qz_node::edit_node(&node, edits, &policy).map_err(|e| {
            err_msg(
                ErrorCode::InvalidArgument,
                &one_line(
                    &e.message,
                    qz_proto::limits::MAX_TEXT_CHARS,
                    text::PARAMS_INVALID,
                ),
            )
        })?;
        let spec = edited.spec;
        // The same line twice in the list is refused, as an import would merge it.
        let key = spec.dedup_key();
        if let Some(other) = self
            .store
            .find_by_dedup_key(&key)
            .into_iter()
            .find(|other| *other != id)
        {
            let name = self
                .store
                .line(&other)
                .map(|v| v.name().to_owned())
                .unwrap_or_default();
            return Err(err_msg(ErrorCode::Conflict, &text::params_duplicate(&name)));
        }
        let insecure_confirmed = view.insecure_confirmed && spec.skips_certificate_check();
        let changed = qz_node::Node {
            id: id.clone(),
            name: node.name.clone(),
            source: NodeSource {
                dedup_key: key,
                ..node.source.clone()
            },
            spec,
        };
        if changed.spec == node.spec {
            return Ok(Response::LineParams {
                params: self.params_view(&id)?,
            });
        }
        // The new values are not in the store yet: until the store's copy is registered (by
        // `lines_changed` below) they are registered on their own, for this call only, so that
        // the core's words about them (the error's detail) are cleaned too.
        let pending = PendingSecrets::register(&self.sanitizer, &changed);
        // A line still waiting for the rest of its login makes no configuration to check yet; it
        // stays unusable until it has all of it, and that change is checked.
        if !changed.spec.missing_login() {
            self.check_changed_line(&changed, insecure_confirmed, &pending)
                .await?;
        }
        let line = NewLine {
            draft: NodeDraft {
                name: changed.name.clone(),
                source: changed.source.clone(),
                spec: changed.spec.clone(),
            },
            insecure_confirmed,
        };
        self.store
            .replace_line(&id, line)
            .map_err(|e| store_error(&e))?;
        self.event(
            kinds::LINES_CHANGED,
            &text::params_changed(view.name(), self.connection_active()),
            EventLevel::Info,
        );
        self.lines_changed();
        Ok(Response::LineParams {
            params: self.params_view(&id)?,
        })
    }

    /// Builds a configuration with only the changed line and, when the installation is safe,
    /// has the core check it.
    async fn check_changed_line(
        &self,
        node: &qz_node::Node,
        allow_insecure: bool,
        pending: &PendingSecrets<'_>,
    ) -> Result<(), ErrorInfo> {
        let reject = |why: &str| {
            err_msg(
                ErrorCode::InvalidArgument,
                &one_line(why, qz_proto::limits::MAX_TEXT_CHARS, text::PARAMS_INVALID),
            )
        };
        // Turning the line into a configuration only fails on an inconsistency no edit can
        // cause: one plain sentence, the technical reason as detail.
        let not_buildable = |why: String| {
            err_msg(ErrorCode::InvalidArgument, text::PARAMS_NOT_BUILDABLE).detail(one_line(
                &why,
                qz_proto::limits::MAX_DETAIL_CHARS,
                "-",
            ))
        };
        let resolved = match &node.spec.server().host {
            Host::Domain(d) => {
                let name = d.as_str().to_owned();
                let answer = self
                    .deps
                    .resolver
                    .resolve_batch(vec![name.clone()], self.cfg.resolve_timeout)
                    .await;
                match answer
                    .into_iter()
                    .find(|(n, _)| n.eq_ignore_ascii_case(&name))
                {
                    Some((_, Lookup::Resolved(ips))) => ips.first().copied(),
                    Some((_, Lookup::Failed(why))) => {
                        return Err(reject(&text::params_unresolvable(&why)));
                    }
                    // Not answered now: the structure is still checked, with a documentation
                    // address standing in (the configuration is thrown away).
                    _ => Some(std::net::Ipv4Addr::new(192, 0, 2, 1)),
                }
            }
            _ => None,
        };
        let tag =
            qz_config::line_tag(node.id.as_str()).map_err(|e| not_buildable(e.to_string()))?;
        let line = qz_config::line_from_node(
            node,
            &tag,
            resolved,
            &AddressPolicy::default(),
            allow_insecure,
        )
        .map_err(|e| not_buildable(e.to_string()))?;
        let mut options = qz_config::BuildOptions::new(
            vec![line],
            tag,
            self.cfg.rules_dir().to_string_lossy().into_owned(),
        );
        options.controller =
            Some(crate::rules::scratch_endpoint().map_err(|_| err(ErrorCode::Internal))?);
        let bytes = qz_config::build_and_emit(&options)
            .map_err(|e| not_buildable(crate::core::emit_error_text(&e, Some(&self.events))))?;
        if !self.install.verify_quiet() {
            // Nothing from an unsafe installation runs; the stricter checks above still apply.
            return Ok(());
        }
        let out = self
            .deps
            .runner
            .check(Zeroizing::new(bytes))
            .await
            .map_err(|e| core_refused(&self.sanitizer, pending, &e))?;
        if out.exit_code == 0 {
            Ok(())
        } else {
            Err(core_refused(
                &self.sanitizer,
                pending,
                &out.output.join(" "),
            ))
        }
    }
}

impl Hub {
    /// A connection runs or is being set up (its configuration was built already).
    fn connection_active(&self) -> bool {
        use qz_engine::session::Stage;
        matches!(
            self.stage(),
            Stage::Starting | Stage::Running | Stage::Switching | Stage::Restarting
        )
    }
}

impl Hub {
    /// Before switching to `id`: if the running configuration holds an older copy of it (its
    /// parameters or secrets changed since the configuration was built, by an edit, a repeated
    /// import or a subscription refresh), the session is told to forget that copy, so the switch
    /// rebuilds the configuration (as for a line that was never loaded) instead of selecting the
    /// stale copy. The line in use is left alone: it changes at the next connection or reconnect.
    pub(crate) fn forget_if_changed(self: &Arc<Self>, id: &qz_node::NodeId) {
        let recorded = crate::util::lock(&self.loaded_digests)
            .get(id.as_str())
            .copied();
        let Some(recorded) = recorded else {
            return;
        };
        if crate::core::line_digest(&self.store, &self.resolved, id) != Some(recorded) {
            let line = qz_engine::LineId::new(id.as_str());
            self.with_session(|s| {
                if s.active_line() != Some(&line) {
                    s.forget_loaded(&line);
                }
            });
        }
    }
}

/// The values of a changed line, registered with the sanitizer for one call under a name of its
/// own (several changes may be checked at once), and dropped from it when the call ends, on
/// every path. On success the caller keeps it until the store's copy is registered.
pub(crate) struct PendingSecrets<'a> {
    sanitizer: &'a qz_diag::Sanitizer,
    group: String,
    values: Vec<zeroize::Zeroizing<String>>,
}

impl<'a> PendingSecrets<'a> {
    pub(crate) fn register(sanitizer: &'a qz_diag::Sanitizer, node: &qz_node::Node) -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let group = format!(
            "line-edit-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst)
        );
        let mut values = Vec::new();
        let mut entries = vec![(
            qz_diag::SensitiveKind::Server,
            node.spec.server().host.to_config_string(),
        )];
        let (_, bag) = node.split();
        for slot in bag.slots() {
            if let Some(secret) = bag.get(slot) {
                values.push(zeroize::Zeroizing::new(secret.expose().to_owned()));
                entries.push((qz_diag::SensitiveKind::Secret, secret.expose().to_owned()));
            }
        }
        sanitizer.set_group(&group, entries);
        PendingSecrets {
            sanitizer,
            group,
            values,
        }
    }

    /// Whether `text` still holds one of the new secrets as it was typed (the sanitizer leaves
    /// values shorter than three characters alone, and short ones inside longer words).
    fn leaks_into(&self, text: &str) -> bool {
        self.values.iter().any(|v| text.contains(v.as_str()))
    }
}

impl Drop for PendingSecrets<'_> {
    fn drop(&mut self) {
        self.sanitizer.remove_group(&self.group);
    }
}

/// The core refused the changed line: its words go into the detail, cleaned; if one of the new
/// secrets would still be there, the detail is left out altogether.
fn core_refused(
    sanitizer: &qz_diag::Sanitizer,
    pending: &PendingSecrets<'_>,
    output: &str,
) -> ErrorInfo {
    let cleaned = one_line(
        &sanitizer.clean(output),
        qz_proto::limits::MAX_DETAIL_CHARS,
        "-",
    );
    let error = err_msg(ErrorCode::InvalidArgument, text::PARAMS_CORE_REFUSED);
    if pending.leaks_into(&cleaned) {
        error
    } else {
        error.detail(cleaned)
    }
}

#[cfg(test)]
mod pending_tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

    use super::*;

    fn node(password: &str) -> qz_node::Node {
        qz_node::import_text(
            &format!("trojan://{password}@203.0.113.40:443?sni=a.example.com#t"),
            &qz_node::ImportOptions::manual(),
        )
        .into_nodes()
        .pop()
        .unwrap()
        .draft
        .into_node(qz_node::NodeId::parse("aaaaaaaaaaaa").unwrap())
    }

    #[test]
    fn pending_values_are_hidden_only_while_the_check_runs() {
        let sanitizer = qz_diag::Sanitizer::unkeyed();
        let text = "core says fake-pending-secret-99 and fake-pending-secret-88";
        {
            let first = PendingSecrets::register(&sanitizer, &node("fake-pending-secret-99"));
            let second = PendingSecrets::register(&sanitizer, &node("fake-pending-secret-88"));
            // Two at once do not replace each other.
            let cleaned = sanitizer.clean(text);
            assert!(!cleaned.contains("fake-pending-secret-99"), "{cleaned}");
            assert!(!cleaned.contains("fake-pending-secret-88"), "{cleaned}");
            drop(first);
            let cleaned = sanitizer.clean(text);
            assert!(!cleaned.contains("fake-pending-secret-88"), "{cleaned}");
            drop(second);
        }
        // Gone once the call ended.
        assert_eq!(sanitizer.registered_count(), 0);
        assert!(sanitizer.clean(text).contains("fake-pending-secret-99"));
    }

    #[test]
    fn an_early_return_drops_the_values_too() {
        let sanitizer = qz_diag::Sanitizer::unkeyed();
        let check = |fail: bool| -> Result<(), ()> {
            let _pending = PendingSecrets::register(&sanitizer, &node("fake-pending-secret-77"));
            if fail {
                return Err(());
            }
            Ok(())
        };
        assert!(check(true).is_err());
        assert_eq!(sanitizer.registered_count(), 0);
        assert!(check(false).is_ok());
        assert_eq!(sanitizer.registered_count(), 0);
    }
}
