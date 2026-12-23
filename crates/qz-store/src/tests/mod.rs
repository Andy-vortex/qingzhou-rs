//! Tests. DPAPI is used for real (current-user scope); every test works in its own temporary
//! directory.

mod basic;
mod crash;
mod limits;
mod recovery;
mod refresh;
mod secrecy;
mod servers;

use std::net::{IpAddr, Ipv4Addr};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use qz_engine::time::{ManualClock, Timestamp};
use qz_node::{
    CertVerify, DisplayName, Host, NodeDraft, NodeSource, NodeSpec, Origin, Secret, ServerEndpoint,
    ShadowsocksSpec, SourceFormat, SsMethod, TlsOptions, TrojanSpec,
};

use crate::env::{RandomError, RandomSource};
use crate::error::{FileKind, Notice, NoticeCode};
use crate::files::{Decoded, Secrets};
use crate::model::{LineStatus, NewLine};
use crate::{Scope, Store, StoreOptions};

/// 2026-12-16T08:00:00Z.
pub(crate) const T0: i64 = 1_797_408_000_000;

/// Deterministic random bytes (SplitMix64).
pub(crate) struct SeqRandom(AtomicU64);

impl SeqRandom {
    pub(crate) fn new(seed: u64) -> Self {
        SeqRandom(AtomicU64::new(seed))
    }
}

impl RandomSource for SeqRandom {
    fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        for chunk in dest.chunks_mut(8) {
            let mut z = self
                .0
                .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::SeqCst)
                .wrapping_add(0x9E37_79B9_7F4A_7C15);
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^= z >> 31;
            let bytes = z.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
        Ok(())
    }
}

pub(crate) fn options(clock: &ManualClock, seed: u64) -> StoreOptions {
    StoreOptions {
        clock: Arc::new(clock.clone()),
        random: Arc::new(SeqRandom::new(seed)),
        scope: Scope::CurrentUser,
    }
}

pub(crate) fn clock() -> ManualClock {
    ManualClock::new(Timestamp(T0))
}

pub(crate) fn tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("qz-store-test-")
        .tempdir()
        .unwrap()
}

pub(crate) fn open(dir: &Path) -> (Store, Vec<Notice>) {
    Store::open(dir, options(&clock(), 1)).unwrap()
}

pub(crate) fn open_seeded(dir: &Path, seed: u64) -> (Store, Vec<Notice>) {
    Store::open(dir, options(&clock(), seed)).unwrap()
}

pub(crate) fn path(dir: &Path, kind: FileKind) -> PathBuf {
    dir.join(kind.file_name())
}

pub(crate) fn has_notice(notices: &[Notice], code: NoticeCode) -> bool {
    notices.iter().any(|n| n.code == code)
}

/// Names of files in `dir` starting with `prefix`.
pub(crate) fn files_starting_with(dir: &Path, prefix: &str) -> Vec<String> {
    let mut out: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|n| n.starts_with(prefix))
        .collect();
    out.sort();
    out
}

fn port(n: u16) -> NonZeroU16 {
    NonZeroU16::new(n).unwrap()
}

fn draft(name: &str, spec: NodeSpec) -> NodeDraft {
    NodeDraft {
        name: DisplayName::new(name).unwrap(),
        source: NodeSource {
            origin: Origin::Manual,
            format: SourceFormat::ShareLink,
            base64_wrapped: false,
            dedup_key: spec.dedup_key(),
        },
        spec,
    }
}

/// A Shadowsocks line on 192.0.2.`octet`.
pub(crate) fn ss(name: &str, octet: u8, password: &str) -> NewLine {
    ss_on(name, Ipv4Addr::new(192, 0, 2, octet), password)
}

/// The `i`-th documentation address (198.51.100.0/24, then 203.0.113.0/24), `i < 512`.
pub(crate) fn doc_ip(i: usize) -> Ipv4Addr {
    let octet = u8::try_from(i % 256).unwrap();
    match i / 256 {
        0 => Ipv4Addr::new(198, 51, 100, octet),
        1 => Ipv4Addr::new(203, 0, 113, octet),
        _ => panic!("only 512 documentation addresses"),
    }
}

pub(crate) fn ss_on(name: &str, ip: Ipv4Addr, password: &str) -> NewLine {
    let spec = NodeSpec::Shadowsocks(ShadowsocksSpec {
        server: ServerEndpoint {
            host: Host::Ip(IpAddr::V4(ip)),
            port: port(8388),
        },
        method: SsMethod::Aes256Gcm,
        password: Secret::new(password.to_owned()).unwrap(),
        udp: true,
    });
    NewLine {
        draft: draft(name, spec),
        insecure_confirmed: false,
    }
}

/// A Hysteria2 line on 192.0.2.`octet` with an obfuscation password (two secret slots).
pub(crate) fn hy2(name: &str, octet: u8, password: &str, obfs: &str) -> NewLine {
    let spec = NodeSpec::Hysteria2(qz_node::Hysteria2Spec {
        server: ServerEndpoint {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, octet))),
            port: port(443),
        },
        hopping: None,
        password: Secret::new(password.to_owned()).unwrap(),
        obfs: Some(qz_node::Hy2Obfs {
            kind: qz_node::ObfsKind::Salamander,
            password: Secret::new(obfs.to_owned()).unwrap(),
        }),
        tls: TlsOptions {
            server_name: None,
            alpn: vec![],
            fingerprint: None,
            verify: CertVerify::System,
        },
    });
    NewLine {
        draft: draft(name, spec),
        insecure_confirmed: false,
    }
}

/// An OpenVPN line with a client certificate and `tls-crypt`; without `login` it asks for one that
/// is not filled in.
pub(crate) fn openvpn(name: &str, login: Option<(&str, &str)>, key: &str) -> NewLine {
    let text = |t: &str| Secret::for_slot(qz_node::SecretSlot::ClientKey, t.to_owned()).unwrap();
    let certificate = || {
        qz_node::PemCertificate::parse(
            "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----",
        )
        .unwrap()
    };
    let spec = NodeSpec::OpenVpn(Box::new(qz_node::OpenVpnSpec {
        server: ServerEndpoint {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))),
            port: port(1194),
        },
        network: qz_node::OpenVpnNetwork::Udp,
        login: Some(qz_node::OpenVpnLogin {
            username: login.map_or("", |l| l.0).to_owned(),
            password: login.map(|l| text(l.1)),
        }),
        ca: certificate(),
        client: Some(qz_node::OpenVpnClientCertificate {
            certificate: certificate(),
            key: text(key),
        }),
        control: Some(qz_node::OpenVpnControlWrap {
            kind: qz_node::ControlWrapKind::TlsCrypt,
            direction: None,
            key: text(&"0a".repeat(256)),
        }),
        server_name: None,
        require_server_role: true,
        ciphers: qz_node::OpenVpnCipher::DEFAULTS.to_vec(),
        fallback_cipher: None,
        auth: qz_node::OpenVpnDigest::Sha256,
        compression: None,
    }));
    NewLine {
        draft: draft(name, spec),
        insecure_confirmed: false,
    }
}

/// A Trojan line on 198.51.100.`octet` that skips certificate verification.
pub(crate) fn trojan_insecure(name: &str, octet: u8, password: &str, confirmed: bool) -> NewLine {
    let spec = NodeSpec::Trojan(TrojanSpec {
        server: ServerEndpoint {
            host: Host::Ip(IpAddr::V4(Ipv4Addr::new(198, 51, 100, octet))),
            port: port(443),
        },
        password: Secret::new(password.to_owned()).unwrap(),
        tls: TlsOptions {
            server_name: None,
            alpn: vec![],
            fingerprint: None,
            verify: CertVerify::Insecure,
        },
        transport: None,
    });
    NewLine {
        draft: draft(name, spec),
        insecure_confirmed: confirmed,
    }
}

pub(crate) fn sub_url(token: &str) -> crate::SubscriptionUrl {
    crate::SubscriptionUrl::new(format!("https://sub.example.com/link?token={token}")).unwrap()
}

/// `(owner id, revision)` keys.
pub(crate) type Keys = Vec<(String, u64)>;

/// `(line bags, urls)` keys actually stored in `secrets.bin`.
pub(crate) fn secrets_on_disk(dir: &Path) -> (Keys, Keys) {
    let unsealed = qz_winsys::sealed::open_file(
        &path(dir, FileKind::Secrets),
        Some(crate::fsio::entropy(FileKind::Secrets)),
    )
    .unwrap();
    let Decoded::Ok(secrets) = Secrets::decode(unsealed.secret.expose()) else {
        panic!("secrets.bin does not decode");
    };
    (
        secrets
            .lines
            .keys()
            .map(|(id, rev)| (id.as_str().to_owned(), *rev))
            .collect(),
        secrets
            .urls
            .keys()
            .map(|(id, rev)| (id.as_str().to_owned(), *rev))
            .collect(),
    )
}

pub(crate) fn assert_all_ready(store: &Store) {
    for line in store.lines() {
        assert_eq!(line.status, LineStatus::Ready, "{}", line.name());
    }
    for sub in store.subscriptions() {
        assert!(sub.has_url, "{}", sub.name);
    }
}

/// A Shadowsocks line whose server is the domain `name_host`.
pub(crate) fn ss_domain(name: &str, name_host: &str, password: &str) -> NewLine {
    let spec = NodeSpec::Shadowsocks(ShadowsocksSpec {
        server: ServerEndpoint {
            host: qz_node::parse_host(name_host).unwrap().host,
            port: port(8388),
        },
        method: SsMethod::Aes256Gcm,
        password: Secret::new(password.to_owned()).unwrap(),
        udp: true,
    });
    NewLine {
        draft: draft(name, spec),
        insecure_confirmed: false,
    }
}
