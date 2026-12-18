//! [`ServerResolver`]: a line server's IPv4 addresses, for the tunnel's route exclusions.
//!
//! # When to call it
//!
//! The lookup goes through the operating system's resolver. While the tunnel runs, sing-box takes over system DNS
//! (the TUN hijacks DNS and answers it with its own rules), so a lookup made then is answered by sing-box: through
//! the selected line's remote DNS for most names, through the mainland resolver for mainland names. That answer
//! can differ from what the real network's resolver would say (another CDN node, another region), and when no line
//! is working there may be no answer at all. The caller should therefore resolve line servers **before** starting
//! the core (for a fresh start, a restart in single-line mode, or when rebuilding the configuration), and treat a
//! lookup made while the tunnel is up as an approximation. sing-box resolves the server name again by itself when
//! it dials; this function only decides which addresses are excluded from the tunnel.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use qz_node::{AddressClass, AddressPolicy, AddressVerdict, Host};

use tokio::time::Instant;

use crate::dns::{self, BoxFuture, LookupClass, LookupError, Pools, Resolve, SystemResolver};
use crate::limits::{MAX_SERVER_ADDRESSES, SERVER_RESOLVE_TIMEOUT};

/// An address that may be excluded from the tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AcceptedAddress {
    /// The address.
    pub ip: Ipv4Addr,
    /// Set when the policy allows it with a warning (a local-network server).
    pub warning: Option<AddressClass>,
}

/// The outcome of resolving a line server.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServerAddresses {
    /// Addresses that passed the policy, in resolver order, at most [`MAX_SERVER_ADDRESSES`].
    pub accepted: Vec<AcceptedAddress>,
    /// Addresses the policy refused; they must stay inside the tunnel.
    pub rejected: Vec<(Ipv4Addr, AddressClass)>,
}

/// Why no address list could be produced.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ServerResolveError {
    /// The host is not a valid name or IP literal.
    #[error("服务器地址格式不正确")]
    InvalidHost,
    /// An IPv6 literal (only IPv4 routes are excluded).
    #[error("服务器地址是 IPv6 地址，无法取得 IPv4 地址")]
    NotIpv4,
    /// The name itself is refused (for example `localhost`), or the literal address is refused.
    #[error("{0}")]
    Rejected(AddressClass),
    /// The name has no IPv4 address.
    #[error("服务器域名没有 IPv4 地址")]
    NotFound,
    /// No answer in time.
    #[error("服务器域名解析超时")]
    TimedOut,
    /// The resolver failed (`name` is a fixed error name such as `TryAgain`).
    #[error("服务器域名解析失败（{name}）")]
    Failed {
        /// Fixed error name.
        name: &'static str,
    },
}

/// The outcome of a queued lookup ([`ServerResolver::resolve_ipv4_queued`], [`ServerResolver::resolve_ipv4_batch`]).
///
/// Only [`ServerLookup::Failed`] says something about the name. [`ServerLookup::NoSlot`] and
/// [`ServerLookup::Unfinished`] only say that time ran out (see [`ServerLookup::should_retry`]): the caller should
/// try again later rather than treat the name as unresolvable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerLookup {
    /// Resolved; the addresses are judged by the policy.
    Resolved(ServerAddresses),
    /// The host is invalid or refused, the resolver answered with an error, or the lookup itself took longer than
    /// the resolver's own limit ([`ServerResolveError::TimedOut`]).
    Failed(ServerResolveError),
    /// No lookup slot became free before the deadline, so the name was never asked.
    NoSlot,
    /// The lookup was started, but the deadline passed before it answered.
    Unfinished,
}

impl ServerLookup {
    /// True for the outcomes that only mean "out of time" ([`ServerLookup::NoSlot`], [`ServerLookup::Unfinished`]).
    pub fn should_retry(&self) -> bool {
        matches!(self, ServerLookup::NoSlot | ServerLookup::Unfinished)
    }
}

/// One name of a batch and what became of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchEntry {
    /// The name as given (first occurrence when it was given several times).
    pub host: String,
    /// Outcome.
    pub lookup: ServerLookup,
}

/// Resolves line servers with the operating system's resolver.
///
/// Lookups draw from the background pool of lookup slots (see [`BACKGROUND_LOOKUP_SLOTS`](crate::BACKGROUND_LOOKUP_SLOTS)); when it is full they
/// wait in line. Which entry point to use:
///
/// - [`ServerResolver::resolve_ipv4_batch`] for every server of a configuration at once (before connecting, after
///   a subscription refresh, for a reconnect): one call, one overall deadline, results per name.
/// - [`ServerResolver::resolve_ipv4_queued`] for a single name with an explicit deadline.
/// - [`ServerResolver::resolve_ipv4`] (kept for existing callers) waits up to the resolver's own limit and folds
///   "no slot in time" into `Failed { name: "Busy" }`, which callers must treat as "retry", not "unresolvable".
#[derive(Debug, Clone)]
pub struct ServerResolver {
    resolver: Arc<dyn Resolve>,
    timeout: Duration,
    pools: Pools,
}

impl Default for ServerResolver {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerResolver {
    /// The production resolver, with [`SERVER_RESOLVE_TIMEOUT`] per lookup, using the process-wide slots.
    pub fn new() -> Self {
        let mut r = Self::from_resolver(Arc::new(SystemResolver));
        r.pools = Pools::global();
        r
    }

    pub(crate) fn from_resolver(resolver: Arc<dyn Resolve>) -> Self {
        ServerResolver {
            resolver,
            timeout: SERVER_RESOLVE_TIMEOUT,
            pools: Pools::standalone(),
        }
    }

    /// Uses these pools (tests).
    #[cfg(test)]
    pub(crate) fn with_pools(mut self, pools: Pools) -> Self {
        self.pools = pools;
        self
    }

    /// Replaces the limit of one lookup (the time the resolver itself may take once a slot is held).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The IPv4 (A record) addresses of `host`, each judged by `policy`. An IPv4 literal is judged directly. At
    /// least one address was found when this returns `Ok`, but `accepted` may be empty when all were refused.
    ///
    /// Waits for a lookup slot and for the answer within the per-lookup limit together. When no slot became free
    /// in that time the error is `Failed { name: "Busy" }`: retry, do not drop the name. New code should prefer
    /// [`ServerResolver::resolve_ipv4_queued`] or [`ServerResolver::resolve_ipv4_batch`], which report that case
    /// separately.
    pub async fn resolve_ipv4(
        &self,
        host: &str,
        policy: &AddressPolicy,
    ) -> Result<ServerAddresses, ServerResolveError> {
        let deadline = Instant::now() + self.timeout;
        match self.lookup(host, policy, deadline).await {
            ServerLookup::Resolved(addrs) => Ok(addrs),
            ServerLookup::Failed(e) => Err(e),
            ServerLookup::NoSlot => Err(ServerResolveError::Failed {
                name: LookupError::BUSY.name,
            }),
            ServerLookup::Unfinished => Err(ServerResolveError::TimedOut),
        }
    }

    /// Like [`ServerResolver::resolve_ipv4`], but waits in line for a slot until `within` has passed and reports
    /// running out of time ([`ServerLookup::NoSlot`], [`ServerLookup::Unfinished`]) apart from real failures. The
    /// lookup itself is also bounded by the per-lookup limit.
    pub async fn resolve_ipv4_queued(
        &self,
        host: &str,
        policy: &AddressPolicy,
        within: Duration,
    ) -> ServerLookup {
        self.lookup(host, policy, Instant::now() + within).await
    }

    /// Resolves many names under one overall deadline `within` and returns one entry per distinct name (names are
    /// compared without regard to case and surrounding spaces; each is resolved once), in the order first given.
    ///
    /// All names are queued at once; at most [`BACKGROUND_LOOKUP_SLOTS`](crate::BACKGROUND_LOOKUP_SLOTS) lookups run at the same time (fewer when
    /// subscription or rule-set downloads hold background slots), the rest wait in line. Nothing is spawned: the
    /// lookups run inside the returned future, and dropping it gives up the waiting ones (running ones finish in
    /// the operating system and then free their slots). When the deadline passes, every name that never got a slot
    /// is [`ServerLookup::NoSlot`] and every unanswered one [`ServerLookup::Unfinished`].
    pub async fn resolve_ipv4_batch<I, S>(
        &self,
        hosts: I,
        policy: &AddressPolicy,
        within: Duration,
    ) -> Vec<BatchEntry>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let deadline = Instant::now() + within;
        let mut names: Vec<String> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        for host in hosts {
            let host = host.as_ref();
            let key = host.trim().to_ascii_lowercase();
            if !keys.contains(&key) {
                keys.push(key);
                names.push(host.to_owned());
            }
        }
        let lookups: Vec<BoxFuture<'_, ServerLookup>> = names
            .iter()
            .map(|name| -> BoxFuture<'_, ServerLookup> {
                Box::pin(self.lookup(name, policy, deadline))
            })
            .collect();
        let outcomes = dns::join_all(lookups).await;
        names
            .into_iter()
            .zip(outcomes)
            .map(|(host, lookup)| BatchEntry { host, lookup })
            .collect()
    }

    /// One queued lookup with an overall deadline.
    async fn lookup(&self, host: &str, policy: &AddressPolicy, deadline: Instant) -> ServerLookup {
        let parsed = match qz_node::parse_host(host.trim()) {
            Ok(p) => p,
            Err(_) => return ServerLookup::Failed(ServerResolveError::InvalidHost),
        };
        let name = match parsed.host {
            Host::Ip(IpAddr::V6(_)) => return ServerLookup::Failed(ServerResolveError::NotIpv4),
            Host::Ip(IpAddr::V4(v4)) => {
                return match qz_node::check_ip(IpAddr::V4(v4), policy) {
                    AddressVerdict::Reject(class) => {
                        ServerLookup::Failed(ServerResolveError::Rejected(class))
                    }
                    _ => ServerLookup::Resolved(judge(&[IpAddr::V4(v4)], policy)),
                };
            }
            Host::Domain(ref d) => {
                if let AddressVerdict::Reject(class) = qz_node::check_host(&parsed.host, policy) {
                    return ServerLookup::Failed(ServerResolveError::Rejected(class));
                }
                d.as_str().to_owned()
            }
        };
        let Some(slot) = self.pools.acquire(LookupClass::Background, deadline).await else {
            return ServerLookup::NoSlot;
        };
        if Instant::now() >= deadline {
            // A slot freed up just as the deadline passed: the name was still never asked.
            return ServerLookup::NoSlot;
        }
        // The resolver's own limit counts from when the lookup really starts.
        let own_limit = Instant::now() + self.timeout;
        let answer =
            tokio::time::timeout_at(own_limit.min(deadline), self.resolver.lookup(&name, slot))
                .await;
        let addrs = match answer {
            Err(_) if Instant::now() >= deadline => return ServerLookup::Unfinished,
            Err(_) => return ServerLookup::Failed(ServerResolveError::TimedOut),
            Ok(Err(LookupError { name })) => {
                return ServerLookup::Failed(match name {
                    "HostNotFound" | "NoData" => ServerResolveError::NotFound,
                    "TimedOut" => ServerResolveError::TimedOut,
                    other => ServerResolveError::Failed { name: other },
                });
            }
            Ok(Ok(a)) => a,
        };
        let result = judge(&addrs, policy);
        if result.accepted.is_empty() && result.rejected.is_empty() {
            return ServerLookup::Failed(ServerResolveError::NotFound);
        }
        ServerLookup::Resolved(result)
    }
}

fn verdict_warning(v: AddressVerdict) -> Option<AddressClass> {
    match v {
        AddressVerdict::Warn(class) => Some(class),
        _ => None,
    }
}

fn judge(addrs: &[IpAddr], policy: &AddressPolicy) -> ServerAddresses {
    let mut out = ServerAddresses::default();
    for ip in addrs {
        let IpAddr::V4(v4) = ip else { continue };
        if out.accepted.iter().any(|a| a.ip == *v4) || out.rejected.iter().any(|(r, _)| r == v4) {
            continue;
        }
        match qz_node::check_ip(*ip, policy) {
            AddressVerdict::Reject(class) => out.rejected.push((*v4, class)),
            verdict => {
                if out.accepted.len() < MAX_SERVER_ADDRESSES {
                    out.accepted.push(AcceptedAddress {
                        ip: *v4,
                        warning: verdict_warning(verdict),
                    });
                }
            }
        }
        if out.rejected.len() >= MAX_SERVER_ADDRESSES {
            break;
        }
    }
    out
}
