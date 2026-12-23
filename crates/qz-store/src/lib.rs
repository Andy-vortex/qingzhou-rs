//! Persistent state of the Qingzhou service. In the service process this is the only component
//! that writes state to disk; everything lives in one data directory that the caller has
//! already created and secured (`qz-winsvc`'s `datadir`).
//!
//! The types are the store's own; their fields and meanings match the protocol (`qz-proto`)
//! one to one, so the service converts without guessing: [`LineView::pinned`] is `pinned`,
//! [`ExitCheckSetting`] is `LineVerification`'s mode and `via_relay`, [`LineStatus`] gives
//! `unusable_reason`, [`SubscriptionFailure`] is `SubscriptionError`, [`Preferences`] and
//! [`PreferencesSnapshot`] are `Preferences` and `PreferencesView` (with `troubleshoot_until`),
//! [`RoutingSnapshot`] is `Routing` with its own revision, [`Store::revision`] is
//! `LineList::revision`.
//!
//! # Files
//!
//! | File | Content | Format |
//! |---|---|---|
//! | `store.lock` | nothing; held open without sharing while a [`Store`] exists | empty |
//! | `lines.json` | lines (profiles without secrets, order, pin, exit check, consent to skip certificate checks, creation time), subscriptions (name, times, last failure), the selected line (line list `revision`), per-program routing (own `routing_revision`) | JSON, `format` 1 |
//! | `secrets.bin` | per-line [`qz_node::SecretBag`]s and subscription URLs | `qz_winsys::sealed` (DPAPI) around JSON, `format` 1 inside |
//! | `prefs.json` | [`Preferences`] and the troubleshooting end time, with a revision | JSON, `format` 1, unknown preference fields kept |
//! | `memory.json` | exit-check memory per line ([`qz_engine::verify::LineMemory`]), tagged with the line's `memory_epoch` | JSON, `format` 1 |
//! | `servers.json` | the address each line server name last resolved to, the fallback when resolving fails; only names lines use, at most 512 | JSON, `format` 1 |
//! | `labelkey.bin` | 32-byte key of the diagnostics labeler | `qz_winsys::sealed` around `"QZLK"`, format byte 1, key |
//!
//! Damaged files are renamed to `<name>.<reason>-<UTC time>[-n]` with reason `corrupt`,
//! `unreadable` (DPAPI cannot decrypt it here) or `set-aside` (see below).
//!
//! # Writing
//!
//! Every write goes to a fresh temporary file in the same directory, is flushed to disk and
//! renamed over the target; sealed files go through `qz_winsys::sealed::seal_to_file`, which
//! does the same. Leftover temporary files are recognised with
//! `qz_winsys::sealed::is_temp_file_name` and removed when opening.
//!
//! `lines.json` and `secrets.bin` are linked by `(id, revision)` keys: a line record names the
//! revision of its secret bag, a subscription record the revision of its URL. Changing secrets
//! never overwrites a bag in place; a change runs as:
//!
//! 1. write `secrets.bin` with the old and the new secrets (nothing refers to the new ones yet);
//! 2. write `lines.json` (the commit point);
//! 3. write `secrets.bin` again without secrets nothing refers to any more, and `memory.json`
//!    without entries of removed lines or of lines whose exit check changed.
//!
//! A crash before step 2 leaves the old state plus unreferenced secrets; after step 2 the new
//! state plus, at worst, unreferenced leftovers. Either way every referenced secret exists.
//! Exit-check memory is linked the same way: a line record names the `memory_epoch` its memory
//! must carry, and changing the exit check raises it in step 2.
//!
//! # Recovery rules (applied by [`Store::open`])
//!
//! | Found | Done |
//! |---|---|
//! | secret bag or URL nothing refers to (crash during a change) | dropped; gone from the file at its next write |
//! | line whose secret bag is missing (secrets file damaged, lost or undecryptable) | kept, [`LineStatus::MissingSecrets`], notice; re-import or a subscription refresh restores it |
//! | subscription whose URL is missing | kept, `has_url: false`, notice; [`Store::set_subscription_url`] restores it |
//! | exit-check memory of an unknown line, or saved before the line's exit check changed (older `memory_epoch`, a crash between the writes of [`Store::set_exit_check`]) | dropped |
//! | fixed exit entries this version refuses (IPv6, invalid, duplicates) | dropped, notice; an empty list becomes the learn mode |
//! | selection, program pin or line origin pointing at nothing (hand edits) | removed, notice |
//! | line id outside the generated shape (hand edits) | line kept as unusable, references to it removed, notice (see "Line ids") |
//! | `lines.json` damaged | renamed aside, empty library, notice; a non-empty `secrets.bin` is renamed aside too (`set-aside`) instead of being purged as orphans |
//! | `lines.json` missing, `secrets.bin` not empty | `secrets.bin` renamed aside (`set-aside`) |
//! | `secrets.bin` damaged / undecryptable | renamed aside (`corrupt` / `unreadable`), all lines missing secrets, notice |
//! | `prefs.json`, `memory.json`, `labelkey.bin` damaged | renamed aside, defaults (new key), notice |
//! | file of a newer `format` | not loaded, never written, kept as it is ([`StoreError::NewerFormat`]); the notice asks to update Qingzhou; `lines.json` and `secrets.bin` are blocked together |
//! | a damaged file cannot be renamed | not written ([`StoreError::Unavailable`]), notice |
//! | a file cannot be read at all (access denied, I/O) | [`Store::open`] fails; nothing is reset |
//!
//! Nothing in the library panics; files larger than their limit count as damaged.
//!
//! # Size of the secrets file
//!
//! The secrets of one line may take at most [`limits::MAX_LINE_SECRET_BYTES`] (JSON-escaped),
//! those of a line with key files (OpenVPN) [`limits::MAX_LINE_SECRET_BYTES_WITH_KEYS`], with a
//! total for what goes beyond the former; larger ones are refused when saving. With the line, subscription and URL limits this bounds
//! the plaintext of `secrets.bin` by [`limits::SECRETS_WORST_CASE_BYTES`] (about 2 MiB),
//! which a test checks against an encoded worst case and against the sealed-file limit.
//!
//! # Line ids
//!
//! Generated ids are [`ID_LEN`] (12) characters of `a-z0-9`. `qz_config::line_tag` turns an
//! id into `exit-<id>` (17 characters, limit 48); with no `-` in the id the tag can neither
//! end with `-` or `-tls` nor equal a reserved tag (`exit`, `direct`, `tun-in`, `dns-remote`,
//! `dns-cn`). A line whose stored id breaks this shape ([`line_id_usable`]: 1 to 32 lower-case
//! letters and digits, not a reserved tag), which only a hand edit can produce, is kept but
//! [`LineStatus::Invalid`]: [`Store::node`] refuses it, it cannot be selected or assigned to a
//! program (existing references are dropped as dangling when loading), a subscription refresh
//! replaces it with a new line, and it can be removed. Ids that are not even valid
//! [`qz_node::NodeId`]s (upper case, too long, ...) get a placeholder `invalid-id-<n>` when
//! loading, so the rest of the file is not lost.
//!
//! # Access rights
//!
//! This crate never changes permissions: files are created inside the directory it is given
//! and inherit that directory's ACL. Creating and securing the directory (SYSTEM and
//! Administrators only) is `qz-winsvc`'s `datadir`.
//!
//! # Concurrency
//!
//! All methods take `&self`; one internal mutex serializes them, including their file I/O, so
//! every operation sees and leaves a consistent state. The interface is synchronous: the files
//! are small (a write is one or a few `fsync`s of at most a few hundred KiB, a DPAPI call takes
//! well under a millisecond), and [`qz_engine::verify::LineMemoryStore`] is synchronous anyway;
//! its `save` cannot report errors, so the service calls [`Store::take_memory_error`] after
//! every completed exit check. From async code, call reads directly and writes through
//! `tokio::task::spawn_blocking` when the latency matters. Nothing returned borrows the store.
//!
//! Only one process may use a directory: [`Store::open`] holds `store.lock` open without
//! sharing, so a second service instance gets [`StoreError::AlreadyInUse`]. Windows closes
//! the handle when the process dies, so a crash never leaves a stale lock.
//!
//! # Secrets
//!
//! Secrets are held in zeroizing types ([`qz_node::Secret`], [`SubscriptionUrl`],
//! [`LabelKey`]); the sealed plaintext is built in an exactly sized zeroizing buffer. No
//! `Debug` output, error or notice contains a secret, a path or file content. Known limits:
//! serde_json's scratch buffer for strings with escapes is not wiped when reading, and the
//! operating system may have paged memory out.
//!
//! # Injection
//!
//! Time comes from a [`qz_engine::time::Clock`], randomness from a [`RandomSource`]
//! ([`StoreOptions`]), so tests are deterministic.

#![cfg(windows)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::panic
    )
)]

mod env;
mod error;
mod files;
mod fsio;
pub mod limits;
mod model;
mod store;
mod validate;

#[cfg(test)]
mod tests;

pub use env::{ID_LEN, OsRandom, RandomError, RandomSource, StoreOptions};
pub use error::{FileKind, Notice, NoticeCode, StoreError};
pub use files::{
    LABEL_KEY_FORMAT, LINES_FORMAT, MEMORY_FORMAT, PREFS_FORMAT, SECRETS_FORMAT, SERVERS_FORMAT,
};
pub use fsio::LOCK_FILE;
pub use model::{
    DEFAULT_GRACE_MINUTES, ExitCheckMode, ExitCheckSetting, LabelKey, LineSettings, LineStatus,
    LineView, MAX_GRACE_MINUTES, NewLine, Preferences, PreferencesSnapshot, ProgramLine,
    RefreshOutcome, Removal, Routing, RoutingSnapshot, SubscriptionErrorCode, SubscriptionFailure,
    SubscriptionUrl, SubscriptionView, SwitchMode, Theme,
};
pub use qz_winsys::dpapi::Scope;
pub use store::Store;
pub use validate::{RESERVED_LINE_IDS, line_id_usable};
