//! The one kind of download the shell lets through: the diagnostics package the main window
//! assembles itself and hands to the browser as a `blob:` URL of the app's own origin.
//!
//! - Only the main window, only `blob:` URLs whose origin is the app's own origin. Every other
//!   download (http, https, data:, blobs of other origins, anything from the toast window) is
//!   refused.
//! - The file always goes to the current user's Downloads folder (from the Known Folders API);
//!   any path the page suggests is ignored. Only the file-name part of the suggestion is kept.
//!   It must pass the protocol's rule for diagnostics file names and, beyond that, end in
//!   `.zip` (the package is always a zip) and not be a Windows device name (`CON`, `NUL`,
//!   `COM1`, …). An existing file is never overwritten: `-2`, `-3`, … is added before the
//!   extension.
//! - When it ends, `qz:download` `{ file_name, ok }` goes to the main window, without the
//!   folder (the path contains the user name).

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use qz_proto::{DiagnosticsExport, ExportId, Validate};
use serde::Serialize;
use tauri::webview::DownloadEvent;
use tauri::{AppHandle, Manager, Url, Webview};

use crate::events::{self, MAIN_WINDOW};
use crate::nav_guard;
use crate::shell::{emit_main, lock};

/// Most numbered variants tried before giving up on a name.
const MAX_SUFFIX: u32 = 999;
/// The only extension accepted (compared in lower case).
const EXTENSION: &str = ".zip";
/// A download whose end was never reported (cancelled, crashed) stops holding its name after
/// this long.
pub const RESERVATION_TTL: Duration = Duration::from_secs(10 * 60);

/// Payload of `qz:download`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DownloadOutcome {
    pub file_name: String,
    pub ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    NotMainWindow,
    NotAppBlob,
    BadFileName,
    NoFreeName,
    NoDownloadsFolder,
}

/// True for `blob:` URLs created by the app's own pages.
pub fn is_app_blob(url: &Url, allow_dev: bool) -> bool {
    if url.scheme() != "blob" {
        return false;
    }
    // A blob URL is `blob:<origin>/<uuid>`; the origin is the page that created it.
    Url::parse(url.path()).is_ok_and(|inner| nav_guard::is_app_url(&inner, allow_dev))
}

/// The file-name part of what the page (or the webview) suggested, with a ` (N)` the webview
/// may have added to avoid an existing file removed again (the shell numbers names itself).
pub fn suggested_name(suggested: &Path) -> Option<String> {
    let name = suggested.file_name()?.to_str()?;
    Some(strip_webview_counter(name))
}

fn split_extension(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(dot) if dot > 0 => name.split_at(dot),
        _ => (name, ""),
    }
}

fn strip_webview_counter(name: &str) -> String {
    let (stem, extension) = split_extension(name);
    if let Some(open) = stem.rfind(" (") {
        let inside = stem
            .get(open + 2..stem.len().saturating_sub(1))
            .unwrap_or_default();
        if stem.ends_with(')') && !inside.is_empty() && inside.bytes().all(|b| b.is_ascii_digit()) {
            return format!("{}{}", stem.get(..open).unwrap_or_default(), extension);
        }
    }
    name.to_owned()
}

/// Windows device names: a file named like this (with any extension) is not a file.
fn is_device_name(name: &str) -> bool {
    // Windows treats everything before the first dot as the device name (`nul.tar.zip`).
    let base = name
        .split('.')
        .next()
        .unwrap_or_default()
        .to_ascii_uppercase();
    if matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return true;
    }
    let numbered = |prefix: &str| {
        base.strip_prefix(prefix)
            .is_some_and(|n| n.len() == 1 && matches!(n.as_bytes().first(), Some(b'1'..=b'9')))
    };
    numbered("COM") || numbered("LPT")
}

/// The protocol's rule for diagnostics package names, plus: `.zip` only, and no device name.
pub fn is_acceptable_name(name: &str) -> bool {
    is_acceptable_name_with(name, EXTENSION)
}

/// The protocol's rule for exported file names (no directories, no reserved or blank
/// characters, no leading or trailing dot, no `..`), ending in `extension` (any case, with
/// something before it), and no Windows device name. Diagnostics packages and backups.
pub fn is_acceptable_name_with(name: &str, extension: &str) -> bool {
    let Ok(export_id) = ExportId::new("check") else {
        return false;
    };
    let protocol_ok = DiagnosticsExport {
        export_id,
        file_name: name.to_owned(),
        size_bytes: 0,
        sha256: "0".repeat(64),
    }
    .validate()
    .is_ok();
    let lower = name.to_ascii_lowercase();
    let extension = extension.to_ascii_lowercase();
    protocol_ok
        && lower.len() > extension.len()
        && lower.ends_with(&extension)
        && !is_device_name(name)
}

/// Remembers a file the shell saved itself (not through the webview), for "show in folder".
pub fn remember_saved(app: &AppHandle, file_name: String, path: PathBuf) {
    let state = app.state::<Downloads>();
    lock(&state.saved).remember(file_name, path);
}

/// `name`, or `stem-2.ext`, `stem-3.ext`, … whichever is free in `folder`.
pub fn free_name(folder: &Path, name: &str, taken: impl Fn(&Path) -> bool) -> Option<PathBuf> {
    let candidate = folder.join(name);
    if !taken(&candidate) {
        return Some(candidate);
    }
    let (stem, extension) = split_extension(name);
    (2..=MAX_SUFFIX)
        .map(|n| folder.join(format!("{stem}-{n}{extension}")))
        .find(|path| !taken(path))
}

/// Decides where an allowed download goes. Pure apart from `taken`.
pub fn plan(
    window_label: &str,
    url: &Url,
    suggested: &Path,
    downloads: Option<&Path>,
    allow_dev: bool,
    taken: impl Fn(&Path) -> bool,
) -> Result<PathBuf, Refusal> {
    if window_label != MAIN_WINDOW {
        return Err(Refusal::NotMainWindow);
    }
    if !is_app_blob(url, allow_dev) {
        return Err(Refusal::NotAppBlob);
    }
    let name = suggested_name(suggested).ok_or(Refusal::BadFileName)?;
    if !is_acceptable_name(&name) {
        return Err(Refusal::BadFileName);
    }
    let folder = downloads.ok_or(Refusal::NoDownloadsFolder)?;
    free_name(folder, &name, taken).ok_or(Refusal::NoFreeName)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Reservation {
    url: String,
    path: PathBuf,
    started: Instant,
}

/// Downloads in progress. Each holds its chosen name, so a second download that starts before
/// the first file exists cannot take it. Entries are kept per download, not per URL: the same
/// URL downloaded twice holds two names.
#[derive(Debug, Default)]
pub struct Reservations {
    entries: Vec<Reservation>,
}

impl Reservations {
    /// Drops reservations older than [`RESERVATION_TTL`].
    pub fn prune(&mut self, now: Instant) {
        self.entries
            .retain(|r| now.saturating_duration_since(r.started) < RESERVATION_TTL);
    }

    pub fn is_reserved(&self, path: &Path) -> bool {
        self.entries.iter().any(|r| r.path == path)
    }

    pub fn reserve(&mut self, url: &str, path: PathBuf, now: Instant) {
        self.entries.push(Reservation {
            url: url.to_owned(),
            path,
            started: now,
        });
    }

    /// Ends the oldest download of `url`; returns the name it held.
    pub fn release(&mut self, url: &str) -> Option<PathBuf> {
        let index = self.entries.iter().position(|r| r.url == url)?;
        Some(self.entries.remove(index).path)
    }
}

/// Most saved files remembered for "show in folder".
pub const SAVED_KEPT: usize = 16;

/// Files this shell saved in this session, newest last. "Show in folder" only accepts one of
/// these, named by its file name; the frontend never supplies a path.
#[derive(Debug, Default)]
pub struct Saved {
    files: Vec<(String, PathBuf)>,
}

impl Saved {
    pub fn remember(&mut self, file_name: String, path: PathBuf) {
        self.files.retain(|(name, _)| *name != file_name);
        self.files.push((file_name, path));
        if self.files.len() > SAVED_KEPT {
            let excess = self.files.len() - SAVED_KEPT;
            self.files.drain(..excess);
        }
    }

    pub fn find(&self, file_name: &str) -> Option<&Path> {
        self.files
            .iter()
            .rev()
            .find(|(name, _)| name == file_name)
            .map(|(_, path)| path.as_path())
    }
}

/// Shell state for downloads (managed by Tauri).
#[derive(Debug, Default)]
pub struct Downloads {
    active: Mutex<Reservations>,
    saved: Mutex<Saved>,
}

/// "打开所在文件夹" for a file this shell saved: opens File Explorer with the file selected.
/// Returns false when `file_name` is not one of them or the file is gone.
pub fn show_saved_in_folder(app: &AppHandle, file_name: &str) -> bool {
    let path = {
        let state = app.state::<Downloads>();
        let saved = lock(&state.saved);
        saved.find(file_name).map(Path::to_path_buf)
    };
    match path {
        Some(path) if path.is_file() => crate::sys::show_in_folder(&path),
        _ => false,
    }
}

/// The `on_download` hook for the main window.
pub fn on_download(webview: Webview, event: DownloadEvent<'_>) -> bool {
    let app = webview.app_handle().clone();
    match event {
        DownloadEvent::Requested { url, destination } => {
            requested(&app, webview.label(), &url, destination)
        }
        DownloadEvent::Finished { url, path, success } => {
            finished(&app, &url, path.as_deref(), success);
            true
        }
        // Any kind of download event added later is refused.
        _ => false,
    }
}

fn requested(app: &AppHandle, label: &str, url: &Url, destination: &mut PathBuf) -> bool {
    let downloads = downloads_folder();
    let state = app.state::<Downloads>();
    let mut active = lock(&state.active);
    let now = Instant::now();
    active.prune(now);
    let decision = plan(
        label,
        url,
        destination,
        downloads.as_deref(),
        cfg!(debug_assertions),
        |path| path.exists() || active.is_reserved(path),
    );
    match decision {
        Ok(path) => {
            active.reserve(url.as_str(), path.clone(), now);
            *destination = path;
            true
        }
        Err(refusal) => {
            drop(active);
            log::warn!("download refused: {refusal:?}");
            let file_name = suggested_name(destination).unwrap_or_default();
            if label == MAIN_WINDOW && is_app_blob(url, cfg!(debug_assertions)) {
                emit_outcome(app, file_name, false);
            }
            false
        }
    }
}

fn finished(app: &AppHandle, url: &Url, path: Option<&Path>, success: bool) {
    let state = app.state::<Downloads>();
    let Some(planned) = lock(&state.active).release(url.as_str()) else {
        return;
    };
    let file_name = path
        .unwrap_or(&planned)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_owned();
    if success {
        // The path the shell chose, not anything reported back.
        lock(&state.saved).remember(file_name.clone(), planned);
    }
    emit_outcome(app, file_name, success);
}

fn emit_outcome(app: &AppHandle, file_name: String, ok: bool) {
    emit_main(app, events::DOWNLOAD, DownloadOutcome { file_name, ok });
}

/// The current user's Downloads folder, from the Known Folders API.
#[cfg(windows)]
pub fn downloads_folder() -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{
        FOLDERID_Downloads, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
    };

    let mut raw: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: FOLDERID_Downloads is a valid GUID; a null token means the current user; `raw`
    // is a valid out pointer. The returned buffer is freed with CoTaskMemFree below, also when
    // the call fails (the documented contract).
    let status = unsafe {
        SHGetKnownFolderPath(
            &FOLDERID_Downloads,
            KF_FLAG_DEFAULT as u32,
            std::ptr::null_mut(),
            &mut raw,
        )
    };
    let path = if status >= 0 && !raw.is_null() {
        // SAFETY: on success `raw` points to a NUL-terminated UTF-16 string owned by us until
        // freed; we read up to the terminator only.
        let wide = unsafe {
            let mut len = 0usize;
            while *raw.add(len) != 0 {
                len += 1;
            }
            std::slice::from_raw_parts(raw, len)
        };
        Some(PathBuf::from(std::ffi::OsString::from_wide(wide)))
    } else {
        None
    };
    // SAFETY: `raw` came from SHGetKnownFolderPath (or is null, which CoTaskMemFree accepts).
    unsafe { CoTaskMemFree(raw as *const _) };
    path.filter(|p| p.is_absolute())
}

#[cfg(not(windows))]
pub fn downloads_folder() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(s: &str) -> Url {
        match Url::parse(s) {
            Ok(u) => u,
            Err(e) => panic!("bad test url {s}: {e}"),
        }
    }

    const APP_BLOB: &str = "blob:http://tauri.localhost/6a7b1c2d-0000-4000-8000-000000000000";
    const NAME: &str = "qingzhou-diagnostics-20261216.zip";

    fn folder() -> PathBuf {
        PathBuf::from("downloads-folder")
    }

    fn plan_for(label: &str, u: &str, suggested: &str) -> Result<PathBuf, Refusal> {
        let f = folder();
        plan(
            label,
            &url(u),
            Path::new(suggested),
            Some(&f),
            false,
            |_| false,
        )
    }

    #[test]
    fn app_blob_from_main_window_goes_to_downloads() {
        assert_eq!(
            plan_for(MAIN_WINDOW, APP_BLOB, NAME),
            Ok(folder().join(NAME))
        );
        // The page's or webview's folder is ignored; only the name is kept.
        assert_eq!(
            plan_for(MAIN_WINDOW, APP_BLOB, &format!("other-folder/{NAME}")),
            Ok(folder().join(NAME))
        );
        assert_eq!(
            plan_for(MAIN_WINDOW, "blob:https://tauri.localhost/x", NAME),
            Ok(folder().join(NAME))
        );
    }

    #[test]
    fn everything_else_is_refused() {
        for u in [
            "http://tauri.localhost/file.zip",
            "https://example.com/file.zip",
            "data:application/zip;base64,AAAA",
            "blob:https://example.com/6a7b1c2d",
            "blob:http://tauri.localhost.example.com/6a7b1c2d",
            "blob:http://localhost:1420/6a7b1c2d",
            "blob:null/6a7b1c2d",
            "file:///C:/Windows/win.ini",
        ] {
            assert_eq!(
                plan_for(MAIN_WINDOW, u, NAME),
                Err(Refusal::NotAppBlob),
                "{u}"
            );
        }
        assert_eq!(
            plan_for(crate::events::TOAST_WINDOW, APP_BLOB, NAME),
            Err(Refusal::NotMainWindow)
        );
    }

    #[test]
    fn dev_server_blobs_only_in_development() {
        let f = folder();
        let dev = url("blob:http://localhost:1420/6a7b1c2d");
        assert!(
            plan(MAIN_WINDOW, &dev, Path::new(NAME), Some(&f), true, |_| {
                false
            })
            .is_ok()
        );
        assert!(
            plan(MAIN_WINDOW, &dev, Path::new(NAME), Some(&f), false, |_| {
                false
            })
            .is_err()
        );
    }

    #[test]
    fn unsafe_names_are_refused() {
        for name in [
            "bad name.zip",
            "bad:name.zip",
            "bad*name.zip",
            "bad?.zip",
            "bad|name.zip",
            "bad\"name.zip",
            "bad<name>.zip",
            ".hidden",
            "trailing.",
            "a..zip",
            "",
        ] {
            assert_eq!(
                plan_for(MAIN_WINDOW, APP_BLOB, name),
                Err(Refusal::BadFileName),
                "{name:?}"
            );
        }
        let long = format!("{}.zip", "a".repeat(200));
        assert_eq!(
            plan_for(MAIN_WINDOW, APP_BLOB, &long),
            Err(Refusal::BadFileName)
        );
    }

    #[test]
    fn existing_files_are_never_overwritten() {
        let f = folder();
        let taken = [f.join(NAME), f.join("qingzhou-diagnostics-20261216-2.zip")];
        let chosen = plan(
            MAIN_WINDOW,
            &url(APP_BLOB),
            Path::new(NAME),
            Some(&f),
            false,
            |p| taken.iter().any(|t| t == p),
        );
        assert_eq!(chosen, Ok(f.join("qingzhou-diagnostics-20261216-3.zip")));
        let full = plan(
            MAIN_WINDOW,
            &url(APP_BLOB),
            Path::new(NAME),
            Some(&f),
            false,
            |_| true,
        );
        assert_eq!(full, Err(Refusal::NoFreeName));
        // The number goes before the extension, whatever its case.
        assert_eq!(
            free_name(&f, "pack.ZIP", |p| p == f.join("pack.ZIP")),
            Some(f.join("pack-2.ZIP"))
        );
    }

    #[test]
    fn only_zip_files_are_accepted() {
        assert_eq!(
            plan_for(MAIN_WINDOW, APP_BLOB, "qingzhou-diag.ZIP"),
            Ok(folder().join("qingzhou-diag.ZIP"))
        );
        for name in [
            "qingzhou-diag.zip.exe",
            "qingzhou-diag",
            "x.exe",
            "x.lnk",
            "desktop.ini",
            "x.zipx",
            "x-zip",
            ".zip",
        ] {
            assert_eq!(
                plan_for(MAIN_WINDOW, APP_BLOB, name),
                Err(Refusal::BadFileName),
                "{name:?}"
            );
        }
    }

    #[test]
    fn device_names_are_refused() {
        for name in [
            "nul.zip",
            "NUL.zip",
            "con.zip",
            "Prn.zip",
            "aux.zip",
            "Com1.zip",
            "COM9.zip",
            "lpt1.zip",
            "LpT9.zip",
            "nul.tar.zip",
        ] {
            assert_eq!(
                plan_for(MAIN_WINDOW, APP_BLOB, name),
                Err(Refusal::BadFileName),
                "{name:?}"
            );
        }
        // Only the exact device names count.
        for name in [
            "com10.zip",
            "com0.zip",
            "console.zip",
            "nulls.zip",
            "lpt.zip",
        ] {
            assert!(plan_for(MAIN_WINDOW, APP_BLOB, name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn stale_reservations_are_dropped() {
        let start = Instant::now();
        let mut r = Reservations::default();
        r.reserve(APP_BLOB, folder().join(NAME), start);
        r.prune(start + RESERVATION_TTL - Duration::from_secs(1));
        assert!(r.is_reserved(&folder().join(NAME)));
        r.prune(start + RESERVATION_TTL);
        assert!(!r.is_reserved(&folder().join(NAME)));
        assert_eq!(r.release(APP_BLOB), None);
    }

    #[test]
    fn the_same_url_twice_keeps_both_names() {
        let now = Instant::now();
        let mut r = Reservations::default();
        let first = folder().join(NAME);
        let second = folder().join("qingzhou-diagnostics-20261216-2.zip");
        r.reserve(APP_BLOB, first.clone(), now);
        r.reserve(APP_BLOB, second.clone(), now);
        assert!(r.is_reserved(&first) && r.is_reserved(&second));
        assert_eq!(r.release(APP_BLOB), Some(first.clone()));
        assert!(!r.is_reserved(&first) && r.is_reserved(&second));
        assert_eq!(r.release(APP_BLOB), Some(second));
        assert_eq!(r.release(APP_BLOB), None);
    }

    #[test]
    fn reserved_names_are_skipped_when_planning() {
        let now = Instant::now();
        let mut r = Reservations::default();
        r.reserve(
            "blob:http://tauri.localhost/other",
            folder().join(NAME),
            now,
        );
        let f = folder();
        let chosen = plan(
            MAIN_WINDOW,
            &url(APP_BLOB),
            Path::new(NAME),
            Some(&f),
            false,
            |p| r.is_reserved(p),
        );
        assert_eq!(chosen, Ok(f.join("qingzhou-diagnostics-20261216-2.zip")));
    }

    #[test]
    fn webview_counter_is_removed_before_checking() {
        assert_eq!(
            suggested_name(Path::new("dl/qingzhou-diag (1).zip")).as_deref(),
            Some("qingzhou-diag.zip")
        );
        // Only a trailing " (digits)" counts.
        assert_eq!(
            suggested_name(Path::new("a (x).zip")).as_deref(),
            Some("a (x).zip")
        );
    }

    #[test]
    fn missing_downloads_folder_refuses() {
        assert_eq!(
            plan(
                MAIN_WINDOW,
                &url(APP_BLOB),
                Path::new(NAME),
                None,
                false,
                |_| false
            ),
            Err(Refusal::NoDownloadsFolder)
        );
    }

    #[test]
    fn only_files_saved_here_can_be_shown() {
        let mut saved = Saved::default();
        assert_eq!(saved.find(NAME), None);
        saved.remember(NAME.to_owned(), folder().join(NAME));
        assert_eq!(saved.find(NAME), Some(folder().join(NAME).as_path()));
        // Paths, other names and look-alikes are not found.
        for probe in [
            "",
            "other.zip",
            "downloads-folder/qingzhou-diagnostics-20261216.zip",
            "C:\\Windows\\notepad.exe",
            "..\\qingzhou-diagnostics-20261216.zip",
        ] {
            assert_eq!(saved.find(probe), None, "{probe}");
        }
        // Bounded, newest kept.
        for i in 0..SAVED_KEPT + 3 {
            saved.remember(format!("f{i}.zip"), folder().join(format!("f{i}.zip")));
        }
        assert_eq!(saved.find(NAME), None);
        assert_eq!(saved.find("f2.zip"), None);
        assert!(saved.find(&format!("f{}.zip", SAVED_KEPT + 2)).is_some());
        // Saving the same name again points at the newer file.
        saved.remember(
            "f5.zip".to_owned(),
            PathBuf::from("elsewhere").join("f5.zip"),
        );
        assert_eq!(
            saved.find("f5.zip"),
            Some(PathBuf::from("elsewhere").join("f5.zip").as_path())
        );
    }

    #[test]
    fn outcome_shape() {
        let value = serde_json::to_value(DownloadOutcome {
            file_name: NAME.into(),
            ok: true,
        })
        .ok();
        assert_eq!(
            value,
            Some(serde_json::json!({"file_name": NAME, "ok": true}))
        );
    }
}

#[cfg(all(test, windows))]
mod folder_tests {
    #[test]
    fn downloads_folder_comes_from_the_known_folder_api() {
        // Read-only query; nothing is created or written.
        let folder = super::downloads_folder();
        assert!(
            folder.as_ref().is_some_and(|p| p.is_absolute()),
            "{folder:?}"
        );
    }
}
