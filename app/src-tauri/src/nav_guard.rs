//! Keeps the webviews on the bundled frontend: any navigation elsewhere is refused, new
//! windows and downloads are blocked.
//!
//! One exception: the main window may download a `blob:` URL of the app's own origin (the
//! diagnostics package it assembled itself). It is always saved to the user's Downloads
//! folder under a checked name; see `downloads`. The toast window never downloads.

use tauri::Url;

/// Development server origin (see `build.devUrl`); only accepted in debug builds.
pub const DEV_HOST: &str = "localhost";
pub const DEV_PORT: u16 = 1420;

/// True for the app's own origin (`tauri://localhost`, `http(s)://tauri.localhost` on
/// Windows) and, when `allow_dev` is set, the local dev server.
pub fn is_app_url(url: &Url, allow_dev: bool) -> bool {
    let host = url.host_str().unwrap_or_default();
    match url.scheme() {
        "tauri" => host == "localhost" && url.port().is_none(),
        "http" | "https" => {
            if host == "tauri.localhost" && url.port().is_none() {
                return true;
            }
            allow_dev && url.scheme() == "http" && host == DEV_HOST && url.port() == Some(DEV_PORT)
        }
        _ => false,
    }
}

pub fn allow_navigation(url: &Url) -> bool {
    let allowed = is_app_url(url, cfg!(debug_assertions));
    if !allowed {
        log::warn!("blocked navigation to {}", url.scheme());
    }
    allowed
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

    #[test]
    fn app_origins_are_allowed() {
        assert!(is_app_url(&url("tauri://localhost/index.html"), false));
        assert!(is_app_url(&url("http://tauri.localhost/"), false));
        assert!(is_app_url(
            &url("https://tauri.localhost/assets/x.js"),
            false
        ));
    }

    #[test]
    fn dev_server_only_when_allowed() {
        assert!(is_app_url(&url("http://localhost:1420/"), true));
        assert!(!is_app_url(&url("http://localhost:1420/"), false));
        assert!(!is_app_url(&url("http://localhost:8080/"), true));
        assert!(!is_app_url(&url("https://localhost:1420/"), true));
    }

    #[test]
    fn everything_else_is_refused() {
        for s in [
            "https://example.com/",
            "http://tauri.localhost.example.com/",
            "http://tauri.localhost:8080/",
            "file:///C:/Windows/",
            "javascript:alert(1)",
            "data:text/html,hi",
            "http://127.0.0.1:1420/",
            "http://user@tauri.example/",
        ] {
            assert!(!is_app_url(&url(s), true), "{s}");
        }
    }
}
