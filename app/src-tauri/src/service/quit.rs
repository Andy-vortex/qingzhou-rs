//! What closing the window and quitting mean.
//!
//! Only an explicit quit tells the service to disconnect (`prepare_quit`). Hiding the window,
//! or the shell crashing or being killed, sends nothing: the service keeps its state.

use std::time::Duration;

use qz_proto::{ErrorInfo, Preferences, Request};

use super::supervisor::Link;
use super::{RequestError, ShellErrorCode};

/// Upper bound for waiting on `prepare_quit`; the shell exits afterwards either way. The same
/// as the request limit, [`super::STOP_WAIT_LIMIT`], which must stay above the service's own
/// stop wait (see there).
pub const QUIT_TIMEOUT: Duration = super::STOP_WAIT_LIMIT;

/// Whether quitting tells the service (`prepare_quit`). Not for a guest: the service would
/// refuse, and a guest must not end the managing account's connection anyway.
pub fn quit_notifies_service(view: &crate::link::LinkView) -> bool {
    !view.is_guest()
}

/// What the window's close button does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseAction {
    HideToTray,
    Quit,
}

/// Follows the service's `close_to_tray` preference. While the preferences are unknown (no
/// link yet), closing hides: quitting would disconnect, which the user may not want.
pub fn close_action(preferences: Option<&Preferences>) -> CloseAction {
    match preferences {
        Some(p) if !p.close_to_tray => CloseAction::Quit,
        _ => CloseAction::HideToTray,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuitOutcome {
    /// The service disconnected and acknowledged.
    Acknowledged,
    /// No link: nothing to tell the service.
    NotConnected,
    /// The service did not answer in time.
    TimedOut,
    /// The service answered with a failure.
    Refused(ErrorInfo),
    /// The link broke or the answer was unusable.
    Failed,
}

/// Sends `prepare_quit` and waits for the answer, at most `limit`.
pub async fn prepare_quit(link: &Link, limit: Duration) -> QuitOutcome {
    let outcome = tokio::time::timeout(limit, link.request(Request::PrepareQuit, limit)).await;
    match outcome {
        Err(_) => QuitOutcome::TimedOut,
        Ok(Ok(_)) => QuitOutcome::Acknowledged,
        Ok(Err(RequestError::Service { error })) => QuitOutcome::Refused(error),
        Ok(Err(RequestError::Shell { code, .. })) => match code {
            ShellErrorCode::Timeout => QuitOutcome::TimedOut,
            ShellErrorCode::ServiceUnavailable | ShellErrorCode::IncompatibleService
                if !link_was_up(link) =>
            {
                QuitOutcome::NotConnected
            }
            _ => QuitOutcome::Failed,
        },
    }
}

fn link_was_up(link: &Link) -> bool {
    link.view().state == crate::link::LinkState::Ready
}

#[cfg(test)]
mod tests {
    use super::*;
    use qz_proto::{SwitchMode, Theme};

    fn prefs(close_to_tray: bool) -> Preferences {
        Preferences {
            theme: Theme::System,
            close_to_tray,
            launch_at_login: false,
            connect_on_launch: false,
            switch_mode: SwitchMode::Seamless,
            hide_after_connect: false,
        }
    }

    #[test]
    fn close_follows_preference_and_defaults_to_hiding() {
        assert_eq!(close_action(Some(&prefs(true))), CloseAction::HideToTray);
        assert_eq!(close_action(Some(&prefs(false))), CloseAction::Quit);
        assert_eq!(close_action(None), CloseAction::HideToTray);
    }

    #[tokio::test]
    async fn quitting_without_a_link_sends_nothing() {
        let link = Link::new();
        assert_eq!(
            prepare_quit(&link, Duration::from_millis(50)).await,
            QuitOutcome::NotConnected
        );
    }
}
