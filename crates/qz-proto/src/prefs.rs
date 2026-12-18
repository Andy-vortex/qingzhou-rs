//! User preferences and information about the installed service.
//!
//! The set matches the interface's settings page item by item; per-program routing lives in
//! [`crate::routing`], not here.

use serde::{Deserialize, Serialize};

use crate::ids::Timestamp;
use crate::limits::MAX_VERSION_CHARS;
use crate::status::SwitchMode;
use crate::validate::{
    Problem, TextRule, Validate, ValidationError, nested, opt_nested, opt_text, text,
};

/// Colour theme of the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    /// Follow Windows.
    System,
    /// Light.
    Light,
    /// Dark.
    Dark,
}

/// Preferences the user can change.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Preferences {
    /// Colour theme.
    pub theme: Theme,
    /// Closing the window keeps Qingzhou running in the tray. When off, closing the window
    /// quits Qingzhou and disconnects.
    pub close_to_tray: bool,
    /// Start the interface when the user signs in to Windows (applied by the interface process,
    /// which runs as the user).
    pub launch_at_login: bool,
    /// Connect with the selected line when the interface starts.
    pub connect_on_launch: bool,
    /// How to switch lines while connected.
    pub switch_mode: SwitchMode,
    /// Hide the window once a connection has been checked.
    pub hide_after_connect: bool,
}

impl Validate for Preferences {
    fn validate(&self) -> Result<(), ValidationError> {
        Ok(())
    }
}

/// Preferences plus related read-only state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct PreferencesView {
    /// Increases with every change. Pass it back as `base_revision` to detect concurrent edits.
    pub revision: u64,
    /// The preferences.
    pub preferences: Preferences,
    /// Troubleshooting mode (full core log, kept for a limited time) is on until this time;
    /// absent when off.
    pub troubleshoot_until: Option<Timestamp>,
}

impl Validate for PreferencesView {
    fn validate(&self) -> Result<(), ValidationError> {
        nested("preferences", &self.preferences)?;
        opt_nested("troubleshoot_until", self.troubleshoot_until.as_ref())
    }
}

/// A change to the preferences. Absent fields stay as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct PreferencesPatch {
    /// When present, the change is refused with `conflict` unless the stored revision equals it.
    pub base_revision: Option<u64>,
    /// See [`Preferences::theme`].
    pub theme: Option<Theme>,
    /// See [`Preferences::close_to_tray`].
    pub close_to_tray: Option<bool>,
    /// See [`Preferences::launch_at_login`].
    pub launch_at_login: Option<bool>,
    /// See [`Preferences::connect_on_launch`].
    pub connect_on_launch: Option<bool>,
    /// See [`Preferences::switch_mode`].
    pub switch_mode: Option<SwitchMode>,
    /// See [`Preferences::hide_after_connect`].
    pub hide_after_connect: Option<bool>,
    /// Turn troubleshooting mode on (for a limited time chosen by the service) or off.
    pub troubleshoot: Option<bool>,
}

impl PreferencesPatch {
    /// Whether the patch changes nothing.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        let Self {
            base_revision: _,
            theme,
            close_to_tray,
            launch_at_login,
            connect_on_launch,
            switch_mode,
            hide_after_connect,
            troubleshoot,
        } = self;
        theme.is_none()
            && close_to_tray.is_none()
            && launch_at_login.is_none()
            && connect_on_launch.is_none()
            && switch_mode.is_none()
            && hide_after_connect.is_none()
            && troubleshoot.is_none()
    }

    /// Applies the patch to a copy of `current` (troubleshooting mode is state, not a
    /// preference, and is left to the caller).
    #[must_use]
    pub fn apply(&self, current: &Preferences) -> Preferences {
        let mut next = current.clone();
        if let Some(v) = self.theme {
            next.theme = v;
        }
        if let Some(v) = self.close_to_tray {
            next.close_to_tray = v;
        }
        if let Some(v) = self.launch_at_login {
            next.launch_at_login = v;
        }
        if let Some(v) = self.connect_on_launch {
            next.connect_on_launch = v;
        }
        if let Some(v) = self.switch_mode {
            next.switch_mode = v;
        }
        if let Some(v) = self.hide_after_connect {
            next.hide_after_connect = v;
        }
        next
    }
}

impl Validate for PreferencesPatch {
    fn validate(&self) -> Result<(), ValidationError> {
        if self.is_empty() {
            Err(ValidationError::new(Problem::Empty))
        } else {
            Ok(())
        }
    }
}

/// Versions and rule-set state of the installed service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct AppInfo {
    /// Version of the service program.
    pub service_version: String,
    /// Version of the bundled sing-box, absent when it could not be determined.
    pub sing_box_version: Option<String>,
    /// When the rule sets were last updated; absent while the bundled copy is in use.
    pub rules_updated_at: Option<Timestamp>,
}

impl Validate for AppInfo {
    fn validate(&self) -> Result<(), ValidationError> {
        text(
            "service_version",
            &self.service_version,
            TextRule::required(MAX_VERSION_CHARS),
        )?;
        opt_text(
            "sing_box_version",
            self.sing_box_version.as_ref(),
            TextRule::required(MAX_VERSION_CHARS),
        )?;
        opt_nested("rules_updated_at", self.rules_updated_at.as_ref())
    }
}
