//! Qingzhou desktop shell: window, tray, single instance, and a thin bridge that forwards the
//! frontend's protocol requests to the background service over its control pipe. Runs
//! unprivileged and never changes network settings itself.

mod auto_hide;
mod autostart;
mod backup_files;
mod bridge;
mod cli;
mod crash_test;
mod downloads;
mod events;
mod handover;
pub mod icons;
mod launch_connect;
mod legacy;
pub mod link;
mod logging;
mod main_window;
mod nav_guard;
mod pick_program;
mod platform;
mod power;
pub mod service;
mod service_probe;
mod shell;
mod sys;
#[cfg(test)]
mod test_support;
mod text;
mod toast;
mod tray;
mod tray_model;
mod user_guide;
mod window_geometry;

use tauri::{AppHandle, Manager, RunEvent};

use crate::autostart::AutostartApplier;
use crate::link::Backoff;
use crate::service::session::LinkConfig;
use crate::service::supervisor::{self, Link};
use crate::shell::{Shell, TauriSink};

pub fn run() {
    let log_file = logging::init();
    // A crash is written to the log before the process ends (and Windows restarts it).
    logging::install_panic_hook();
    let launch = cli::parse(std::env::args().skip(1));
    if launch.ignored > 0 {
        log::info!("ignored {} unrecognised argument(s)", launch.ignored);
    }
    let started_hidden = launch.hidden;
    let crash_test = launch.crash_test;
    // Before the single-instance plugin: an elevated launch makes an unelevated interface of
    // this session give way; an ordinary launch while an elevated one runs says so and ends.
    handover::check_running_instance(started_hidden);
    let link = Link::new();

    let builder = tauri::Builder::default()
        // Must be the first plugin: a second launch exits here before anything else starts.
        .plugin(tauri_plugin_single_instance::init(|app, argv, _cwd| {
            on_second_launch(app, &argv);
        }))
        .manage(Shell::new(
            link.clone(),
            AutostartApplier::new(Box::new(autostart::user_run::UserRunEntry)),
        ))
        .manage(downloads::Downloads::default())
        .invoke_handler(bridge::handler())
        .on_window_event(main_window::on_window_event)
        .setup(move |app| {
            let handle = app.handle();
            main_window::create(handle)?;
            tray::create(handle)?;
            match LinkConfig::service(handle.package_info().version.to_string()) {
                Ok(config) => {
                    let sink = std::sync::Arc::new(TauriSink {
                        app: handle.clone(),
                    });
                    tauri::async_runtime::spawn(supervisor::run(
                        link.clone(),
                        config,
                        sink,
                        Backoff::default(),
                    ));
                }
                Err(error) => log::error!("cannot prepare the service link: {error}"),
            }
            power::register(handle);
            // After a crash Windows starts the shell again, hidden, so the tray and the danger
            // toast come back (see `shell::TauriSink::synced`).
            sys::register_restart_after_crash();
            // Only here, in the instance that runs: a forwarded launch never gets this far.
            if crash_test {
                crash_test::schedule();
            }
            if !started_hidden {
                main_window::show(handle);
            }
            Ok(())
        });

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(error) => {
            log::error!("failed to start: {error}");
            log::logger().flush();
            // Without a window the user would see nothing at all.
            let mut message = format!("{error}");
            if let Some(path) = &log_file {
                message.push_str("\n\n");
                message.push_str(text::STARTUP_FAILED_LOG);
                message.push_str(&path.display().to_string());
            }
            sys::error_box(text::STARTUP_FAILED_TITLE, &message);
            std::process::exit(1);
        }
    };
    app.run(|app, event| {
        if let RunEvent::Exit = event {
            shutdown(app);
        }
    });
}

fn on_second_launch(app: &AppHandle, argv: &[String]) {
    match cli::second_launch(argv) {
        cli::SecondLaunch::ShowWindow => main_window::show(app),
        cli::SecondLaunch::Ignore => {}
        cli::SecondLaunch::HandOver => shell::close_interface_only(app),
    }
}

/// Exit sequence. Runs once, synchronously, after an explicit quit (which already sent
/// `prepare_quit`) and on sign-out/shutdown (the event loop maps `WM_ENDSESSION` to
/// `RunEvent::Exit`; nothing is sent to the service then, it keeps its state).
///
/// 1. stop reacting to close requests and state pushes
/// 2. save the window geometry
/// 3. close the service link
/// 4. stop power notifications
/// 5. close the toast window
/// 6. remove the tray icon so no stale icon stays in the notification area
fn shutdown(app: &AppHandle) {
    let shell = app.state::<Shell>();
    if !shell.claim_cleanup() {
        return;
    }
    shell.begin_quit();
    main_window::save(app);
    shell.link.stop();
    power::unregister();
    toast::close(app);
    if app.remove_tray_by_id(tray::TRAY_ID).is_none() {
        log::info!("tray icon was already gone");
    }
}

#[cfg(test)]
mod tests {
    /// The service's routing rules name the shell's process `Qingzhou.exe` (with
    /// `QingzhouService.exe` and `sing-box.exe`) so it never goes through the tunnel; a
    /// different executable name would silently break that rule.
    #[test]
    fn executable_is_named_qingzhou() {
        let config: serde_json::Value =
            serde_json::from_str(include_str!("../tauri.conf.json")).unwrap_or_default();
        assert_eq!(config["mainBinaryName"], "Qingzhou");
        assert_eq!(config["productName"], "轻舟");
    }
}
