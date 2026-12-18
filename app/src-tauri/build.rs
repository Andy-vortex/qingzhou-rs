// Every command registered in `bridge::handler()` must be listed here. tauri-build then
// generates an `allow-<command>` permission per command, and a command is only callable from
// a window whose capability lists that permission. Commands not listed here would be denied.
const COMMANDS: &[&str] = &[
    "qz_request",
    "qz_link",
    "qz_retry_link",
    "qz_shell_info",
    "qz_reveal_download",
    "qz_pick_program",
    "qz_service_probe",
    "qz_user_guide",
    "qz_save_backup",
    "qz_pick_backup",
    "qz_get_autostart",
    "qz_set_autostart",
    "toast_current",
    "toast_action",
];

fn main() {
    let attributes = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS));
    if let Err(error) = tauri_build::try_build(attributes) {
        eprintln!("tauri-build failed: {error:#}");
        std::process::exit(1);
    }
}
