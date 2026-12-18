//! Detects the exported reference data of the previous implementation. The differential tests that read it are
//! ignored (not failed) when it is absent.

use std::path::Path;

fn main() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/csharp");
    println!("cargo:rerun-if-changed={}", root.display());
    let sets = [
        ("qz_golden_verify", "verify/exit-verifier.json"),
        ("qz_golden_worst", "verify/worst.json"),
        ("qz_golden_presenter", "presenter/status-presenter.json"),
        ("qz_golden_session", "session/connection-session.json"),
    ];
    for (cfg, file) in sets {
        println!("cargo:rustc-check-cfg=cfg({cfg})");
        let path = root.join(file);
        println!("cargo:rerun-if-changed={}", path.display());
        if path.is_file() {
            println!("cargo:rustc-cfg={cfg}");
        }
    }
}
