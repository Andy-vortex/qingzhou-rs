//! Marks which optional test inputs exist, so the tests that need them run when they do and are ignored otherwise:
//! `qz_csharp_fixtures` when the C# reference outputs are in `fixtures/csharp` at the repository root (or in the
//! directory `QZ_FIXTURES_DIR` names, which also lets the "fixtures missing" path be tried without touching them),
//! `qz_sing_box` when `QZ_SING_BOX` names a sing-box executable for `sing-box check`. The fixture directory the tests
//! read is passed to them as `QZ_FIXTURES_ROOT`.

use std::path::{Path, PathBuf};

fn main() {
    println!("cargo::rustc-check-cfg=cfg(qz_csharp_fixtures)");
    println!("cargo::rustc-check-cfg=cfg(qz_sing_box)");
    println!("cargo::rerun-if-env-changed=QZ_SING_BOX");
    println!("cargo::rerun-if-env-changed=QZ_RULES_DIR");
    println!("cargo::rerun-if-env-changed=QZ_FIXTURES_DIR");
    let manifest = std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_default();
    let fixtures = match std::env::var_os("QZ_FIXTURES_DIR") {
        Some(dir) => manifest.join(dir),
        None => manifest.join("../../fixtures/csharp"),
    };
    println!(
        "cargo::rerun-if-changed={}",
        fixtures.join("config").display()
    );
    println!(
        "cargo::rerun-if-changed={}",
        fixtures.join("validator").display()
    );
    println!("cargo::rustc-env=QZ_FIXTURES_ROOT={}", fixtures.display());
    if fixtures.join("config").join("matrix-hot.json").is_file()
        && fixtures.join("validator").join("mutations.json").is_file()
    {
        println!("cargo::rustc-cfg=qz_csharp_fixtures");
    }
    if std::env::var_os("QZ_SING_BOX").is_some_and(|p| Path::new(&p).is_file()) {
        println!("cargo::rustc-cfg=qz_sing_box");
    }
}
