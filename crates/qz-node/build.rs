//! Enables the real sing-box `check` tests when `QZ_SING_BOX` names a sing-box binary at build
//! time; otherwise those tests are marked ignored.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(qz_sing_box)");
    println!("cargo::rerun-if-env-changed=QZ_SING_BOX");
    if std::env::var_os("QZ_SING_BOX").is_some_and(|v| !v.is_empty()) {
        println!("cargo::rustc-cfg=qz_sing_box");
    }
}
