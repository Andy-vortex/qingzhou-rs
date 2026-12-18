//! Build settings for the service program.
//!
//! * `/DEPENDENTLOADFLAG:0x800` (`LOAD_LIBRARY_SEARCH_SYSTEM32`) makes the Windows loader look
//!   for the program's statically imported DLLs in System32 only, never in the program's own
//!   directory or the current directory: a DLL planted next to the service cannot be loaded into
//!   a process running as SYSTEM. Only for the service program, and only for Windows with the
//!   Microsoft linker (the flag is theirs).
//! * `QZ_CORE_SHA256`: the SHA-256 of the network core this version ships with, 64 hexadecimal
//!   characters (either case). When given, it is compiled in and the service refuses any other
//!   core file; a malformed value fails the build. Without it (a development build) the service
//!   pins the file it finds when it starts.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=QZ_CORE_SHA256");
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "windows" && env == "msvc" {
        println!("cargo:rustc-link-arg-bin=QingzhouService=/DEPENDENTLOADFLAG:0x800");
    }
    if let Ok(value) = std::env::var("QZ_CORE_SHA256") {
        let value = value.trim().to_ascii_lowercase();
        if value.is_empty() {
            return;
        }
        assert!(
            value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()),
            "QZ_CORE_SHA256 must be 64 hexadecimal characters"
        );
        println!("cargo:rustc-env=QZ_EXPECTED_CORE_SHA256={value}");
    }
}
