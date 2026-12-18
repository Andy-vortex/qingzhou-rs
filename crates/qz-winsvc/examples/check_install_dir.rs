//! Read-only command-line wrapper around [`qz_winsvc::installdir`], for comparing the service's
//! own check with the installer's pre-check. It never changes anything.
//!
//! ```text
//! check_install_dir [--ancestors-only | --contents] <install-dir> [relative-path ...]
//! ```
//!
//! * Without `--ancestors-only`: runs `verify_install_dir` with the production policy (the
//!   check the service performs at start-up) on the directory, every listed file and every
//!   directory in between, plus all ancestors. A directory that does not exist is reported as
//!   "不存在", exactly as the service would.
//! * With `--ancestors-only`: runs `verify_install_ancestors` with the production policy, i.e.
//!   only the parent directories up to the volume root. The directory itself may not exist yet;
//!   this is the counterpart of the installer's `CheckInstallDir` ancestor pre-check.
//! * With `--contents`: runs `verify_install_dir_strict` — everything the default mode checks,
//!   plus: the listed relative paths are the *allow list*, and any other executable-type file
//!   (by long or 8.3 name, trailing dots and spaces ignored, or as an alternate data stream) in
//!   the installation directory or in a directory holding a listed file is reported.
//!
//! Exit code: 0 = passed, 1 = rejected (each finding printed as "路径：原因"), 2 = usage or
//! internal error.

#![allow(clippy::print_stdout, clippy::print_stderr)]

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use qz_winsvc::installdir::{
    InstallDirPolicy, verify_install_ancestors, verify_install_dir, verify_install_dir_strict,
};

fn usage() -> ExitCode {
    eprintln!("用法：check_install_dir [--ancestors-only | --contents] <安装目录> [相对路径 ...]");
    ExitCode::from(2)
}

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    #[derive(PartialEq)]
    enum Mode {
        Default,
        AncestorsOnly,
        Contents,
    }
    let mode = match args.first().map(String::as_str) {
        Some("--ancestors-only") => {
            args.remove(0);
            Mode::AncestorsOnly
        }
        Some("--contents") => {
            args.remove(0);
            Mode::Contents
        }
        Some(s) if s.starts_with("--") => return usage(),
        Some(_) => Mode::Default,
        None => return usage(),
    };
    let Some(dir) = args.first().map(PathBuf::from) else {
        return usage();
    };
    let files: Vec<&Path> = args.iter().skip(1).map(Path::new).collect();

    let exists = dir.is_dir();
    let result = if mode == Mode::AncestorsOnly {
        println!("检查范围：{} 的各级上级目录（只读）", dir.display());
        let policy = match InstallDirPolicy::production() {
            Ok(p) => p,
            Err(e) => {
                eprintln!("无法构造可信账户清单：{e}");
                return ExitCode::from(2);
            }
        };
        verify_install_ancestors(&dir, &policy)
    } else {
        println!(
            "检查范围：{} 本身、列出的 {} 个文件、中间目录及各级上级目录（只读）",
            dir.display(),
            files.len()
        );
        if !exists {
            println!(
                "注意：目录不存在，服务自查会报“不存在”；要与安装程序对尚未创建的目录所做的预检对照，请加 --ancestors-only"
            );
        }
        if mode == Mode::Contents {
            println!("另查：列出的路径即允许清单，清单外的可执行类文件判为不通过");
            verify_install_dir_strict(&dir, &files)
        } else {
            verify_install_dir(&dir, &files)
        }
    };
    match result {
        Ok(()) => {
            println!("结论：通过");
            ExitCode::SUCCESS
        }
        Err(rejected) => {
            println!("结论：不通过（{} 处）", rejected.findings.len());
            for finding in &rejected.findings {
                println!("{}：{}", finding.path.display(), finding.problem);
            }
            ExitCode::from(1)
        }
    }
}
