//! `QingzhouService.exe`: reads its arguments and hands over to the library.

fn main() {
    std::process::exit(qz_service::run_from_args(std::env::args_os()));
}
