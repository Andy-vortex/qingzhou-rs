//! The AweSun names the system checks suggest for the direct list and the AweSun parts the
//! configuration refuses to send direct are two lists in two packages; they must never overlap.

#![cfg(windows)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

#[test]
fn suggested_awesun_names_are_never_refused_by_the_configuration() {
    let refused = qz_config::constants::AWESUN_NEVER_DIRECT;
    let suggested = qz_winsys::program_names::AWESUN_PROGRAMS;
    for name in suggested {
        assert!(
            !refused.iter().any(|r| r.eq_ignore_ascii_case(name)),
            "{name} is both suggested and refused"
        );
        assert!(
            qz_config::is_program(name),
            "{name} is not accepted on a program list"
        );
    }
    // The file names of every binary that must go direct are among the suggested names.
    for binary in qz_winsys::program_names::AWESUN_BINARIES {
        let file = binary.rsplit('\\').next().unwrap();
        assert!(
            suggested.iter().any(|s| s.eq_ignore_ascii_case(file)),
            "{file} is not suggested"
        );
        assert!(!refused.iter().any(|r| r.eq_ignore_ascii_case(file)));
    }
}
