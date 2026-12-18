//! Read-only integration tests against the running system.
//!
//! They query tables and process lists, subscribe and unsubscribe (without writing any
//! log entry), and encrypt/decrypt their own test data. Nothing is printed except error
//! kinds and codes; no addresses, ports, process names or paths are written out.

#![cfg(windows)]

use std::ffi::OsStr;
use std::fs;
use std::time::Duration;

use qz_winsys::dpapi::{self, Scope};
use qz_winsys::eventlog::{StopOutcome, TcpipSubscription};
use qz_winsys::netchange::{DebounceConfig, NetworkWatcher};
use qz_winsys::ports::{self, PortTable, rows_fit};
use qz_winsys::process::{self, ImageQuery};
use qz_winsys::sealed;
use qz_winsys::{ErrorKind, power, sysinfo};

const SAMPLE: &[u8] = b"test-only secret material \x00\x01\xfe\xff";

#[test]
fn dpapi_round_trip_both_scopes() {
    for scope in [Scope::CurrentUser, Scope::LocalMachine] {
        let blob = dpapi::protect(SAMPLE, scope, None).expect("protect");
        assert!(!blob.is_empty());
        assert!(
            !blob.windows(SAMPLE.len()).any(|w| w == SAMPLE),
            "ciphertext must not contain the plaintext"
        );
        let back = dpapi::unprotect(&blob, None).expect("unprotect");
        assert_eq!(back.expose(), SAMPLE);

        let with_entropy = dpapi::protect(SAMPLE, scope, Some(b"entropy-1")).unwrap();
        let back = dpapi::unprotect(&with_entropy, Some(b"entropy-1")).unwrap();
        assert_eq!(back.expose(), SAMPLE);
        let err = dpapi::unprotect(&with_entropy, Some(b"entropy-2")).unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::Corrupt | ErrorKind::KeyUnavailable),
            "wrong entropy: {err}"
        );
        let err = dpapi::unprotect(&with_entropy, None).unwrap_err();
        assert!(
            matches!(err.kind(), ErrorKind::Corrupt | ErrorKind::KeyUnavailable),
            "missing entropy: {err}"
        );
    }
}

#[test]
fn dpapi_empty_plaintext() {
    let blob = dpapi::protect(b"", Scope::CurrentUser, None).unwrap();
    assert!(dpapi::unprotect(&blob, None).unwrap().is_empty());
}

#[test]
fn dpapi_rejects_damaged_blob() {
    let mut blob = dpapi::protect(SAMPLE, Scope::CurrentUser, None).unwrap();
    let mid = blob.len() / 2;
    blob[mid] ^= 0x55;
    match dpapi::unprotect(&blob, None) {
        Err(e) => assert_ne!(e.kind(), ErrorKind::TimedOut, "{e}"),
        // The documentation allows a damaged blob to "succeed" with wrong output; it
        // must then at least differ from the original.
        Ok(s) => assert_ne!(s.expose(), SAMPLE),
    }
    let err = dpapi::unprotect(b"definitely not a dpapi blob", None).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            ErrorKind::Corrupt | ErrorKind::InvalidInput | ErrorKind::Os
        ),
        "{err}"
    );
}

#[test]
fn sealed_file_round_trip_and_failure_classes() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("secrets.bin");

    let err = sealed::open_file(&path, None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    sealed::seal_to_file(&path, SAMPLE, Scope::LocalMachine, Some(b"e")).unwrap();
    let opened = sealed::open_file(&path, Some(b"e")).unwrap();
    assert_eq!(opened.scope, Scope::LocalMachine);
    assert_eq!(opened.secret.expose(), SAMPLE);

    // Replace an existing file.
    sealed::seal_to_file(&path, b"second", Scope::CurrentUser, Some(b"e")).unwrap();
    let opened = sealed::open_file(&path, Some(b"e")).unwrap();
    assert_eq!(opened.scope, Scope::CurrentUser);
    assert_eq!(opened.secret.expose(), b"second");

    // The file never contains the plaintext.
    let raw = fs::read(&path).unwrap();
    assert!(!raw.windows(6).any(|w| w == b"second"));

    // Intact ciphertext, wrong entropy: key unavailable, not corrupt.
    let err = sealed::open_file(&path, Some(b"other")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::KeyUnavailable, "{err}");

    // Damaged ciphertext: corrupt.
    let mut damaged = raw.clone();
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    fs::write(&path, &damaged).unwrap();
    assert_eq!(
        sealed::open_file(&path, Some(b"e")).unwrap_err().kind(),
        ErrorKind::Corrupt
    );

    // Truncated: corrupt.
    fs::write(&path, &raw[..raw.len() / 2]).unwrap();
    assert_eq!(
        sealed::open_file(&path, Some(b"e")).unwrap_err().kind(),
        ErrorKind::Corrupt
    );

    // Too large: refused before reading it all.
    fs::write(&path, vec![0u8; sealed::MAX_SEALED_LEN + 1]).unwrap();
    assert_eq!(
        sealed::open_file(&path, None).unwrap_err().kind(),
        ErrorKind::LimitExceeded
    );

    // No temporary files are left behind.
    let leftovers: Vec<_> = fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty());

    // A missing parent directory is reported, and nothing is created.
    let missing = dir.path().join("no-such-dir").join("s.bin");
    let err = sealed::seal_to_file(&missing, b"x", Scope::CurrentUser, None).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound, "{err}");
}

#[test]
fn sealed_file_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("library.bin");

    // Plaintext at the limit (and one byte under) seals, reopens and matches.
    for len in [sealed::MAX_PLAINTEXT_LEN, sealed::MAX_PLAINTEXT_LEN - 1] {
        let plain: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        sealed::seal_to_file(&path, &plain, Scope::LocalMachine, Some(b"e")).unwrap();
        let size = fs::metadata(&path).unwrap().len() as usize;
        assert!(size <= sealed::MAX_SEALED_LEN, "sealed size {size}");
        let opened = sealed::open_file(&path, Some(b"e")).unwrap();
        assert_eq!(opened.secret.len(), len);
        assert!(opened.secret.expose() == plain.as_slice());
    }

    // One byte over: refused, and the directory is exactly as before.
    let before_bytes = fs::read(&path).unwrap();
    let listing = |d: &std::path::Path| {
        let mut names: Vec<_> = fs::read_dir(d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before_names = listing(dir.path());
    let too_big = vec![1u8; sealed::MAX_PLAINTEXT_LEN + 1];
    let err = sealed::seal_to_file(&path, &too_big, Scope::LocalMachine, Some(b"e")).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::LimitExceeded);
    assert_eq!(listing(dir.path()), before_names);
    assert!(fs::read(&path).unwrap() == before_bytes);
    // And the original still opens.
    assert_eq!(
        sealed::open_file(&path, Some(b"e")).unwrap().secret.len(),
        sealed::MAX_PLAINTEXT_LEN - 1
    );
    // A missing target is not created by a refused write either.
    let fresh = dir.path().join("fresh.bin");
    sealed::seal_to_file(&fresh, &too_big, Scope::CurrentUser, None).unwrap_err();
    assert!(!fresh.exists());
    assert_eq!(listing(dir.path()), before_names);
}

#[test]
fn port_tables_are_readable_and_consistent() {
    for table in PortTable::ALL {
        let bytes = ports::read_table(table).unwrap_or_else(|e| panic!("{}: {e}", table.name()));
        let data = bytes.as_bytes();
        assert!(data.len() >= ports::TABLE_HEADER_LEN, "{}", table.name());
        let rows = bytes.row_count().unwrap();
        assert!(
            rows_fit(data.len(), rows, table.row_len()),
            "{}",
            table.name()
        );
    }
}

#[test]
fn port_table_policy_limits_are_enforced() {
    // A cap below the header size cannot be satisfied.
    let tiny = ports::RetryPolicy {
        max_attempts: 6,
        headroom: 0,
        max_bytes: 2,
    };
    let err = ports::read_table_with(PortTable::Udp4, tiny).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::LimitExceeded);
    // One attempt is only the size query.
    let one = ports::RetryPolicy {
        max_attempts: 1,
        ..ports::RetryPolicy::default()
    };
    let err = ports::read_table_with(PortTable::Tcp4, one).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::LimitExceeded);
}

#[test]
fn tcpip_subscription_starts_and_stops() {
    let sub = TcpipSubscription::start_with_timeout(|_notice| {}, Duration::from_secs(15));
    match sub {
        Ok(sub) => {
            let outcome = sub.stop(Duration::from_secs(15));
            assert_eq!(outcome, StopOutcome::Closed);
        }
        // An account without read access to the System log is a valid environment.
        Err(e) => assert_eq!(e.kind(), ErrorKind::AccessDenied, "{e}"),
    }
}

#[test]
fn tcpip_subscription_drop_unsubscribes() {
    if let Ok(sub) = TcpipSubscription::start(|_notice| {}) {
        drop(sub);
    }
}

#[test]
fn process_snapshot_contains_self() {
    let me = std::process::id();
    let exe = std::env::current_exe().unwrap();
    let exe_name = exe.file_name().unwrap();

    let list = process::snapshot().unwrap();
    assert!(list.len() > 1);
    let own = list
        .iter()
        .find(|p| p.pid == me)
        .expect("own pid in snapshot");
    assert!(process::eq_ignore_case(&own.exe_name, exe_name));

    let names = process::names_by_pid().unwrap();
    assert!(names.contains_key(&me));

    let path = process::image_path(me).unwrap();
    assert!(process::eq_ignore_case(path.as_os_str(), exe.as_os_str()));

    let found = process::find_processes(ImageQuery::FileName(exe_name), None).unwrap();
    assert!(found.iter().any(|m| m.pid == me && m.path.is_some()));
    let found = process::find_processes(ImageQuery::FileName(exe_name), Some(me)).unwrap();
    assert!(found.iter().all(|m| m.pid != me));
    let found = process::find_processes(ImageQuery::FullPath(&exe), None).unwrap();
    assert!(found.iter().any(|m| m.pid == me));

    let other = exe.with_file_name("definitely-not-this.exe");
    let found = process::find_processes(ImageQuery::FullPath(&other), None).unwrap();
    assert!(found.is_empty());
    let found =
        process::find_processes(ImageQuery::FileName(OsStr::new("no-such-image.exe")), None)
            .unwrap();
    assert!(found.is_empty());
}

#[test]
fn image_path_errors_are_classified() {
    // PID 0 (System Idle Process) cannot be opened.
    let err = process::image_path(0).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            ErrorKind::InvalidInput | ErrorKind::AccessDenied
        ),
        "{err}"
    );
}

#[test]
fn network_watcher_starts_and_stops() {
    let watcher = NetworkWatcher::start(DebounceConfig::default(), |_change| {}).unwrap();
    watcher.stop();
    // And again, to make sure registrations do not leak state between runs.
    let watcher = NetworkWatcher::start(DebounceConfig::default(), |_change| {}).unwrap();
    drop(watcher);
}

#[test]
fn vpn_detection_smoke() {
    use qz_winsys::vpn::{self, AdapterKind, Ipv4Net, OwnAdapter, Verdict};
    // Configuration-independent: another VPN may legitimately be active on this
    // machine, so only the call itself and the own-adapter exclusion are checked.
    let own = OwnAdapter {
        names: vec!["Qingzhou".into()],
        networks: vec![Ipv4Net::parse("172.30.0.0/30").unwrap()],
    };
    let x = vpn::detect(&own).unwrap();
    if let Some(h) = &x.holder {
        assert!(h.samples_won <= h.samples_total);
        if x.verdict == Verdict::OtherVpn {
            assert_ne!(h.kind, AdapterKind::Own);
            assert!(!h.friendly_name.eq_ignore_ascii_case("Qingzhou"));
        }
        if h.kind == AdapterKind::Own {
            assert_ne!(x.verdict, Verdict::OtherVpn);
        }
    }
}

#[test]
fn power_and_system_info() {
    power::power_status().unwrap();
    let v = sysinfo::os_version().unwrap();
    assert!(v.major >= 10);
    assert!(v.build > 0);
    assert!(sysinfo::uptime() > Duration::ZERO);
    assert!(sysinfo::boot_time().is_some());
}

#[test]
fn awesun_detection_smoke() {
    use qz_winsys::program_names::{self, AWESUN_PROGRAMS};
    // Whether AweSun is installed here is not assumed; only the shape of the result.
    if let Some(found) = program_names::detect_awesun().unwrap() {
        assert!(!found.programs.is_empty());
        for name in &found.programs {
            assert!(!name.contains(['\\', '/', ':']));
            assert!(AWESUN_PROGRAMS.iter().any(|p| p.eq_ignore_ascii_case(name)));
        }
    }
}

#[test]
fn case_correction_and_locations_for_self() {
    use qz_winsys::program_names::{self, RunningState};
    use qz_winsys::programs::ImageLocation;

    let me = std::process::id();
    let reported = process::image_path(me).unwrap();
    let reported = reported.file_name().unwrap().to_str().unwrap().to_owned();
    let shouted = reported.to_uppercase();
    assert_ne!(shouted, reported, "test binary names are lower case");

    let fixes = program_names::correct_case(&[shouted.as_str(), reported.as_str()]).unwrap();
    // Both spellings on the list: nothing is rewritten into a duplicate.
    assert!(fixes.is_empty());
    let fixes = program_names::correct_case(&[shouted.as_str()]).unwrap();
    assert_eq!(fixes.len(), 1);
    assert_eq!(fixes[0].name, shouted);
    assert_eq!(fixes[0].running_as, reported);
    assert!(
        program_names::correct_case(&[reported.as_str()])
            .unwrap()
            .is_empty()
    );

    let missing = "definitely-not-running-0f3a.exe";
    let found = program_names::program_locations(&[shouted.as_str(), missing]).unwrap();
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].name, shouted);
    match found[0].state {
        RunningState::Running {
            location,
            instances,
        } => {
            assert_eq!(location, ImageLocation::OtherLocal);
            assert!(instances >= 1);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(found[1].state, RunningState::NotRunning);
}

#[test]
fn running_programs_lists_self_as_other_local() {
    use qz_winsys::programs::{self, ImageLocation};

    let exe = std::env::current_exe().unwrap();
    let exe_name = exe.file_name().unwrap();
    let list = programs::running_programs().unwrap();
    let own = list
        .iter()
        .find(|p| process::eq_ignore_case(&p.exe_name, exe_name))
        .expect("own program listed");
    assert_eq!(own.location, ImageLocation::OtherLocal);
    assert!(own.instances >= 1);
    // The kernel's own entry is always present and classified without being opened.
    let system = list
        .iter()
        .find(|p| p.exe_name == OsStr::new("System"))
        .expect("System listed");
    assert_eq!(system.location, ImageLocation::WindowsDirectory);
    // Each name appears once.
    for (i, p) in list.iter().enumerate() {
        assert!(p.instances >= 1);
        assert!(
            list.iter()
                .skip(i + 1)
                .all(|q| !process::eq_ignore_case(&p.exe_name, &q.exe_name))
        );
    }
}
