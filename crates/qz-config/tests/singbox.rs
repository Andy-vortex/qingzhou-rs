//! `sing-box check` on generated configurations. Runs only when `QZ_SING_BOX` names a sing-box executable (1.14.2) at
//! build time; `QZ_RULES_DIR` may name a directory holding geoip-cn.srs and geosite-cn.srs. Only `check` and `version`
//! are run, the configuration goes in through stdin and nothing is written to disk.
#![allow(
    clippy::type_complexity,
    clippy::string_slice,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::*;
use qz_config::{BuildOptions, ProgramRoute, SwitchMode, build, build_and_emit, to_stdin_bytes};
use serde_json::{Value, json};

use SwitchMode::{Hot, Single};

fn sing_box() -> String {
    std::env::var("QZ_SING_BOX").expect("QZ_SING_BOX")
}

fn rules_dir() -> String {
    std::env::var("QZ_RULES_DIR").unwrap_or_else(|_| RULES.to_string())
}

fn check(bytes: &[u8]) -> (bool, String) {
    let mut child = Command::new(sing_box())
        .args(["check", "-c", "stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn with_rules(mut o: BuildOptions) -> BuildOptions {
    o.rules_directory = rules_dir();
    o
}

fn accepted(o: &BuildOptions, what: &str) {
    let bytes = build_and_emit(o).unwrap_or_else(|e| panic!("{what}: {e}"));
    let (ok, err) = check(&bytes);
    assert!(ok, "{what}: sing-box refused: {err}");
}

#[test]
#[cfg_attr(not(qz_sing_box), ignore = "QZ_SING_BOX is not set")]
fn the_pinned_version() {
    let out = Command::new(sing_box()).arg("version").output().unwrap();
    assert!(String::from_utf8_lossy(&out.stdout).contains("1.14.2"));
}

#[test]
#[cfg_attr(not(qz_sing_box), ignore = "QZ_SING_BOX is not set")]
fn single_lines_of_every_protocol() {
    let singles = [
        wg_line(),
        hy2_line(),
        stls_line(),
        vmess_line(),
        vless_line(),
        trojan_line(),
        tuic_line(),
        ss_line(),
    ];
    for line in singles {
        for mode in [Hot, Single] {
            let mut o = options(&line.tag, mode, Set::All);
            o.lines = vec![line.clone()];
            accepted(&with_rules(o), &format!("{} {mode:?}", line.tag));
        }
    }
    let mut pem = options(HY2, Single, Set::WgHy2);
    pem.lines[1] = hy2_line_with(hy2_tls(None, Some(CERT_A)));
    accepted(&with_rules(pem), "hy2 trusting its certificate");
}

#[test]
#[cfg_attr(not(qz_sing_box), ignore = "QZ_SING_BOX is not set")]
fn several_lines_with_and_without_programs() {
    let routes = vec![
        ProgramRoute::line("example.exe", HY2),
        ProgramRoute::line("tool.exe", STLS),
        ProgramRoute::line("向日葵 15.exe", "exit-vless"),
        ProgramRoute::line("game.exe", WG),
    ];
    let program_lists: [Vec<String>; 3] =
        [vec![], direct_programs(), vec!["ACE Studio.exe".into()]];
    for selected in [WG, "exit-tuic", STLS] {
        for mode in [Hot, Single] {
            for programs in &program_lists {
                for with_routes in [false, true] {
                    let mut o = options_with(selected, mode, Set::All, programs.clone());
                    o.lines = mixed_lines();
                    if with_routes {
                        o.program_routes = routes.clone();
                    }
                    accepted(
                        &with_rules(o),
                        &format!(
                            "{selected} {mode:?} programs {} routes {with_routes}",
                            programs.len()
                        ),
                    );
                }
            }
        }
    }
}

fn mutated(f: impl Fn(&mut Value)) -> Vec<u8> {
    let mut c = build(&with_rules(options(WG, Hot, Set::All))).unwrap();
    f(&mut c);
    to_stdin_bytes(&c)
}

/// sing-box reads what the validator pins strictly: a misspelt field or a bad value is refused, so the fields the
/// configuration relies on are really read. (C#: Real_sing_box_rejects_unknown_fields, Real_sing_box_parses_the_new_rules_strictly.)
#[test]
#[cfg_attr(not(qz_sing_box), ignore = "QZ_SING_BOX is not set")]
fn sing_box_parses_strictly() {
    let cases: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "unknown TUN field",
            Box::new(|c| tun(c)["bogus_field"] = json!(1)),
        ),
        (
            "misspelt process_name",
            Box::new(|c| programs_rule(c)["process_names"] = json!(["AweSun.exe"])),
        ),
        (
            "misspelt ip_cidr in cn-extra",
            Box::new(|c| rule_set(c, "cn-extra")["rules"][0]["ip_cidrs"] = json!(["8.136.0.0/13"])),
        ),
        (
            "bad rcode",
            Box::new(|c| c["dns"]["rules"][1]["rcode"] = json!("NOSUCHCODE")),
        ),
        (
            "bad query type",
            Box::new(|c| c["dns"]["rules"][0]["query_type"] = json!(["NOSUCHTYPE"])),
        ),
        (
            "drop next to no_drop",
            Box::new(|c| {
                let i = v6_index(c);
                rules(c)[i]["method"] = json!("drop");
            }),
        ),
        (
            // sing-box ignores unknown keys next to a reject action (a misspelt no_drop passes check, only the validator
            // catches it), but it does read no_drop: a value that is not a boolean is refused.
            "no_drop not a boolean on a blocked-program rule",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c).insert(
                    i,
                    json!({ "process_name": ["tool.exe"], "action": "reject", "no_drop": "yes" }),
                );
            }),
        ),
        (
            "misspelt udp_timeout",
            Box::new(|c| {
                remove_key(tun(c), "udp_timeout");
                tun(c)["udp_timeouts"] = json!("1m");
            }),
        ),
        (
            "udp_timeout not a duration",
            Box::new(|c| tun(c)["udp_timeout"] = json!("one minute")),
        ),
        (
            "misspelt udp_nat_max",
            Box::new(|c| {
                remove_key(tun(c), "udp_nat_max");
                tun(c)["udp_nat_maximum"] = json!(4096);
            }),
        ),
        (
            "bad predefined answer",
            Box::new(|c| c["dns"]["rules"][0]["answer"] = json!(["not a record"])),
        ),
    ];
    for (name, f) in cases {
        let (ok, _) = check(&mutated(f));
        assert!(!ok, "sing-box accepted: {name}");
    }
    let (ok, err) = check(&mutated(|_| {}));
    assert!(ok, "{err}");
}

/// Every outbound and endpoint the node module generates (`tests/common` samples: each protocol and variant, domain
/// servers with their resolved address, ShadowTLS with a 2022 and an AEAD inner method, WireGuard with reserved bytes,
/// a pre-shared key and two local addresses, Hysteria2 with obfuscation and port hopping, a confirmed insecure Trojan),
/// alone and all together, in both modes, with and without programs.
#[test]
#[cfg_attr(not(qz_sing_box), ignore = "QZ_SING_BOX is not set")]
fn node_module_lines_pass_sing_box_check() {
    let all = all_sample_lines();
    for line in &all {
        for mode in [Hot, Single] {
            let mut o = options(&line.tag, mode, Set::All);
            o.lines = vec![line.clone()];
            accepted(&with_rules(o), &format!("{} {mode:?}", line.tag));
        }
    }
    let mut mixed = lines(Set::All);
    mixed.extend(all.clone());
    let routes = vec![
        ProgramRoute::line("game.exe", "exit-wg2"),
        ProgramRoute::line("tool.exe", "exit-hy2-hop"),
        ProgramRoute::line("向日葵 15.exe", "exit-stlsaead"),
    ];
    for selected in [
        "exit-vless",
        "exit-hy2-obfs",
        "exit-stls22",
        "exit-wg2",
        "exit-ovpn",
    ] {
        for mode in [Hot, Single] {
            for with_programs in [false, true] {
                let mut o = options_with(
                    selected,
                    mode,
                    Set::All,
                    if with_programs {
                        direct_programs()
                    } else {
                        vec![]
                    },
                );
                o.lines = mixed.clone();
                if with_programs {
                    o.program_routes = routes.clone();
                }
                accepted(
                    &with_rules(o),
                    &format!("mixed {selected} {mode:?} programs {with_programs}"),
                );
            }
        }
    }
}

/// Blocked programs (the reject rule by process name with `no_drop`) next to programs sent through lines, and both program
/// lists at their limit of 256, every fourth routed program blocked, in both modes.
#[test]
#[cfg_attr(not(qz_sing_box), ignore = "QZ_SING_BOX is not set")]
fn blocked_programs_and_full_program_lists() {
    use qz_config::constants::MAX_PROGRAMS;
    let routes = vec![
        ProgramRoute::line("game.exe", HY2),
        ProgramRoute::blocked("tool.exe"),
        ProgramRoute::blocked("向日葵 15.exe"),
    ];
    let many = |prefix: &str| -> Vec<String> {
        (0..MAX_PROGRAMS)
            .map(|i| format!("{prefix}{i}.exe"))
            .collect()
    };
    for selected in [WG, STLS, "exit-tuic"] {
        for mode in [Hot, Single] {
            let mut o = options_with(selected, mode, Set::All, direct_programs());
            o.lines = mixed_lines();
            o.program_routes = routes.clone();
            accepted(
                &with_rules(o.clone()),
                &format!("blocked {selected} {mode:?}"),
            );
            o.program_routes = vec![ProgramRoute::blocked("tool.exe")];
            accepted(
                &with_rules(o.clone()),
                &format!("blocked only {selected} {mode:?}"),
            );

            let lines = mixed_lines();
            o.direct_programs = many("direct-");
            o.program_routes = many("routed-")
                .into_iter()
                .enumerate()
                .map(|(i, p)| {
                    if i % 4 == 0 {
                        ProgramRoute::blocked(p)
                    } else {
                        ProgramRoute::line(p, lines[i % lines.len()].tag.clone())
                    }
                })
                .collect();
            accepted(&with_rules(o), &format!("full lists {selected} {mode:?}"));
        }
    }
}
