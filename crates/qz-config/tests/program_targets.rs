//! Program routes with a blocked target, the program list limits, the routing pre-check and the inverse of `line_tag`.
#![allow(
    clippy::type_complexity,
    clippy::string_slice,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use common::*;
use qz_config::constants::{LINE_TAG_PREFIX, MAX_PROGRAMS, RESERVED_TAGS};
use qz_config::{
    BuildOptions, Expectation, ProgramRoute, ProgramTarget, SwitchMode, build, build_and_emit,
    check_routing, line_id_of_tag, line_tag, loaded_lines, validate,
};
use serde_json::{Value, json};

use SwitchMode::{Hot, Single};

fn with_routes(selected: &str, mode: SwitchMode, routes: Vec<ProgramRoute>) -> BuildOptions {
    let mut o = options_with(selected, mode, Set::All, direct_programs());
    o.lines = mixed_lines();
    o.program_routes = routes;
    o
}

fn sample_routes() -> Vec<ProgramRoute> {
    vec![
        ProgramRoute::line("game.exe", HY2),
        ProgramRoute::blocked("tool.exe"),
        ProgramRoute::line("chat.exe", "exit-vless"),
        ProgramRoute::blocked("向日葵 15.exe"),
    ]
}

fn blocked_rule() -> Value {
    json!({ "process_name": ["tool.exe", "向日葵 15.exe"], "action": "reject", "no_drop": true })
}

fn problems(c: &Value, o: &BuildOptions) -> Vec<String> {
    validate(c, &Expectation::for_options(o))
}

const BLOCKED_SLOT: &str = "断网程序的拒绝规则必须恰好一条、原样（带 no_drop: true），紧跟在 IPv6 拒绝之后，程序名与设置里的完全一致";

#[test]
fn constructors_and_accessors() {
    let through = ProgramRoute::line("game.exe", HY2);
    assert_eq!(through.target, ProgramTarget::Line(HY2.into()));
    assert_eq!(through.line_tag(), Some(HY2));
    assert!(!through.is_blocked());
    let blocked = ProgramRoute::blocked("tool.exe");
    assert_eq!(blocked.program, "tool.exe");
    assert_eq!(blocked.target, ProgramTarget::Blocked);
    assert_eq!(blocked.line_tag(), None);
    assert!(blocked.is_blocked());
}

#[test]
fn blocked_programs_are_refused_right_after_the_ipv6_reject() {
    for selected in [WG, "exit-tuic", STLS] {
        for mode in [Hot, Single] {
            let o = with_routes(selected, mode, sample_routes());
            let c = build_ok(&o);
            let rules = rules_ref(&c);
            let v6 = v6_index(&c);
            assert_eq!(rules[v6 + 1], blocked_rule(), "{selected} {mode:?}");
            assert_eq!(sniff_index(&c), v6 + 2);
            assert_eq!(lan_index(&c), v6 + 3);
            // One reject rule for all blocked programs, the line routes stay where they were.
            let process_rules: Vec<&Value> = rules
                .iter()
                .filter(|r| r.get("process_name").is_some())
                .collect();
            assert_eq!(process_rules.len(), 1 + 1 + 2, "{selected} {mode:?}");
            assert!(rules.contains(
                &json!({ "process_name": ["game.exe"], "action": "route", "outbound": HY2 })
            ));
            assert!(rules.contains(&json!({ "process_name": ["chat.exe"], "action": "route", "outbound": "exit-vless" })));
            assert_eq!(
                problems(&c, &o),
                Vec::<String>::new(),
                "{selected} {mode:?}"
            );
            build_and_emit(&o).unwrap();
        }
    }
}

#[test]
fn only_blocked_programs_and_no_rule_without_them() {
    let o = with_routes(WG, Hot, vec![ProgramRoute::blocked("tool.exe")]);
    let c = build_ok(&o);
    let v6 = v6_index(&c);
    assert_eq!(
        rules_ref(&c)[v6 + 1],
        json!({ "process_name": ["tool.exe"], "action": "reject", "no_drop": true })
    );
    assert!(problems(&c, &o).is_empty());

    let plain = build_ok(&with_routes(WG, Hot, vec![]));
    assert!(
        !rules_ref(&plain)
            .iter()
            .any(|r| r.get("action") == Some(&json!("reject")) && r.get("process_name").is_some())
    );
    assert_eq!(sniff_index(&plain), v6_index(&plain) + 1);
}

#[test]
fn a_blocked_program_loads_no_line() {
    let o = with_routes(STLS, Single, vec![ProgramRoute::blocked("tool.exe")]);
    let loaded = loaded_lines(&o.lines, o.mode, &o.selected, &o.program_routes);
    let tags: Vec<&str> = loaded.iter().map(|l| l.tag.as_str()).collect();
    assert_eq!(tags, [STLS]);
    let c = build_ok(&o);
    assert!(problems(&c, &o).is_empty());
}

#[test]
fn the_builder_refuses_bad_blocked_programs() {
    let cases: Vec<(&str, Vec<String>, Vec<ProgramRoute>, &str)> = vec![
        (
            "also direct",
            vec!["tool.exe".into()],
            vec![ProgramRoute::blocked("tool.exe")],
            "“tool.exe”同时在直连程序和指定线路的程序里，请在设置页移除其中一个。",
        ),
        (
            "Qingzhou's service",
            vec![],
            vec![ProgramRoute::blocked("QingzhouService.exe")],
            "指定线路的程序“QingzhouService.exe”必须是 .exe 程序名（不带文件夹），且不能是轻舟或 sing-box 自己。请在设置页移除。",
        ),
        (
            "a shared host",
            vec![],
            vec![ProgramRoute::blocked("svchost.exe")],
            "指定线路的程序“svchost.exe”不能是共享宿主或脚本解释器（svchost.exe、cmd.exe、powershell.exe、python.exe 等）。请在设置页移除。",
        ),
        (
            "blocked and routed at once",
            vec![],
            vec![
                ProgramRoute::blocked("tool.exe"),
                ProgramRoute::line("tool.exe", HY2),
            ],
            "指定线路的程序不能重复，最多 256 个。",
        ),
    ];
    for (name, direct, routes, message) in cases {
        let mut o = with_routes(WG, Hot, routes);
        o.direct_programs = direct;
        let err = build(&o).expect_err(name);
        assert_eq!(err.message, message, "{name}");
    }
}

#[test]
fn the_validator_pins_the_blocked_rule() {
    let o = with_routes(WG, Hot, sample_routes());
    let base = build_ok(&o);
    let mutations: Vec<(&str, Box<dyn Fn(&mut Value)>)> = vec![
        (
            "removed",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c).remove(i);
            }),
        ),
        (
            "moved after the LAN rule",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                let lan = lan_index(c);
                move_rule(c, i, lan);
            }),
        ),
        (
            "one program dropped",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c)[i]["process_name"] = json!(["tool.exe"]);
            }),
        ),
        (
            "another program added",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c)[i]["process_name"] = json!(["tool.exe", "向日葵 15.exe", "other.exe"]);
            }),
        ),
        (
            "without no_drop",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                remove_key(&mut rules(c)[i], "no_drop");
            }),
        ),
        (
            "narrowed to one port",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c)[i]["port"] = json!([443]);
            }),
        ),
        (
            "inverted",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c)[i]["invert"] = json!(true);
            }),
        ),
        (
            "turned into a direct route",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c)[i] = json!({ "process_name": ["tool.exe", "向日葵 15.exe"], "action": "route", "outbound": "direct" });
            }),
        ),
        (
            "turned into a route through the selected line",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c)[i] = json!({ "process_name": ["tool.exe", "向日葵 15.exe"], "action": "route", "outbound": "exit" });
            }),
        ),
        (
            "a second copy before the sniff",
            Box::new(|c| {
                let i = v6_index(c) + 1;
                rules(c).insert(i, blocked_rule());
            }),
        ),
    ];
    for (name, mutate) in mutations {
        let mut c = base.clone();
        mutate(&mut c);
        let found = problems(&c, &o);
        assert!(!found.is_empty(), "{name}: accepted");
    }
    // The exact wording for the plain cases.
    let mut c = base.clone();
    let i = v6_index(&c) + 1;
    rules(&mut c).remove(i);
    assert!(problems(&c, &o).contains(&BLOCKED_SLOT.to_string()));
}

#[test]
fn the_validator_refuses_a_blocked_rule_nobody_asked_for() {
    // The settings send tool.exe through a line; the configuration blocks it instead.
    let o = with_routes(WG, Hot, vec![ProgramRoute::line("tool.exe", HY2)]);
    let blocked = with_routes(WG, Hot, vec![ProgramRoute::blocked("tool.exe")]);
    let c = build_ok(&blocked);
    assert!(!problems(&c, &o).is_empty());
    // And the other way round: settings that block it, a configuration that routes it.
    let routed = build_ok(&o);
    assert!(!problems(&routed, &blocked).is_empty());
    // A reject rule for a program with no route at all.
    let plain = with_routes(WG, Hot, vec![]);
    let mut c = build_ok(&plain);
    let i = v6_index(&c) + 1;
    rules(&mut c).insert(
        i,
        json!({ "process_name": ["tool.exe"], "action": "reject", "no_drop": true }),
    );
    assert!(!problems(&c, &plain).is_empty());
}

fn many(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}{i}.exe")).collect()
}

/// `MAX_PROGRAMS` direct programs and as many routed ones (every fourth blocked), spread over the mixed lines.
pub fn full_lists(selected: &str, mode: SwitchMode) -> BuildOptions {
    let lines = mixed_lines();
    let routes = many("routed-", MAX_PROGRAMS)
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
    let mut o = with_routes(selected, mode, routes);
    o.direct_programs = many("direct-", MAX_PROGRAMS);
    o
}

#[test]
fn full_program_lists_build_and_validate() {
    assert_eq!(MAX_PROGRAMS, 256);
    for (selected, mode) in [(WG, Hot), (STLS, Single), ("exit-tuic", Single)] {
        let o = full_lists(selected, mode);
        let c = build_ok(&o);
        assert_eq!(
            problems(&c, &o),
            Vec::<String>::new(),
            "{selected} {mode:?}"
        );
        build_and_emit(&o).unwrap();
        let v6 = v6_index(&c);
        assert_eq!(
            rules_ref(&c)[v6 + 1]["process_name"]
                .as_array()
                .unwrap()
                .len(),
            MAX_PROGRAMS / 4
        );
    }
}

#[test]
fn one_program_too_many_is_refused() {
    let mut direct = full_lists(WG, Hot);
    direct.direct_programs.push("direct-extra.exe".into());
    assert_eq!(
        build(&direct).unwrap_err().message,
        "直连程序不能重复，最多 256 个。"
    );
    let mut routed = full_lists(WG, Hot);
    routed
        .program_routes
        .push(ProgramRoute::blocked("routed-extra.exe"));
    assert_eq!(
        build(&routed).unwrap_err().message,
        "指定线路的程序不能重复，最多 256 个。"
    );
    // The validator refuses the same lists in its expectation, whatever the configuration holds.
    let c = build_ok(&full_lists(WG, Hot));
    let found = problems(&c, &direct);
    assert!(found.iter().any(|p| p.contains("最多 256 个")), "{found:?}");
    let found = problems(&c, &routed);
    assert!(found.iter().any(|p| p.contains("最多 256 个")), "{found:?}");
}

// ---------------------------------------------------------------- the routing pre-check

#[test]
fn check_routing_matches_the_builder() {
    let cases: Vec<(&str, Vec<String>, Vec<ProgramRoute>)> = vec![
        (
            "direct: full path",
            vec![r"X:\AweSun\AweSun.exe".into()],
            vec![],
        ),
        ("direct: not an exe", vec!["AweSun.dll".into()], vec![]),
        ("direct: empty", vec![String::new()], vec![]),
        ("direct: Qingzhou", vec!["Qingzhou.exe".into()], vec![]),
        ("direct: the core", vec!["SING-BOX.EXE".into()], vec![]),
        ("direct: AweSun part", vec!["ssh.exe".into()], vec![]),
        ("direct: shared host", vec!["cmd.exe".into()], vec![]),
        (
            "direct: duplicate",
            vec!["a.exe".into(), "a.exe".into()],
            vec![],
        ),
        ("direct: too many", many("d", MAX_PROGRAMS + 1), vec![]),
        (
            "routed: full path",
            vec![],
            vec![ProgramRoute::line(r"X:\a.exe", HY2)],
        ),
        ("routed: empty", vec![], vec![ProgramRoute::blocked("")]),
        (
            "routed: service",
            vec![],
            vec![ProgramRoute::blocked("QingzhouService.exe")],
        ),
        (
            "routed: AweSun part",
            vec![],
            vec![ProgramRoute::line("rdp.exe", HY2)],
        ),
        (
            "routed: interpreter",
            vec![],
            vec![ProgramRoute::blocked("python.exe")],
        ),
        (
            "routed: duplicate",
            vec![],
            vec![
                ProgramRoute::line("a.exe", HY2),
                ProgramRoute::line("a.exe", WG),
            ],
        ),
        (
            "routed: too many",
            vec![],
            many("r", MAX_PROGRAMS + 1)
                .into_iter()
                .map(ProgramRoute::blocked)
                .collect(),
        ),
        (
            "on both lists",
            vec!["a.exe".into()],
            vec![ProgramRoute::line("a.exe", HY2)],
        ),
        (
            "on both lists, blocked",
            vec!["b.exe".into(), "a.exe".into()],
            vec![ProgramRoute::blocked("a.exe")],
        ),
        (
            "bad direct name and too many routed: the first problem wins",
            vec!["cmd.exe".into()],
            many("r", MAX_PROGRAMS + 1)
                .into_iter()
                .map(ProgramRoute::blocked)
                .collect(),
        ),
    ];
    for (name, direct, routes) in cases {
        let mut o = with_routes(WG, Hot, routes);
        o.direct_programs = direct;
        let built = build(&o).expect_err(name);
        let routed: Vec<String> = o.program_routes.iter().map(|r| r.program.clone()).collect();
        let checked = check_routing(&o.direct_programs, &routed).expect_err(name);
        assert_eq!(checked, built, "{name}");
    }
}

#[test]
fn check_routing_accepts_good_lists() {
    let full = full_lists(WG, Hot);
    let routed: Vec<String> = full
        .program_routes
        .iter()
        .map(|r| r.program.clone())
        .collect();
    for (direct, routed) in [
        (vec![], vec![]),
        (direct_programs(), vec![]),
        (vec![], vec!["tool.exe".to_string()]),
        (
            direct_programs(),
            vec!["tool.exe".into(), "向日葵 15.exe".into()],
        ),
        (full.direct_programs.clone(), routed),
    ] {
        assert_eq!(
            check_routing(&direct, &routed),
            Ok(()),
            "{direct:?} {routed:?}"
        );
    }
    // Lines are not its business: a route to a line that does not exist passes here and fails only in the builder.
    let o = with_routes(WG, Hot, vec![ProgramRoute::line("tool.exe", "exit-none")]);
    assert_eq!(
        check_routing(&o.direct_programs, &["tool.exe".into()]),
        Ok(())
    );
    assert_eq!(
        build(&o).unwrap_err().message,
        "指定线路的程序“tool.exe”选的线路（exit-none）不在已导入的线路里。"
    );
}

// ---------------------------------------------------------------- tag to line id

#[test]
fn line_id_of_tag_inverts_line_tag() {
    for id in ["a", "hk1", "abc-123", "exit-a", "0", &"x".repeat(32)] {
        let tag = line_tag(id).unwrap();
        assert_eq!(line_id_of_tag(&tag), Some(id), "{id}");
    }
    for word in RESERVED_TAGS {
        assert!(line_tag(word).is_err());
        assert_eq!(
            line_id_of_tag(&format!("{LINE_TAG_PREFIX}{word}")),
            None,
            "{word}"
        );
        assert_eq!(line_id_of_tag(word), None, "{word}");
    }
}

#[test]
fn line_id_of_tag_refuses_everything_else() {
    for tag in [
        "",
        "hk1",
        "direct",
        "exit",
        "exit-",
        "EXIT-hk1",
        "Exit-hk1",
        "exit-HK1",
        "exit-Hk1",
        "exit--hk1",
        "exit-hk1-",
        "exit-hk_1",
        "exit-hk 1",
        "exit-hk1-tls",
        " exit-hk1",
        "exit-hk1 ",
        "xexit-hk1",
    ] {
        assert_eq!(line_id_of_tag(tag), None, "{tag:?}");
    }
    // An id one character too long.
    let long = format!("{LINE_TAG_PREFIX}{}", "x".repeat(33));
    assert_eq!(line_id_of_tag(&long), None);
}

/// An OpenVPN line connects as soon as the core loads it, so hot mode loads only those in use.
#[test]
fn hot_mode_loads_an_openvpn_line_only_when_it_is_used() {
    const OVPN: &str = "exit-ovpn";
    const OTHER: &str = "exit-ovpn-tcp";
    let loaded = |o: &BuildOptions| -> Vec<String> {
        loaded_lines(&o.lines, o.mode, &o.selected, &o.program_routes)
            .iter()
            .map(|l| l.tag.clone())
            .filter(|t| t.starts_with(OVPN))
            .collect()
    };
    let with = |selected: &str, routes: Vec<ProgramRoute>| {
        let mut o = with_routes(selected, Hot, routes);
        o.lines.extend(
            all_sample_lines()
                .into_iter()
                .filter(|l| l.tag.starts_with(OVPN)),
        );
        o
    };
    for (selected, routes, want) in [
        (WG, vec![], vec![]),
        (OVPN, vec![], vec![OVPN]),
        (WG, vec![ProgramRoute::line("game.exe", OTHER)], vec![OTHER]),
        (
            OVPN,
            vec![ProgramRoute::line("game.exe", OTHER)],
            vec![OVPN, OTHER],
        ),
        (WG, vec![ProgramRoute::blocked("game.exe")], vec![]),
    ] {
        let o = with(selected, routes);
        assert_eq!(loaded(&o), want, "{selected}");
        let c = build_ok(&o);
        assert!(problems(&c, &o).is_empty());
        let text = c.to_string();
        for tag in [OVPN, OTHER, "exit-ovpn-v2"] {
            assert_eq!(
                text.contains(&format!("\"{tag}\"")),
                want.contains(&tag),
                "{selected} {tag}"
            );
        }
        // Everything that waits silently is still there to switch to.
        assert!(text.contains(&format!("\"{HY2}\"")));
    }
    // A single WireGuard line next to an unused OpenVPN line is alone in the core: it keeps its keepalive.
    let mut o = with(WG, vec![]);
    o.lines
        .retain(|l| l.tag == WG || l.tag.starts_with("exit-ovpn"));
    let c = build_ok(&o);
    assert_ne!(
        c["endpoints"][0]["peers"][0]["persistent_keepalive_interval"],
        json!(0)
    );
}
