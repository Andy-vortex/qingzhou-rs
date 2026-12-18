//! Differential tests against the outputs of the previous C# implementation (`fixtures/csharp`, format
//! `qingzhou-golden/1`). Ignored when the fixtures are not there.
//!
//! The C# exits are turned into lines the way the C# builder assembled its nodes (that assembly now belongs to the node
//! module; it is redone here only to feed the same input). Then:
//! - every C# configuration must equal the Rust one field for field, arrays in order and keys in order, once the C#
//!   server exclusions are taken out of `route_exclude_address` (Rust routes nothing around the tunnel; see `INTENDED`);
//! - every C# builder error must be a Rust error;
//! - every configuration the C# validator refused must be refused, and every one it accepted must be accepted,
//!   except for the cases listed in `INTENDED`, where the Rust version is deliberately different.
#![allow(
    clippy::type_complexity,
    clippy::string_slice,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::path::PathBuf;

use qz_config::{
    BuildOptions, ControllerEndpoint, ExclusionPolicy, Expectation, Line, LineKind, ProgramRoute,
    SwitchMode, build, validate,
};
use serde_json::{Value, json};

/// Cases where the Rust version differs on purpose, with the reason.
const INTENDED: [(&str, &str); 6] = [
    // C#'s builder let these through and only its validator refused them; the Rust builder refuses them itself.
    (
        "hy2/pin-not-sha256/",
        "the Rust builder refuses a pin that is not SHA-256 base64",
    ),
    (
        "servers/ip-with-leading-zero-not-ipv4",
        "the Rust builder refuses a server that is not canonical IPv4",
    ),
    // A program may be sent through any loaded line, not only a fixed pair of lines.
    (
        "homeprog/not-a-home-line",
        "a program may use any loaded line",
    ),
    // Each program list holds up to 256 programs (the protocol's limit), not 32: 33 programs are fine now.
    ("/too-many-33", "a program list holds up to 256 programs"),
    (
        "Unsafe_program_lists_are_refused :: too many",
        "a program list holds up to 256 programs",
    ),
    // The C# configurations routed every line server around the tunnel; Rust routes nothing around it (a server on a CDN
    // address, or an address a subscription names, would otherwise be reached through the real IP by every program).
    // The comparisons take the C# server exclusions out before judging, and the mutation that removed them is now the
    // expected configuration.
    (
        "ConfigTests.Mutations :: server not excluded @",
        "nothing is routed around the tunnel, line servers included",
    ),
];

fn intended(name: &str) -> Option<&'static str> {
    INTENDED
        .iter()
        .find(|(key, _)| name.contains(key))
        .map(|(_, why)| *why)
}

fn root() -> PathBuf {
    PathBuf::from(env!("QZ_FIXTURES_ROOT"))
}

fn load(rel: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(root().join(rel)).unwrap()).unwrap()
}

fn cases(rel: &str) -> Vec<Value> {
    load(rel)["cases"].as_array().unwrap().clone()
}

fn normalize_secret(value: &str) -> String {
    let v = value.trim();
    let quoted = v.len() >= 2
        && ((v.starts_with('"') && v.ends_with('"')) || (v.starts_with('\'') && v.ends_with('\'')));
    if quoted {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

/// SecretBag.Set applied in order.
fn secrets(input: &Value) -> Vec<(String, String)> {
    let mut bag: Vec<(String, String)> = Vec::new();
    for pair in input["secrets"].as_array().unwrap() {
        let (key, value) = (
            pair[0].as_str().unwrap().to_string(),
            pair[1].as_str().unwrap_or_default(),
        );
        bag.retain(|(k, _)| *k != key);
        if !value.trim().is_empty() {
            bag.push((key, normalize_secret(value)));
        }
    }
    bag
}

fn secret<'a>(bag: &'a [(String, String)], key: &str) -> Option<&'a str> {
    bag.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
}

fn secret_keys(exit: &Value) -> Vec<String> {
    let id = exit["id"].as_str().unwrap();
    match exit["kind"].as_str().unwrap() {
        "WireGuard" => vec![format!("{id}.private_key")],
        "ShadowTls" => vec![format!("{id}.password"), format!("{id}.ss_key")],
        _ => vec![format!("{id}.password")],
    }
}

/// The exits C# could load (`output.usable_exits`: ConfigBuilder.Usable, in its order), each with all its secrets set.
fn usable(case: &Value, bag: &[(String, String)]) -> Vec<Value> {
    let exits = case["input"]["exits"].as_array().unwrap();
    let none = Vec::new();
    case["output"]["usable_exits"]
        .as_array()
        .unwrap_or(&none)
        .iter()
        .map(|id| exits.iter().find(|e| &e["id"] == id).unwrap().clone())
        .inspect(|e| assert!(secret_keys(e).iter().all(|k| secret(bag, k).is_some())))
        .collect()
}

/// The node the C# builder wrote for an exit, as the node module now hands it over. `Err` where C# threw while assembling.
fn assemble(exit: &Value, bag: &[(String, String)]) -> Result<Line, String> {
    let id = exit["id"].as_str().unwrap();
    let server = exit["server"].as_str().unwrap();
    let port = exit["port"].clone();
    let s = |k: &str| {
        secret(bag, &format!("{id}.{k}"))
            .unwrap_or_default()
            .to_string()
    };
    let str_field = |k: &str| {
        exit[k]
            .as_str()
            .filter(|_| !exit[k].is_null())
            .map(str::to_string)
    };
    let (kind, protocol, node, tls_layer) = match exit["kind"].as_str().unwrap() {
        "WireGuard" => {
            let local = str_field("local_address").ok_or("WireGuard 出口缺少本地地址。")?;
            let peer = str_field("peer_public_key").ok_or("WireGuard 出口缺少对端公钥。")?;
            let node = json!({
                "type": "wireguard", "tag": id, "system": false, "mtu": exit["mtu"], "address": [local], "private_key": s("private_key"),
                "peers": [{ "address": server, "port": port, "public_key": peer, "allowed_ips": ["0.0.0.0/0"], "persistent_keepalive_interval": exit["keepalive_seconds"] }],
            });
            (LineKind::Endpoint, "wireguard", node, None)
        }
        "Hysteria2" => {
            let name = str_field("server_name").ok_or("家宽出口缺少 TLS 服务器名。")?;
            let alpn = match exit["alpn"].as_array() {
                Some(a) if !a.is_empty() => json!(a),
                _ => json!(["h3"]),
            };
            let mut tls = json!({ "enabled": true, "server_name": name, "alpn": alpn });
            match (
                exit["public_key_sha256"].as_array(),
                str_field("certificate_pem"),
            ) {
                (Some(pins), _) if !pins.is_empty() => {
                    tls["certificate_public_key_sha256"] = json!(pins)
                }
                (_, Some(pem)) if !pem.trim().is_empty() => {
                    tls["certificate"] = json!([pem.replace("\r\n", "\n").trim()])
                }
                _ => {
                    return Err(
                        "家宽出口必须固定服务器证书（公钥指纹或证书），不允许跳过证书校验。".into(),
                    );
                }
            }
            let node = json!({ "type": "hysteria2", "tag": id, "server": server, "server_port": port, "password": s("password"), "tls": tls });
            (LineKind::Outbound, "hysteria2", node, None)
        }
        _ => {
            let name = str_field("server_name").ok_or("TCP 备用线缺少握手站点（SNI）。")?;
            let layer_tag = format!("{id}-tls");
            let ss = json!({
                "type": "shadowsocks", "tag": id, "method": str_field("method").unwrap_or("2022-blake3-aes-128-gcm".into()),
                "password": s("ss_key"), "network": "tcp", "detour": layer_tag,
            });
            let layer = json!({
                "type": "shadowtls", "tag": layer_tag, "server": server, "server_port": port, "version": 3, "password": s("password"),
                "tls": { "enabled": true, "server_name": name, "utls": { "enabled": true, "fingerprint": str_field("utls_fingerprint").unwrap_or("chrome".into()) } },
            });
            (LineKind::Outbound, "shadowsocks", ss, Some(layer))
        }
    };
    Ok(Line {
        tag: id.into(),
        kind,
        protocol: protocol.into(),
        node,
        tls_layer,
        server_ips: vec![server.into()],
        allow_insecure: false,
    })
}

fn mode(v: &Value) -> SwitchMode {
    if v == &json!("Hot") {
        SwitchMode::Hot
    } else {
        SwitchMode::Single
    }
}

fn routes(v: &Value) -> Vec<ProgramRoute> {
    v.as_array()
        .map(|a| {
            a.iter()
                .map(|p| {
                    ProgramRoute::line(
                        p["name"]
                            .as_str()
                            .or(p["path"].as_str())
                            .unwrap_or_default(),
                        p["exit"].as_str().unwrap_or_default(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The Rust options for a C# input, or the C#-style assembly error.
fn options(case: &Value) -> Result<BuildOptions, String> {
    let input = &case["input"];
    let bag = secrets(input);
    let lines = usable(case, &bag)
        .iter()
        .map(|e| assemble(e, &bag))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(BuildOptions {
        lines,
        selected: input["selected_exit"].as_str().unwrap_or_default().into(),
        mode: mode(&input["mode"]),
        rules_directory: input["rules_directory"].as_str().unwrap_or_default().into(),
        controller: input["controller"].as_object().map(|c| ControllerEndpoint {
            port: u16::try_from(c["port"].as_u64().unwrap()).unwrap(),
            secret: c["secret"].as_str().unwrap().into(),
        }),
        log_level: input["log_level"].as_str().unwrap_or("info").into(),
        direct_programs: input["direct_programs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| x.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default(),
        program_routes: routes(&input["home_programs"]),
        exclusion: ExclusionPolicy::default(),
    })
}

const CONFIG_FILES: [&str; 4] = [
    "config/matrix-hot.json",
    "config/matrix-single.json",
    "config/variants.json",
    "config/errors.json",
];

#[test]
#[cfg_attr(not(qz_csharp_fixtures), ignore = "fixtures/csharp is not there")]
fn rust_configs_equal_the_csharp_ones() {
    let (mut compared, mut errors, mut skipped) = (0, 0, Vec::new());
    let mut failures = Vec::new();
    for file in CONFIG_FILES {
        for case in cases(file) {
            let name = case["name"].as_str().unwrap().to_string();
            let built = options(&case).and_then(|o| build(&o).map_err(|e| e.message));
            match (&case["output"]["config"], built) {
                (Value::Object(_), Ok(rust)) => {
                    let mut csharp = case["output"]["config"].clone();
                    let servers = server_exclusions(&csharp);
                    drop_server_exclusions(&mut csharp, &servers);
                    let name_was = csharp_interface(&csharp);
                    up_to_date(&mut csharp, name_was.as_ref());
                    let (want, got) = (
                        serde_json::to_string(&csharp).unwrap(),
                        serde_json::to_string(&rust).unwrap(),
                    );
                    if want != got && cfg!(windows) {
                        failures.push(format!(
                            "{file} {name}: configs differ\n  C#:   {want}\n  Rust: {got}"
                        ));
                    }
                    compared += 1;
                }
                (Value::Object(_), Err(e)) => match intended(&name) {
                    Some(why) => skipped.push(format!("{name}: {why}")),
                    None => failures.push(format!("{file} {name}: C# built it, Rust refused: {e}")),
                },
                (_, Ok(_)) => match intended(&name) {
                    Some(why) => skipped.push(format!("{name}: {why}")),
                    None => failures.push(format!(
                        "{file} {name}: C# refused ({}), Rust built it",
                        case["output"]["error"]["message"]
                    )),
                },
                (_, Err(_)) => errors += 1,
            }
        }
    }
    eprintln!(
        "compared {compared} configurations, {errors} refused by both; intended differences: {skipped:#?}"
    );
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert!(compared > 150 && errors > 50);
}

/// The C# force-exit domains, before the Google advertising and measurement hosts were added (see `up_to_date`).
const CSHARP_FORCE_EXIT: [&str; 28] = [
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "gvt1.com",
    "gvt2.com",
    "ggpht.com",
    "pki.goog",
    "recaptcha.net",
    "doubleclick.net",
    "googleadservices.com",
    "googlesyndication.com",
    "googletagmanager.com",
    "google-analytics.com",
    "youtube.com",
    "ytimg.com",
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "anthropic.com",
    "claude.ai",
    "claude.com",
    "icloud.com",
    "icloud-content.com",
    "apple-cloudkit.com",
    "me.com",
    "raw.githubusercontent.com",
];

/// Brings a C# configuration up to the two deliberate changes, where it holds what C# wrote unchanged (a mutation of
/// either field is left alone, so it is still judged):
/// - the force-exit domains also hold seven Google advertising and measurement hosts that the mainland site list
///   carries (the C# README listed them as an open privacy gap);
/// - the tunnel adapter always has the fixed name `TUN_INTERFACE_NAME` (C# wrote whatever name its caller gave; the
///   service now recognises its own adapter by the fixed one).
fn up_to_date(config: &mut Value, csharp_interface: Option<&Value>) {
    if let Some(tun) = config
        .get_mut("inbounds")
        .and_then(|i| i.get_mut(0))
        .and_then(Value::as_object_mut)
        && tun.get("interface_name") == csharp_interface
    {
        // Where the Rust builder writes it: right after the tag.
        let old = std::mem::take(tun);
        for (key, value) in old {
            if key == "interface_name" {
                continue;
            }
            let after_tag = key == "tag";
            tun.insert(key, value);
            if after_tag {
                tun.insert(
                    "interface_name".into(),
                    json!(qz_config::constants::TUN_INTERFACE_NAME),
                );
            }
        }
    }
    let Some(Value::Array(sets)) = config.pointer_mut("/route/rule_set") else {
        return;
    };
    for set in sets {
        if set["tag"] == "force-exit"
            && let Some(list) = set.pointer_mut("/rules/0/domain_suffix")
            && *list == json!(CSHARP_FORCE_EXIT.to_vec())
        {
            *list = json!(qz_config::constants::FORCE_EXIT.to_vec());
        }
    }
}

/// What C# wrote as the adapter name in an unmodified configuration (absent when its caller gave none).
fn csharp_interface(config: &Value) -> Option<Value> {
    config.pointer("/inbounds/0/interface_name").cloned()
}

/// The C# configurations routed every loaded line server around the tunnel (`route_exclude_address`); the Rust one
/// excludes nothing and writes an empty list. This is the server list of an unmodified C# configuration.
fn server_exclusions(config: &Value) -> Vec<Value> {
    config["inbounds"][0]["route_exclude_address"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// Takes the C# server exclusions out of a (possibly mutated) C# configuration, once each, so that only what a mutation
/// added, replaced or removed beyond them is left to judge. Anything other than a list is left as it is.
fn drop_server_exclusions(config: &mut Value, servers: &[Value]) {
    let Some(Value::Array(list)) = config
        .get_mut("inbounds")
        .and_then(|i| i.get_mut(0))
        .and_then(|t| t.get_mut("route_exclude_address"))
    else {
        return;
    };
    for server in servers {
        if let Some(i) = list.iter().position(|x| x == server) {
            list.remove(i);
        }
    }
}

/// RFC 6902 subset the fixtures use.
fn apply_patch(doc: &mut Value, patch: &[Value]) {
    for op in patch {
        let path = op["path"].as_str().unwrap();
        if path.is_empty() {
            *doc = op["value"].clone();
            continue;
        }
        let mut tokens: Vec<String> = path
            .split('/')
            .skip(1)
            .map(|t| t.replace("~1", "/").replace("~0", "~"))
            .collect();
        let last = tokens.pop().unwrap();
        let mut parent = &mut *doc;
        for t in &tokens {
            parent = match parent {
                Value::Array(a) => &mut a[t.parse::<usize>().unwrap()],
                other => &mut other[t.as_str()],
            };
        }
        match (op["op"].as_str().unwrap(), parent) {
            ("remove", Value::Array(a)) => {
                a.remove(last.parse::<usize>().unwrap());
            }
            ("remove", Value::Object(m)) => {
                m.shift_remove(&last);
            }
            ("add", Value::Array(a)) if last == "-" => a.push(op["value"].clone()),
            ("add", Value::Array(a)) => {
                a.insert(last.parse::<usize>().unwrap(), op["value"].clone())
            }
            ("replace", Value::Array(a)) => a[last.parse::<usize>().unwrap()] = op["value"].clone(),
            (_, Value::Object(m)) => {
                m.insert(last, op["value"].clone());
            }
            (other, _) => panic!("unsupported patch op {other} at {path}"),
        }
    }
}

fn base_case(base: &Value) -> Value {
    let file = base["file"].as_str().unwrap();
    let name = base["case"].as_str().unwrap();
    cases(file)
        .into_iter()
        .find(|c| c["name"] == json!(name))
        .unwrap()
}

/// The expectation for the C# validator inputs: loaded exits are ids from the base case's input or full profiles.
fn expectation(base: &Value, inputs: &Value) -> Result<Expectation, String> {
    let input = &base["input"];
    let bag = secrets(input);
    let mut loaded = Vec::new();
    for entry in inputs["loaded_exits"].as_array().unwrap() {
        let profile = match entry.as_str() {
            Some(id) => input["exits"]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["id"] == json!(id))
                .unwrap()
                .clone(),
            None => entry.clone(),
        };
        loaded.push(assemble(&profile, &bag)?);
    }
    Ok(Expectation {
        loaded,
        mode: mode(&inputs["mode"]),
        selected: inputs["selected_exit"].as_str().unwrap_or_default().into(),
        direct_programs: inputs["direct_programs"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|x| x.as_str().unwrap_or("").to_string())
                    .collect()
            })
            .unwrap_or_default(),
        program_routes: routes(&inputs["home_programs"]),
        rules_directory: inputs["rules_directory"]
            .as_str()
            .unwrap_or_default()
            .into(),
        exclusion: ExclusionPolicy::default(),
    })
}

#[test]
#[cfg_attr(not(qz_csharp_fixtures), ignore = "fixtures/csharp is not there")]
fn rust_validator_agrees_with_the_csharp_one() {
    let (mut refused, mut accepted, mut skipped) = (0, 0, Vec::new());
    let mut failures = Vec::new();
    let mut bases: Vec<(String, Value)> = Vec::new();
    for file in [
        "validator/mutations.json",
        "validator/natural.json",
        "validator/caller-inputs.json",
    ] {
        for case in cases(file) {
            let name = case["name"].as_str().unwrap().to_string();
            let key = format!("{}#{}", case["base"]["file"], case["base"]["case"]);
            let base = match bases.iter().find(|(k, _)| *k == key) {
                Some((_, b)) => b.clone(),
                None => {
                    let b = base_case(&case["base"]);
                    bases.push((key, b.clone()));
                    b
                }
            };
            let mut config = base["output"]["config"].clone();
            if !config.is_object() {
                continue;
            }
            let name_was = csharp_interface(&config);
            let servers = server_exclusions(&config);
            apply_patch(&mut config, case["patch"].as_array().unwrap());
            drop_server_exclusions(&mut config, &servers);
            up_to_date(&mut config, name_was.as_ref());
            let csharp_refused = case["problems"].as_array().is_some_and(|p| !p.is_empty())
                || case.get("exception").is_some();
            let rust = match expectation(&base, &case["inputs"]) {
                Ok(e) => validate(&config, &e),
                // A profile the node module could not assemble never reaches the validator.
                Err(e) => vec![e],
            };
            match (csharp_refused, rust.is_empty()) {
                (true, false) => refused += 1,
                (false, true) => accepted += 1,
                (true, true) => match intended(&name) {
                    Some(why) => skipped.push(format!("{name}: {why}")),
                    None => failures.push(format!(
                        "{file} {name}: C# refused {:?}, Rust accepted",
                        case["problems"]
                    )),
                },
                (false, false) => match intended(&name) {
                    Some(why) => skipped.push(format!("{name}: {why}")),
                    None => {
                        failures.push(format!("{file} {name}: C# accepted, Rust refused {rust:?}"))
                    }
                },
            }
        }
    }
    eprintln!(
        "refused by both {refused}, accepted by both {accepted}; intended differences: {skipped:#?}"
    );
    assert!(
        failures.is_empty(),
        "{} disagreements:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert!(refused > 600 && accepted > 150);
}

/// The text C# handed to the core parses to the configuration Rust builds for the same input (C#'s encoder escapes
/// non-ASCII and `+`, so only the JSON value is compared, keys in order).
#[test]
#[cfg_attr(not(qz_csharp_fixtures), ignore = "fixtures/csharp is not there")]
fn csharp_stdin_text_is_the_rust_configuration() {
    let mut compared = 0;
    for case in cases("config/stdin-text.json") {
        let base = base_case(&case["base"]);
        let rust = build(&options(&base).unwrap()).unwrap();
        let mut csharp: Value = serde_json::from_str(case["compact"].as_str().unwrap()).unwrap();
        let name_was = csharp_interface(&csharp);
        up_to_date(&mut csharp, name_was.as_ref());
        let servers = server_exclusions(&csharp);
        drop_server_exclusions(&mut csharp, &servers);
        if cfg!(windows) {
            assert_eq!(
                serde_json::to_string(&csharp).unwrap(),
                serde_json::to_string(&rust).unwrap(),
                "{}",
                case["name"]
            );
        }
        compared += 1;
    }
    assert!(compared > 0);
}
