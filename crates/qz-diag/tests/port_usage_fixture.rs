//! Port-exhaustion evidence against the outputs of the previous C# implementation
//! (`fixtures/csharp/policy/port-usage.json`, format `qingzhou-golden/1`): every case of every section is compared.
//! Returns early when the fixture is not there.
//!
//! Inputs are mapped as the fixture notes describe: rows are `[pid, port]` with the port in host order; a name lookup
//! that "throws" panics here (`summarize` counts a panic as unknown); a C# core PID that is negative or `null` has no
//! Rust PID and is passed as `None`; `event_data` is compared as serialised text so that the key order counts too; a
//! PID read from a table is compared as the signed int C# read.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;
use std::path::PathBuf;

use qz_diag::ports::{
    PortEventGate, PortEventThrottle, PortRow, PortSnapshot, ProgramPorts, TableLayout,
    program_name, rows, summarize, title, to_event_data,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// The cases of one section of `policy/port-usage.json`, or `None` when the file is missing.
fn section(name: &str) -> Option<Vec<Value>> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/csharp/policy/port-usage.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("{} is not there; skipped", path.display());
        return None;
    };
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["format"], "qingzhou-golden/1");
    let found = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .unwrap_or_else(|| panic!("section {name} missing"));
    Some(found["cases"].as_array().unwrap().clone())
}

fn port_rows(v: &Value) -> Vec<PortRow> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| PortRow {
            pid: u32::try_from(r[0].as_u64().unwrap()).unwrap(),
            port: u16::try_from(r[1].as_u64().unwrap()).unwrap(),
        })
        .collect()
}

fn program_json(p: &ProgramPorts) -> Value {
    json!({ "program": p.program, "udp": p.udp, "tcp": p.tcp })
}

/// The snapshot in the shape the fixture writes it.
fn snapshot_json(s: &PortSnapshot) -> Value {
    json!({
        "event_id": s.event_id,
        "udp": s.udp,
        "tcp": s.tcp,
        "udp_rows": s.udp_rows,
        "tcp_rows": s.tcp_rows,
        "top": s.top.iter().map(program_json).collect::<Vec<_>>(),
        "core": program_json(&s.core),
        "missing": s.missing,
    })
}

#[test]
fn summarize_matches_csharp() {
    let Some(cases) = section("PortUsage.Summarize") else {
        return;
    };
    assert_eq!(cases.len(), 17);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let event_id = u32::try_from(input["event_id"].as_u64().unwrap()).unwrap();
        let names: HashMap<u32, Option<String>> = input["names"]
            .as_object()
            .map(|m| {
                m.iter()
                    .map(|(k, v)| (k.parse().unwrap(), v.as_str().map(str::to_owned)))
                    .collect()
            })
            .unwrap_or_default();
        let throws = input["name_lookup_throws"].as_bool().unwrap();
        let core_pid = input["core_pid"]
            .as_i64()
            .and_then(|p| u32::try_from(p).ok());
        let missing: Vec<String> = input["missing"]
            .as_array()
            .map(|a| a.iter().map(|m| m.as_str().unwrap().to_owned()).collect())
            .unwrap_or_default();
        let snapshot = summarize(
            event_id,
            &port_rows(&input["udp_rows"]),
            &port_rows(&input["tcp_rows"]),
            |pid| {
                if throws {
                    panic!("name lookup fails for {pid}");
                }
                names.get(&pid).cloned().flatten()
            },
            core_pid,
            &missing,
        );
        let output = &case["output"];
        assert_eq!(
            snapshot_json(&snapshot),
            output["snapshot"],
            "{name}: snapshot"
        );
        assert_eq!(
            serde_json::to_string(&to_event_data(&snapshot)).unwrap(),
            serde_json::to_string(&output["event_data"]).unwrap(),
            "{name}: event data"
        );
        assert_eq!(title(event_id), output["title"], "{name}: title");
    }
}

#[test]
fn program_name_matches_csharp() {
    let Some(cases) = section("PortUsage.ProgramName") else {
        return;
    };
    assert_eq!(cases.len(), 11);
    for case in &cases {
        let input = case["input"].as_str();
        assert_eq!(program_name(input), case["output"], "{input:?}");
    }
}

fn hex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "{text}");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

fn int(v: &Value) -> i32 {
    i32::try_from(v.as_i64().unwrap()).unwrap()
}

#[test]
fn table_rows_match_csharp() {
    let Some(cases) = section("IpTables.Rows") else {
        return;
    };
    assert_eq!(cases.len(), 38);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let input = &case["input"];
        let l = &input["layout"];
        let layout = TableLayout {
            row_offset: int(&l["row_offset"]),
            row_size: int(&l["row_size"]),
            port_offset: int(&l["port_offset"]),
            pid_offset: int(&l["pid_offset"]),
        };
        let got: Vec<Value> = rows(&hex(input["hex"].as_str().unwrap()), layout)
            .iter()
            .map(|r| json!([i32::from_ne_bytes(r.pid.to_ne_bytes()), r.port]))
            .collect();
        assert_eq!(Value::Array(got), case["output"], "{name}");
    }
}

fn at(v: &Value) -> OffsetDateTime {
    OffsetDateTime::parse(v.as_str().unwrap(), &Rfc3339).unwrap()
}

#[test]
fn throttle_sequence_matches_csharp() {
    let Some(steps) = section("PortEventThrottle.TryEnter sequence") else {
        return;
    };
    assert_eq!(steps.len(), 9);
    let throttle = PortEventThrottle::new();
    for (i, step) in steps.iter().enumerate() {
        let event_id = u32::try_from(step["event_id"].as_u64().unwrap()).unwrap();
        let entered = throttle.try_enter(event_id, at(&step["at"]));
        assert_eq!(
            entered,
            step["entered"].as_bool().unwrap(),
            "step {i}: {step}"
        );
    }
}

#[test]
fn gate_sequence_matches_csharp() {
    let Some(steps) = section("PortEventGate sequence") else {
        return;
    };
    assert_eq!(steps.len(), 10);
    let gate = PortEventGate::new();
    for (i, step) in steps.iter().enumerate() {
        match step["op"].as_str().unwrap() {
            "begin" => {
                let event_id = u32::try_from(step["event_id"].as_u64().unwrap()).unwrap();
                let began = gate.try_begin(event_id, at(&step["at"]));
                assert_eq!(began, step["result"].as_bool().unwrap(), "step {i}: {step}");
            }
            "end" => {
                assert!(step["result"].is_null(), "step {i}: {step}");
                gate.end();
            }
            other => panic!("step {i}: unknown op {other}"),
        }
    }
}
