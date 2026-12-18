//! The program-name check against the outputs of the previous C# implementation (`fixtures/csharp/policy/policy.json`,
//! format `qingzhou-golden/1`, section `DomainPolicy.DirectProgramProblem+IsDirectProgram`). Returns early when the
//! fixture is not there.
//!
//! C# took a nullable string; a `null` input is given to Rust as the empty string, which C# treated the same way.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use qz_config::{is_program, program_problem};
use serde_json::Value;

const FORMAT: &str = "qingzhou-golden/1";

/// The cases of one section of `policy/policy.json`, or `None` when the file is missing.
fn section(name: &str) -> Option<Vec<Value>> {
    let path = PathBuf::from(env!("QZ_FIXTURES_ROOT")).join("policy/policy.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("{} is not there; skipped", path.display());
        return None;
    };
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["format"], FORMAT);
    let found = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == name)
        .unwrap_or_else(|| panic!("section {name} missing"));
    Some(found["cases"].as_array().unwrap().clone())
}

#[test]
fn direct_program_problem_matches_csharp() {
    let Some(cases) = section("DomainPolicy.DirectProgramProblem+IsDirectProgram") else {
        return;
    };
    assert_eq!(cases.len(), 48);
    for case in &cases {
        let input = case["input"].as_str().unwrap_or("");
        let want_problem = case["output"]["problem"].as_str();
        let want_ok = case["output"]["is_direct_program"].as_bool().unwrap();
        assert_eq!(program_problem(input), want_problem, "problem of {input:?}");
        assert_eq!(is_program(input), want_ok, "is_program({input:?})");
    }
}
