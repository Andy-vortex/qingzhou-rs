//! Secret input normalisation against the outputs of the previous C# implementation
//! (`fixtures/csharp/policy/policy.json`, format `qingzhou-golden/1`, section `SecretBag.Normalize`). Returns early when
//! the fixture is not there.
//!
//! C# stored the normalised text and removed the value when it was empty; Rust refuses an empty secret instead, so a C#
//! output of `""` is expected as [`SecretError::Empty`].
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::PathBuf;

use qz_node::{Secret, SecretError};
use serde_json::Value;

#[test]
fn secret_normalisation_matches_csharp() {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/csharp/policy/policy.json");
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("{} is not there; skipped", path.display());
        return;
    };
    let doc: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(doc["format"], "qingzhou-golden/1");
    let cases = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "SecretBag.Normalize")
        .expect("section SecretBag.Normalize")["cases"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(cases.len(), 8);
    for case in &cases {
        let input = case["input"].as_str().unwrap();
        let want = case["output"].as_str().unwrap();
        let got = Secret::from_input(input.to_owned());
        if want.is_empty() {
            assert!(
                matches!(got, Err(SecretError::Empty)),
                "{input:?}: C# gives an empty value, Rust must refuse it"
            );
        } else {
            assert_eq!(got.unwrap().expose(), want, "{input:?}");
        }
    }
}
