//! The path helpers of this module against the outputs of the previous C# implementation
//! (`fixtures/csharp/policy/policy.json`, format `qingzhou-golden/1`). Each test returns early when the fixture is not
//! there.
//!
//! Equivalents:
//! - `DomainPolicy.AweSunDirectoryCandidates`: [`directory_candidates`];
//! - `DomainPolicy.NormalizeLocalPath`: [`normalize_dir`], which only returns a path when it is local (C# returned the
//!   tidied text and a separate `IsLocalPath` verdict), so a C# result that is not local is expected as `None`;
//! - `DomainPolicy.IsLocalPath`: a path is local in normal form exactly when [`normalize_dir`] returns it unchanged;
//! - `DomainPolicy.WithRunningCase`: [`case_corrections`] over processes running from the given images, applied to the
//!   list in order with exact duplicates dropped (the rewrite itself is done by the service).
//!
//! A C# `null` input is given as the empty string. In the lists below, a `WithRunningCase` case is named by its programs
//! joined with `|` and the number of running images; an input longer than 64 characters by its length. Cases where Rust differs on
//! purpose are listed in `INTENDED` with the reason; they are still checked to differ, so an entry that no longer
//! applies is noticed.

use std::ffi::OsString;
use std::path::PathBuf;

use serde_json::Value;

use super::{ProcessImage, case_corrections, directory_candidates, normalize_dir};
use crate::programs::ImageLocation;

/// `(section, input, reason)`: Rust differs on purpose.
const INTENDED: [(&str, &str, &str); 7] = [
    (
        CANDIDATES,
        "X:/AweSun/AweSun.exe",
        "Windows accepts / as a separator, so directory_candidates turns it into \\ and finds the folder; this only makes the suggestion more accurate and decides nothing about safety",
    ),
    (
        NORMALIZE,
        r#""X:\x" \"#,
        "a quoted path followed by more text is incomplete input: refused rather than guessed (a path pasted with \"copy as path\", quoted at both ends and nothing after, is accepted)",
    ),
    (
        IS_LOCAL,
        "<261 characters>",
        "no 260-character line: with long paths enabled program paths may be longer; the limit is Windows' own, 32 767 UTF-16 units",
    ),
    (
        NORMALIZE,
        r"X:\AweSun \",
        "normalize_dir refuses a folder name ending in a space instead of trimming it",
    ),
    (
        NORMALIZE,
        r"X:\x\ \",
        "normalize_dir refuses a folder name ending in a space (here a name of one space) instead of dropping it",
    ),
    (
        RUNNING_CASE,
        "awesun.exe|AWESUN_GUARD.EXE|app.exe / 3 running",
        "case correction applies to every listed name, not only the AweSun programs, so app.exe becomes App.exe",
    ),
    (
        RUNNING_CASE,
        "AweSun.exe|awesun_guard.exe / 2 running",
        "a name running in several spellings is left alone; C# took the spelling of the first image",
    ),
];

const CANDIDATES: &str = "DomainPolicy.AweSunDirectoryCandidates";
const NORMALIZE: &str = "DomainPolicy.NormalizeLocalPath (+IsLocalPath of the result)";
const IS_LOCAL: &str = "DomainPolicy.IsLocalPath";
const RUNNING_CASE: &str = "DomainPolicy.WithRunningCase";

/// The cases of one section of `policy/policy.json`, or `None` when the file is missing.
fn section(name: &str) -> Option<Vec<Value>> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/csharp/policy/policy.json");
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

fn w(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

fn s(units: &[u16]) -> String {
    String::from_utf16(units).unwrap()
}

/// How an input is named in the lists: itself, or its length when it is long.
fn label(input: &str) -> String {
    let n = input.chars().count();
    if n > 64 {
        format!("<{n} characters>")
    } else {
        input.to_owned()
    }
}

fn listed(list: &[(&str, &str, &str)], section: &str, input: &str) -> bool {
    let input = label(input);
    list.iter()
        .any(|(sec, inp, _)| *sec == section && *inp == input)
}

/// Compares one case: equal, or different and listed. Returns whether it was equal.
fn check<T: PartialEq + std::fmt::Debug>(section: &str, input: &str, got: &T, want: &T) -> bool {
    let input = &label(input);
    let listed = listed(&INTENDED, section, input);
    if listed {
        assert_ne!(
            got, want,
            "{section}: {input:?} is listed but no longer differs"
        );
        eprintln!("{section}: {input:?}: C# {want:?}, Rust {got:?} (listed difference)");
        false
    } else {
        assert_eq!(got, want, "{section}: {input:?}");
        true
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn awesun_directory_candidates_match_csharp() {
    let Some(cases) = section(CANDIDATES) else {
        return;
    };
    assert_eq!(cases.len(), 17);
    let mut equal = 0;
    for case in &cases {
        let input = case["input"].as_str().unwrap_or("");
        let got: Vec<String> = directory_candidates(&w(input))
            .iter()
            .map(|c| s(c))
            .collect();
        equal += usize::from(check(CANDIDATES, input, &got, &strings(&case["output"])));
    }
    assert_eq!(equal, cases.len() - 1);
}

#[test]
fn normalize_local_path_matches_csharp() {
    let Some(cases) = section(NORMALIZE) else {
        return;
    };
    assert_eq!(cases.len(), 17);
    let mut equal = 0;
    for case in &cases {
        let input = case["input"].as_str().unwrap_or("");
        let local = case["output"]["is_local_path"].as_bool().unwrap();
        let normalized = case["output"]["normalized"].as_str();
        let want = if local {
            normalized.map(str::to_owned)
        } else {
            None
        };
        let got = normalize_dir(&w(input)).map(|p| s(&p));
        if let Some(path) = &got {
            // The result is itself in normal form.
            assert_eq!(
                normalize_dir(&w(path)).map(|p| s(&p)).as_ref(),
                Some(path),
                "{input:?}"
            );
        }
        equal += usize::from(check(NORMALIZE, input, &got, &want));
    }
    assert_eq!(equal, cases.len() - 3);
}

#[test]
fn is_local_path_matches_csharp() {
    let Some(cases) = section(IS_LOCAL) else {
        return;
    };
    assert_eq!(cases.len(), 20);
    let mut equal = 0;
    for case in &cases {
        let input = case["input"].as_str().unwrap_or("");
        let got = normalize_dir(&w(input)).is_some_and(|p| p == w(input));
        equal += usize::from(check(
            IS_LOCAL,
            input,
            &got,
            &case["output"].as_bool().unwrap(),
        ));
    }
    assert_eq!(equal, cases.len() - 1);
}

#[test]
fn with_running_case_matches_csharp() {
    let Some(cases) = section(RUNNING_CASE) else {
        return;
    };
    assert_eq!(cases.len(), 6);
    let mut equal = 0;
    for case in &cases {
        let programs = strings(&case["input"]["programs"]);
        let processes: Vec<ProcessImage> = strings(&case["input"]["running_images"])
            .iter()
            .map(|image| ProcessImage {
                exe_name: OsString::from(image.rsplit('\\').next().unwrap()),
                path: Some(PathBuf::from(image)),
                location: ImageLocation::OtherLocal,
            })
            .collect();
        let corrections = case_corrections(&programs, &processes);
        let mut got: Vec<String> = Vec::new();
        for name in &programs {
            let name = corrections
                .iter()
                .find(|c| c.name == *name)
                .map_or(name, |c| &c.running_as);
            if !got.contains(name) {
                got.push(name.clone());
            }
        }
        let key = format!("{} / {} running", programs.join("|"), processes.len());
        equal += usize::from(check(RUNNING_CASE, &key, &got, &strings(&case["output"])));
    }
    assert_eq!(equal, cases.len() - 2);
}

#[test]
fn every_listed_difference_names_a_section_here() {
    for (section, _, reason) in INTENDED.iter() {
        assert!(
            [CANDIDATES, NORMALIZE, IS_LOCAL, RUNNING_CASE].contains(section),
            "{section}"
        );
        assert!(!reason.is_empty());
    }
}

/// A path pasted with "copy as path" (quoted at both ends, nothing after) is accepted; one cut
/// or followed by more text is not; past Windows' own limit nothing is local.
#[test]
fn quoted_paths_and_the_length_limit() {
    assert_eq!(
        normalize_dir(&w(r#""X:\Program Files\Example""#)).map(|p| s(&p)),
        Some(r"X:\Program Files\Example".to_owned())
    );
    assert_eq!(
        normalize_dir(&w(r#"  "x:\Example\"  "#)).map(|p| s(&p)),
        Some(r"X:\Example".to_owned())
    );
    assert_eq!(normalize_dir(&w(r#""X:\Example" \"#)), None);
    assert_eq!(normalize_dir(&w(r#""X:\Example"#)), None);
    // Longer than 260 is fine; longer than 32 767 units is not.
    let folders = |n: usize| {
        let mut p = "X:".to_owned();
        for _ in 0..n {
            p.push('\\');
            p.push_str(&"a".repeat(99));
        }
        p
    };
    let long = folders(10);
    assert_eq!(long.len(), 1002);
    assert_eq!(normalize_dir(&w(&long)).map(|p| s(&p)), Some(long));
    let longest = folders(327);
    assert!(longest.len() <= super::MAX_PATH_UNITS);
    assert!(normalize_dir(&w(&longest)).is_some());
    let too_long = folders(328);
    assert!(too_long.len() > super::MAX_PATH_UNITS);
    assert_eq!(normalize_dir(&w(&too_long)), None);
}
