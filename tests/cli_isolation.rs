//! End-to-end: extraction runs in a bounded worker; misbehaving workers make the run incomplete, never hang it,
//! and never look like "the package has no API".

mod common;
use std::process::Command;
use std::time::{Duration, Instant};

use common::*;

fn run_with_fault(fault: &str, extra: &[&str]) -> (i32, serde_json::Value, Duration) {
    let start = Instant::now();
    let mut args = vec![
        "check".to_string(),
        fixture("py-names/old"),
        fixture("py-names/new"),
        "--format".into(),
        "json".into(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let out = Command::new(env!("CARGO_BIN_EXE_semver-poly-guard"))
        .args(&args)
        .env("SEMVER_POLY_GUARD_WORKER_FAULT", fault)
        .output()
        .expect("runs");
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)));
    (out.status.code().unwrap_or(-1), v, start.elapsed())
}

fn notes(v: &serde_json::Value) -> String {
    v["notes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn crashing_worker_is_incomplete_with_no_findings() {
    let (code, v, _) = run_with_fault("abort", &[]);
    assert_eq!(code, 3, "{v:#}");
    assert_eq!(v["complete"], false);
    assert_eq!(v["findings"].as_array().unwrap().len(), 0);
    assert!(notes(&v).contains("signal"), "{}", notes(&v));
}

#[test]
fn hanging_worker_is_stopped_at_the_deadline() {
    let (code, v, took) = run_with_fault("hang", &["--worker-timeout", "2"]);
    assert_eq!(code, 3, "{v:#}");
    assert!(notes(&v).contains("wall-clock budget"), "{}", notes(&v));
    assert!(took < Duration::from_secs(20), "took {took:?}");
}

#[test]
fn flooding_worker_is_cut_off() {
    let (code, v, _) = run_with_fault("flood", &[]);
    assert_eq!(code, 3, "{v:#}");
    assert!(notes(&v).contains("more than"), "{}", notes(&v));
}

#[test]
fn memory_budget_is_enforced() {
    let (code, v, _) = run_with_fault("alloc", &[]);
    assert_eq!(code, 3, "{v:#}");
    assert!(notes(&v).contains("signal"), "{}", notes(&v));
}

#[test]
fn panicking_worker_is_incomplete_even_when_incomplete_is_allowed() {
    let (code, v, _) = run_with_fault("panic", &["--allow-incomplete"]);
    assert_eq!(code, 3, "{v:#}");
    assert!(notes(&v).contains("failed with"), "{}", notes(&v));
}

#[test]
fn pathological_nesting_is_refused_not_crashed() {
    let dir = std::env::temp_dir().join(format!("spg-nesting-{}", std::process::id()));
    let old = dir.join("old/deep");
    let new = dir.join("new/deep");
    std::fs::create_dir_all(&old).unwrap();
    std::fs::create_dir_all(&new).unwrap();
    std::fs::write(old.join("__init__.py"), "def f():\n    return 1\n").unwrap();
    let bomb = format!(
        "def f():\n    return 1\nX = {}0{}\n",
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    std::fs::write(new.join("__init__.py"), bomb).unwrap();
    let (code, v) = check_json(
        dir.join("old").to_str().unwrap(),
        dir.join("new").to_str().unwrap(),
        &[],
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, 3, "{v:#}");
    assert_eq!(
        v["counts"]["breaking"], 0,
        "unparsed file must not look like removed API"
    );
    assert!(notes(&v).contains("nesting depth"), "{}", notes(&v));
}

#[test]
fn truncated_findings_mark_the_run_incomplete() {
    let dir = std::env::temp_dir().join(format!("spg-many-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("old/many")).unwrap();
    std::fs::create_dir_all(dir.join("new/many")).unwrap();
    let defs: String = (0..10_050).map(|i| format!("def f{i}():\n    return {i}\n")).collect();
    std::fs::write(dir.join("old/many/__init__.py"), defs).unwrap();
    std::fs::write(dir.join("new/many/__init__.py"), "").unwrap();
    let (code, v) = check_json(
        dir.join("old").to_str().unwrap(),
        dir.join("new").to_str().unwrap(),
        &[],
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, 1);
    assert_eq!(v["complete"], false);
    assert_eq!(v["findings"].as_array().unwrap().len(), 10_000);
    assert!(notes(&v).contains("only the first 10000"), "{}", notes(&v));
}
