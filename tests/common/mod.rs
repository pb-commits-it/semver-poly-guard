#![allow(dead_code)]
//! Helpers shared by the CLI tests.

use std::path::PathBuf;
use std::process::Command;

pub fn fixture(rel: &str) -> String {
    let p: PathBuf = [env!("CARGO_MANIFEST_DIR"), "tests", "fixtures", rel].iter().collect();
    p.to_string_lossy().into_owned()
}

pub struct Run {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

pub fn run(args: &[&str]) -> Run {
    let out = Command::new(env!("CARGO_BIN_EXE_semver-poly-guard"))
        .args(args)
        .env("NO_COLOR", "1")
        .output()
        .expect("binary runs");
    Run {
        code: out.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// Run `check --format json` and parse the report.
pub fn check_json(old: &str, new: &str, extra: &[&str]) -> (i32, serde_json::Value) {
    let mut args = vec!["check", old, new, "--format", "json"];
    args.extend_from_slice(extra);
    let r = run(&args);
    let v: serde_json::Value = serde_json::from_str(&r.stdout).unwrap_or_else(|e| {
        panic!(
            "not JSON ({e}); exit {}; stdout:\n{}\nstderr:\n{}",
            r.code, r.stdout, r.stderr
        )
    });
    (r.code, v)
}

/// `(severity, rule, symbol)` triples of a report.
pub fn triples(v: &serde_json::Value) -> Vec<(String, String, String)> {
    let mut out: Vec<(String, String, String)> = v["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .map(|f| {
            (
                f["severity"].as_str().unwrap_or("").to_string(),
                f["rule"].as_str().unwrap_or("").to_string(),
                f["symbol"].as_str().unwrap_or("").to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

pub fn has(v: &serde_json::Value, severity: &str, rule: &str, symbol: &str) -> bool {
    triples(v)
        .iter()
        .any(|(s, r, y)| s == severity && r == rule && y == symbol)
}

pub fn finding<'a>(v: &'a serde_json::Value, rule: &str, symbol: &str) -> &'a serde_json::Value {
    v["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .find(|f| f["rule"] == rule && f["symbol"] == symbol)
        .unwrap_or_else(|| panic!("no {rule} finding for {symbol}; have {:?}", triples(v)))
}

/// Check every `finding:` / `silent:` expectation in a fixture's consumer files against a report. The same files are
/// compiled or type-checked against both fixture versions by `scripts/oracle.sh`.
pub fn consumer_expectations(v: &serde_json::Value, consumers: &str, comment: &str, consumer: &str) -> usize {
    let mut checked = 0;
    for entry in std::fs::read_dir(fixture(consumers)).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix(&format!("{comment} finding: ")) {
                let (rule, symbol) = rest.split_once(' ').unwrap();
                let f = finding(v, rule, symbol);
                assert_eq!(f["severity"], "breaking", "{}: {f:#}", path.display());
                assert_eq!(f["consumer"], consumer, "{}: {f:#}", path.display());
                checked += 1;
            }
            if let Some(rest) = line.strip_prefix(&format!("{comment} silent: ")) {
                for symbol in rest.split_whitespace() {
                    let noisy: Vec<_> = triples(v)
                        .into_iter()
                        .filter(|(s, _, y)| y == symbol && s != "additive")
                        .collect();
                    assert!(noisy.is_empty(), "{symbol} must be compatible: {noisy:?}");
                    checked += 1;
                }
            }
        }
    }
    checked
}
