//! End-to-end: SARIF and Markdown output, `explain`/`rules`, the configuration file, and `git:` inputs (with a
//! hostile repository configuration).

mod common;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::*;

fn scratch(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("spg-ship-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

#[test]
fn sarif_is_2_1_0_with_rules_locations_and_fingerprints() {
    let r = run(&[
        "check",
        &fixture("py-names/old"),
        &fixture("py-names/new"),
        "--format",
        "sarif",
        "--sarif-root",
        "src",
    ]);
    assert_eq!(r.code, 1);
    let v: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(v["version"], "2.1.0");
    let run0 = &v["runs"][0];
    let rules = run0["tool"]["driver"]["rules"].as_array().unwrap();
    let results = run0["results"].as_array().unwrap();
    assert_eq!(results.len(), 7, "breaking + review findings, no additive ones");
    for res in results {
        let idx = res["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(rules[idx]["id"], res["ruleId"]);
        assert!(res["partialFingerprints"]["semverPolyGuard/v1"].as_str().unwrap().len() == 16);
    }
    let helper = results
        .iter()
        .find(|x| x["properties"]["symbol"] == "pkg.helper")
        .unwrap();
    assert_eq!(helper["level"], "error");
    assert_eq!(
        helper["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "src/pkg/__init__.py"
    );
    assert_eq!(helper["locations"][0]["physicalLocation"]["region"]["startLine"], 7);
    assert_eq!(run0["invocations"][0]["exitCode"], 1);
}

#[test]
fn markdown_summarises_for_pull_requests() {
    let r = run(&[
        "check",
        &fixture("ts-graph/old"),
        &fixture("ts-graph/new"),
        "--format",
        "markdown",
    ]);
    assert_eq!(r.code, 1);
    assert!(r.stdout.starts_with("### semver-poly-guard: ❌ fails"), "{}", r.stdout);
    assert!(
        r.stdout.contains("| 🔴 | `TS-REMOVED-ENTRY` | `demo-lib/extra` |"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("Release: needs **major**"), "{}", r.stdout);
}

#[test]
fn explain_and_rules() {
    let r = run(&["explain", "py-param-removed"]);
    assert_eq!(r.code, 0);
    assert!(
        r.stdout.starts_with("PY-PARAM-REMOVED  Parameter removed"),
        "{}",
        r.stdout
    );
    assert_eq!(run(&["explain", "NOPE"]).code, 2);
    let md = run(&["rules", "--format", "markdown"]);
    assert!(md.stdout.lines().count() > 50);
}

#[test]
fn config_exceptions_need_reasons_and_are_reported() {
    let dir = scratch("config");
    let good = dir.join("good.toml");
    std::fs::write(
        &good,
        "fail_on = \"breaking\"\n[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.*\"\nreason = \"announced in 1.0\"\n\
         [[ignore]]\nrule = \"PY-REMOVED-MODULE\"\nsymbol = \"pkg.legacy\"\nreason = \"moved to a separate package\"\n",
    )
    .unwrap();
    let (code, v) = check_json(
        &fixture("py-names/old"),
        &fixture("py-names/new"),
        &["--config", good.to_str().unwrap()],
    );
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["fail_on"], "breaking");
    assert_eq!(v["ignored"].as_array().unwrap().len(), 7);
    assert_eq!(v["ignored"][0]["reason"], "announced in 1.0");
    let bad = dir.join("bad.toml");
    std::fs::write(
        &bad,
        "[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.*\"\nreason = \" \"\n",
    )
    .unwrap();
    let r = run(&[
        "check",
        &fixture("py-names/old"),
        &fixture("py-names/new"),
        "--config",
        bad.to_str().unwrap(),
    ]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("no reason"), "{}", r.stderr);
}

fn git(dir: &Path, args: &[&str]) {
    let st = Command::new("git")
        .args([
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@example.invalid",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .status()
        .unwrap();
    assert!(st.success(), "git {args:?}");
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let t = to.join(e.file_name());
        if e.path().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

#[test]
fn git_revisions_are_read_without_running_repository_code() {
    let repo = scratch("git");
    git(&repo, &["init", "-q"]);
    copy_dir(Path::new(&fixture("py-names/old")), &repo.join("lib"));
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "v1"]);
    std::fs::remove_dir_all(repo.join("lib")).unwrap();
    copy_dir(Path::new(&fixture("py-names/new")), &repo.join("lib"));
    git(&repo, &["add", "-A"]);
    git(&repo, &["commit", "-q", "-m", "v2"]);
    // A hostile repository configuration: hooks and fsmonitor that would leave a marker if run.
    let marker = repo.join("MARKER");
    let script = repo.join("evil.sh");
    std::fs::write(&script, format!("#!/bin/sh\ntouch {}\n", marker.display())).unwrap();
    git(&repo, &["config", "core.fsmonitor", script.to_str().unwrap()]);
    git(&repo, &["config", "core.hooksPath", repo.to_str().unwrap()]);
    let (code, v) = check_json("git:HEAD~1:lib", "git:HEAD:lib", &["--repo", repo.to_str().unwrap()]);
    assert_eq!(code, 1, "{v:#}");
    assert!(
        has(&v, "breaking", "PY-REMOVED-EXPORT", "pkg.helper"),
        "{:#?}",
        triples(&v)
    );
    assert!(v["old"]["input"].as_str().unwrap().starts_with("git:HEAD~1"));
    assert!(!marker.exists(), "repository configuration must not run");
    let r = run(&[
        "check",
        "git:--output=/tmp/x",
        "git:HEAD",
        "--repo",
        repo.to_str().unwrap(),
    ]);
    assert_eq!(r.code, 2, "{}{}", r.stdout, r.stderr);
    let _ = std::fs::remove_dir_all(&repo);
}

#[test]
fn diagnostics_on_stderr_carry_no_terminal_escapes() {
    let out = Command::new(env!("CARGO_BIN_EXE_semver-poly-guard"))
        .args(["check", "missing\u{1b}[31mold", "missing\u{1b}]0;title\u{7}new"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !out.stderr.contains(&0x1b) && !out.stderr.contains(&0x07),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = Command::new(env!("CARGO_BIN_EXE_semver-poly-guard"))
        .args(["check", "--format", "x\u{1b}[2J", "a", "b"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(
        !out.stderr.contains(&0x1b),
        "{:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn an_oversized_configuration_is_rejected_not_truncated() {
    let dir = scratch("bigconfig");
    let cfg = dir.join("semver-poly-guard.toml");
    let mut text = String::from("fail_on = \"breaking\"\n");
    while text.len() <= 1 << 20 {
        text.push_str("# padding padding padding padding padding padding padding padding\n");
    }
    std::fs::write(&cfg, text).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_semver-poly-guard"))
        .args(["check", &fixture("py-names/old"), &fixture("py-names/old"), "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("larger than 1 MiB"));
    let _ = std::fs::remove_dir_all(&dir);
}
