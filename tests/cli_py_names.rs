//! End-to-end: Python module and name removals through the CLI.

mod common;
use common::*;

#[test]
fn removed_names_and_modules_fail_with_witnesses() {
    let (code, v) = check_json(&fixture("py-names/old"), &fixture("py-names/new"), &[]);
    assert_eq!(code, 1, "{v:#}");
    for sym in ["pkg.helper", "pkg.shim", "pkg.old_only", "pkg.core.helper"] {
        assert!(
            has(&v, "breaking", "PY-REMOVED-EXPORT", sym),
            "{sym}: {:?}",
            triples(&v)
        );
    }
    assert!(
        has(&v, "breaking", "PY-REMOVED-MODULE", "pkg.legacy"),
        "{:?}",
        triples(&v)
    );
    assert_eq!(
        finding(&v, "PY-REMOVED-EXPORT", "pkg.helper")["witness"],
        "from pkg import helper"
    );
    assert_eq!(
        finding(&v, "PY-REMOVED-MODULE", "pkg.legacy")["witness"],
        "import pkg.legacy"
    );
    let scoped = finding(&v, "PY-REMOVED-EXPORT", "pkg.old_only");
    assert!(
        scoped["message"].as_str().unwrap().contains("CPython 3.9-3.11"),
        "configuration-scoped message: {scoped:#}"
    );
    assert_eq!(finding(&v, "PY-REMOVED-EXPORT", "pkg.helper")["old"]["line"], 7);
}

#[test]
fn uncertain_removals_are_review_not_breaking() {
    let (_, v) = check_json(&fixture("py-names/old"), &fixture("py-names/new"), &[]);
    // `path` was imported from the standard library; `lazy.b` may still come from NEW's module `__getattr__`.
    assert!(has(&v, "review", "PY-REMOVED-EXPORT", "pkg.path"), "{:?}", triples(&v));
    assert!(
        has(&v, "review", "PY-REMOVED-EXPORT", "pkg.lazy.b"),
        "{:?}",
        triples(&v)
    );
    assert!(!has(&v, "breaking", "PY-REMOVED-EXPORT", "pkg.path"));
    assert!(has(&v, "additive", "PY-ADDED", "pkg.added"));
    assert_eq!(v["counts"]["breaking"], 5);
}

#[test]
fn identical_inputs_pass() {
    let (code, v) = check_json(&fixture("py-names/old"), &fixture("py-names/old"), &[]);
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["findings"].as_array().unwrap().len(), 0);
    assert_eq!(v["complete"], true);
}

#[test]
fn review_threshold_and_never_threshold() {
    let (code, _) = check_json(
        &fixture("py-names/old"),
        &fixture("py-names/new"),
        &["--fail-on", "never"],
    );
    assert_eq!(code, 0);
}

#[test]
fn syntax_errors_make_the_result_incomplete_not_breaking() {
    let (code, v) = check_json(&fixture("py-incomplete/old"), &fixture("py-incomplete/new"), &[]);
    assert_eq!(code, 3, "{v:#}");
    assert_eq!(v["complete"], false);
    assert_eq!(v["counts"]["breaking"], 0);
    let (code, _) = check_json(
        &fixture("py-incomplete/old"),
        &fixture("py-incomplete/new"),
        &["--allow-incomplete"],
    );
    assert_eq!(code, 0);
}

#[test]
fn unreadable_input_is_a_usage_error() {
    let r = run(&["check", "/nonexistent/old", &fixture("py-names/new")]);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("error"), "{}", r.stderr);
}

#[test]
fn text_output_lists_findings_and_verdict() {
    let r = run(&["check", &fixture("py-names/old"), &fixture("py-names/new")]);
    assert_eq!(r.code, 1);
    assert!(
        r.stdout.contains("BREAKING  PY-REMOVED-EXPORT  pkg.helper"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("witness  from pkg import helper"), "{}", r.stdout);
    assert!(r.stdout.contains("FAIL (exit 1)"), "{}", r.stdout);
}
