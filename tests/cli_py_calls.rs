//! End-to-end: Python call compatibility of module-level functions.

mod common;
use common::*;

fn report() -> serde_json::Value {
    let (code, v) = check_json(&fixture("py-calls/old"), &fixture("py-calls/new"), &[]);
    assert_eq!(code, 1, "{v:#}");
    v
}

#[test]
fn each_call_break_is_reported_with_its_rule() {
    let v = report();
    let expect = [
        ("PY-PARAM-REMOVED", "calls.removed_param"),
        ("PY-PARAM-RENAMED", "calls.renamed"),
        ("PY-PARAM-REQUIRED-ADDED", "calls.required_added"),
        ("PY-PARAM-DEFAULT-REMOVED", "calls.default_removed"),
        ("PY-PARAM-KIND-CHANGED", "calls.kw_only_now"),
        ("PY-PARAM-KIND-CHANGED", "calls.posonly_now"),
        ("PY-VARARGS-REMOVED", "calls.varargs"),
        ("PY-VARKW-REMOVED", "calls.varkw"),
        ("PY-PARAM-REORDERED", "calls.swapped"),
        ("PY-ASYNC-CHANGED", "calls.became_sync"),
    ];
    for (rule, sym) in expect {
        assert!(has(&v, "breaking", rule, sym), "{rule} {sym}: {:#?}", triples(&v));
    }
}

#[test]
fn witnesses_are_concrete_calls() {
    let v = report();
    assert_eq!(
        finding(&v, "PY-PARAM-REMOVED", "calls.removed_param")["witness"],
        "calls.removed_param(<a>, <b>)"
    );
    assert_eq!(
        finding(&v, "PY-PARAM-RENAMED", "calls.renamed")["witness"],
        "calls.renamed(path=<path>)"
    );
    assert_eq!(
        finding(&v, "PY-VARKW-REMOVED", "calls.varkw")["witness"],
        "calls.varkw(<a>, any_other_keyword=<value>)"
    );
    assert!(
        finding(&v, "PY-PARAM-RENAMED", "calls.renamed")["message"]
            .as_str()
            .unwrap()
            .contains("`filename`")
    );
}

#[test]
fn positional_only_swap_is_semantic_and_decorators_downgrade() {
    let v = report();
    assert!(
        has(&v, "semantic", "PY-PARAM-REORDERED", "calls.swapped_posonly"),
        "{:#?}",
        triples(&v)
    );
    assert!(
        has(&v, "review", "PY-PARAM-REMOVED", "calls.decorated"),
        "{:#?}",
        triples(&v)
    );
    assert!(
        has(&v, "review", "PY-KIND-CHANGED", "calls.to_constant"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn compatible_changes_are_silent() {
    let v = report();
    for sym in [
        "calls.widened",
        "calls.kept_by_kwargs",
        "calls.Registry",
        "calls.some_registry",
    ] {
        assert!(
            !triples(&v).iter().any(|(s, _, y)| y == sym && s != "additive"),
            "{sym} should be compatible: {:#?}",
            triples(&v)
        );
    }
}

#[test]
fn semantic_threshold_controls_the_exit_code() {
    let dir = std::env::temp_dir().join(format!("spg-sem-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("old/m")).unwrap();
    std::fs::create_dir_all(dir.join("new/m")).unwrap();
    std::fs::write(dir.join("old/m/__init__.py"), "def f(x, y, /):\n    pass\n").unwrap();
    std::fs::write(dir.join("new/m/__init__.py"), "def f(y, x, /):\n    pass\n").unwrap();
    let o = dir.join("old");
    let n = dir.join("new");
    let (code_default, v) = check_json(o.to_str().unwrap(), n.to_str().unwrap(), &[]);
    let (code_breaking, _) = check_json(o.to_str().unwrap(), n.to_str().unwrap(), &["--fail-on", "breaking"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code_default, 1, "{v:#}");
    assert_eq!(code_breaking, 0);
}
