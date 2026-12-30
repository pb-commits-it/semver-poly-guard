//! End-to-end: a module that now raises when imported.

mod common;
use common::*;

fn pair(tag: &str, old: &str, new: &str) -> (i32, serde_json::Value) {
    let dir = std::env::temp_dir().join(format!("spg-raise-{}-{tag}", std::process::id()));
    for (side, body) in [("old", old), ("new", new)] {
        std::fs::create_dir_all(dir.join(side).join("lib")).unwrap();
        std::fs::write(dir.join(side).join("lib/__init__.py"), "").unwrap();
        std::fs::write(dir.join(side).join("lib/clean.py"), body).unwrap();
    }
    let r = check_json(
        dir.join("old").to_str().unwrap(),
        dir.join("new").to_str().unwrap(),
        &[],
    );
    let _ = std::fs::remove_dir_all(&dir);
    r
}

#[test]
fn unconditional_raise_is_breaking() {
    let (code, v) = pair(
        "always",
        "def clean(x):\n    return x\n",
        "raise ImportError('moved to another package')\n",
    );
    assert_eq!(code, 1, "{v:#}");
    assert!(
        has(&v, "breaking", "PY-MODULE-RAISES-ON-IMPORT", "lib.clean"),
        "{:#?}",
        triples(&v)
    );
    // The names inside are not reported one by one.
    assert!(
        !triples(&v).iter().any(|(_, r, _)| r == "PY-REMOVED-EXPORT"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn raise_when_an_optional_dependency_is_missing_is_review() {
    let new =
        "try:\n    from lib_clean_ext import *\nexcept ImportError:\n    raise ImportError('install lib_clean_ext')\n";
    let (_, v) = pair("optional", "def clean(x):\n    return x\n", new);
    assert!(
        has(&v, "review", "PY-MODULE-RAISES-ON-IMPORT", "lib.clean"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn unchanged_guard_is_silent() {
    let body = "try:\n    import json\nexcept ImportError:\n    raise\n";
    let (_, v) = pair("same", body, body);
    assert!(
        !triples(&v).iter().any(|(_, r, _)| r == "PY-MODULE-RAISES-ON-IMPORT"),
        "{:#?}",
        triples(&v)
    );
}
