//! Every rule in the catalogue is exercised by at least one end-to-end test or consumer fixture, and every rule a
//! fixture run reports is in the catalogue.

mod common;
use common::*;
use semver_poly_guard::finding::RULES;

fn corpus_of_tests() -> String {
    let mut all = String::new();
    for dir in [
        "tests",
        "tests/fixtures/py-typing/consumers",
        "tests/fixtures/ts-graph/consumers",
        "tests/fixtures/ts-types/consumers",
    ] {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(dir);
        for e in std::fs::read_dir(p).unwrap().flatten() {
            if e.path().is_file() {
                all.push_str(&std::fs::read_to_string(e.path()).unwrap_or_default());
            }
        }
    }
    all
}

#[test]
fn every_rule_is_exercised() {
    let tests = corpus_of_tests();
    let missing: Vec<&str> = RULES
        .iter()
        .map(|r| r.id)
        .filter(|id| !tests.contains(&format!("\"{id}\"")) && !tests.contains(&format!(" {id} ")))
        .collect();
    assert!(missing.is_empty(), "rules without a test: {missing:?}");
}

#[test]
fn reported_rules_are_catalogued() {
    for (old, new) in [
        ("py-names/old", "py-names/new"),
        ("py-calls/old", "py-calls/new"),
        ("py-classes/old", "py-classes/new"),
        ("py-typing/old", "py-typing/new"),
        ("ts-graph/old", "ts-graph/new"),
        ("ts-types/old", "ts-types/new"),
    ] {
        let (_, v) = check_json(&fixture(old), &fixture(new), &[]);
        for (_, rule, _) in triples(&v) {
            assert!(RULES.iter().any(|r| r.id == rule), "{rule} is not in the catalogue");
        }
    }
}
