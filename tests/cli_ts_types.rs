//! End-to-end: TypeScript typed changes and consumer operations (read, construct, write, call). Each consumer is
//! compiled against both versions by `scripts/oracle.sh` (typescript 5.0.4 and 5.9.3, strict, bundler and node16).

mod common;
use common::*;

fn report() -> serde_json::Value {
    let (code, v) = check_json(&fixture("ts-types/old"), &fixture("ts-types/new"), &[]);
    assert_eq!(code, 1, "{v:#}");
    v
}

#[test]
fn every_breaking_consumer_has_a_definite_finding() {
    let v = report();
    let n = consumer_expectations(&v, "ts-types/consumers", "//", "ts-types");
    assert!(n >= 19, "only {n} expectations");
}

#[test]
fn findings_name_the_consumer_operation() {
    let v = report();
    let read = finding(&v, "TS-ALIAS-TYPE-CHANGED", "demo-types#Id");
    assert!(read["message"].as_str().unwrap().contains("values read as"), "{read:#}");
    let build = finding(&v, "TS-ALIAS-TYPE-CHANGED", "demo-types#Level");
    assert!(
        build["message"].as_str().unwrap().contains("no longer accepted"),
        "{build:#}"
    );
    let mode = finding(&v, "TS-PROP-TYPE-CHANGED", "demo-types#Options.mode");
    assert!(
        mode["message"].as_str().unwrap().contains("object literals"),
        "{mode:#}"
    );
}

#[test]
fn changed_private_declarations_are_resolved_at_use_sites() {
    let v = report();
    let f = finding(&v, "TS-PARAM-TYPE-NARROWED", "demo-types#useHidden");
    assert!(f["message"].as_str().unwrap().contains("not exported"), "{f:#}");
    // Exported declarations are reported once, where they are declared, not at every use.
    assert!(
        !has(&v, "breaking", "TS-PARAM-TYPE-NARROWED", "demo-types#run"),
        "{:#?}",
        triples(&v)
    );
}
