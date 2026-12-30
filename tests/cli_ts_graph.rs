//! End-to-end: TypeScript entry points, declaration graph, arity, members, enums and generic parameter counts.
//! Each consumer under `tests/fixtures/ts-graph/consumers` is compiled against both versions with typescript 5.0.4
//! and 5.9.3 (strict; bundler and node16) by `scripts/oracle.sh`.

mod common;
use common::*;

fn report() -> serde_json::Value {
    let (code, v) = check_json(&fixture("ts-graph/old"), &fixture("ts-graph/new"), &[]);
    assert_eq!(code, 1, "{v:#}");
    v
}

#[test]
fn every_breaking_consumer_has_a_definite_finding() {
    let v = report();
    let n = consumer_expectations(&v, "ts-graph/consumers", "//", "ts-types");
    assert!(n >= 17, "only {n} expectations");
}

#[test]
fn enum_value_change_is_semantic_and_versions_are_semver() {
    let v = report();
    assert!(
        has(&v, "semantic", "TS-ENUM-VALUE-CHANGED", "demo-lib#Level.High"),
        "{:#?}",
        triples(&v)
    );
    assert_eq!(v["language"], "typescript");
    assert_eq!(v["old"]["version"], "2.3.0");
    assert_eq!(v["actual_bump"], "minor");
    assert_eq!(v["required_bump"], "major");
}

#[test]
fn kind_changes_and_additions() {
    let v = report();
    assert!(
        has(&v, "breaking", "TS-KIND-CHANGED", "demo-lib#Base"),
        "{:#?}",
        triples(&v)
    );
    assert!(has(&v, "additive", "TS-ADDED", "demo-lib#added"), "{:#?}", triples(&v));
}

#[test]
fn witnesses_are_consumer_code() {
    let v = report();
    assert_eq!(
        finding(&v, "TS-PARAM-REQUIRED-ADDED", "demo-lib#connect")["witness"],
        "connect(<url>)"
    );
    assert_eq!(
        finding(&v, "TS-REMOVED-EXPORT", "demo-lib#square")["witness"],
        "import { square } from \"demo-lib\""
    );
    assert_eq!(
        finding(&v, "TS-MEMBER-REMOVED", "demo-lib#Client.close")["witness"],
        "x.close(...)"
    );
}

#[test]
fn npm_tarballs_are_read_like_directories() {
    let dir = std::env::temp_dir().join(format!("spg-tgz-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for side in ["old", "new"] {
        let f = std::fs::File::create(dir.join(format!("{side}.tgz"))).unwrap();
        let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
        let mut b = tar::Builder::new(gz);
        b.append_dir_all("package", fixture(&format!("ts-graph/{side}")))
            .unwrap();
        b.into_inner().unwrap().finish().unwrap();
    }
    let (code, v) = check_json(
        dir.join("old.tgz").to_str().unwrap(),
        dir.join("new.tgz").to_str().unwrap(),
        &[],
    );
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, 1, "{v:#}");
    assert!(
        has(&v, "breaking", "TS-REMOVED-ENTRY", "demo-lib/extra"),
        "{:#?}",
        triples(&v)
    );
}
