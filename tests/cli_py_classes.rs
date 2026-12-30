//! End-to-end: Python classes (members, properties, constructors, dataclasses, enums, bases) and the bump policy.

mod common;
use common::*;

fn report() -> serde_json::Value {
    let (code, v) = check_json(&fixture("py-classes/old"), &fixture("py-classes/new"), &[]);
    assert_eq!(code, 1, "{v:#}");
    v
}

#[test]
fn member_and_constructor_breaks() {
    let v = report();
    let expect = [
        ("breaking", "PY-ENUM-MEMBER-REMOVED", "shapes.Color.GREEN"),
        ("breaking", "PY-BASE-REMOVED", "shapes.Shape"),
        ("breaking", "PY-PARAM-KIND-CHANGED", "shapes.Shape"),
        ("breaking", "PY-PARAM-REMOVED", "shapes.Shape.area"),
        ("breaking", "PY-ATTR-NOW-READONLY", "shapes.Shape.label"),
        ("breaking", "PY-KIND-CHANGED", "shapes.Shape.describe"),
        ("breaking", "PY-REMOVED-MEMBER", "shapes.Shape.mix"),
        ("breaking", "PY-PARAM-REORDERED", "shapes.Point"),
        ("review", "PY-REMOVED-MEMBER", "shapes.Wrapper.extra"),
    ];
    for (sev, rule, sym) in expect {
        assert!(has(&v, sev, rule, sym), "{sev} {rule} {sym}: {:#?}", triples(&v));
    }
}

#[test]
fn inherited_changes_are_reported_once_at_the_public_declaring_class() {
    let v = report();
    // Square inherits everything from Shape, which is public and reports the changes itself.
    let square: Vec<_> = triples(&v)
        .into_iter()
        .filter(|(s, _, y)| y.starts_with("shapes.Square") && s != "additive")
        .collect();
    assert!(square.is_empty(), "{square:#?}");
    // A method removed from a private base is reported on the public subclass.
    assert!(
        has(&v, "breaking", "PY-REMOVED-MEMBER", "shapes.Engine.core"),
        "{:#?}",
        triples(&v)
    );
    // Unchanged members are silent.
    assert!(
        !triples(&v)
            .iter()
            .any(|(s, _, y)| y == "shapes.Shape.ident" && s != "additive")
    );
    assert!(!triples(&v).iter().any(|(_, _, y)| y == "shapes.Shape.__len__"));
}

#[test]
fn constructor_witness_and_classmethod_to_staticmethod() {
    let v = report();
    let ctor = finding(&v, "PY-PARAM-KIND-CHANGED", "shapes.Shape");
    assert_eq!(ctor["witness"], "shapes.Shape(<name>, <scale>)");
    assert!(ctor["message"].as_str().unwrap().starts_with("constructor:"));
    assert!(
        has(&v, "review", "PY-KIND-CHANGED", "shapes.Shape.unit"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn versions_come_from_metadata_and_decide_the_exit_code() {
    let v = report();
    assert_eq!(v["old"]["version"], "1.4.0");
    assert_eq!(v["new"]["version"], "1.5.0");
    assert_eq!(v["required_bump"], "major");
    assert_eq!(v["actual_bump"], "minor");
    let (code, v) = check_json(
        &fixture("py-classes/old"),
        &fixture("py-classes/new"),
        &["--new-version", "2.0.0"],
    );
    assert_eq!(code, 0, "{v:#}");
    assert_eq!(v["actual_bump"], "major");
}
