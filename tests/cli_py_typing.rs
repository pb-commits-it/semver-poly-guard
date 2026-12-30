//! End-to-end: the Python typing surface. Every consumer fixture is also checked by a pinned type checker in
//! `scripts/oracle.sh`; this test ties each consumer's expectation to the tool's report.

mod common;
use common::*;

fn report() -> serde_json::Value {
    let (code, v) = check_json(&fixture("py-typing/old"), &fixture("py-typing/new"), &[]);
    assert_eq!(code, 1, "{v:#}");
    v
}

#[test]
fn every_breaking_consumer_has_a_definite_finding() {
    let v = report();
    let dir = std::path::Path::new(&fixture("py-typing/consumers")).to_path_buf();
    let mut checked = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let text = std::fs::read_to_string(&path).unwrap();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("# finding: ") {
                let (rule, symbol) = rest.split_once(' ').unwrap();
                let f = finding(&v, rule, symbol);
                assert_eq!(f["severity"], "breaking", "{}: {f:#}", path.display());
                assert_eq!(f["consumer"], "py-typing", "{}: {f:#}", path.display());
                checked += 1;
            }
            if let Some(rest) = line.strip_prefix("# silent: ") {
                for symbol in rest.split_whitespace() {
                    let noisy: Vec<_> = triples(&v)
                        .into_iter()
                        .filter(|(s, _, y)| y == symbol && s != "additive")
                        .collect();
                    assert!(noisy.is_empty(), "{symbol} must be compatible: {noisy:?}");
                    checked += 1;
                }
            }
        }
    }
    assert!(checked >= 13, "only {checked} expectations found");
}

#[test]
fn undecidable_types_are_review_not_breaking() {
    let v = report();
    assert!(
        has(&v, "review", "PY-PARAM-TYPE-NARROWED", "typed.opaque"),
        "{:#?}",
        triples(&v)
    );
}

#[test]
fn typing_findings_do_not_repeat_runtime_findings() {
    let v = report();
    let mut keys: Vec<(String, String)> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["rule"].as_str().unwrap().to_string(),
                f["symbol"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let n = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), n, "duplicate (rule, symbol) pairs");
}

#[test]
fn stub_only_reexport_change_is_a_typing_finding() {
    let v = report();
    let f = finding(&v, "PY-REMOVED-EXPORT", "typed_stub.helper");
    assert_eq!(f["consumer"], "py-typing");
}
