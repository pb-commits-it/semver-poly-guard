//! SARIF 2.1.0 output, for code-scanning dashboards.

use serde_json::{Value, json};

use crate::engine::Report;
use crate::finding::{RULES, Severity};

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Breaking => "error",
        Severity::Semantic => "warning",
        Severity::Review => "note",
        Severity::Additive => "none",
    }
}

/// FNV-1a, stable across runs and platforms, for `partialFingerprints`.
fn fingerprint(parts: &[&str]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for p in parts {
        for b in p.bytes().chain(std::iter::once(0)) {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
    }
    format!("{h:016x}")
}

/// Render a report as SARIF. `root` is prefixed to every artifact path (for example the directory of the package
/// inside the repository), so locations resolve in code-scanning views.
pub fn render(r: &Report, root: &str) -> String {
    let rules: Vec<Value> = RULES
        .iter()
        .map(|rule| {
            json!({
                "id": rule.id,
                "name": rule.id.replace('-', "_").to_lowercase(),
                "shortDescription": { "text": rule.title },
                "fullDescription": { "text": rule.help },
                "help": { "text": rule.help },
                "defaultConfiguration": { "level": "error" },
            })
        })
        .collect();
    let prefix = root.trim_end_matches('/');
    let results: Vec<Value> = r
        .findings
        .iter()
        .filter(|f| f.severity != Severity::Additive)
        .map(|f| {
            let rule_index = RULES.iter().position(|x| x.id == f.rule);
            let loc = f.new.as_ref().or(f.old.as_ref());
            let mut location = json!({
                "logicalLocations": [{ "fullyQualifiedName": f.symbol, "kind": "member" }],
            });
            if let Some(l) = loc
                && !l.file.is_empty()
            {
                let uri = if prefix.is_empty() {
                    l.file.clone()
                } else {
                    format!("{prefix}/{}", l.file)
                };
                let mut region = json!({ "startLine": l.line.max(1) });
                if l.col > 0 {
                    region["startColumn"] = json!(l.col);
                }
                location["physicalLocation"] = json!({
                    "artifactLocation": { "uri": uri, "uriBaseId": "SRCROOT" },
                    "region": region,
                });
            }
            let mut text = f.message.clone();
            if let Some(w) = &f.witness {
                text.push_str(&format!(" Witness: `{w}`."));
            }
            let mut result = json!({
                "ruleId": f.rule,
                "level": level(f.severity),
                "message": { "text": text },
                "locations": [location],
                "partialFingerprints": { "semverPolyGuard/v1": fingerprint(&[f.rule, &f.symbol]) },
                "properties": {
                    "severity": f.severity,
                    "consumer": f.consumer,
                    "symbol": f.symbol,
                },
            });
            if let Some(i) = rule_index {
                result["ruleIndex"] = json!(i);
            }
            result
        })
        .collect();
    let doc = json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "semver-poly-guard",
                "version": crate::VERSION,
                "informationUri": "https://github.com/pb-commits-it/semver-poly-guard",
                "rules": rules,
            }},
            "originalUriBaseIds": { "SRCROOT": { "description": { "text": "The root of the analysed package (NEW side)." } } },
            "invocations": [{
                "executionSuccessful": r.exit_code != 2,
                "exitCode": r.exit_code,
                "toolExecutionNotifications": r.notes.iter().take(50).map(|n| json!({ "message": { "text": n }, "level": "note" })).collect::<Vec<_>>(),
            }],
            "results": results,
            "properties": {
                "complete": r.complete,
                "verdict": r.verdict,
                "requiredBump": r.required_bump,
                "actualBump": r.actual_bump,
                "recommendedVersion": r.recommended_version,
                "bumpDrivers": r.bump_drivers,
            },
        }],
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}
