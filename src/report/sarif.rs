//! SARIF 2.1.0 output, for code-scanning dashboards.

use serde_json::{Value, json};

use crate::config::OverrideMode;
use crate::engine::Report;
use crate::finding::{Finding, RULES, Severity};
use crate::model::Loc;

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

fn physical_location(l: &Loc, prefix: &str, base_id: &str) -> Value {
    let uri = if prefix.is_empty() {
        l.file.clone()
    } else {
        format!("{prefix}/{}", l.file)
    };
    let mut region = json!({ "startLine": l.line.max(1) });
    if l.col > 0 {
        region["startColumn"] = json!(l.col);
    }
    json!({
        "artifactLocation": { "uri": uri, "uriBaseId": base_id },
        "region": region,
    })
}

fn build_result(f: &Finding, new_prefix: &str, old_prefix: &str, suppressions: Option<Vec<Value>>) -> Value {
    let rule_index = RULES.iter().position(|x| x.id == f.rule);
    let mut location = json!({
        "logicalLocations": [{ "fullyQualifiedName": f.symbol, "kind": "member" }],
    });
    let mut related_locations: Vec<Value> = Vec::new();

    let new_loc = f.new.as_ref().filter(|l| !l.file.is_empty());
    let old_loc = f.old.as_ref().filter(|l| !l.file.is_empty());

    match (new_loc, old_loc) {
        (Some(nl), Some(ol)) => {
            location["physicalLocation"] = physical_location(nl, new_prefix, "SRCROOT");
            related_locations.push(json!({
                "id": 1,
                "physicalLocation": physical_location(ol, old_prefix, "OLDROOT"),
                "message": { "text": "Previous declaration in OLD" },
            }));
        }
        (Some(nl), None) => {
            location["physicalLocation"] = physical_location(nl, new_prefix, "SRCROOT");
        }
        (None, Some(ol)) => {
            location["physicalLocation"] = physical_location(ol, old_prefix, "OLDROOT");
        }
        (None, None) => {}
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
    if !related_locations.is_empty() {
        result["relatedLocations"] = json!(related_locations);
    }
    if let Some(sups) = suppressions
        && !sups.is_empty()
    {
        result["suppressions"] = json!(sups);
    }
    result
}

/// Render a report as SARIF 2.1.0.
///
/// `root` is prefixed to NEW-side artifact paths under `SRCROOT`; `old_root` (defaulting to `root`
/// when omitted) is prefixed to OLD-side artifact paths under `OLDROOT`.
pub fn render(r: &Report, root: &str, old_root: Option<&str>) -> String {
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

    let new_prefix = root.trim_end_matches('/');
    let old_prefix = old_root.unwrap_or(root).trim_end_matches('/');

    let mut results: Vec<Value> = Vec::new();
    let mut suppressed_count = 0usize;

    for f in r.findings.iter().filter(|f| f.severity != Severity::Additive) {
        let mut sups = Vec::new();
        for ov in &r.applied_overrides {
            if ov.mode == OverrideMode::Demote
                && ov.rule == f.rule
                && ov.symbol == f.symbol
                && ov.consumer == f.consumer
            {
                let mut just = format!(
                    "Demoted from {} to {} via rule_override: {}",
                    ov.from.label(),
                    ov.to.label(),
                    ov.reason
                );
                if let Some(t) = &ov.ticket {
                    just.push_str(&format!(" (ticket: {t})"));
                }
                if let Some(e) = &ov.expires {
                    just.push_str(&format!(" (expires: {e})"));
                }
                sups.push(json!({
                    "kind": "external",
                    "status": "accepted",
                    "justification": just,
                }));
            }
        }
        if !sups.is_empty() {
            suppressed_count += 1;
        }
        results.push(build_result(
            f,
            new_prefix,
            old_prefix,
            (!sups.is_empty()).then_some(sups),
        ));
    }

    for ig in &r.ignored {
        let Some(f) = &ig.finding else {
            continue;
        };
        if f.severity == Severity::Additive {
            continue;
        }
        let mut just = ig.reason.clone();
        if let Some(t) = &ig.ticket {
            just.push_str(&format!(" (ticket: {t})"));
        }
        if let Some(e) = &ig.expires {
            just.push_str(&format!(" (expires: {e})"));
        }
        let sups = vec![json!({
            "kind": "external",
            "status": "accepted",
            "justification": just,
        })];
        suppressed_count += 1;
        results.push(build_result(f, new_prefix, old_prefix, Some(sups)));
    }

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
            "originalUriBaseIds": {
                "SRCROOT": { "description": { "text": "The root of the analysed package (NEW side)." } },
                "OLDROOT": { "description": { "text": "The root of the baseline package (OLD side)." } },
            },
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
                "policy": {
                    "passed": r.policy_violations.is_empty(),
                    "asOf": r.as_of,
                    "violations": r.policy_violations,
                    "expiredIgnores": r.expired_ignores,
                    "unusedIgnores": r.unused_ignores,
                    "suppressedCount": suppressed_count,
                    "overrides": r.applied_overrides,
                },
            },
        }],
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}
