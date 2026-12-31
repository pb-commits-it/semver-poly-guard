#![forbid(unsafe_code)]
//! End-to-end tests for fail-closed policy-as-code gates, stricter-wins CLI precedence,
//! `policy validate`, rule overrides, expiring ignores, and strict SARIF 2.1.0 validation.

mod common;

use std::collections::HashSet;
use std::path::PathBuf;

use semver_poly_guard::config::NON_WAIVABLE_RULES;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("spg-pol-sarif-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, name: &str, content: &str) -> String {
        let p = self.0.join(name);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, content).unwrap();
        p.to_string_lossy().into_owned()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn validate_sarif_2_1_0(doc: &serde_json::Value) {
    assert_eq!(doc["version"], "2.1.0");
    let runs = doc["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    let run0 = &runs[0];
    let rules = run0["tool"]["driver"]["rules"].as_array().expect("rules array");
    let bases = run0["originalUriBaseIds"].as_object().expect("originalUriBaseIds");
    assert!(bases.contains_key("SRCROOT"), "missing SRCROOT base");
    assert!(bases.contains_key("OLDROOT"), "missing OLDROOT base");

    let results = run0["results"].as_array().expect("results array");
    for (idx, res) in results.iter().enumerate() {
        let rule_id = res["ruleId"].as_str().expect("ruleId");
        let rule_index = res["ruleIndex"].as_u64().expect("ruleIndex") as usize;
        assert_eq!(
            rules[rule_index]["id"].as_str().unwrap(),
            rule_id,
            "result #{idx}: rules[ruleIndex].id != ruleId"
        );
        for loc in res["locations"].as_array().into_iter().flatten() {
            if let Some(base_id) = loc["physicalLocation"]["artifactLocation"]["uriBaseId"].as_str() {
                assert!(bases.contains_key(base_id), "undeclared uriBaseId {base_id:?}");
            }
        }
        let mut rel_ids = HashSet::new();
        for rel in res["relatedLocations"].as_array().into_iter().flatten() {
            let rid = rel["id"].as_i64().expect("relatedLocation.id");
            assert!(
                rel_ids.insert(rid),
                "duplicate relatedLocations[].id {rid} in result #{idx}"
            );
            if let Some(base_id) = rel["physicalLocation"]["artifactLocation"]["uriBaseId"].as_str() {
                assert!(bases.contains_key(base_id), "undeclared related uriBaseId {base_id:?}");
            }
        }
        for sup in res["suppressions"].as_array().into_iter().flatten() {
            let kind = sup["kind"].as_str().expect("suppression kind");
            let status = sup["status"].as_str().expect("suppression status");
            assert!(
                matches!(kind, "inSource" | "external"),
                "invalid SARIF suppression kind {kind:?}"
            );
            assert!(
                matches!(status, "accepted" | "underReview" | "rejected"),
                "invalid SARIF suppression status {status:?}"
            );
        }
    }
    assert!(
        run0["properties"]["policy"]["asOf"].as_str().is_some(),
        "properties.policy.asOf must be present"
    );
}

#[test]
fn rejects_wildcards_non_waivable_rules_additive_override_and_duplicates() {
    let td = TempDir::new("rejects");
    let old = common::fixture("py-names/old");
    let new = common::fixture("py-names/new");

    let mut bad_configs: Vec<(&str, String)> = vec![
        (
            "wildcard_rule.toml",
            "[[ignore]]\nrule = \"*\"\nsymbol = \"pkg.helper\"\nreason = \"nope\"\n".into(),
        ),
        (
            "bare_wildcard_sym.toml",
            "[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"*\"\nreason = \"nope\"\n".into(),
        ),
        (
            "additive_override.toml",
            "[[rule_override]]\nrule = \"PY-REMOVED-EXPORT\"\nseverity = \"additive\"\nmode = \"demote\"\nreason = \"hide\"\nexpires = \"2027-01-01\"\nticket = \"SEC-1\"\n".into(),
        ),
        (
            "demote_no_expires.toml",
            "[[rule_override]]\nrule = \"PY-REMOVED-EXPORT\"\nseverity = \"review\"\nmode = \"demote\"\nreason = \"temp\"\nticket = \"SEC-2\"\n".into(),
        ),
        (
            "demote_no_ticket.toml",
            "[[rule_override]]\nrule = \"PY-REMOVED-EXPORT\"\nseverity = \"review\"\nmode = \"demote\"\nreason = \"temp\"\nexpires = \"2027-01-01\"\n".into(),
        ),
        (
            "dup_toml_key.toml",
            "fail_on = \"breaking\"\nfail_on = \"semantic\"\n".into(),
        ),
        (
            "dup_ignore.toml",
            "[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.helper\"\nreason = \"a\"\n\
             [[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.helper\"\nreason = \"b\"\n".into(),
        ),
        (
            "dup_override.toml",
            "[[rule_override]]\nrule = \"PY-REMOVED-EXPORT\"\nseverity = \"breaking\"\nreason = \"a\"\n\
             [[rule_override]]\nrule = \"PY-REMOVED-EXPORT\"\nconsumer = \"py-runtime\"\nseverity = \"breaking\"\nreason = \"b\"\n".into(),
        ),
    ];
    for rule in NON_WAIVABLE_RULES {
        bad_configs.push((
            "non_waivable_ig.toml",
            format!("[[ignore]]\nrule = \"{rule}\"\nsymbol = \"pkg.x\"\nreason = \"try waive\"\n"),
        ));
        bad_configs.push((
            "non_waivable_demote.toml",
            format!("[[rule_override]]\nrule = \"{rule}\"\nseverity = \"review\"\nmode = \"demote\"\nreason = \"try demote\"\nexpires = \"2027-01-01\"\nticket = \"SEC-9\"\n"),
        ));
    }

    for (idx, (name, body)) in bad_configs.iter().enumerate() {
        let p = td.write(&format!("{idx}_{name}"), body);
        let rc = common::run(&["check", &old, &new, "--config", &p]).code;
        assert_eq!(rc, 2, "expected exit 2 for bad config {name}:\n{body}");
        let rp = common::run(&["policy", "validate", "--config", &p]).code;
        assert_eq!(rp, 2, "policy validate should exit 2 for bad config {name}");
    }
}

#[test]
fn rule_overrides_promote_demote_expiry_and_sarif_suppressions() {
    let td = TempDir::new("overrides");
    // Build a tiny package where `pkg.only_review` triggers a review finding (conditional removal)
    // and `pkg.hard_break` triggers a breaking finding.
    let old_dir = td.0.join("old");
    let new_dir = td.0.join("new");
    let _ = td.write("old/pkg/__init__.py", "def changed(a: int) -> int:\n    return a\n");
    let _ = td.write(
        "new/pkg/__init__.py",
        "def changed(a: int, b: int) -> int:\n    return a + b\n",
    );

    // 1. Default check fails because of `changed` (breaking); let's test `mode = "promote"` on a review-only pair.
    let _ = td.write(
        "old_rev/pkg/__init__.py",
        "import os as _os\nif _os.environ.get('X'):\n    def maybe(): pass\ndef ok(): pass\n",
    );
    let _ = td.write("new_rev/pkg/__init__.py", "import os as _os\ndef ok(): pass\n");
    let old_rev = td.0.join("old_rev");
    let new_rev = td.0.join("new_rev");
    let (base_code, base_j) = common::check_json(old_rev.to_str().unwrap(), new_rev.to_str().unwrap(), &[]);
    assert_eq!(
        base_code, 0,
        "review-only should pass at default semantic threshold: {base_j}"
    );
    assert!(common::has(&base_j, "review", "PY-REMOVED-EXPORT", "pkg.maybe"));

    let promote_cfg = td.write(
        "promote.toml",
        "[[rule_override]]\nrule = \"PY-REMOVED-EXPORT\"\nseverity = \"breaking\"\nmode = \"promote\"\nreason = \"strict\"\n",
    );
    let (prom_code, prom_j) = common::check_json(
        old_rev.to_str().unwrap(),
        new_rev.to_str().unwrap(),
        &["--config", &promote_cfg, "--as-of", "2026-06-15"],
    );
    assert_eq!(prom_code, 1, "promote review -> breaking must flip exit 0 -> 1");
    assert!(common::has(&prom_j, "breaking", "PY-REMOVED-EXPORT", "pkg.maybe"));
    assert_eq!(prom_j["applied_overrides"].as_array().unwrap().len(), 1);

    // `mode = "promote"` targeting `review` MUST NOT lower a `breaking` finding!
    let noop_promote = td.write(
        "noop_promote.toml",
        "[[rule_override]]\nrule = \"PY-PARAM-REQUIRED-ADDED\"\nseverity = \"review\"\nmode = \"promote\"\nreason = \"never lowers\"\n",
    );
    let (np_code, np_j) = common::check_json(
        old_dir.to_str().unwrap(),
        new_dir.to_str().unwrap(),
        &["--config", &noop_promote],
    );
    assert_eq!(np_code, 1);
    assert!(common::has(&np_j, "breaking", "PY-PARAM-REQUIRED-ADDED", "pkg.changed"));
    assert!(np_j.get("applied_overrides").is_none());

    // 2. Valid `mode = "demote"` with `expires` and `ticket` lowers `breaking -> review` while active,
    //    surfaces in JSON `applied_overrides` and SARIF `suppressions`, and expires fail-closed past `expires`.
    let demote_cfg = td.write(
        "demote.toml",
        "[[rule_override]]\nrule = \"PY-PARAM-REQUIRED-ADDED\"\nseverity = \"review\"\nmode = \"demote\"\nreason = \"staged migration\"\nexpires = \"2026-06-30\"\nticket = \"API-42\"\n",
    );
    let (dem_code, dem_j) = common::check_json(
        old_dir.to_str().unwrap(),
        new_dir.to_str().unwrap(),
        &["--config", &demote_cfg, "--as-of", "2026-06-30"],
    );
    assert_eq!(dem_code, 0, "demoted finding is review while active: {dem_j}");
    assert!(common::has(&dem_j, "review", "PY-PARAM-REQUIRED-ADDED", "pkg.changed"));
    assert_eq!(dem_j["applied_overrides"].as_array().unwrap().len(), 1);

    // SARIF check on active demotion + separate OLDROOT/SRCROOT prefixes + relatedLocations!
    let sarif_run = common::run(&[
        "check",
        old_dir.to_str().unwrap(),
        new_dir.to_str().unwrap(),
        "--config",
        &demote_cfg,
        "--as-of",
        "2026-06-30",
        "--format",
        "sarif",
        "--sarif-root",
        "new_pkg",
        "--sarif-old-root",
        "old_pkg",
    ]);
    assert_eq!(sarif_run.code, 0, "stderr={}", sarif_run.stderr);
    let sarif: serde_json::Value = serde_json::from_str(&sarif_run.stdout).unwrap();
    validate_sarif_2_1_0(&sarif);
    assert_eq!(sarif["runs"][0]["properties"]["policy"]["asOf"], "2026-06-30");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let changed_res = results
        .iter()
        .find(|r| r["properties"]["symbol"] == "pkg.changed")
        .expect("changed result present");
    assert_eq!(
        changed_res["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
        "SRCROOT"
    );
    assert_eq!(
        changed_res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "new_pkg/pkg/__init__.py"
    );
    assert_eq!(
        changed_res["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
        "OLDROOT"
    );
    assert_eq!(
        changed_res["relatedLocations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "old_pkg/pkg/__init__.py"
    );
    let sups = changed_res["suppressions"]
        .as_array()
        .expect("demotion emits suppression");
    assert_eq!(sups.len(), 1);
    assert!(sups[0]["justification"].as_str().unwrap().contains("API-42"));

    // Past `expires` (`2026-07-01`), demotion expires fail-closed -> exit 1 + breaking!
    let (exp_code, exp_j) = common::check_json(
        old_dir.to_str().unwrap(),
        new_dir.to_str().unwrap(),
        &["--config", &demote_cfg, "--as-of", "2026-07-01"],
    );
    assert_eq!(exp_code, 1);
    assert!(common::has(
        &exp_j,
        "breaking",
        "PY-PARAM-REQUIRED-ADDED",
        "pkg.changed"
    ));
    assert!(!exp_j["policy_violations"].as_array().unwrap().is_empty());
}

#[test]
fn ignore_expiry_boundaries_policy_gates_stricter_wins_and_sarif_oldroot() {
    let td = TempDir::new("gates");
    let old = common::fixture("py-names/old");
    let new = common::fixture("py-names/new");

    // Expiry boundary: `expires = "2026-06-30"`: 06-29 active, 06-30 active, 07-01 expired!
    let exp_cfg = td.write(
        "exp.toml",
        "fail_on = \"breaking\"\n\
         [[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.*\"\nreason = \"planned\"\nexpires = \"2026-06-30\"\nticket = \"DEP-1\"\n\
         [[ignore]]\nrule = \"PY-REMOVED-MODULE\"\nsymbol = \"pkg.legacy\"\nreason = \"moved\"\nexpires = \"2026-06-30\"\nticket = \"DEP-2\"\n",
    );
    let (c_before, _) = common::check_json(&old, &new, &["--config", &exp_cfg, "--as-of", "2026-06-29"]);
    assert_eq!(c_before, 0);
    let (c_on, _) = common::check_json(&old, &new, &["--config", &exp_cfg, "--as-of", "2026-06-30"]);
    assert_eq!(c_on, 0);
    let (c_after, j_after) = common::check_json(&old, &new, &["--config", &exp_cfg, "--as-of", "2026-07-01"]);
    assert_eq!(c_after, 1);
    assert_eq!(
        j_after["ignored"].as_array().unwrap().len(),
        0,
        "expired ignores must NOT suppress"
    );
    assert_eq!(j_after["expired_ignores"].as_array().unwrap().len(), 2);

    // `policy validate` clean on 2026-06-30 (exit 0) vs expired on 2026-07-01 (exit 1).
    assert_eq!(
        common::run(&["policy", "validate", "--config", &exp_cfg, "--as-of", "2026-06-30"]).code,
        0
    );
    assert_eq!(
        common::run(&["policy", "validate", "--config", &exp_cfg, "--as-of", "2026-07-01"]).code,
        1
    );
    // `policy validate --deny-wildcard-ignores` catches `pkg.*` -> exit 1!
    assert_eq!(
        common::run(&[
            "policy",
            "validate",
            "--config",
            &exp_cfg,
            "--as-of",
            "2026-06-30",
            "--deny-wildcard-ignores",
            "--format",
            "json"
        ])
        .code,
        1
    );

    // SARIF with active ignores emits suppressed results AND puts removed symbols under OLDROOT with `--sarif-old-root`!
    let sarif_out = common::run(&[
        "check",
        &old,
        &new,
        "--config",
        &exp_cfg,
        "--as-of",
        "2026-06-30",
        "--format",
        "sarif",
        "--sarif-root",
        "new_src",
        "--sarif-old-root",
        "old_src",
    ]);
    assert_eq!(sarif_out.code, 0, "stderr={}", sarif_out.stderr);
    let sarif: serde_json::Value = serde_json::from_str(&sarif_out.stdout).unwrap();
    validate_sarif_2_1_0(&sarif);
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let helper = results
        .iter()
        .find(|r| r["properties"]["symbol"] == "pkg.helper")
        .expect("suppressed pkg.helper appears in SARIF results");
    assert_eq!(
        helper["locations"][0]["physicalLocation"]["artifactLocation"]["uriBaseId"],
        "OLDROOT"
    );
    assert_eq!(
        helper["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
        "old_src/pkg/__init__.py"
    );
    assert_eq!(helper["suppressions"][0]["kind"], "external");
    assert_eq!(helper["suppressions"][0]["status"], "accepted");
    assert!(
        sarif["runs"][0]["properties"]["policy"]["suppressedCount"]
            .as_u64()
            .unwrap()
            >= 6
    );

    // Stricter-wins CLI vs config:
    // (a) Config sets `deny_expired_ignores = false`, CLI passes `--deny-expired-ignores` -> CLI wins (exit 1)!
    let lax_exp = td.write(
        "lax_exp.toml",
        "[policy]\ndeny_expired_ignores = false\n\
         [[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.nonexistent\"\nreason = \"old\"\nexpires = \"2025-01-01\"\n",
    );
    let (c_lax, _) = common::check_json(&old, &old, &["--config", &lax_exp, "--as-of", "2026-06-30"]);
    assert_eq!(c_lax, 0);
    let (c_strict, _) = common::check_json(
        &old,
        &old,
        &["--config", &lax_exp, "--as-of", "2026-06-30", "--deny-expired-ignores"],
    );
    assert_eq!(
        c_strict, 1,
        "CLI --deny-expired-ignores must defeat config deny_expired_ignores = false"
    );

    // (b) Config sets `fail_on = "breaking"`, CLI passes `--fail-on review` -> review wins!
    //     Config sets `fail_on = "review"`, CLI passes `--fail-on breaking` -> review STILL wins!
    let rev_cfg = td.write("rev_cfg.toml", "fail_on = \"review\"\n");
    let _ = td.write(
        "old_r/pkg/__init__.py",
        "import os\nif os.environ.get('Z'):\n    def maybe(): pass\ndef ok(): pass\n",
    );
    let _ = td.write("new_r/pkg/__init__.py", "def ok(): pass\n");
    let (c_sw, j_sw) = common::check_json(
        td.0.join("old_r").to_str().unwrap(),
        td.0.join("new_r").to_str().unwrap(),
        &["--config", &rev_cfg, "--fail-on", "breaking"],
    );
    assert_eq!(
        c_sw, 1,
        "stricter config fail_on=review must defeat CLI --fail-on breaking"
    );
    assert_eq!(j_sw["fail_on"], "review");

    // (c) Governance gates: `max_ignored`, `max_review = 0`, `deny_unused_ignores`, `require_expires`, `require_ticket`,
    //     and consumer-scoped ignore.
    let (c_mi, _) = common::check_json(
        &old,
        &new,
        &["--config", &exp_cfg, "--as-of", "2026-06-30", "--max-ignored", "2"],
    );
    assert_eq!(c_mi, 1, "max_ignored=2 must fail when 7 findings are ignored");

    let max_rev_cfg = td.write("max_rev.toml", "[policy]\nmax_review = 0\n");
    let (c_mr, _) = common::check_json(
        td.0.join("old_r").to_str().unwrap(),
        td.0.join("new_r").to_str().unwrap(),
        &["--config", &max_rev_cfg],
    );
    assert_eq!(c_mr, 1, "max_review=0 must fail on review finding");

    let unused_cfg = td.write(
        "unused.toml",
        "[policy]\ndeny_unused_ignores = true\n[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.never_existed\"\nreason = \"stale\"\n",
    );
    let (c_un, j_un) = common::check_json(&old, &old, &["--config", &unused_cfg]);
    assert_eq!(c_un, 1);
    assert_eq!(j_un["unused_ignores"].as_array().unwrap().len(), 1);

    let req_et_cfg = td.write(
        "req_et.toml",
        "[policy]\nrequire_expires = true\nrequire_ticket = true\n[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.helper\"\nreason = \"missing both\"\n",
    );
    let (c_et, j_et) = common::check_json(&old, &old, &["--config", &req_et_cfg]);
    assert_eq!(c_et, 1);
    assert!(j_et["policy_violations"].as_array().unwrap().len() >= 2);

    // Consumer-scoped ignore: ignoring `py-typing` only must NOT suppress `py-runtime` finding!
    let cons_cfg = td.write(
        "cons.toml",
        "[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.helper\"\nconsumer = \"py-typing\"\nreason = \"typing only\"\n",
    );
    let (c_co, j_co) = common::check_json(&old, &new, &["--config", &cons_cfg]);
    assert_eq!(c_co, 1);
    assert!(common::has(&j_co, "breaking", "PY-REMOVED-EXPORT", "pkg.helper"));
}
