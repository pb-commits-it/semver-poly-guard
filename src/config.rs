//! `semver-poly-guard.toml`: defaults, policy-as-code gates, rule overrides, and reviewed exceptions.
//!
//! ```toml
//! fail_on = "semantic"          # breaking | semantic | review | never
//! pre1 = "minor-is-major"       # or "anything-goes"
//!
//! [policy]
//! require_complete = true
//! deny_expired_ignores = true
//! deny_unused_ignores = false
//! deny_wildcard_ignores = false
//! require_expires = false
//! require_ticket = false
//!
//! [[rule_override]]
//! rule = "PY-REMOVED-EXPORT"
//! severity = "breaking"         # breaking | semantic | review ("additive" is forbidden)
//! mode = "promote"              # promote (default) | demote (requires expires + ticket)
//! reason = "treat conditional removals as hard breaks"
//!
//! [[ignore]]
//! rule = "PY-REMOVED-EXPORT"    # concrete rule id (wildcard "*" is forbidden)
//! symbol = "pkg.compat.*"       # exact symbol, or non-empty prefix ending in "*" (bare "*" is forbidden)
//! reason = "kept only for 1.x users; removal announced in 1.4"   # required
//! expires = "2026-12-31"        # optional YYYY-MM-DD (required when policy.require_expires = true)
//! ticket = "API-123"            # optional non-empty reference (required when policy.require_ticket = true)
//! ```

use std::collections::{BTreeMap, HashSet};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::finding::{Finding, Severity};

/// Critical rules that can never be waived via `[[ignore]]` or demoted via `[[rule_override]]`.
pub const NON_WAIVABLE_RULES: &[&str] = &[
    "PY-MODULE-RAISES-ON-IMPORT",
    "WHL-EXT-INIT-MISSING",
    "WHL-EXT-MODULE-MISSING",
    "WHL-PLATFORM-DROPPED",
    "TS-REMOVED-ENTRY",
];

/// Valid consumer labels accepted in `[[ignore]]` and `[[rule_override]]`.
pub const VALID_CONSUMERS: &[&str] = &["py-runtime", "py-typing", "py-binary", "py-packaging", "ts-types"];

fn default_true() -> bool {
    true
}

/// Direction of a `[[rule_override]]` entry.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OverrideMode {
    /// Only raise severity (never lowers findings already at or above the target severity).
    #[default]
    Promote,
    /// Lower severity (forbidden on non-waivable rules; requires `expires` and `ticket`).
    Demote,
}

/// A severity override for a concrete rule (optionally scoped to one consumer).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleOverride {
    /// Concrete rule id in `finding::RULES`.
    pub rule: String,
    /// Optional consumer scope (`py-runtime`, `py-typing`, `py-binary`, `py-packaging`, `ts-types`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer: Option<String>,
    /// Target severity (`breaking`, `semantic`, or `review`; `additive` is forbidden).
    pub severity: String,
    /// Override direction: `promote` (default) or `demote`.
    #[serde(default)]
    pub mode: OverrideMode,
    /// Why this override exists. Must not be empty.
    pub reason: String,
    /// Expiration date (`YYYY-MM-DD`); mandatory when `mode = "demote"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// Tracking ticket; mandatory and non-empty when `mode = "demote"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

impl RuleOverride {
    /// Parsed target severity (`Breaking`, `Semantic`, or `Review`).
    pub fn parsed_severity(&self) -> Option<Severity> {
        match self.severity.as_str() {
            "breaking" => Some(Severity::Breaking),
            "semantic" => Some(Severity::Semantic),
            "review" => Some(Severity::Review),
            _ => None,
        }
    }

    /// Whether this override's `expires` date is strictly earlier than `as_of`.
    pub fn is_expired(&self, as_of: (i32, u8, u8)) -> bool {
        self.expires
            .as_deref()
            .and_then(|d| parse_ymd(d).ok())
            .is_some_and(|exp| as_of > exp)
    }

    /// Whether this override matches a finding's rule and consumer.
    pub fn matches(&self, f: &Finding) -> bool {
        self.rule == f.rule && self.consumer.as_deref().is_none_or(|c| c == f.consumer.as_str())
    }
}

/// Policy-as-code governance gates (`[policy]` table).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Fail (exit 1) whenever analysis is incomplete, overriding `--allow-incomplete`.
    #[serde(default)]
    pub require_complete: bool,
    /// Maximum allowed post-override/post-ignore breaking findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_breaking: Option<usize>,
    /// Maximum allowed post-override/post-ignore semantic findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_semantic: Option<usize>,
    /// Maximum allowed post-override/post-ignore review findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_review: Option<usize>,
    /// Maximum allowed ignored findings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_ignored: Option<usize>,
    /// Fail (exit 1) when any `[[ignore]]` or demotion `[[rule_override]]` is expired as of `as_of`.
    #[serde(default = "default_true")]
    pub deny_expired_ignores: bool,
    /// Fail (exit 1) when any non-expired `[[ignore]]` matched zero findings.
    #[serde(default)]
    pub deny_unused_ignores: bool,
    /// Fail (exit 1) when any `[[ignore]]` uses a prefix wildcard (e.g., `"pkg.*"`).
    #[serde(default)]
    pub deny_wildcard_ignores: bool,
    /// Fail (exit 1) when any `[[ignore]]` omits `expires`.
    #[serde(default)]
    pub require_expires: bool,
    /// Fail (exit 1) when any `[[ignore]]` omits a non-empty `ticket`.
    #[serde(default)]
    pub require_ticket: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        PolicyConfig {
            require_complete: false,
            max_breaking: None,
            max_semantic: None,
            max_review: None,
            max_ignored: None,
            deny_expired_ignores: true,
            deny_unused_ignores: false,
            deny_wildcard_ignores: false,
            require_expires: false,
            require_ticket: false,
        }
    }
}

/// One reviewed exception.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ignore {
    /// Concrete rule id in `finding::RULES` (wildcard `*` is forbidden).
    pub rule: String,
    /// Exact symbol, or a non-empty prefix ending in `*` (bare `*` is forbidden).
    pub symbol: String,
    /// Why this is acceptable. Must not be empty.
    pub reason: String,
    /// Optional expiration date (`YYYY-MM-DD`, inclusive: active on `expires`, expired the day after).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// Optional consumer scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer: Option<String>,
    /// Optional non-empty tracking ticket.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

/// The configuration file.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Default failure threshold.
    pub fail_on: Option<String>,
    /// Default pre-1.0 policy.
    pub pre1: Option<String>,
    /// Policy-as-code governance gates.
    #[serde(default)]
    pub policy: PolicyConfig,
    /// Rule severity promotions / expiring demotions.
    #[serde(default)]
    pub rule_override: Vec<RuleOverride>,
    /// Reviewed exceptions.
    #[serde(default)]
    pub ignore: Vec<Ignore>,
}

impl Ignore {
    /// Whether this exception uses a trailing prefix wildcard (`"pkg.*"`).
    pub fn is_wildcard(&self) -> bool {
        self.symbol.ends_with('*')
    }

    /// Whether this exception's `expires` date is strictly earlier than `as_of`.
    pub fn is_expired(&self, as_of: (i32, u8, u8)) -> bool {
        self.expires
            .as_deref()
            .and_then(|d| parse_ymd(d).ok())
            .is_some_and(|exp| as_of > exp)
    }

    /// Does this exception cover a finding?
    pub fn matches(&self, f: &Finding) -> bool {
        if self.rule != f.rule {
            return false;
        }
        if let Some(c) = &self.consumer
            && c != f.consumer.as_str()
        {
            return false;
        }
        match self.symbol.strip_suffix('*') {
            Some(prefix) => f.symbol.starts_with(prefix),
            None => self.symbol == f.symbol,
        }
    }
}

/// Parse a strict leap-year-aware `YYYY-MM-DD` calendar date.
pub fn parse_ymd(s: &str) -> Result<(i32, u8, u8), String> {
    let bytes = s.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return Err(format!("invalid date {s:?} (expected YYYY-MM-DD)"));
    }
    if !bytes[0..4].iter().all(u8::is_ascii_digit)
        || !bytes[5..7].iter().all(u8::is_ascii_digit)
        || !bytes[8..10].iter().all(u8::is_ascii_digit)
    {
        return Err(format!("invalid date {s:?} (expected YYYY-MM-DD)"));
    }
    let y: i32 = s[0..4].parse().map_err(|_| format!("invalid year in {s:?}"))?;
    let m: u8 = s[5..7].parse().map_err(|_| format!("invalid month in {s:?}"))?;
    let d: u8 = s[8..10].parse().map_err(|_| format!("invalid day in {s:?}"))?;
    if !(1..=12).contains(&m) {
        return Err(format!("month out of range in date {s:?}"));
    }
    let leap = (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
    let max_day = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if d == 0 || d > max_day {
        return Err(format!("day out of range in date {s:?}"));
    }
    Ok((y, m, d))
}

/// Current UTC calendar date formatted as `YYYY-MM-DD` (Howard Hinnant's civil-from-days algorithm).
pub fn today_utc_ymd() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}")
}

/// Parse and validate a configuration file's text.
pub fn parse(text: &str) -> Result<Config, String> {
    if text.len() > 1 << 20 {
        return Err("configuration file larger than 1 MiB".into());
    }
    let c: Config = toml::from_str(text).map_err(|e| format!("invalid configuration: {e}"))?;

    if let Some(f) = &c.fail_on
        && !matches!(f.as_str(), "breaking" | "semantic" | "review" | "never")
    {
        return Err(format!(
            "fail_on must be breaking, semantic, review or never (got {f:?})"
        ));
    }
    if let Some(p) = &c.pre1
        && !matches!(p.as_str(), "minor-is-major" | "anything-goes")
    {
        return Err(format!("pre1 must be minor-is-major or anything-goes (got {p:?})"));
    }

    // Validate `[[ignore]]` entries.
    let mut seen_ignores: HashSet<(String, String, Option<String>)> = HashSet::new();
    for (i, ig) in c.ignore.iter().enumerate() {
        let n = i + 1;
        if ig.reason.trim().is_empty() {
            return Err(format!("ignore entry {n} ({} {}) has no reason", ig.rule, ig.symbol));
        }
        if ig.rule == "*" {
            return Err(format!(
                "ignore entry {n}: wildcard rule \"*\" is forbidden; name a concrete rule id"
            ));
        }
        if crate::finding::rule(&ig.rule).is_none() {
            return Err(format!("ignore entry {n}: unknown rule {}", ig.rule));
        }
        if NON_WAIVABLE_RULES.contains(&ig.rule.as_str()) {
            return Err(format!(
                "ignore entry {n}: rule {} is critical and non-waivable",
                ig.rule
            ));
        }
        if ig.symbol.is_empty() {
            return Err(format!("ignore entry {n}: empty symbol"));
        }
        if ig.symbol == "*" {
            return Err(format!(
                "ignore entry {n}: bare wildcard symbol \"*\" is forbidden; use a concrete symbol or non-empty prefix"
            ));
        }
        if let Some(prefix) = ig.symbol.strip_suffix('*') {
            if prefix.trim().is_empty() || prefix.contains('*') {
                return Err(format!(
                    "ignore entry {n}: invalid wildcard symbol {:?} (must have a non-empty non-wildcard prefix before trailing '*')",
                    ig.symbol
                ));
            }
        } else if ig.symbol.contains('*') {
            return Err(format!(
                "ignore entry {n}: invalid wildcard symbol {:?} ('*' is only allowed as a trailing prefix wildcard)",
                ig.symbol
            ));
        }
        if let Some(exp) = &ig.expires {
            parse_ymd(exp).map_err(|e| format!("ignore entry {n}: {e}"))?;
        }
        if let Some(cons) = &ig.consumer
            && !VALID_CONSUMERS.contains(&cons.as_str())
        {
            return Err(format!("ignore entry {n}: unknown consumer {cons:?}"));
        }
        if let Some(t) = &ig.ticket
            && t.trim().is_empty()
        {
            return Err(format!("ignore entry {n}: ticket must not be empty"));
        }
        let key = (ig.rule.clone(), ig.symbol.clone(), ig.consumer.clone());
        if !seen_ignores.insert(key) {
            return Err(format!(
                "ignore entry {n}: duplicate ignore entry for rule {} symbol {} consumer {:?}",
                ig.rule, ig.symbol, ig.consumer
            ));
        }
    }

    // Validate `[[rule_override]]` entries.
    let mut override_consumers: BTreeMap<String, Vec<Option<String>>> = BTreeMap::new();
    for (i, ov) in c.rule_override.iter().enumerate() {
        let n = i + 1;
        if ov.reason.trim().is_empty() {
            return Err(format!("rule_override entry {n} ({}) has no reason", ov.rule));
        }
        if crate::finding::rule(&ov.rule).is_none() {
            return Err(format!("rule_override entry {n}: unknown rule {}", ov.rule));
        }
        if !matches!(ov.severity.as_str(), "breaking" | "semantic" | "review") {
            return Err(format!(
                "rule_override entry {n} ({}): severity must be breaking, semantic, or review (got {:?}; \"additive\" is forbidden)",
                ov.rule, ov.severity
            ));
        }
        if let Some(cons) = &ov.consumer
            && !VALID_CONSUMERS.contains(&cons.as_str())
        {
            return Err(format!("rule_override entry {n}: unknown consumer {cons:?}"));
        }
        if let Some(exp) = &ov.expires {
            parse_ymd(exp).map_err(|e| format!("rule_override entry {n}: {e}"))?;
        }
        if let Some(t) = &ov.ticket
            && t.trim().is_empty()
        {
            return Err(format!("rule_override entry {n}: ticket must not be empty"));
        }
        if ov.mode == OverrideMode::Demote {
            if NON_WAIVABLE_RULES.contains(&ov.rule.as_str()) {
                return Err(format!(
                    "rule_override entry {n}: rule {} is critical and cannot be demoted",
                    ov.rule
                ));
            }
            if ov.expires.is_none() {
                return Err(format!(
                    "rule_override entry {n} ({}): mode = \"demote\" requires an `expires` date (YYYY-MM-DD)",
                    ov.rule
                ));
            }
            if ov.ticket.as_deref().is_none_or(|t| t.trim().is_empty()) {
                return Err(format!(
                    "rule_override entry {n} ({}): mode = \"demote\" requires a non-empty `ticket`",
                    ov.rule
                ));
            }
        }
        let existing = override_consumers.entry(ov.rule.clone()).or_default();
        if existing
            .iter()
            .any(|prev| prev == &ov.consumer || prev.is_none() || ov.consumer.is_none())
        {
            return Err(format!(
                "rule_override entry {n}: duplicate or overlapping consumer scope for rule {}",
                ov.rule
            ));
        }
        existing.push(ov.consumer.clone());
    }

    Ok(c)
}

/// Evaluate static policy-governance checks on a parsed configuration as of `as_of` (`YYYY-MM-DD`).
/// Returns a list of human-readable violation descriptions (empty when clean).
pub fn evaluate_config_governance(cfg: &Config, policy: &PolicyConfig, as_of: &str) -> Result<Vec<String>, String> {
    let as_of_ymd = parse_ymd(as_of)?;
    let mut violations = Vec::new();
    for (i, ig) in cfg.ignore.iter().enumerate() {
        let n = i + 1;
        if policy.deny_wildcard_ignores && ig.is_wildcard() {
            violations.push(format!(
                "ignore #{n} ({} {}): wildcard ignore denied by policy.deny_wildcard_ignores",
                ig.rule, ig.symbol
            ));
        }
        if policy.require_expires && ig.expires.is_none() {
            violations.push(format!(
                "ignore #{n} ({} {}): missing `expires` required by policy.require_expires",
                ig.rule, ig.symbol
            ));
        }
        if policy.require_ticket && ig.ticket.as_deref().is_none_or(|t| t.trim().is_empty()) {
            violations.push(format!(
                "ignore #{n} ({} {}): missing `ticket` required by policy.require_ticket",
                ig.rule, ig.symbol
            ));
        }
        if policy.deny_expired_ignores && ig.is_expired(as_of_ymd) {
            violations.push(format!(
                "ignore #{n} ({} {}): expired on {} (as of {as_of})",
                ig.rule,
                ig.symbol,
                ig.expires.as_deref().unwrap_or("?")
            ));
        }
    }
    for (i, ov) in cfg.rule_override.iter().enumerate() {
        let n = i + 1;
        if ov.mode == OverrideMode::Demote && policy.deny_expired_ignores && ov.is_expired(as_of_ymd) {
            violations.push(format!(
                "rule_override #{n} ({}): demotion expired on {} (as of {as_of})",
                ov.rule,
                ov.expires.as_deref().unwrap_or("?")
            ));
        }
    }
    Ok(violations)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_required_and_rules_checked() {
        assert!(parse("[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"a.b\"\nreason = \"\"\n").is_err());
        assert!(parse("[[ignore]]\nrule = \"NOPE\"\nsymbol = \"a.b\"\nreason = \"x\"\n").is_err());
        assert!(parse("surprise = 1\n").is_err());
        // Blanket wildcard rule and bare wildcard symbol are unconditionally rejected.
        assert!(parse("[[ignore]]\nrule = \"*\"\nsymbol = \"pkg.compat.*\"\nreason = \"announced\"\n").is_err());
        assert!(parse("[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"*\"\nreason = \"announced\"\n").is_err());
        // Concrete rule with non-empty prefix wildcard is valid unless policy.deny_wildcard_ignores is set.
        let c = parse(
            "fail_on = \"breaking\"\n[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"pkg.compat.*\"\nreason = \"announced\"\n",
        )
        .unwrap();
        assert_eq!(c.ignore.len(), 1);
    }

    #[test]
    fn ymd_leap_year_validation() {
        assert_eq!(parse_ymd("2024-02-29"), Ok((2024, 2, 29)));
        assert!(parse_ymd("2025-02-29").is_err());
        assert_eq!(parse_ymd("2000-02-29"), Ok((2000, 2, 29)));
        assert!(parse_ymd("1900-02-29").is_err());
        assert!(parse_ymd("2026-13-01").is_err());
        assert!(parse_ymd("2026-04-31").is_err());
        assert!(parse_ymd("2026-6-1").is_err());
        let today = today_utc_ymd();
        assert!(parse_ymd(&today).is_ok(), "bad today_utc_ymd: {today}");
    }
}
