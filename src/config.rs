//! `semver-poly-guard.toml`: defaults and reviewed exceptions.
//!
//! ```toml
//! fail_on = "semantic"          # breaking | semantic | review | never
//! pre1 = "minor-is-major"       # or "anything-goes"
//!
//! [[ignore]]
//! rule = "PY-REMOVED-EXPORT"    # a rule id, or "*"
//! symbol = "pkg.compat.*"       # an exact symbol, or a prefix ending in "*"
//! reason = "kept only for 1.x users; removal announced in 1.4"   # required
//! ```

use serde::{Deserialize, Serialize};

use crate::finding::Finding;

/// One reviewed exception.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Ignore {
    /// Rule id or `*`.
    pub rule: String,
    /// Symbol, or a prefix ending in `*`.
    pub symbol: String,
    /// Why this is acceptable. Must not be empty.
    pub reason: String,
}

/// The configuration file.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Default failure threshold.
    pub fail_on: Option<String>,
    /// Default pre-1.0 policy.
    pub pre1: Option<String>,
    /// Reviewed exceptions.
    #[serde(default)]
    pub ignore: Vec<Ignore>,
}

impl Ignore {
    /// Does this exception cover a finding?
    pub fn matches(&self, f: &Finding) -> bool {
        let rule_ok = self.rule == "*" || self.rule == f.rule;
        let sym_ok = match self.symbol.strip_suffix('*') {
            Some(prefix) => f.symbol.starts_with(prefix),
            None => self.symbol == f.symbol,
        };
        rule_ok && sym_ok
    }
}

/// Parse and validate a configuration file's text.
pub fn parse(text: &str) -> Result<Config, String> {
    if text.len() > 1 << 20 {
        return Err("configuration file larger than 1 MiB".into());
    }
    let c: Config = toml::from_str(text).map_err(|e| format!("invalid configuration: {e}"))?;
    for (i, ig) in c.ignore.iter().enumerate() {
        if ig.reason.trim().is_empty() {
            return Err(format!(
                "ignore entry {} ({} {}) has no reason",
                i + 1,
                ig.rule,
                ig.symbol
            ));
        }
        if ig.rule != "*" && crate::finding::rule(&ig.rule).is_none() {
            return Err(format!("ignore entry {}: unknown rule {}", i + 1, ig.rule));
        }
        if ig.symbol.is_empty() {
            return Err(format!("ignore entry {}: empty symbol", i + 1));
        }
    }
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
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_required_and_rules_checked() {
        assert!(parse("[[ignore]]\nrule = \"PY-REMOVED-EXPORT\"\nsymbol = \"a.b\"\nreason = \"\"\n").is_err());
        assert!(parse("[[ignore]]\nrule = \"NOPE\"\nsymbol = \"a.b\"\nreason = \"x\"\n").is_err());
        assert!(parse("surprise = 1\n").is_err());
        let c = parse(
            "fail_on = \"breaking\"\n[[ignore]]\nrule = \"*\"\nsymbol = \"pkg.compat.*\"\nreason = \"announced\"\n",
        )
        .unwrap();
        assert_eq!(c.ignore.len(), 1);
    }
}
