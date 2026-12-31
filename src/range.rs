#![forbid(unsafe_code)]

//! Exact version range parsing, matching, intersection, subset checking, and witness synthesis
//! for npm/node-semver (`semver`), Cargo (`cargo`), and Python PEP 440 (`pep440`).

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::version::{Pep440Parts, Version, cmp_release};

/// Maximum accepted byte length of a single range specifier string.
pub const MAX_RANGE_BYTES: usize = 8_192;
/// Maximum number of `||` disjunction branches allowed in a single SemVer range.
pub const MAX_OR_BRANCHES: usize = 256;
/// Maximum number of AND comparators allowed in a single clause / specifier set.
pub const MAX_AND_CLAUSES: usize = 128;
/// Maximum number of disjunctive clauses allowed during parsing, intersection, or subtraction.
pub const MAX_INTERVALS: usize = 2_048;

/// Ecosystem grammar and matching semantics for a version range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum RangeEcosystem {
    /// npm / node-semver range syntax (bare `1.2.3` means `=1.2.3`; whitespace AND, `||` OR, hyphens).
    #[value(name = "semver")]
    SemVer,
    /// Cargo SemVer requirement syntax (bare `1.2.3` means `^1.2.3`; comma AND, no `||` or hyphens).
    #[value(name = "cargo")]
    Cargo,
    /// Python PEP 440 version specifier sets (comma AND).
    #[value(name = "pep440")]
    Pep440,
}

impl RangeEcosystem {
    /// Canonical lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            RangeEcosystem::SemVer => "semver",
            RangeEcosystem::Cargo => "cargo",
            RangeEcosystem::Pep440 => "pep440",
        }
    }

    /// Parse a version using this ecosystem's version parser.
    pub fn parse_version(self, text: &str) -> Result<Version, crate::version::VersionError> {
        match self {
            RangeEcosystem::SemVer | RangeEcosystem::Cargo => Version::semver(text),
            RangeEcosystem::Pep440 => Version::pep440(text),
        }
    }
}

impl fmt::Display for RangeEcosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Range parsing and set-algebra errors (exit code 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RangeError {
    /// Malformed range expression or invalid version inside a comparator.
    Parse(String),
    /// Range exceeded an anti-DoS size or interval-count limit.
    ComplexityLimit(String),
    /// Attempted to combine ranges from different ecosystems.
    EcosystemMismatch(RangeEcosystem, RangeEcosystem),
}

impl fmt::Display for RangeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RangeError::Parse(msg) => write!(f, "invalid version range: {msg}"),
            RangeError::ComplexityLimit(msg) => write!(f, "version range exceeded complexity limit: {msg}"),
            RangeError::EcosystemMismatch(a, b) => {
                write!(
                    f,
                    "cannot combine version ranges from different ecosystems ({a} vs {b})"
                )
            }
        }
    }
}

impl std::error::Error for RangeError {}

/// A canonical, parsed version range supporting exact matching, intersection, subset checks,
/// and concrete witness synthesis.
#[derive(Clone, Debug)]
pub struct VersionRange {
    ecosystem: RangeEcosystem,
    inner: RangeInner,
}

#[derive(Clone, Debug)]
enum RangeInner {
    SemVer(Vec<SemVerClause>),
    Pep440(Box<PepClause>),
}

// ---------------------------------------------------------------------------
// SemVer / Cargo clause algebra
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum SemVerBound {
    Unbounded,
    Incl(Version),
    Excl(Version),
}

impl SemVerBound {
    fn accepts_lower(&self, v: &Version) -> bool {
        match self {
            SemVerBound::Unbounded => true,
            SemVerBound::Incl(b) => v.cmp_full(b) != Ordering::Less,
            SemVerBound::Excl(b) => v.cmp_full(b) == Ordering::Greater,
        }
    }

    fn accepts_upper(&self, v: &Version) -> bool {
        match self {
            SemVerBound::Unbounded => true,
            SemVerBound::Incl(b) => v.cmp_full(b) != Ordering::Greater,
            SemVerBound::Excl(b) => v.cmp_full(b) == Ordering::Less,
        }
    }

    fn tighter_lower(a: &Self, b: &Self) -> Self {
        match (a, b) {
            (SemVerBound::Unbounded, x) | (x, SemVerBound::Unbounded) => x.clone(),
            (SemVerBound::Incl(va), SemVerBound::Incl(vb)) => {
                if va.cmp_full(vb) == Ordering::Less {
                    SemVerBound::Incl(vb.clone())
                } else {
                    SemVerBound::Incl(va.clone())
                }
            }
            (SemVerBound::Excl(va), SemVerBound::Excl(vb)) => {
                if va.cmp_full(vb) == Ordering::Less {
                    SemVerBound::Excl(vb.clone())
                } else {
                    SemVerBound::Excl(va.clone())
                }
            }
            (SemVerBound::Excl(ve), SemVerBound::Incl(vi)) | (SemVerBound::Incl(vi), SemVerBound::Excl(ve)) => {
                match ve.cmp_full(vi) {
                    Ordering::Less => SemVerBound::Incl(vi.clone()),
                    Ordering::Equal | Ordering::Greater => SemVerBound::Excl(ve.clone()),
                }
            }
        }
    }

    fn tighter_upper(a: &Self, b: &Self) -> Self {
        match (a, b) {
            (SemVerBound::Unbounded, x) | (x, SemVerBound::Unbounded) => x.clone(),
            (SemVerBound::Incl(va), SemVerBound::Incl(vb)) => {
                if va.cmp_full(vb) == Ordering::Greater {
                    SemVerBound::Incl(vb.clone())
                } else {
                    SemVerBound::Incl(va.clone())
                }
            }
            (SemVerBound::Excl(va), SemVerBound::Excl(vb)) => {
                if va.cmp_full(vb) == Ordering::Greater {
                    SemVerBound::Excl(vb.clone())
                } else {
                    SemVerBound::Excl(va.clone())
                }
            }
            (SemVerBound::Excl(ve), SemVerBound::Incl(vi)) | (SemVerBound::Incl(vi), SemVerBound::Excl(ve)) => {
                match ve.cmp_full(vi) {
                    Ordering::Greater => SemVerBound::Incl(vi.clone()),
                    Ordering::Equal | Ordering::Less => SemVerBound::Excl(ve.clone()),
                }
            }
        }
    }
}

#[derive(Clone, Debug)]
struct SemVerClause {
    lower: SemVerBound,
    upper: SemVerBound,
    /// `(major, minor, patch)` triples explicitly named by user-written pre-release comparators.
    pre_tuples: BTreeSet<(u64, u64, u64)>,
    empty: bool,
}

impl SemVerClause {
    fn all() -> Self {
        SemVerClause {
            lower: SemVerBound::Unbounded,
            upper: SemVerBound::Unbounded,
            pre_tuples: BTreeSet::new(),
            empty: false,
        }
    }

    fn empty() -> Self {
        SemVerClause {
            lower: SemVerBound::Unbounded,
            upper: SemVerBound::Unbounded,
            pre_tuples: BTreeSet::new(),
            empty: true,
        }
    }

    fn tighten_lower(&mut self, bound: SemVerBound) {
        self.lower = SemVerBound::tighter_lower(&self.lower, &bound);
    }

    fn tighten_upper(&mut self, bound: SemVerBound) {
        self.upper = SemVerBound::tighter_upper(&self.upper, &bound);
    }

    fn matches(&self, v: &Version) -> bool {
        if self.empty || !v.is_semver() {
            return false;
        }
        if v.is_prerelease() && !self.pre_tuples.contains(&v.core_triple()) {
            return false;
        }
        self.lower.accepts_lower(v) && self.upper.accepts_upper(v)
    }

    fn intersect(&self, other: &Self) -> Self {
        if self.empty || other.empty {
            return Self::empty();
        }
        let pre_tuples: BTreeSet<(u64, u64, u64)> = self.pre_tuples.intersection(&other.pre_tuples).copied().collect();
        let mut c = SemVerClause {
            lower: SemVerBound::tighter_lower(&self.lower, &other.lower),
            upper: SemVerBound::tighter_upper(&self.upper, &other.upper),
            pre_tuples,
            empty: false,
        };
        if c.witness().is_none() {
            c.empty = true;
        }
        c
    }

    /// Exact minimum witness over the infinite SemVer 2.0 space.
    fn witness(&self) -> Option<Version> {
        if self.empty {
            return None;
        }
        if let Some(v) = self.normal_witness() {
            return Some(v);
        }
        for &(m, n, p) in &self.pre_tuples {
            if let Some(v) = self.prerelease_witness_for(m, n, p) {
                return Some(v);
            }
        }
        None
    }

    fn normal_witness(&self) -> Option<Version> {
        if self.empty {
            return None;
        }
        let cand = match &self.lower {
            SemVerBound::Unbounded => Some(Version::semver_normal(0, 0, 0)),
            SemVerBound::Incl(v) => {
                if v.is_prerelease() {
                    let (m, n, p) = v.core_triple();
                    Some(Version::semver_normal(m, n, p))
                } else {
                    Some(v.public_version())
                }
            }
            SemVerBound::Excl(v) => {
                let (m, n, p) = v.core_triple();
                if v.is_prerelease() {
                    Some(Version::semver_normal(m, n, p))
                } else {
                    next_normal_semver(m, n, p)
                }
            }
        }?;
        if self.upper.accepts_upper(&cand) {
            Some(cand)
        } else {
            None
        }
    }

    fn prerelease_witness_for(&self, m: u64, n: u64, p: u64) -> Option<Version> {
        if self.empty {
            return None;
        }
        let min_pre = Version::semver_pre_zero(m, n, p);
        let cand = match &self.lower {
            SemVerBound::Unbounded => Some(min_pre),
            SemVerBound::Incl(v) => match v.cmp_full(&min_pre) {
                Ordering::Less | Ordering::Equal => Some(min_pre),
                Ordering::Greater => {
                    if v.core_triple() == (m, n, p) && v.is_prerelease() {
                        Some(v.public_version())
                    } else {
                        None
                    }
                }
            },
            SemVerBound::Excl(v) => match v.cmp_full(&min_pre) {
                Ordering::Less => Some(min_pre),
                Ordering::Equal => min_pre.semver_prerelease_successor(),
                Ordering::Greater => {
                    if v.core_triple() == (m, n, p) && v.is_prerelease() {
                        v.semver_prerelease_successor()
                    } else {
                        None
                    }
                }
            },
        }?;
        if self.upper.accepts_upper(&cand) {
            Some(cand)
        } else {
            None
        }
    }
}

fn next_normal_semver(m: u64, n: u64, p: u64) -> Option<Version> {
    if let Some(p2) = p.checked_add(1) {
        Some(Version::semver_normal(m, n, p2))
    } else if let Some(n2) = n.checked_add(1) {
        Some(Version::semver_normal(m, n2, 0))
    } else {
        m.checked_add(1).map(|m2| Version::semver_normal(m2, 0, 0))
    }
}

fn semver_upper_lt_zero(m: u64, n: u64, p: u64) -> SemVerBound {
    SemVerBound::Excl(Version::semver_pre_zero(m, n, p))
}

#[derive(Clone, Debug)]
struct PartialSemVer {
    major: Option<u64>,
    minor: Option<u64>,
    patch: Option<u64>,
    full: Option<Version>,
}

fn parse_partial_num(s: &str) -> Result<Option<u64>, RangeError> {
    if matches!(s, "*" | "x" | "X") {
        return Ok(None);
    }
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(RangeError::Parse(format!("invalid numeric segment {s:?}")));
    }
    if s.len() > 1 && s.starts_with('0') {
        return Err(RangeError::Parse(format!("leading zero in version segment {s:?}")));
    }
    let n = s
        .parse::<u64>()
        .map_err(|_| RangeError::Parse(format!("version segment out of range: {s:?}")))?;
    Ok(Some(n))
}

fn parse_partial_semver(raw: &str, allow_leading_v: bool, allow_wildcards: bool) -> Result<PartialSemVer, RangeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(RangeError::Parse("empty version in comparator".into()));
    }
    let s = if allow_leading_v {
        trimmed.strip_prefix('v').unwrap_or(trimmed)
    } else {
        trimmed
    };
    if s.is_empty() {
        return Err(RangeError::Parse(format!("invalid version {raw:?}")));
    }
    // Check if it has a pre-release or build suffix: only valid when all 3 numeric parts are concrete.
    if s.contains('-') || s.contains('+') {
        let v = Version::semver(s).map_err(|e| RangeError::Parse(e.to_string()))?;
        let (m, n, p) = v.core_triple();
        return Ok(PartialSemVer {
            major: Some(m),
            minor: Some(n),
            patch: Some(p),
            full: Some(v),
        });
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return Err(RangeError::Parse(format!("invalid version {raw:?}")));
    }
    let mut nums = [None; 3];
    let mut saw_wild = false;
    for (idx, part) in parts.iter().enumerate() {
        let parsed = parse_partial_num(part)?;
        if parsed.is_none() {
            if !allow_wildcards {
                return Err(RangeError::Parse(format!("wildcard not allowed in {raw:?}")));
            }
            saw_wild = true;
        } else if saw_wild {
            return Err(RangeError::Parse(format!("concrete segment after wildcard in {raw:?}")));
        }
        nums[idx] = parsed;
    }
    let full = match (nums[0], nums[1], nums[2]) {
        (Some(m), Some(n), Some(p)) => Some(Version::semver_normal(m, n, p)),
        _ => None,
    };
    Ok(PartialSemVer {
        major: nums[0],
        minor: nums[1],
        patch: nums[2],
        full,
    })
}

fn apply_caret(clause: &mut SemVerClause, pv: &PartialSemVer) {
    match (pv.major, pv.minor, pv.patch) {
        (None, _, _) => {}
        (Some(m), None, _) => {
            clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, 0, 0)));
            if let Some(m1) = m.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
            }
        }
        (Some(m), Some(n), None) => {
            clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, n, 0)));
            if m > 0 {
                if let Some(m1) = m.checked_add(1) {
                    clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
                }
            } else if let Some(n1) = n.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(0, n1, 0));
            }
        }
        (Some(m), Some(n), Some(p)) => {
            let v = pv.full.clone().unwrap_or_else(|| Version::semver_normal(m, n, p));
            if v.is_prerelease() {
                clause.pre_tuples.insert((m, n, p));
            }
            clause.tighten_lower(SemVerBound::Incl(v.public_version()));
            if m > 0 {
                if let Some(m1) = m.checked_add(1) {
                    clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
                }
            } else if n > 0 {
                if let Some(n1) = n.checked_add(1) {
                    clause.tighten_upper(semver_upper_lt_zero(0, n1, 0));
                }
            } else if let Some(p1) = p.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(0, 0, p1));
            }
        }
    }
}

fn apply_tilde(clause: &mut SemVerClause, pv: &PartialSemVer) {
    match (pv.major, pv.minor, pv.patch) {
        (None, _, _) => {}
        (Some(m), None, _) => {
            clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, 0, 0)));
            if let Some(m1) = m.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
            }
        }
        (Some(m), Some(n), None) => {
            clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, n, 0)));
            if let Some(n1) = n.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m, n1, 0));
            } else if let Some(m1) = m.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
            }
        }
        (Some(m), Some(n), Some(p)) => {
            let v = pv.full.clone().unwrap_or_else(|| Version::semver_normal(m, n, p));
            if v.is_prerelease() {
                clause.pre_tuples.insert((m, n, p));
            }
            clause.tighten_lower(SemVerBound::Incl(v.public_version()));
            if let Some(n1) = n.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m, n1, 0));
            } else if let Some(m1) = m.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
            }
        }
    }
}

fn apply_exact(clause: &mut SemVerClause, pv: &PartialSemVer) {
    match (pv.major, pv.minor, pv.patch) {
        (None, _, _) => {}
        (Some(m), None, _) => {
            clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, 0, 0)));
            if let Some(m1) = m.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
            }
        }
        (Some(m), Some(n), None) => {
            clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, n, 0)));
            if let Some(n1) = n.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m, n1, 0));
            } else if let Some(m1) = m.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
            }
        }
        (Some(m), Some(n), Some(p)) => {
            let v = pv.full.clone().unwrap_or_else(|| Version::semver_normal(m, n, p));
            if v.is_prerelease() {
                clause.pre_tuples.insert((m, n, p));
            }
            let vp = v.public_version();
            clause.tighten_lower(SemVerBound::Incl(vp.clone()));
            clause.tighten_upper(SemVerBound::Incl(vp));
        }
    }
}

fn apply_gt(clause: &mut SemVerClause, pv: &PartialSemVer) {
    match (pv.major, pv.minor, pv.patch) {
        (None, _, _) => {
            clause.empty = true;
        }
        (Some(m), None, _) => {
            if let Some(m1) = m.checked_add(1) {
                clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m1, 0, 0)));
            } else {
                clause.empty = true;
            }
        }
        (Some(m), Some(n), None) => {
            if let Some(n1) = n.checked_add(1) {
                clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, n1, 0)));
            } else if let Some(m1) = m.checked_add(1) {
                clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m1, 0, 0)));
            } else {
                clause.empty = true;
            }
        }
        (Some(m), Some(n), Some(p)) => {
            let v = pv.full.clone().unwrap_or_else(|| Version::semver_normal(m, n, p));
            if v.is_prerelease() {
                clause.pre_tuples.insert((m, n, p));
            }
            clause.tighten_lower(SemVerBound::Excl(v.public_version()));
        }
    }
}

fn apply_gte(clause: &mut SemVerClause, pv: &PartialSemVer) {
    match (pv.major, pv.minor, pv.patch) {
        (None, _, _) => {}
        (Some(m), None, _) => {
            clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, 0, 0)));
        }
        (Some(m), Some(n), None) => {
            clause.tighten_lower(SemVerBound::Incl(Version::semver_normal(m, n, 0)));
        }
        (Some(m), Some(n), Some(p)) => {
            let v = pv.full.clone().unwrap_or_else(|| Version::semver_normal(m, n, p));
            if v.is_prerelease() {
                clause.pre_tuples.insert((m, n, p));
            }
            clause.tighten_lower(SemVerBound::Incl(v.public_version()));
        }
    }
}

fn apply_lt(clause: &mut SemVerClause, pv: &PartialSemVer) {
    match (pv.major, pv.minor, pv.patch) {
        (None, _, _) => {
            clause.empty = true;
        }
        (Some(m), None, _) => {
            clause.tighten_upper(semver_upper_lt_zero(m, 0, 0));
        }
        (Some(m), Some(n), None) => {
            clause.tighten_upper(semver_upper_lt_zero(m, n, 0));
        }
        (Some(m), Some(n), Some(p)) => {
            let v = pv.full.clone().unwrap_or_else(|| Version::semver_normal(m, n, p));
            if v.is_prerelease() {
                clause.pre_tuples.insert((m, n, p));
            }
            clause.tighten_upper(SemVerBound::Excl(v.public_version()));
        }
    }
}

fn apply_lte(clause: &mut SemVerClause, pv: &PartialSemVer) {
    match (pv.major, pv.minor, pv.patch) {
        (None, _, _) => {}
        (Some(m), None, _) => {
            if let Some(m1) = m.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
            }
        }
        (Some(m), Some(n), None) => {
            if let Some(n1) = n.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m, n1, 0));
            } else if let Some(m1) = m.checked_add(1) {
                clause.tighten_upper(semver_upper_lt_zero(m1, 0, 0));
            }
        }
        (Some(m), Some(n), Some(p)) => {
            let v = pv.full.clone().unwrap_or_else(|| Version::semver_normal(m, n, p));
            if v.is_prerelease() {
                clause.pre_tuples.insert((m, n, p));
            }
            clause.tighten_upper(SemVerBound::Incl(v.public_version()));
        }
    }
}

fn parse_node_semver(spec: &str) -> Result<Vec<SemVerClause>, RangeError> {
    let branches: Vec<&str> = spec.split("||").collect();
    if branches.len() > MAX_OR_BRANCHES {
        return Err(RangeError::ComplexityLimit(format!(
            "range has {} OR branches (max {MAX_OR_BRANCHES})",
            branches.len()
        )));
    }
    let mut clauses = Vec::with_capacity(branches.len());
    for branch in branches {
        let raw_tokens: Vec<&str> = branch.split_whitespace().collect();
        if raw_tokens.is_empty() {
            clauses.push(SemVerClause::all());
            continue;
        }
        // Merge standalone operator tokens (`>=`, `<=`, `>`, `<`, `=`, `^`, `~`, `~>`) with the next token.
        let mut tokens: Vec<String> = Vec::with_capacity(raw_tokens.len());
        let mut idx = 0;
        while idx < raw_tokens.len() {
            let t = raw_tokens[idx];
            if matches!(t, ">=" | "<=" | ">" | "<" | "=" | "^" | "~" | "~>") {
                idx += 1;
                let Some(next) = raw_tokens.get(idx) else {
                    return Err(RangeError::Parse(format!("dangling operator {t:?}")));
                };
                if matches!(*next, "-" | ">=" | "<=" | ">" | "<" | "=" | "^" | "~" | "~>") {
                    return Err(RangeError::Parse(format!("unexpected token {next:?} after {t:?}")));
                }
                tokens.push(format!("{t}{next}"));
            } else {
                tokens.push(t.to_string());
            }
            idx += 1;
        }

        let mut clause = SemVerClause::all();
        let mut and_count = 0usize;
        let mut i = 0;
        while i < tokens.len() {
            and_count += 1;
            if and_count > MAX_AND_CLAUSES {
                return Err(RangeError::ComplexityLimit(format!(
                    "range clause has more than {MAX_AND_CLAUSES} AND comparators"
                )));
            }
            let tok = &tokens[i];
            if tok == "-" {
                return Err(RangeError::Parse("unexpected leading '-' in hyphen range".into()));
            }
            // Hyphen range: `LHS - RHS`.
            if tokens.get(i + 1).is_some_and(|s| s == "-") {
                let Some(rhs) = tokens.get(i + 2) else {
                    return Err(RangeError::Parse("dangling '-' in hyphen range".into()));
                };
                if starts_with_semver_op(tok) || starts_with_semver_op(rhs) {
                    return Err(RangeError::Parse(format!(
                        "operators not allowed inside hyphen range: {tok:?} - {rhs:?}"
                    )));
                }
                let lo = parse_partial_semver(tok, true, true)?;
                let hi = parse_partial_semver(rhs, true, true)?;
                apply_gte(&mut clause, &lo);
                apply_lte(&mut clause, &hi);
                i += 3;
                continue;
            }
            apply_node_comparator(&mut clause, tok)?;
            i += 1;
        }
        if clause.witness().is_none() {
            clause.empty = true;
        }
        if !clause.empty {
            clauses.push(clause);
        }
    }
    if clauses.len() > MAX_INTERVALS {
        return Err(RangeError::ComplexityLimit(format!(
            "range exceeds {MAX_INTERVALS} intervals"
        )));
    }
    Ok(clauses)
}

fn starts_with_semver_op(s: &str) -> bool {
    s.starts_with(">=")
        || s.starts_with("<=")
        || s.starts_with("~>")
        || s.starts_with('>')
        || s.starts_with('<')
        || s.starts_with('=')
        || s.starts_with('^')
        || s.starts_with('~')
}

fn apply_node_comparator(clause: &mut SemVerClause, tok: &str) -> Result<(), RangeError> {
    if let Some(rest) = tok.strip_prefix(">=") {
        let pv = parse_partial_semver(rest, true, true)?;
        apply_gte(clause, &pv);
    } else if let Some(rest) = tok.strip_prefix("<=") {
        let pv = parse_partial_semver(rest, true, true)?;
        apply_lte(clause, &pv);
    } else if let Some(rest) = tok.strip_prefix("~>") {
        let pv = parse_partial_semver(rest, true, true)?;
        apply_tilde(clause, &pv);
    } else if let Some(rest) = tok.strip_prefix('>') {
        let pv = parse_partial_semver(rest, true, true)?;
        apply_gt(clause, &pv);
    } else if let Some(rest) = tok.strip_prefix('<') {
        let pv = parse_partial_semver(rest, true, true)?;
        apply_lt(clause, &pv);
    } else if let Some(rest) = tok.strip_prefix('^') {
        let pv = parse_partial_semver(rest, true, true)?;
        apply_caret(clause, &pv);
    } else if let Some(rest) = tok.strip_prefix('~') {
        let pv = parse_partial_semver(rest, true, true)?;
        apply_tilde(clause, &pv);
    } else if let Some(rest) = tok.strip_prefix('=') {
        let pv = parse_partial_semver(rest, true, true)?;
        apply_exact(clause, &pv);
    } else {
        let pv = parse_partial_semver(tok, true, true)?;
        apply_exact(clause, &pv);
    }
    Ok(())
}

fn parse_cargo_semver(spec: &str) -> Result<Vec<SemVerClause>, RangeError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(RangeError::Parse("empty Cargo version requirement".into()));
    }
    if trimmed.contains("||") {
        return Err(RangeError::Parse(
            "Cargo version requirements do not support '||' disjunctions".into(),
        ));
    }
    let parts: Vec<&str> = trimmed.split(',').collect();
    if parts.len() > MAX_AND_CLAUSES {
        return Err(RangeError::ComplexityLimit(format!(
            "Cargo range has {} clauses (max {MAX_AND_CLAUSES})",
            parts.len()
        )));
    }
    let mut clause = SemVerClause::all();
    for raw_part in parts {
        let p = raw_part.trim();
        if p.is_empty() {
            return Err(RangeError::Parse("empty comma-separated Cargo comparator".into()));
        }
        // Reject hyphen ranges or whitespace-separated uncomma'd comparators.
        let (op, rest) = if let Some(r) = p.strip_prefix(">=") {
            (">=", r.trim())
        } else if let Some(r) = p.strip_prefix("<=") {
            ("<=", r.trim())
        } else if let Some(r) = p.strip_prefix('>') {
            (">", r.trim())
        } else if let Some(r) = p.strip_prefix('<') {
            ("<", r.trim())
        } else if let Some(r) = p.strip_prefix('=') {
            ("=", r.trim())
        } else if let Some(r) = p.strip_prefix('^') {
            ("^", r.trim())
        } else if let Some(r) = p.strip_prefix('~') {
            ("~", r.trim())
        } else {
            ("", p)
        };
        if rest.is_empty() || rest.chars().any(char::is_whitespace) {
            return Err(RangeError::Parse(format!("invalid Cargo comparator {p:?}")));
        }
        if op.is_empty() {
            let has_wild = rest.split('.').any(|seg| matches!(seg, "*" | "x" | "X"));
            if has_wild {
                let pv = parse_partial_semver(rest, false, true)?;
                apply_exact(&mut clause, &pv);
            } else {
                let pv = parse_partial_semver(rest, false, false)?;
                apply_caret(&mut clause, &pv);
            }
        } else {
            let pv = parse_partial_semver(rest, false, false)?;
            match op {
                ">=" => apply_gte(&mut clause, &pv),
                "<=" => apply_lte(&mut clause, &pv),
                ">" => apply_gt(&mut clause, &pv),
                "<" => apply_lt(&mut clause, &pv),
                "=" => apply_exact(&mut clause, &pv),
                "^" => apply_caret(&mut clause, &pv),
                "~" => apply_tilde(&mut clause, &pv),
                _ => return Err(RangeError::Parse(format!("unsupported operator {op:?}"))),
            }
        }
    }
    if clause.witness().is_none() {
        Ok(Vec::new())
    } else {
        Ok(vec![clause])
    }
}

/// Subtract `sub` from a single SemVer clause, returning disjoint/normal + pre-release slices covering `a \ sub`.
fn subtract_semver_clauses(a: &[SemVerClause], b: &[SemVerClause]) -> Result<Option<Version>, RangeError> {
    // Check normal versions and each pre-release tuple separately for exactness over infinite SemVer space.
    for ac in a {
        if ac.empty {
            continue;
        }
        // 1. Normal-version slice of `ac` minus all `b` clauses.
        let mut normal_rem = vec![SemVerClause {
            lower: ac.lower.clone(),
            upper: ac.upper.clone(),
            pre_tuples: BTreeSet::new(),
            empty: false,
        }];
        for bc in b {
            if bc.empty {
                continue;
            }
            let mut next = Vec::new();
            for cur in &normal_rem {
                // Below `bc.lower`
                if let Some(below_upper) = invert_lower_to_upper(&bc.lower) {
                    let mut c = cur.clone();
                    c.tighten_upper(below_upper);
                    if c.normal_witness().is_some() {
                        next.push(c);
                    }
                }
                // Above `bc.upper`
                if let Some(above_lower) = invert_upper_to_lower(&bc.upper) {
                    let mut c = cur.clone();
                    c.tighten_lower(above_lower);
                    if c.normal_witness().is_some() {
                        next.push(c);
                    }
                }
                if next.len() > MAX_INTERVALS {
                    return Err(RangeError::ComplexityLimit(format!(
                        "range difference exceeded {MAX_INTERVALS} intervals"
                    )));
                }
            }
            normal_rem = next;
            if normal_rem.is_empty() {
                break;
            }
        }
        for rem in &normal_rem {
            if let Some(w) = rem.normal_witness() {
                return Ok(Some(w));
            }
        }

        // 2. Each pre-release `(M, m, p)` slice in `ac.pre_tuples`.
        for &(m, n, p) in &ac.pre_tuples {
            let mut pre_set = BTreeSet::new();
            pre_set.insert((m, n, p));
            let mut pre_rem = vec![SemVerClause {
                lower: ac.lower.clone(),
                upper: ac.upper.clone(),
                pre_tuples: pre_set,
                empty: false,
            }];
            for bc in b {
                if bc.empty || !bc.pre_tuples.contains(&(m, n, p)) {
                    // `bc` rejects every pre-release on `(m, n, p)`, so it removes nothing from this slice.
                    continue;
                }
                let mut next = Vec::new();
                for cur in &pre_rem {
                    if let Some(below_upper) = invert_lower_to_upper(&bc.lower) {
                        let mut c = cur.clone();
                        c.tighten_upper(below_upper);
                        if c.prerelease_witness_for(m, n, p).is_some() {
                            next.push(c);
                        }
                    }
                    if let Some(above_lower) = invert_upper_to_lower(&bc.upper) {
                        let mut c = cur.clone();
                        c.tighten_lower(above_lower);
                        if c.prerelease_witness_for(m, n, p).is_some() {
                            next.push(c);
                        }
                    }
                    if next.len() > MAX_INTERVALS {
                        return Err(RangeError::ComplexityLimit(format!(
                            "range difference exceeded {MAX_INTERVALS} intervals"
                        )));
                    }
                }
                pre_rem = next;
                if pre_rem.is_empty() {
                    break;
                }
            }
            for rem in &pre_rem {
                if let Some(w) = rem.prerelease_witness_for(m, n, p) {
                    return Ok(Some(w));
                }
            }
        }
    }
    Ok(None)
}

fn invert_lower_to_upper(b: &SemVerBound) -> Option<SemVerBound> {
    match b {
        SemVerBound::Unbounded => None,
        SemVerBound::Incl(v) => Some(SemVerBound::Excl(v.clone())),
        SemVerBound::Excl(v) => Some(SemVerBound::Incl(v.clone())),
    }
}

fn invert_upper_to_lower(b: &SemVerBound) -> Option<SemVerBound> {
    match b {
        SemVerBound::Unbounded => None,
        SemVerBound::Incl(v) => Some(SemVerBound::Excl(v.clone())),
        SemVerBound::Excl(v) => Some(SemVerBound::Incl(v.clone())),
    }
}

// ---------------------------------------------------------------------------
// PEP 440 specifier set algebra (conforms to packaging 25.0)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum PepLower {
    Unbounded,
    /// `>= V` or `== V` (compares candidate's public version >= V).
    InclPublic(Version),
    /// `> V` (compares candidate's full version > V; base-family exclusions tracked separately).
    ExclFull(Version),
}

#[derive(Clone, Debug)]
enum PepUpper {
    Unbounded,
    /// `<= V` or `== V` (compares candidate's public version <= V).
    InclPublic(Version),
    /// `< V` (compares candidate's full version < V; base-family exclusions tracked separately).
    ExclFull(Version),
}

impl PepLower {
    fn accepts(&self, v: &Version) -> bool {
        match self {
            PepLower::Unbounded => true,
            PepLower::InclPublic(lo) => v.public_version().cmp_full(lo) != Ordering::Less,
            PepLower::ExclFull(lo) => v.cmp_full(lo) == Ordering::Greater,
        }
    }

    fn version(&self) -> Option<&Version> {
        match self {
            PepLower::Unbounded => None,
            PepLower::InclPublic(v) | PepLower::ExclFull(v) => Some(v),
        }
    }

    fn tighter(a: &Self, b: &Self) -> Self {
        match (a, b) {
            (PepLower::Unbounded, x) | (x, PepLower::Unbounded) => x.clone(),
            (PepLower::InclPublic(va), PepLower::InclPublic(vb)) => {
                if va.cmp_full(vb) == Ordering::Less {
                    PepLower::InclPublic(vb.clone())
                } else {
                    PepLower::InclPublic(va.clone())
                }
            }
            (PepLower::ExclFull(va), PepLower::ExclFull(vb)) => {
                if va.cmp_full(vb) == Ordering::Less {
                    PepLower::ExclFull(vb.clone())
                } else {
                    PepLower::ExclFull(va.clone())
                }
            }
            (PepLower::ExclFull(ve), PepLower::InclPublic(vi)) | (PepLower::InclPublic(vi), PepLower::ExclFull(ve)) => {
                match ve.cmp_full(vi) {
                    Ordering::Less => PepLower::InclPublic(vi.clone()),
                    Ordering::Equal | Ordering::Greater => PepLower::ExclFull(ve.clone()),
                }
            }
        }
    }
}

impl PepUpper {
    fn accepts(&self, v: &Version) -> bool {
        match self {
            PepUpper::Unbounded => true,
            PepUpper::InclPublic(hi) => v.public_version().cmp_full(hi) != Ordering::Greater,
            PepUpper::ExclFull(hi) => v.cmp_full(hi) == Ordering::Less,
        }
    }

    fn version(&self) -> Option<&Version> {
        match self {
            PepUpper::Unbounded => None,
            PepUpper::InclPublic(v) | PepUpper::ExclFull(v) => Some(v),
        }
    }

    fn tighter(a: &Self, b: &Self) -> Self {
        match (a, b) {
            (PepUpper::Unbounded, x) | (x, PepUpper::Unbounded) => x.clone(),
            (PepUpper::InclPublic(va), PepUpper::InclPublic(vb)) => {
                if va.cmp_full(vb) == Ordering::Greater {
                    PepUpper::InclPublic(vb.clone())
                } else {
                    PepUpper::InclPublic(va.clone())
                }
            }
            (PepUpper::ExclFull(va), PepUpper::ExclFull(vb)) => {
                if va.cmp_full(vb) == Ordering::Greater {
                    PepUpper::ExclFull(vb.clone())
                } else {
                    PepUpper::ExclFull(va.clone())
                }
            }
            (PepUpper::ExclFull(ve), PepUpper::InclPublic(vi)) | (PepUpper::InclPublic(vi), PepUpper::ExclFull(ve)) => {
                match ve.cmp_full(vi) {
                    Ordering::Greater => PepUpper::InclPublic(vi.clone()),
                    Ordering::Equal | Ordering::Less => PepUpper::ExclFull(ve.clone()),
                }
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PepPrefix {
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(u8, u64)>,
    post: Option<u64>,
}

impl PepPrefix {
    fn release_only(epoch: u64, release: Vec<u64>) -> Self {
        PepPrefix {
            epoch,
            release,
            pre: None,
            post: None,
        }
    }

    fn matches(&self, v: &Version) -> bool {
        if v.epoch != self.epoch {
            return false;
        }
        let Some(Pep440Parts {
            pre: v_pre,
            post: v_post,
            ..
        }) = v.pep440_parts()
        else {
            return false;
        };
        if self.pre.is_none() && self.post.is_none() {
            // Release-only prefix: zero-pad candidate release to `self.release.len()`.
            for (i, &seg) in self.release.iter().enumerate() {
                let got = v.release.get(i).copied().unwrap_or(0);
                if got != seg {
                    return false;
                }
            }
            true
        } else {
            // Prefix includes pre and/or post: release must match numerically (trailing-zero normalized).
            if cmp_release(&v.release, &self.release) != Ordering::Equal {
                return false;
            }
            if self.pre != v_pre {
                return false;
            }
            if let Some(p) = self.post
                && v_post != Some(p)
            {
                return false;
            }
            true
        }
    }
}

#[derive(Clone, Debug)]
struct PepClause {
    lower: PepLower,
    upper: PepUpper,
    /// `base_key` families where local versions are excluded (from `>V`).
    exclude_local_bases: BTreeSet<(u64, Vec<u64>)>,
    /// `base_key` families where post-releases are excluded (from `>V` when `!V.is_postrelease()`).
    exclude_post_bases: BTreeSet<(u64, Vec<u64>)>,
    /// `base_key` families where pre/dev-releases are excluded (from `<V` when `!V.is_prerelease()`).
    exclude_pre_bases: BTreeSet<(u64, Vec<u64>)>,
    /// Exact local-label pin from `==V+local`.
    required_local: Option<Version>,
    /// `!=V` (without local): excludes `V` and every `V+local`.
    excluded_public: Vec<Version>,
    /// `!=V+local`: excludes only that exact version+local.
    excluded_exact: Vec<Version>,
    /// `==prefix.*` and `~=` prefix requirements.
    prefix_includes: Vec<PepPrefix>,
    /// `!=prefix.*` prefix exclusions.
    prefix_excludes: Vec<PepPrefix>,
    /// `===S` arbitrary case-insensitive string equality requirements.
    arbitrary_eq: Vec<String>,
    /// Whole-specifier-set pre-release opt-in (`!=` never sets this).
    allows_prereleases: bool,
    empty: bool,
}

impl PepClause {
    fn all() -> Self {
        PepClause {
            lower: PepLower::Unbounded,
            upper: PepUpper::Unbounded,
            exclude_local_bases: BTreeSet::new(),
            exclude_post_bases: BTreeSet::new(),
            exclude_pre_bases: BTreeSet::new(),
            required_local: None,
            excluded_public: Vec::new(),
            excluded_exact: Vec::new(),
            prefix_includes: Vec::new(),
            prefix_excludes: Vec::new(),
            arbitrary_eq: Vec::new(),
            allows_prereleases: false,
            empty: false,
        }
    }

    fn matches(&self, v: &Version) -> bool {
        if self.empty || !v.is_pep440() {
            return false;
        }
        if v.is_prerelease() && !self.allows_prereleases {
            return false;
        }
        for s in &self.arbitrary_eq {
            if !v.text.trim().eq_ignore_ascii_case(s) {
                return false;
            }
        }
        if let Some(req) = &self.required_local
            && !v.same_precedence(req)
        {
            return false;
        }
        if !self.lower.accepts(v) || !self.upper.accepts(v) {
            return false;
        }
        let bk = v.base_key();
        if v.has_local() && self.exclude_local_bases.contains(&bk) {
            return false;
        }
        if v.is_postrelease() && self.exclude_post_bases.contains(&bk) {
            return false;
        }
        if v.is_prerelease() && self.exclude_pre_bases.contains(&bk) {
            return false;
        }
        let v_pub = v.public_version();
        if self.excluded_public.iter().any(|e| v_pub.same_precedence(e)) {
            return false;
        }
        if self.excluded_exact.iter().any(|e| v.same_precedence(e)) {
            return false;
        }
        if !self.prefix_includes.iter().all(|p| p.matches(v)) {
            return false;
        }
        if self.prefix_excludes.iter().any(|p| p.matches(v)) {
            return false;
        }
        true
    }

    fn intersect(&self, other: &Self) -> Self {
        let mut out = PepClause {
            lower: PepLower::tighter(&self.lower, &other.lower),
            upper: PepUpper::tighter(&self.upper, &other.upper),
            exclude_local_bases: self
                .exclude_local_bases
                .union(&other.exclude_local_bases)
                .cloned()
                .collect(),
            exclude_post_bases: self
                .exclude_post_bases
                .union(&other.exclude_post_bases)
                .cloned()
                .collect(),
            exclude_pre_bases: self
                .exclude_pre_bases
                .union(&other.exclude_pre_bases)
                .cloned()
                .collect(),
            required_local: None,
            excluded_public: self.excluded_public.clone(),
            excluded_exact: self.excluded_exact.clone(),
            prefix_includes: self.prefix_includes.clone(),
            prefix_excludes: self.prefix_excludes.clone(),
            arbitrary_eq: self.arbitrary_eq.clone(),
            allows_prereleases: self.allows_prereleases && other.allows_prereleases,
            empty: self.empty || other.empty,
        };
        match (&self.required_local, &other.required_local) {
            (Some(a), Some(b)) => {
                if a.same_precedence(b) {
                    out.required_local = Some(a.clone());
                } else {
                    out.empty = true;
                }
            }
            (Some(a), None) => out.required_local = Some(a.clone()),
            (None, Some(b)) => out.required_local = Some(b.clone()),
            (None, None) => {}
        }
        for v in &other.excluded_public {
            if !out.excluded_public.iter().any(|e| e.same_precedence(v)) {
                out.excluded_public.push(v.clone());
            }
        }
        for v in &other.excluded_exact {
            if !out.excluded_exact.iter().any(|e| e.same_precedence(v)) {
                out.excluded_exact.push(v.clone());
            }
        }
        for p in &other.prefix_includes {
            if !out.prefix_includes.contains(p) {
                out.prefix_includes.push(p.clone());
            }
        }
        for p in &other.prefix_excludes {
            if !out.prefix_excludes.contains(p) {
                out.prefix_excludes.push(p.clone());
            }
        }
        for s in &other.arbitrary_eq {
            if !out.arbitrary_eq.iter().any(|x| x.eq_ignore_ascii_case(s)) {
                out.arbitrary_eq.push(s.clone());
            }
        }
        out
    }

    fn witness(&self) -> Option<Version> {
        self.witness_matching(&|_| true, 0)
    }

    fn witness_matching<F: Fn(&Version) -> bool>(&self, pred: &F, extra_excl: usize) -> Option<Version> {
        if self.empty {
            return None;
        }
        let accept = |v: &Version| -> bool { self.matches(v) && pred(v) };
        let try_v = |v: Version| -> Option<Version> { accept(&v).then_some(v) };

        // 1. Arbitrary string equality `===` fixes the exact string.
        if !self.arbitrary_eq.is_empty() {
            let first = &self.arbitrary_eq[0];
            if !self.arbitrary_eq.iter().all(|s| s.eq_ignore_ascii_case(first)) {
                return None;
            }
            let v = Version::pep440(first).ok()?;
            return try_v(v);
        }
        // 2. Exact local pin `==V+local` fixes the exact version.
        if let Some(req) = &self.required_local {
            return try_v(req.clone());
        }

        // 3. Narrow prefix_includes for quick impossibility detection & prefix anchoring.
        let mut fixed_epoch: Option<u64> = None;
        let mut tight_rel_prefix: Option<Vec<u64>> = None;
        struct FixedPrePost {
            rel: Vec<u64>,
            pre: Option<(u8, u64)>,
            post: Option<u64>,
        }
        let mut fixed_pre_post: Option<FixedPrePost> = None;

        for p in &self.prefix_includes {
            if let Some(ep) = fixed_epoch {
                if ep != p.epoch {
                    return None;
                }
            } else {
                fixed_epoch = Some(p.epoch);
            }
            if p.pre.is_none() && p.post.is_none() {
                if let Some(cur) = &tight_rel_prefix {
                    let k = cur.len().min(p.release.len());
                    if cur[..k] != p.release[..k] {
                        return None;
                    }
                    if p.release.len() > cur.len() {
                        tight_rel_prefix = Some(p.release.clone());
                    }
                } else {
                    tight_rel_prefix = Some(p.release.clone());
                }
            } else {
                fixed_pre_post = Some(FixedPrePost {
                    rel: p.release.clone(),
                    pre: p.pre,
                    post: p.post,
                });
            }
        }

        let total_excl =
            self.excluded_public.len() + self.excluded_exact.len() + self.prefix_excludes.len() + extra_excl;
        let step_cap = (total_excl as u64).saturating_add(4);

        // 4. If a pre/post prefix was given (e.g., `==1.0a1.*` or `==1.0.post1.*`), probe its neighborhood.
        if let Some(FixedPrePost { rel, pre, post }) = fixed_pre_post {
            let ep = fixed_epoch.unwrap_or(0);
            if let Some(post_n) = post {
                let c = Version::pep440_from_parts(ep, rel.clone(), pre, Some(post_n), None);
                if accept(&c) {
                    return Some(c);
                }
                if self.allows_prereleases {
                    for d in 0..=step_cap {
                        let c = Version::pep440_from_parts(ep, rel.clone(), pre, Some(post_n), Some(d));
                        if accept(&c) {
                            return Some(c);
                        }
                    }
                }
            } else {
                let c = Version::pep440_from_parts(ep, rel.clone(), pre, None, None);
                if accept(&c) {
                    return Some(c);
                }
                for po in 0..=step_cap {
                    let c = Version::pep440_from_parts(ep, rel.clone(), pre, Some(po), None);
                    if accept(&c) {
                        return Some(c);
                    }
                    if self.allows_prereleases {
                        for d in 0..=step_cap {
                            let cd = Version::pep440_from_parts(ep, rel.clone(), pre, Some(po), Some(d));
                            if accept(&cd) {
                                return Some(cd);
                            }
                        }
                    }
                }
                if self.allows_prereleases {
                    for d in 0..=step_cap {
                        let c = Version::pep440_from_parts(ep, rel.clone(), pre, None, Some(d));
                        if accept(&c) {
                            return Some(c);
                        }
                    }
                }
            }
            return None;
        }

        // Check epoch bounds consistency.
        let min_epoch = self.lower.version().map_or(0, |v| v.epoch);
        let max_epoch = self.upper.version().map(|v| v.epoch);
        if let Some(mx) = max_epoch
            && min_epoch > mx
        {
            return None;
        }
        if let Some(fe) = fixed_epoch {
            if fe < min_epoch {
                return None;
            }
            if let Some(mx) = max_epoch
                && fe > mx
            {
                return None;
            }
        }

        // 5. Probe direct boundary endpoints and pre/post/dev neighbors around lower & upper bounds.
        if let Some(lo) = self.lower.version() {
            if let Some(w) = try_v(lo.public_version()) {
                return Some(w);
            }
            if let Some(w) = self.probe_same_release_neighbors_matching(lo, step_cap, pred) {
                return Some(w);
            }
        }
        if let Some(hi) = self.upper.version() {
            if let Some(w) = try_v(hi.public_version()) {
                return Some(w);
            }
            if let Some(w) = self.probe_same_release_neighbors_matching(hi, step_cap, pred) {
                return Some(w);
            }
        }

        // 6. Probe prefix base release (if any) and simple release anchors across candidate epochs.
        let mut candidate_epochs: Vec<u64> = Vec::new();
        if let Some(fe) = fixed_epoch {
            candidate_epochs.push(fe);
        } else {
            candidate_epochs.push(min_epoch);
            if let Some(mx) = max_epoch
                && mx != min_epoch
            {
                candidate_epochs.push(mx);
            }
            for delta in 1..=step_cap.min(4) {
                if let Some(next_ep) = min_epoch.checked_add(delta)
                    && max_epoch.is_none_or(|mx| next_ep <= mx)
                    && !candidate_epochs.contains(&next_ep)
                {
                    candidate_epochs.push(next_ep);
                }
            }
            if !candidate_epochs.contains(&0) && min_epoch == 0 {
                candidate_epochs.push(0);
            }
        }

        let try_final = |ep: u64, rel: Vec<u64>| -> Option<Version> {
            let v = Version::pep440_from_parts(ep, rel, None, None, None);
            accept(&v).then_some(v)
        };
        let try_release = |ep: u64, rel: Vec<u64>| -> Option<Version> {
            let v = Version::pep440_from_parts(ep, rel, None, None, None);
            if accept(&v) {
                return Some(v);
            }
            self.probe_same_release_neighbors_matching(&v, step_cap, pred)
        };

        for &ep in &candidate_epochs {
            // Effective release interval [lo_rel, hi_rel] within epoch `ep`.
            let lo_rel_from_bound = self
                .lower
                .version()
                .and_then(|v| if v.epoch == ep { Some(v.release.clone()) } else { None });
            let hi_rel_from_bound = self
                .upper
                .version()
                .and_then(|v| if v.epoch == ep { Some(v.release.clone()) } else { None });

            // Prefix constraints tighten the release interval to `[pref, next_sibling(pref))`.
            let pref_hi = tight_rel_prefix.as_ref().and_then(|p| next_sibling_release(p));

            let eff_lo: Option<Vec<u64>> = match (&lo_rel_from_bound, &tight_rel_prefix) {
                (Some(a), Some(p)) => {
                    if cmp_release(a, p) == Ordering::Less {
                        Some(p.clone())
                    } else {
                        Some(a.clone())
                    }
                }
                (Some(a), None) => Some(a.clone()),
                (None, Some(p)) => Some(p.clone()),
                (None, None) => None,
            };
            let eff_hi: Option<Vec<u64>> = match (&hi_rel_from_bound, &pref_hi) {
                (Some(b), Some(p)) => {
                    if cmp_release(b, p) == Ordering::Greater {
                        Some(p.clone())
                    } else {
                        Some(b.clone())
                    }
                }
                (Some(b), None) => Some(b.clone()),
                (None, Some(p)) => Some(p.clone()),
                (None, None) => None,
            };

            // 6a. Try `eff_lo` itself (and its post/pre/dev neighbors).
            if let Some(ref a) = eff_lo
                && let Some(w) = try_release(ep, a.clone())
            {
                return Some(w);
            }

            // 6b. Both lower and upper release bounds exist on epoch `ep`: dense segment synthesis!
            if let (Some(a), Some(b)) = (&eff_lo, &eff_hi) {
                if let Some(w) = self.probe_between_releases_matching(ep, a, b, step_cap, pred) {
                    return Some(w);
                }
                continue;
            }

            // 6c. Only upper release bound exists (lower unbounded on this epoch): probe below `b`.
            if let (None, Some(b)) = (&eff_lo, &eff_hi) {
                let zero = vec![0u64; b.len().max(1)];
                if let Some(w) = try_release(ep, vec![0]) {
                    return Some(w);
                }
                if let Some(w) = self.probe_between_releases_matching(ep, &zero, b, step_cap, pred) {
                    return Some(w);
                }
                continue;
            }

            // 6d. Unbounded above (with optional lower `a`): prefer clean final releases first, then neighbors.
            let base = eff_lo.unwrap_or_else(|| vec![0, 0, 0]);
            for k in 0..=step_cap {
                if let Some(last) = base.last().and_then(|x| x.checked_add(k)) {
                    let mut r = base.clone();
                    if let Some(slot) = r.last_mut() {
                        *slot = last;
                    }
                    if let Some(w) = try_final(ep, r) {
                        return Some(w);
                    }
                }
            }
            // Also try stepping major segment upward (in case `!=1.0.*` excludes the whole `base` prefix).
            let mut r = base.clone();
            if r.is_empty() {
                r.push(0);
            }
            for k in 1..=step_cap {
                if let Some(m) = r[0].checked_add(k)
                    && let Some(w) = try_final(ep, vec![m, 0, 0])
                {
                    return Some(w);
                }
            }
            // And stepping at deeper positions if `prefix_includes` locks the top segments.
            for k in 1..=step_cap {
                let mut ext = base.clone();
                ext.push(k);
                if let Some(w) = try_final(ep, ext) {
                    return Some(w);
                }
            }
            // Second pass: probe pre/post/dev neighbors on stepped releases (e.g. when `pred` selects prereleases).
            for k in 0..=step_cap {
                if let Some(last) = base.last().and_then(|x| x.checked_add(k)) {
                    let mut rr = base.clone();
                    if let Some(slot) = rr.last_mut() {
                        *slot = last;
                    }
                    if let Some(w) = try_release(ep, rr) {
                        return Some(w);
                    }
                }
            }
            for k in 1..=step_cap {
                if let Some(m) = r[0].checked_add(k)
                    && let Some(w) = try_release(ep, vec![m, 0, 0])
                {
                    return Some(w);
                }
            }
            for k in 1..=step_cap {
                let mut ext = base.clone();
                ext.push(k);
                if let Some(w) = try_release(ep, ext) {
                    return Some(w);
                }
            }
        }

        None
    }

    fn probe_same_release_neighbors_matching<F: Fn(&Version) -> bool>(
        &self,
        anchor: &Version,
        step_cap: u64,
        pred: &F,
    ) -> Option<Version> {
        let ep = anchor.epoch;
        let rel = &anchor.release;
        let Pep440Parts { pre, post, dev } = anchor.pep440_parts()?;
        let accept = |v: &Version| -> bool { self.matches(v) && pred(v) };

        // 1. Final release of the same release tuple.
        let fin = Version::pep440_from_parts(ep, rel.clone(), None, None, None);
        if accept(&fin) {
            return Some(fin);
        }

        // 2. Post-releases (and post-dev if prereleases allowed).
        let start_post = post.unwrap_or(0);
        let post_dev_start = if pre.is_none() && post.is_some() {
            dev.unwrap_or(0)
        } else {
            0
        };
        for d_post in 0..=step_cap {
            if let Some(p) = start_post.checked_add(d_post) {
                let c = Version::pep440_from_parts(ep, rel.clone(), None, Some(p), None);
                if accept(&c) {
                    return Some(c);
                }
                if self.allows_prereleases {
                    for d in 0..=step_cap {
                        let cd = Version::pep440_from_parts(ep, rel.clone(), None, Some(p), Some(d));
                        if accept(&cd) {
                            return Some(cd);
                        }
                        if let Some(dn) = post_dev_start.checked_add(d) {
                            let cd2 = Version::pep440_from_parts(ep, rel.clone(), None, Some(p), Some(dn));
                            if accept(&cd2) {
                                return Some(cd2);
                            }
                        }
                        if let Some(dn) = post_dev_start.checked_sub(d) {
                            let cd3 = Version::pep440_from_parts(ep, rel.clone(), None, Some(p), Some(dn));
                            if accept(&cd3) {
                                return Some(cd3);
                            }
                        }
                    }
                }
            }
            if d_post > 0
                && let Some(p) = start_post.checked_sub(d_post)
            {
                let c = Version::pep440_from_parts(ep, rel.clone(), None, Some(p), None);
                if accept(&c) {
                    return Some(c);
                }
                if self.allows_prereleases {
                    for d in 0..=step_cap {
                        let cd = Version::pep440_from_parts(ep, rel.clone(), None, Some(p), Some(d));
                        if accept(&cd) {
                            return Some(cd);
                        }
                    }
                }
            }
        }
        // Also try post0..start_post when `anchor` is an upper bound like `<1.0.post20`.
        for p in 0..start_post.min(step_cap) {
            let c = Version::pep440_from_parts(ep, rel.clone(), None, Some(p), None);
            if accept(&c) {
                return Some(c);
            }
            if self.allows_prereleases {
                let cd = Version::pep440_from_parts(ep, rel.clone(), None, Some(p), Some(0));
                if accept(&cd) {
                    return Some(cd);
                }
            }
        }

        // 3. Pre/dev neighbors when prereleases are allowed.
        if self.allows_prereleases {
            // Direct local perturbations around anchor's exact `(pre, post, dev)` (e.g. `1.1rc1.dev0` -> `1.1rc1.dev1`, `1.1rc1`).
            if let Some(d0) = dev {
                let no_dev = Version::pep440_from_parts(ep, rel.clone(), pre, post, None);
                if accept(&no_dev) {
                    return Some(no_dev);
                }
                for delta in 1..=step_cap {
                    if let Some(d_hi) = d0.checked_add(delta) {
                        let c = Version::pep440_from_parts(ep, rel.clone(), pre, post, Some(d_hi));
                        if accept(&c) {
                            return Some(c);
                        }
                    }
                    if let Some(d_lo) = d0.checked_sub(delta) {
                        let c = Version::pep440_from_parts(ep, rel.clone(), pre, post, Some(d_lo));
                        if accept(&c) {
                            return Some(c);
                        }
                    }
                }
            }
            // dev-only releases
            let dev_start = if pre.is_none() && post.is_none() {
                dev.unwrap_or(0)
            } else {
                0
            };
            for d in 0..=step_cap {
                if let Some(dn) = dev_start.checked_add(d) {
                    let c = Version::pep440_from_parts(ep, rel.clone(), None, None, Some(dn));
                    if accept(&c) {
                        return Some(c);
                    }
                }
                if d < dev_start {
                    let c = Version::pep440_from_parts(ep, rel.clone(), None, None, Some(d));
                    if accept(&c) {
                        return Some(c);
                    }
                }
            }
            // Around anchor's own `pre`
            if let Some((rank, num)) = pre {
                // Pre itself, pre-dev, pre-post, and pre-post-dev on same `(rank, num)`.
                let base_pre = Version::pep440_from_parts(ep, rel.clone(), Some((rank, num)), None, None);
                if accept(&base_pre) {
                    return Some(base_pre);
                }
                let pre_post_start = post.unwrap_or(0);
                for d in 0..=step_cap {
                    let c = Version::pep440_from_parts(ep, rel.clone(), Some((rank, num)), None, Some(d));
                    if accept(&c) {
                        return Some(c);
                    }
                    if let Some(po) = pre_post_start.checked_add(d) {
                        let cp = Version::pep440_from_parts(ep, rel.clone(), Some((rank, num)), Some(po), None);
                        if accept(&cp) {
                            return Some(cp);
                        }
                        let cpd = Version::pep440_from_parts(ep, rel.clone(), Some((rank, num)), Some(po), Some(0));
                        if accept(&cpd) {
                            return Some(cpd);
                        }
                    }
                    if d > 0
                        && let Some(po) = pre_post_start.checked_sub(d)
                    {
                        let cp = Version::pep440_from_parts(ep, rel.clone(), Some((rank, num)), Some(po), None);
                        if accept(&cp) {
                            return Some(cp);
                        }
                    }
                }
                // Next/previous pre numbers on same rank (both final and `.dev0`).
                for delta in 1..=step_cap {
                    if let Some(n2) = num.checked_add(delta) {
                        let c = Version::pep440_from_parts(ep, rel.clone(), Some((rank, n2)), None, None);
                        if accept(&c) {
                            return Some(c);
                        }
                        let cd = Version::pep440_from_parts(ep, rel.clone(), Some((rank, n2)), None, Some(0));
                        if accept(&cd) {
                            return Some(cd);
                        }
                    }
                    if let Some(n2) = num.checked_sub(delta) {
                        let c = Version::pep440_from_parts(ep, rel.clone(), Some((rank, n2)), None, None);
                        if accept(&c) {
                            return Some(c);
                        }
                        let cd = Version::pep440_from_parts(ep, rel.clone(), Some((rank, n2)), None, Some(0));
                        if accept(&cd) {
                            return Some(cd);
                        }
                    }
                }
            }
            // Standard pre anchors across ranks (a0, b0, rc0 and their .dev0)
            for rank in 0u8..=2 {
                for n in 0..=step_cap.min(6) {
                    let c = Version::pep440_from_parts(ep, rel.clone(), Some((rank, n)), None, None);
                    if accept(&c) {
                        return Some(c);
                    }
                    let cd = Version::pep440_from_parts(ep, rel.clone(), Some((rank, n)), None, Some(0));
                    if accept(&cd) {
                        return Some(cd);
                    }
                }
            }
        }
        None
    }

    /// Synthesize a release strictly between `a` and `b` on `ep` satisfying `self && pred`, including
    /// dense segment extension (e.g., `>1.0, <1.0.0.1` -> `1.0.0.0.1`) and pre-release neighbors.
    fn probe_between_releases_matching<F: Fn(&Version) -> bool>(
        &self,
        ep: u64,
        a_raw: &[u64],
        b_raw: &[u64],
        step_cap: u64,
        pred: &F,
    ) -> Option<Version> {
        let len = a_raw.len().max(b_raw.len()).max(1);
        let mut a = vec![0u64; len];
        let mut b = vec![0u64; len];
        for (i, &x) in a_raw.iter().enumerate() {
            a[i] = x;
        }
        for (i, &x) in b_raw.iter().enumerate() {
            b[i] = x;
        }

        let try_final_rel = |rel: Vec<u64>| -> Option<Version> {
            let c = Version::pep440_from_parts(ep, rel, None, None, None);
            (self.matches(&c) && pred(&c)).then_some(c)
        };
        let try_neighbors_rel = |rel: Vec<u64>| -> Option<Version> {
            let c = Version::pep440_from_parts(ep, rel, None, None, None);
            self.probe_same_release_neighbors_matching(&c, step_cap, pred)
        };

        let diff_idx = (0..len).find(|&i| a[i] != b[i]);
        let Some(i) = diff_idx else {
            // Numerically equal releases (e.g. `1.0` vs `1.0.0.0`): only pre/post/dev on that release can fit.
            let v = Version::pep440_from_parts(ep, a, None, None, None);
            return self.probe_same_release_neighbors_matching(&v, step_cap, pred);
        };
        if a[i] > b[i] {
            return None;
        }

        // Collect synthesized strictly-between release tuples in preference order: try clean final
        // releases first so e.g. `>1.0, <1.0.0.1, !=1.0.0.0.1` prefers `1.0.0.0.2` over `1.0.0.0.1.post0`,
        // then probe pre/post/dev neighbors if no clean final release satisfies `self && pred`.
        let mut candidates: Vec<Vec<u64>> = Vec::new();

        // 1. Direct steps at the first differing position `i`: `a[i] + k < b[i]`.
        for k in 1..=step_cap {
            if let Some(val) = a[i].checked_add(k) {
                if val < b[i] {
                    let mut r = a[..i].to_vec();
                    r.push(val);
                    if let Some(w) = try_final_rel(r.clone()) {
                        return Some(w);
                    }
                    candidates.push(r);
                } else {
                    break;
                }
            }
        }

        // 2. If `b[i+1..]` has a nonzero entry, `[b[..=i]]` lies strictly between `a` and `b`.
        if b[i + 1..].iter().any(|&x| x != 0) {
            let r = b[..=i].to_vec();
            if let Some(w) = try_final_rel(r.clone()) {
                return Some(w);
            }
            candidates.push(r);
        }

        // 3. Step at positions `j > i` within `a` (e.g., `>=1.0, <2.0, !=1.0.*` -> `1.1`).
        for j in (i + 1)..len {
            for k in 1..=step_cap {
                if let Some(val) = a[j].checked_add(k) {
                    let mut r = a[..j].to_vec();
                    r.push(val);
                    if let Some(w) = try_final_rel(r.clone()) {
                        return Some(w);
                    }
                    candidates.push(r);
                }
            }
        }

        // 4. Dense extension beyond `len`: `[a[0..len], k]` (e.g., `>1.0, <1.0.0.1` -> `1.0.0.0.1`).
        for k in 1..=step_cap {
            let mut r = a.clone();
            r.push(k);
            if let Some(w) = try_final_rel(r.clone()) {
                return Some(w);
            }
            candidates.push(r);
        }

        // 5. Try one more level deeper (`[a[0..len], 0, k]`) and a step from `[a[..=i], k]` when `a[i]+1 == b[i]`.
        for k in 1..=step_cap {
            let mut r = a[..=i].to_vec();
            r.push(k);
            if let Some(w) = try_final_rel(r.clone()) {
                return Some(w);
            }
            candidates.push(r);
        }
        for k in 1..=step_cap {
            let mut r = a.clone();
            r.push(0);
            r.push(k);
            if let Some(w) = try_final_rel(r.clone()) {
                return Some(w);
            }
            candidates.push(r);
        }

        // 6. Probe pre/post/dev neighbors on the synthesized releases and directly on `b`.
        for r in candidates {
            if let Some(w) = try_neighbors_rel(r) {
                return Some(w);
            }
        }
        if self.allows_prereleases {
            let vb = Version::pep440_from_parts(ep, b, None, None, None);
            if let Some(w) = self.probe_same_release_neighbors_matching(&vb, step_cap, pred) {
                return Some(w);
            }
        }

        None
    }

    fn difference_witness(&self, other: &Self) -> Option<Version> {
        if self.empty {
            return None;
        }
        if other.empty {
            return self.witness();
        }
        let not_other = |v: &Version| !other.matches(v);
        let extra_excl = other.excluded_public.len()
            + other.excluded_exact.len()
            + other.prefix_excludes.len()
            + other.prefix_includes.len()
            + 2;
        let step_cap =
            (self.excluded_public.len() + self.excluded_exact.len() + self.prefix_excludes.len() + extra_excl) as u64
                + 4;

        // Fast path: check `self.witness()` and general predicate-guided witness over `self \ other`.
        if let Some(w) = self.witness()
            && !other.matches(&w)
        {
            return Some(w);
        }

        // 1. Prerelease difference: `self` admits prereleases while `other` does not.
        //    Search the full interval of `self` (endpoints, successors, between-releases, unbounded steps)
        //    for any matching prerelease version.
        if self.allows_prereleases
            && !other.allows_prereleases
            && let Some(w) = self.witness_matching(&|v| v.is_prerelease() && !other.matches(v), extra_excl)
        {
            return Some(w);
        }

        // 2. Below `other.lower`.
        match &other.lower {
            PepLower::Unbounded => {}
            PepLower::InclPublic(v) => {
                let mut probe = self.clone();
                probe.upper = PepUpper::tighter(&probe.upper, &PepUpper::ExclFull(v.clone()));
                if let Some(w) = probe.witness_matching(&not_other, extra_excl) {
                    return Some(w);
                }
            }
            PepLower::ExclFull(v) => {
                let mut probe = self.clone();
                probe.upper = PepUpper::tighter(&probe.upper, &PepUpper::InclPublic(v.clone()));
                if let Some(w) = probe.witness_matching(&not_other, extra_excl) {
                    return Some(w);
                }
            }
        }

        // 3. Above `other.upper`.
        match &other.upper {
            PepUpper::Unbounded => {}
            PepUpper::InclPublic(v) => {
                let mut probe = self.clone();
                probe.lower = PepLower::tighter(&probe.lower, &PepLower::ExclFull(v.clone()));
                if let Some(w) = probe.witness_matching(&not_other, extra_excl) {
                    return Some(w);
                }
            }
            PepUpper::ExclFull(v) => {
                let mut probe = self.clone();
                probe.lower = PepLower::tighter(&probe.lower, &PepLower::InclPublic(v.clone()));
                if let Some(w) = probe.witness_matching(&not_other, extra_excl) {
                    return Some(w);
                }
            }
        }

        // 4. Base-family exclusions in `other` (`exclude_post_bases`, `exclude_local_bases`, `exclude_pre_bases`).
        let base_anchors = |ep: u64, rel: &[u64]| -> Vec<Version> {
            let r = if rel.is_empty() { vec![0] } else { rel.to_vec() };
            let target_bk = (ep, rel.to_vec());
            let mut out = vec![Version::pep440_from_parts(ep, r, None, None, None)];
            if let Some(lo) = self.lower.version()
                && lo.base_key() == target_bk
            {
                out.push(lo.public_version());
            }
            if let Some(hi) = self.upper.version()
                && hi.base_key() == target_bk
            {
                out.push(hi.public_version());
            }
            out
        };

        for (ep, rel) in &other.exclude_post_bases {
            for anchor in base_anchors(*ep, rel) {
                if let Some(w) = self.probe_same_release_neighbors_matching(&anchor, step_cap, &|v| {
                    v.is_postrelease() && !other.matches(v)
                }) {
                    return Some(w);
                }
            }
        }
        for (ep, rel) in &other.exclude_local_bases {
            if self.exclude_local_bases.contains(&(*ep, rel.clone())) {
                continue;
            }
            for anchor in base_anchors(*ep, rel) {
                let mut pub_bases = vec![anchor.clone()];
                if let Some(w) = self.probe_same_release_neighbors_matching(&anchor, step_cap, &|_| true) {
                    pub_bases.push(w);
                }
                for pb in pub_bases {
                    for k in 0..=step_cap {
                        let s = if k == 0 {
                            format!("{}+local", pb.canonical_string())
                        } else {
                            format!("{}+local.{k}", pb.canonical_string())
                        };
                        if let Ok(c) = Version::pep440(&s)
                            && self.matches(&c)
                            && !other.matches(&c)
                        {
                            return Some(c);
                        }
                    }
                }
            }
        }
        if self.allows_prereleases {
            for (ep, rel) in &other.exclude_pre_bases {
                for anchor in base_anchors(*ep, rel) {
                    if let Some(w) = self.probe_same_release_neighbors_matching(&anchor, step_cap, &|v| {
                        v.is_prerelease() && !other.matches(v)
                    }) {
                        return Some(w);
                    }
                }
            }
        }

        // 5. Point exclusions in `other` (`!=V`, `!=V+local`).
        for ex in &other.excluded_public {
            if self.matches(ex) && !other.matches(ex) {
                return Some(ex.clone());
            }
            for k in 0..=step_cap {
                let s = format!("{}+local.{k}", ex.canonical_string());
                if let Ok(c) = Version::pep440(&s)
                    && self.matches(&c)
                    && !other.matches(&c)
                {
                    return Some(c);
                }
            }
        }
        for ex in &other.excluded_exact {
            if self.matches(ex) && !other.matches(ex) {
                return Some(ex.clone());
            }
        }

        // 6. Prefix exclusions in `other`: any version in `self ∩ prefix` fails `other`.
        for px in &other.prefix_excludes {
            let mut probe = self.clone();
            probe.prefix_includes.push(px.clone());
            if let Some(w) = probe.witness_matching(&not_other, extra_excl) {
                return Some(w);
            }
        }

        // 7. Prefix inclusions in `other`: any version in `self` outside `px` fails `other`.
        for px in &other.prefix_includes {
            let mut probe = self.clone();
            probe.prefix_excludes.push(px.clone());
            if let Some(w) = probe.witness_matching(&not_other, extra_excl) {
                return Some(w);
            }
        }

        // 8. Exact local pin in `other`: any version in `self` != `req` fails `other`.
        if let Some(req) = &other.required_local {
            let mut probe = self.clone();
            probe.excluded_exact.push(req.clone());
            if let Some(w) = probe.witness_matching(&not_other, extra_excl) {
                return Some(w);
            }
            let pub_req = req.public_version();
            if self.matches(&pub_req) && !other.matches(&pub_req) {
                return Some(pub_req);
            }
            for k in 0..=step_cap {
                let s = format!("{}+alt.{k}", pub_req.canonical_string());
                if let Ok(c) = Version::pep440(&s)
                    && self.matches(&c)
                    && !other.matches(&c)
                {
                    return Some(c);
                }
            }
        }

        // 9. Arbitrary string equality in `other`: any version in `self` with different string fails `other`.
        if let Some(s0) = other.arbitrary_eq.first() {
            if let Ok(v) = Version::pep440(s0) {
                let mut probe = self.clone();
                probe.excluded_public.push(v);
                if let Some(w) = probe.witness_matching(&not_other, extra_excl) {
                    return Some(w);
                }
            }
            // Even on the same numeric value, an unnormalized spelling differs from `===`.
            if let Some(w) = self.witness() {
                for alt_text in [
                    format!("v{}", w.canonical_string()),
                    format!("{}.0", w.canonical_string()),
                ] {
                    if !alt_text.eq_ignore_ascii_case(s0)
                        && let Ok(alt) = Version::pep440(&alt_text)
                        && self.matches(&alt)
                        && !other.matches(&alt)
                    {
                        return Some(alt);
                    }
                }
            }
        }

        None
    }
}

fn next_sibling_release(prefix: &[u64]) -> Option<Vec<u64>> {
    if prefix.is_empty() {
        return None;
    }
    let mut out = prefix.to_vec();
    for i in (0..out.len()).rev() {
        if let Some(inc) = out[i].checked_add(1) {
            out[i] = inc;
            out.truncate(i + 1);
            return Some(out);
        }
    }
    None
}

fn parse_pep440_prefix(raw: &str) -> Result<(PepPrefix, bool), RangeError> {
    if raw.contains('+') {
        return Err(RangeError::Parse(format!(
            "local version label not permitted with '.*' wildcard: {raw:?}"
        )));
    }
    let v = Version::pep440(raw).map_err(|e| RangeError::Parse(e.to_string()))?;
    if v.has_local() || v.is_devrelease() {
        return Err(RangeError::Parse(format!(
            "dev or local segment not permitted with '.*' wildcard: {raw:?}"
        )));
    }
    let Pep440Parts { pre, post, .. } = v.pep440_parts().unwrap_or(Pep440Parts {
        pre: None,
        post: None,
        dev: None,
    });
    let is_pre = v.is_prerelease();
    Ok((
        PepPrefix {
            epoch: v.epoch,
            release: v.release,
            pre,
            post,
        },
        is_pre,
    ))
}

fn parse_pep440(spec: &str) -> Result<PepClause, RangeError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Ok(PepClause::all());
    }
    let parts: Vec<&str> = trimmed.split(',').collect();
    if parts.len() > MAX_AND_CLAUSES {
        return Err(RangeError::ComplexityLimit(format!(
            "PEP 440 specifier set has {} clauses (max {MAX_AND_CLAUSES})",
            parts.len()
        )));
    }
    let mut clause = PepClause::all();
    for raw_part in parts {
        let p = raw_part.trim();
        if p.is_empty() {
            return Err(RangeError::Parse("empty comma-separated PEP 440 specifier".into()));
        }
        let (op, rhs) = if let Some(r) = p.strip_prefix("===") {
            ("===", r.trim())
        } else if let Some(r) = p.strip_prefix("==") {
            ("==", r.trim())
        } else if let Some(r) = p.strip_prefix("!=") {
            ("!=", r.trim())
        } else if let Some(r) = p.strip_prefix("<=") {
            ("<=", r.trim())
        } else if let Some(r) = p.strip_prefix(">=") {
            (">=", r.trim())
        } else if let Some(r) = p.strip_prefix("~=") {
            ("~=", r.trim())
        } else if let Some(r) = p.strip_prefix('<') {
            ("<", r.trim())
        } else if let Some(r) = p.strip_prefix('>') {
            (">", r.trim())
        } else {
            return Err(RangeError::Parse(format!("missing PEP 440 operator in {p:?}")));
        };
        if rhs.is_empty() || rhs.chars().any(char::is_whitespace) {
            return Err(RangeError::Parse(format!("invalid PEP 440 version in {p:?}")));
        }

        match op {
            "===" => {
                if rhs.ends_with(".*") {
                    return Err(RangeError::Parse(format!(
                        "wildcard '.*' not allowed with '===': {p:?}"
                    )));
                }
                if let Ok(v) = Version::pep440(rhs)
                    && v.is_prerelease()
                {
                    clause.allows_prereleases = true;
                }
                clause.arbitrary_eq.push(rhs.to_string());
            }
            "==" => {
                if let Some(stem) = rhs.strip_suffix(".*") {
                    let (px, is_pre) = parse_pep440_prefix(stem)?;
                    if is_pre {
                        clause.allows_prereleases = true;
                    }
                    clause.prefix_includes.push(px);
                } else {
                    let v = Version::pep440(rhs).map_err(|e| RangeError::Parse(e.to_string()))?;
                    if v.is_prerelease() {
                        clause.allows_prereleases = true;
                    }
                    let pub_v = v.public_version();
                    if v.has_local() {
                        if let Some(existing) = &clause.required_local {
                            if !existing.same_precedence(&v) {
                                clause.empty = true;
                            }
                        } else {
                            clause.required_local = Some(v);
                        }
                    }
                    clause.lower = PepLower::tighter(&clause.lower, &PepLower::InclPublic(pub_v.clone()));
                    clause.upper = PepUpper::tighter(&clause.upper, &PepUpper::InclPublic(pub_v));
                }
            }
            "!=" => {
                // Per PEP 440 / packaging 25.0, `!=` never opts a specifier set into pre-releases.
                if let Some(stem) = rhs.strip_suffix(".*") {
                    let (px, _is_pre) = parse_pep440_prefix(stem)?;
                    clause.prefix_excludes.push(px);
                } else {
                    let v = Version::pep440(rhs).map_err(|e| RangeError::Parse(e.to_string()))?;
                    if v.has_local() {
                        clause.excluded_exact.push(v);
                    } else {
                        clause.excluded_public.push(v);
                    }
                }
            }
            "~=" => {
                if rhs.ends_with(".*") {
                    return Err(RangeError::Parse(format!("wildcard '.*' not allowed with '~=': {p:?}")));
                }
                let v = Version::pep440(rhs).map_err(|e| RangeError::Parse(e.to_string()))?;
                if v.has_local() {
                    return Err(RangeError::Parse(format!(
                        "local version label not permitted with '~=': {p:?}"
                    )));
                }
                if v.release.len() < 2 {
                    return Err(RangeError::Parse(format!(
                        "'~=' requires at least two release segments: {p:?}"
                    )));
                }
                if v.is_prerelease() {
                    clause.allows_prereleases = true;
                }
                let prefix_rel = v.release[..v.release.len() - 1].to_vec();
                clause
                    .prefix_includes
                    .push(PepPrefix::release_only(v.epoch, prefix_rel));
                clause.lower = PepLower::tighter(&clause.lower, &PepLower::InclPublic(v));
            }
            ">=" => {
                let v = parse_pep440_ordered_rhs(op, rhs, p)?;
                if v.is_prerelease() {
                    clause.allows_prereleases = true;
                }
                clause.lower = PepLower::tighter(&clause.lower, &PepLower::InclPublic(v));
            }
            "<=" => {
                let v = parse_pep440_ordered_rhs(op, rhs, p)?;
                if v.is_prerelease() {
                    clause.allows_prereleases = true;
                }
                clause.upper = PepUpper::tighter(&clause.upper, &PepUpper::InclPublic(v));
            }
            ">" => {
                let v = parse_pep440_ordered_rhs(op, rhs, p)?;
                if v.is_prerelease() {
                    clause.allows_prereleases = true;
                }
                let bk = v.base_key();
                clause.exclude_local_bases.insert(bk.clone());
                if !v.is_postrelease() {
                    clause.exclude_post_bases.insert(bk);
                }
                clause.lower = PepLower::tighter(&clause.lower, &PepLower::ExclFull(v));
            }
            "<" => {
                let v = parse_pep440_ordered_rhs(op, rhs, p)?;
                if v.is_prerelease() {
                    clause.allows_prereleases = true;
                }
                if !v.is_prerelease() {
                    clause.exclude_pre_bases.insert(v.base_key());
                }
                clause.upper = PepUpper::tighter(&clause.upper, &PepUpper::ExclFull(v));
            }
            _ => return Err(RangeError::Parse(format!("unsupported PEP 440 operator {op:?}"))),
        }
    }
    Ok(clause)
}

fn parse_pep440_ordered_rhs(op: &str, rhs: &str, full: &str) -> Result<Version, RangeError> {
    if rhs.ends_with(".*") {
        return Err(RangeError::Parse(format!(
            "wildcard '.*' not allowed with {op:?}: {full:?}"
        )));
    }
    let v = Version::pep440(rhs).map_err(|e| RangeError::Parse(e.to_string()))?;
    if v.has_local() {
        return Err(RangeError::Parse(format!(
            "local version label not permitted with {op:?}: {full:?}"
        )));
    }
    Ok(v)
}

// ---------------------------------------------------------------------------
// Public VersionRange API
// ---------------------------------------------------------------------------

impl VersionRange {
    /// Parse a version range in the given ecosystem grammar, enforcing complexity caps.
    pub fn parse(spec: &str, ecosystem: RangeEcosystem) -> Result<VersionRange, RangeError> {
        if spec.len() > MAX_RANGE_BYTES {
            return Err(RangeError::ComplexityLimit(format!(
                "range string is {} bytes (max {MAX_RANGE_BYTES})",
                spec.len()
            )));
        }
        let inner = match ecosystem {
            RangeEcosystem::SemVer => RangeInner::SemVer(parse_node_semver(spec)?),
            RangeEcosystem::Cargo => RangeInner::SemVer(parse_cargo_semver(spec)?),
            RangeEcosystem::Pep440 => RangeInner::Pep440(Box::new(parse_pep440(spec)?)),
        };
        Ok(VersionRange { ecosystem, inner })
    }

    /// Ecosystem this range belongs to.
    pub fn ecosystem(&self) -> RangeEcosystem {
        self.ecosystem
    }

    /// Test whether a parsed version satisfies this range.
    pub fn matches(&self, version: &Version) -> bool {
        match &self.inner {
            RangeInner::SemVer(clauses) => clauses.iter().any(|c| c.matches(version)),
            RangeInner::Pep440(clause) => clause.matches(version),
        }
    }

    /// Compute the exact intersection of two ranges from the same ecosystem.
    pub fn intersect(&self, other: &VersionRange) -> Result<VersionRange, RangeError> {
        if self.ecosystem != other.ecosystem {
            return Err(RangeError::EcosystemMismatch(self.ecosystem, other.ecosystem));
        }
        let inner = match (&self.inner, &other.inner) {
            (RangeInner::SemVer(a), RangeInner::SemVer(b)) => {
                let mut out = Vec::new();
                for ac in a {
                    for bc in b {
                        let c = ac.intersect(bc);
                        if !c.empty {
                            out.push(c);
                            if out.len() > MAX_INTERVALS {
                                return Err(RangeError::ComplexityLimit(format!(
                                    "intersection exceeded {MAX_INTERVALS} intervals"
                                )));
                            }
                        }
                    }
                }
                RangeInner::SemVer(out)
            }
            (RangeInner::Pep440(a), RangeInner::Pep440(b)) => RangeInner::Pep440(Box::new(a.intersect(b))),
            _ => return Err(RangeError::EcosystemMismatch(self.ecosystem, other.ecosystem)),
        };
        Ok(VersionRange {
            ecosystem: self.ecosystem,
            inner,
        })
    }

    /// Return a concrete version satisfying this range, or `None` if the range is empty.
    pub fn witness(&self) -> Option<Version> {
        match &self.inner {
            RangeInner::SemVer(clauses) => {
                let mut best: Option<Version> = None;
                for c in clauses {
                    if let Some(w) = c.witness() {
                        match &best {
                            None => best = Some(w),
                            Some(cur) if w.cmp_full(cur) == Ordering::Less => best = Some(w),
                            _ => {}
                        }
                    }
                }
                best
            }
            RangeInner::Pep440(clause) => clause.witness(),
        }
    }

    /// Whether no version in the ecosystem satisfies this range.
    pub fn is_empty(&self) -> bool {
        self.witness().is_none()
    }

    /// Whether there exists at least one version satisfying both `self` and `other`.
    pub fn intersects(&self, other: &VersionRange) -> Result<bool, RangeError> {
        Ok(!self.intersect(other)?.is_empty())
    }

    /// Return a concrete version satisfying `self` and NOT `other`, or `None` if `self` is a subset of `other`.
    pub fn difference_witness(&self, other: &VersionRange) -> Result<Option<Version>, RangeError> {
        if self.ecosystem != other.ecosystem {
            return Err(RangeError::EcosystemMismatch(self.ecosystem, other.ecosystem));
        }
        match (&self.inner, &other.inner) {
            (RangeInner::SemVer(a), RangeInner::SemVer(b)) => subtract_semver_clauses(a, b),
            (RangeInner::Pep440(a), RangeInner::Pep440(b)) => Ok(a.difference_witness(b)),
            _ => Err(RangeError::EcosystemMismatch(self.ecosystem, other.ecosystem)),
        }
    }

    /// Whether every version matching `self` also matches `other`.
    pub fn is_subset_of(&self, other: &VersionRange) -> Result<bool, RangeError> {
        Ok(self.difference_witness(other)?.is_none())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_vs_cargo_bare_and_prerelease_intersection() {
        let npm = VersionRange::parse("1.2.3", RangeEcosystem::SemVer).unwrap();
        let cargo = VersionRange::parse("1.2.3", RangeEcosystem::Cargo).unwrap();
        let v130 = Version::semver("1.3.0").unwrap();
        assert!(!npm.matches(&v130));
        assert!(cargo.matches(&v130));

        // Pre-release intersection drops tuples not allowed by both sides.
        let a = VersionRange::parse(">=1.2.3-alpha", RangeEcosystem::SemVer).unwrap();
        let b = VersionRange::parse(">=1.0.0", RangeEcosystem::SemVer).unwrap();
        let ab = a.intersect(&b).unwrap();
        assert!(!ab.matches(&Version::semver("1.2.3-beta").unwrap()));
        assert!(ab.matches(&Version::semver("1.2.3").unwrap()));
    }

    #[test]
    fn pep440_base_family_exclusions_and_dense_witness() {
        let gt_pre = VersionRange::parse(">1.0a1", RangeEcosystem::Pep440).unwrap();
        assert!(!gt_pre.matches(&Version::pep440("1.0.post1").unwrap()));
        assert!(!gt_pre.matches(&Version::pep440("1.0+abc").unwrap()));
        assert!(gt_pre.matches(&Version::pep440("1.0").unwrap()));

        let gt_post = VersionRange::parse(">1.0.post1", RangeEcosystem::Pep440).unwrap();
        assert!(!gt_post.matches(&Version::pep440("1.0.post2+abc").unwrap()));
        assert!(gt_post.matches(&Version::pep440("1.0.post2").unwrap()));

        let lt_post = VersionRange::parse("<1.0.post1, >=1.0a1", RangeEcosystem::Pep440).unwrap();
        assert!(!lt_post.matches(&Version::pep440("1.0rc1").unwrap()));
        assert!(lt_post.matches(&Version::pep440("1.0").unwrap()));

        let ne_pre = VersionRange::parse("!=1.0a1", RangeEcosystem::Pep440).unwrap();
        assert!(!ne_pre.matches(&Version::pep440("1.0a2").unwrap()));

        let a = VersionRange::parse(">1.0", RangeEcosystem::Pep440).unwrap();
        let b = VersionRange::parse("<1.0.0.1", RangeEcosystem::Pep440).unwrap();
        let w = a.intersect(&b).unwrap().witness().unwrap();
        assert_eq!(w.canonical_string(), "1.0.0.0.1");
    }
}
