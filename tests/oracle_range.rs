#![forbid(unsafe_code)]
//! Independent differential oracle, upstream golden vectors, infinite-space edge tests,
//! and CLI end-to-end checks for SemVer, Cargo, and PEP 440 range algebra.

mod common;

use std::cmp::Ordering;
use std::collections::BTreeSet;

use semver_poly_guard::range::{RangeEcosystem, RangeError, VersionRange};
use semver_poly_guard::version::Version;

// ===========================================================================
// Independent reference implementation (zero calls into `src/range.rs` or `src/version.rs`)
// ===========================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum RefPreIdent {
    Num(u64),
    Alpha(String),
}

impl Ord for RefPreIdent {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self, other) {
            (RefPreIdent::Num(a), RefPreIdent::Num(b)) => a.cmp(b),
            (RefPreIdent::Num(_), RefPreIdent::Alpha(_)) => Ordering::Less,
            (RefPreIdent::Alpha(_), RefPreIdent::Num(_)) => Ordering::Greater,
            (RefPreIdent::Alpha(a), RefPreIdent::Alpha(b)) => a.cmp(b),
        }
    }
}

impl PartialOrd for RefPreIdent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RefSemVer {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Vec<RefPreIdent>,
}

impl Ord for RefSemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for RefSemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

fn ref_parse_semver(s: &str) -> RefSemVer {
    let s = s.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    let no_build = s.split('+').next().unwrap();
    let (core, pre_opt) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (no_build, None),
    };
    let nums: Vec<u64> = core.split('.').map(|x| x.parse::<u64>().unwrap()).collect();
    assert_eq!(nums.len(), 3, "bad ref semver: {s}");
    let pre = pre_opt
        .map(|p| {
            p.split('.')
                .map(|id| {
                    if id.bytes().all(|b| b.is_ascii_digit()) {
                        RefPreIdent::Num(id.parse().unwrap())
                    } else {
                        RefPreIdent::Alpha(id.to_string())
                    }
                })
                .collect()
        })
        .unwrap_or_default();
    RefSemVer {
        major: nums[0],
        minor: nums[1],
        patch: nums[2],
        pre,
    }
}

#[derive(Clone, Debug)]
enum RefCmpOp {
    Eq,
    Gt,
    Gte,
    Lt,
    Lte,
}

#[derive(Clone, Debug)]
struct RefSvComp {
    op: RefCmpOp,
    ver: RefSemVer,
    user_pre: bool,
}

fn sv_zero(m: u64, n: u64, p: u64) -> RefSemVer {
    RefSemVer {
        major: m,
        minor: n,
        patch: p,
        pre: vec![RefPreIdent::Num(0)],
    }
}

fn sv_norm(m: u64, n: u64, p: u64) -> RefSemVer {
    RefSemVer {
        major: m,
        minor: n,
        patch: p,
        pre: Vec::new(),
    }
}

fn ref_parse_partial(s: &str) -> (Option<u64>, Option<u64>, Option<u64>, Option<RefSemVer>) {
    let s = s.trim();
    let s = s.strip_prefix('v').unwrap_or(s);
    if s.contains('-') || s.contains('+') {
        let v = ref_parse_semver(s);
        return (Some(v.major), Some(v.minor), Some(v.patch), Some(v));
    }
    let parts: Vec<&str> = s.split('.').collect();
    let mut vals = [None; 3];
    for (i, p) in parts.iter().enumerate() {
        vals[i] = if matches!(*p, "*" | "x" | "X") {
            None
        } else {
            Some(p.parse::<u64>().unwrap())
        };
    }
    let full = match (vals[0], vals[1], vals[2]) {
        (Some(m), Some(n), Some(p)) => Some(sv_norm(m, n, p)),
        _ => None,
    };
    (vals[0], vals[1], vals[2], full)
}

fn ref_desugar_comp(op: &str, rhs: &str, out: &mut Vec<RefSvComp>) {
    let (m, n, p, full) = ref_parse_partial(rhs);
    let push = |out: &mut Vec<RefSvComp>, c_op: RefCmpOp, v: RefSemVer, user_pre: bool| {
        out.push(RefSvComp {
            op: c_op,
            ver: v,
            user_pre,
        });
    };
    match op {
        "^" => match (m, n, p) {
            (None, _, _) => push(out, RefCmpOp::Gte, sv_zero(0, 0, 0), false),
            (Some(m), None, _) => {
                push(out, RefCmpOp::Gte, sv_norm(m, 0, 0), false);
                push(out, RefCmpOp::Lt, sv_zero(m + 1, 0, 0), false);
            }
            (Some(m), Some(n), None) => {
                push(out, RefCmpOp::Gte, sv_norm(m, n, 0), false);
                if m > 0 {
                    push(out, RefCmpOp::Lt, sv_zero(m + 1, 0, 0), false);
                } else {
                    push(out, RefCmpOp::Lt, sv_zero(0, n + 1, 0), false);
                }
            }
            (Some(m), Some(n), Some(p)) => {
                let v = full.unwrap();
                let up = !v.pre.is_empty();
                push(out, RefCmpOp::Gte, v, up);
                if m > 0 {
                    push(out, RefCmpOp::Lt, sv_zero(m + 1, 0, 0), false);
                } else if n > 0 {
                    push(out, RefCmpOp::Lt, sv_zero(0, n + 1, 0), false);
                } else {
                    push(out, RefCmpOp::Lt, sv_zero(0, 0, p + 1), false);
                }
            }
        },
        "~" => match (m, n, p) {
            (None, _, _) => push(out, RefCmpOp::Gte, sv_zero(0, 0, 0), false),
            (Some(m), None, _) => {
                push(out, RefCmpOp::Gte, sv_norm(m, 0, 0), false);
                push(out, RefCmpOp::Lt, sv_zero(m + 1, 0, 0), false);
            }
            (Some(m), Some(n), None) => {
                push(out, RefCmpOp::Gte, sv_norm(m, n, 0), false);
                push(out, RefCmpOp::Lt, sv_zero(m, n + 1, 0), false);
            }
            (Some(m), Some(n), Some(_)) => {
                let v = full.unwrap();
                let up = !v.pre.is_empty();
                push(out, RefCmpOp::Gte, v, up);
                push(out, RefCmpOp::Lt, sv_zero(m, n + 1, 0), false);
            }
        },
        "=" | "" => match (m, n, p) {
            (None, _, _) => push(out, RefCmpOp::Gte, sv_zero(0, 0, 0), false),
            (Some(m), None, _) => {
                push(out, RefCmpOp::Gte, sv_norm(m, 0, 0), false);
                push(out, RefCmpOp::Lt, sv_zero(m + 1, 0, 0), false);
            }
            (Some(m), Some(n), None) => {
                push(out, RefCmpOp::Gte, sv_norm(m, n, 0), false);
                push(out, RefCmpOp::Lt, sv_zero(m, n + 1, 0), false);
            }
            (Some(_), Some(_), Some(_)) => {
                let v = full.unwrap();
                let up = !v.pre.is_empty();
                push(out, RefCmpOp::Eq, v, up);
            }
        },
        ">=" => match (m, n, p) {
            (None, _, _) => push(out, RefCmpOp::Gte, sv_zero(0, 0, 0), false),
            (Some(m), None, _) => push(out, RefCmpOp::Gte, sv_norm(m, 0, 0), false),
            (Some(m), Some(n), None) => push(out, RefCmpOp::Gte, sv_norm(m, n, 0), false),
            (Some(_), Some(_), Some(_)) => {
                let v = full.unwrap();
                let up = !v.pre.is_empty();
                push(out, RefCmpOp::Gte, v, up);
            }
        },
        ">" => match (m, n, p) {
            (None, _, _) => push(out, RefCmpOp::Lt, sv_zero(0, 0, 0), false),
            (Some(m), None, _) => push(out, RefCmpOp::Gte, sv_norm(m + 1, 0, 0), false),
            (Some(m), Some(n), None) => push(out, RefCmpOp::Gte, sv_norm(m, n + 1, 0), false),
            (Some(_), Some(_), Some(_)) => {
                let v = full.unwrap();
                let up = !v.pre.is_empty();
                push(out, RefCmpOp::Gt, v, up);
            }
        },
        "<=" => match (m, n, p) {
            (None, _, _) => push(out, RefCmpOp::Gte, sv_zero(0, 0, 0), false),
            (Some(m), None, _) => push(out, RefCmpOp::Lt, sv_zero(m + 1, 0, 0), false),
            (Some(m), Some(n), None) => push(out, RefCmpOp::Lt, sv_zero(m, n + 1, 0), false),
            (Some(_), Some(_), Some(_)) => {
                let v = full.unwrap();
                let up = !v.pre.is_empty();
                push(out, RefCmpOp::Lte, v, up);
            }
        },
        "<" => match (m, n, p) {
            (None, _, _) => push(out, RefCmpOp::Lt, sv_zero(0, 0, 0), false),
            (Some(m), None, _) => push(out, RefCmpOp::Lt, sv_zero(m, 0, 0), false),
            (Some(m), Some(n), None) => push(out, RefCmpOp::Lt, sv_zero(m, n, 0), false),
            (Some(_), Some(_), Some(_)) => {
                let v = full.unwrap();
                let up = !v.pre.is_empty();
                push(out, RefCmpOp::Lt, v, up);
            }
        },
        other => panic!("unexpected op {other}"),
    }
}

fn ref_eval_sv_clause(comps: &[RefSvComp], v: &RefSemVer) -> bool {
    if !v.pre.is_empty() {
        let allowed = comps
            .iter()
            .any(|c| c.user_pre && c.ver.major == v.major && c.ver.minor == v.minor && c.ver.patch == v.patch);
        if !allowed {
            return false;
        }
    }
    comps.iter().all(|c| match c.op {
        RefCmpOp::Eq => v == &c.ver,
        RefCmpOp::Gt => v > &c.ver,
        RefCmpOp::Gte => v >= &c.ver,
        RefCmpOp::Lt => v < &c.ver,
        RefCmpOp::Lte => v <= &c.ver,
    })
}

fn ref_matches_node_semver(spec: &str, v_str: &str) -> bool {
    let v = ref_parse_semver(v_str);
    for branch in spec.split("||") {
        let toks: Vec<&str> = branch.split_whitespace().collect();
        if toks.is_empty() {
            if v.pre.is_empty() {
                return true;
            }
            continue;
        }
        let mut comps = Vec::new();
        let mut i = 0;
        while i < toks.len() {
            if toks.get(i + 1) == Some(&"-") {
                ref_desugar_comp(">=", toks[i], &mut comps);
                ref_desugar_comp("<=", toks[i + 2], &mut comps);
                i += 3;
                continue;
            }
            let tok = toks[i];
            if let Some(r) = tok.strip_prefix(">=") {
                ref_desugar_comp(">=", r, &mut comps);
            } else if let Some(r) = tok.strip_prefix("<=") {
                ref_desugar_comp("<=", r, &mut comps);
            } else if let Some(r) = tok.strip_prefix('>') {
                ref_desugar_comp(">", r, &mut comps);
            } else if let Some(r) = tok.strip_prefix('<') {
                ref_desugar_comp("<", r, &mut comps);
            } else if let Some(r) = tok.strip_prefix('^') {
                ref_desugar_comp("^", r, &mut comps);
            } else if let Some(r) = tok.strip_prefix('~') {
                ref_desugar_comp("~", r, &mut comps);
            } else if let Some(r) = tok.strip_prefix('=') {
                ref_desugar_comp("=", r, &mut comps);
            } else {
                ref_desugar_comp("", tok, &mut comps);
            }
            i += 1;
        }
        if ref_eval_sv_clause(&comps, &v) {
            return true;
        }
    }
    false
}

fn ref_matches_cargo(spec: &str, v_str: &str) -> bool {
    let v = ref_parse_semver(v_str);
    let mut comps = Vec::new();
    for raw in spec.split(',') {
        let tok = raw.trim();
        if let Some(r) = tok.strip_prefix(">=") {
            ref_desugar_comp(">=", r.trim(), &mut comps);
        } else if let Some(r) = tok.strip_prefix("<=") {
            ref_desugar_comp("<=", r.trim(), &mut comps);
        } else if let Some(r) = tok.strip_prefix('>') {
            ref_desugar_comp(">", r.trim(), &mut comps);
        } else if let Some(r) = tok.strip_prefix('<') {
            ref_desugar_comp("<", r.trim(), &mut comps);
        } else if let Some(r) = tok.strip_prefix('^') {
            ref_desugar_comp("^", r.trim(), &mut comps);
        } else if let Some(r) = tok.strip_prefix('~') {
            ref_desugar_comp("~", r.trim(), &mut comps);
        } else if let Some(r) = tok.strip_prefix('=') {
            ref_desugar_comp("=", r.trim(), &mut comps);
        } else if tok.contains('*') || tok.contains('x') || tok.contains('X') {
            ref_desugar_comp("=", tok, &mut comps);
        } else {
            ref_desugar_comp("^", tok, &mut comps);
        }
    }
    ref_eval_sv_clause(&comps, &v)
}

// --- Independent PEP 440 reference evaluator (transcribed directly from packaging 25.0 rules) ---

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum RefLocal {
    Alpha(String),
    Num(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RefPep {
    raw: String,
    epoch: u64,
    release: Vec<u64>,
    pre: Option<(u8, u64)>,
    post: Option<u64>,
    dev: Option<u64>,
    local: Vec<RefLocal>,
}

impl RefPep {
    fn is_prerelease(&self) -> bool {
        self.pre.is_some() || self.dev.is_some()
    }

    fn is_postrelease(&self) -> bool {
        self.post.is_some()
    }

    fn public(&self) -> RefPep {
        RefPep {
            raw: self.raw.clone(),
            epoch: self.epoch,
            release: self.release.clone(),
            pre: self.pre,
            post: self.post,
            dev: self.dev,
            local: Vec::new(),
        }
    }

    fn base_key(&self) -> (u64, Vec<u64>) {
        let mut r = self.release.clone();
        while r.last() == Some(&0) {
            r.pop();
        }
        (self.epoch, r)
    }

    fn cmp_pep(&self, o: &Self) -> Ordering {
        self.epoch
            .cmp(&o.epoch)
            .then_with(|| {
                let n = self.release.len().max(o.release.len());
                for i in 0..n {
                    let a = self.release.get(i).copied().unwrap_or(0);
                    let b = o.release.get(i).copied().unwrap_or(0);
                    if a != b {
                        return a.cmp(&b);
                    }
                }
                Ordering::Equal
            })
            .then_with(|| {
                let key = |p: &RefPep| {
                    let pre_k: (u8, u64) = match (p.pre, p.post, p.dev) {
                        (None, None, Some(_)) => (0, 0),
                        (Some((r, n)), _, _) => (1 + r, n),
                        (None, _, _) => (9, 0),
                    };
                    let post_k: i128 = p.post.map_or(-1, i128::from);
                    let dev_k: i128 = p.dev.map_or(i128::MAX, i128::from);
                    (pre_k, post_k, dev_k)
                };
                key(self).cmp(&key(o)).then_with(|| self.local.cmp(&o.local))
            })
    }
}

fn ref_parse_pep(text: &str) -> RefPep {
    let mut t = text.trim().to_ascii_lowercase();
    if let Some(s) = t.strip_prefix('v') {
        t = s.to_string();
    }
    let (body, local) = match t.split_once('+') {
        Some((b, l)) => {
            let segs = l
                .split(['.', '-', '_'])
                .map(|s| {
                    if s.bytes().all(|c| c.is_ascii_digit()) {
                        RefLocal::Num(s.parse().unwrap())
                    } else {
                        RefLocal::Alpha(s.to_string())
                    }
                })
                .collect();
            (b.to_string(), segs)
        }
        None => (t, Vec::new()),
    };
    let (epoch, rest) = match body.split_once('!') {
        Some((e, r)) => (e.parse::<u64>().unwrap(), r.to_string()),
        None => (0, body),
    };
    let bytes = rest.as_bytes();
    let mut i = 0;
    let mut release = Vec::new();
    loop {
        let s = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        release.push(rest[s..i].parse::<u64>().unwrap());
        if i < bytes.len() && bytes[i] == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            i += 1;
            continue;
        }
        break;
    }
    let mut pre = None;
    let mut post = None;
    let mut dev = None;
    let mut raw_tail = &rest[i..];
    if let Some(r) = raw_tail.strip_prefix('-') {
        let d = r.bytes().take_while(u8::is_ascii_digit).count();
        if d > 0 {
            post = Some(r[..d].parse().unwrap());
            raw_tail = &r[d..];
        }
    }
    let mut tail = raw_tail.replace(['-', '_'], ".");
    while !tail.is_empty() {
        let tt = tail.strip_prefix('.').unwrap_or(&tail).to_string();
        let take_n = |s: &str| -> (u64, String) {
            let s2 = s.strip_prefix('.').unwrap_or(s);
            let d = s2.bytes().take_while(u8::is_ascii_digit).count();
            let n = if d == 0 { 0 } else { s2[..d].parse().unwrap() };
            (n, s2[d..].to_string())
        };
        let mut hit = false;
        for (w, rk) in [
            ("alpha", 0u8),
            ("a", 0),
            ("beta", 1),
            ("b", 1),
            ("preview", 2),
            ("pre", 2),
            ("rc", 2),
            ("c", 2),
        ] {
            if let Some(r) = tt.strip_prefix(w) {
                let (n, rem) = take_n(r);
                pre = Some((rk, n));
                tail = rem;
                hit = true;
                break;
            }
        }
        if hit {
            continue;
        }
        if let Some(r) = tt
            .strip_prefix("post")
            .or_else(|| tt.strip_prefix("rev"))
            .or_else(|| tt.strip_prefix('r'))
        {
            let (n, rem) = take_n(r);
            post = Some(n);
            tail = rem;
            continue;
        }
        if let Some(r) = tt.strip_prefix("dev") {
            let (n, rem) = take_n(r);
            dev = Some(n);
            tail = rem;
            continue;
        }
        panic!("bad ref pep440 version: {text:?} (tail={tail:?})");
    }
    RefPep {
        raw: text.trim().to_string(),
        epoch,
        release,
        pre,
        post,
        dev,
        local,
    }
}

fn ref_pep_prefix_matches(prefix_raw: &str, v: &RefPep) -> bool {
    let p = ref_parse_pep(prefix_raw);
    if v.epoch != p.epoch {
        return false;
    }
    if p.pre.is_none() && p.post.is_none() {
        for (idx, &seg) in p.release.iter().enumerate() {
            if v.release.get(idx).copied().unwrap_or(0) != seg {
                return false;
            }
        }
        true
    } else {
        if v.base_key() != p.base_key() {
            return false;
        }
        if v.pre != p.pre {
            return false;
        }
        if p.post.is_some() && v.post != p.post {
            return false;
        }
        true
    }
}

fn ref_matches_pep440(spec: &str, v_str: &str) -> bool {
    let v = ref_parse_pep(v_str);
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return !v.is_prerelease();
    }
    let clauses: Vec<(&str, &str)> = trimmed
        .split(',')
        .map(|raw| {
            let p = raw.trim();
            if let Some(r) = p.strip_prefix("===") {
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
                panic!("bad ref pep440 clause {p:?}");
            }
        })
        .collect();

    // packaging 25.0: `!=` is excluded from pre-release opt-in.
    let allows_pre = clauses.iter().any(|&(op, rhs)| {
        if op == "!=" {
            return false;
        }
        if op == "===" {
            return Version::pep440(rhs).is_ok_and(|pv| pv.is_prerelease());
        }
        let stem = rhs.strip_suffix(".*").unwrap_or(rhs);
        ref_parse_pep(stem).is_prerelease()
    });
    if v.is_prerelease() && !allows_pre {
        return false;
    }

    for &(op, rhs) in &clauses {
        let ok = match op {
            "===" => v.raw.eq_ignore_ascii_case(rhs),
            "==" => {
                if let Some(stem) = rhs.strip_suffix(".*") {
                    ref_pep_prefix_matches(stem, &v)
                } else {
                    let s = ref_parse_pep(rhs);
                    if s.local.is_empty() {
                        v.public().cmp_pep(&s) == Ordering::Equal
                    } else {
                        v.cmp_pep(&s) == Ordering::Equal
                    }
                }
            }
            "!=" => {
                if let Some(stem) = rhs.strip_suffix(".*") {
                    !ref_pep_prefix_matches(stem, &v)
                } else {
                    let s = ref_parse_pep(rhs);
                    if s.local.is_empty() {
                        v.public().cmp_pep(&s) != Ordering::Equal
                    } else {
                        v.cmp_pep(&s) != Ordering::Equal
                    }
                }
            }
            "~=" => {
                let s = ref_parse_pep(rhs);
                let pref_str = format!(
                    "{}{}",
                    if s.epoch > 0 {
                        format!("{}!", s.epoch)
                    } else {
                        String::new()
                    },
                    s.release[..s.release.len() - 1]
                        .iter()
                        .map(u64::to_string)
                        .collect::<Vec<_>>()
                        .join(".")
                );
                v.public().cmp_pep(&s) != Ordering::Less && ref_pep_prefix_matches(&pref_str, &v)
            }
            ">=" => {
                let s = ref_parse_pep(rhs);
                v.public().cmp_pep(&s) != Ordering::Less
            }
            "<=" => {
                let s = ref_parse_pep(rhs);
                v.public().cmp_pep(&s) != Ordering::Greater
            }
            ">" => {
                let s = ref_parse_pep(rhs);
                let same_base = v.base_key() == s.base_key();
                v.cmp_pep(&s) == Ordering::Greater
                    && !(!s.is_postrelease() && v.is_postrelease() && same_base)
                    && !(!v.local.is_empty() && same_base)
            }
            "<" => {
                let s = ref_parse_pep(rhs);
                let same_base = v.base_key() == s.base_key();
                v.cmp_pep(&s) == Ordering::Less && !(!s.is_prerelease() && v.is_prerelease() && same_base)
            }
            _ => unreachable!(),
        };
        if !ok {
            return false;
        }
    }
    true
}

// ===========================================================================
// Upstream Golden Vectors
// ===========================================================================

#[test]
fn upstream_golden_node_semver_vectors() {
    // Transcribed from node-semver range-include / range-exclude fixtures.
    let cases: &[(&str, &str, bool)] = &[
        ("1.0.0 - 2.0.0", "1.2.3", true),
        ("1.0.0 - 2.0.0", "2.0.0", true),
        ("1.0.0 - 2.0.0", "2.0.1", false),
        ("1.2 - 2.3", "1.2.0", true),
        ("1.2 - 2.3", "2.3.9", true),
        ("1.2 - 2.3", "2.4.0", false),
        ("1.2 - 2.3", "2.4.0-alpha", false),
        ("^1.2.3", "1.2.3", true),
        ("^1.2.3", "1.9.9", true),
        ("^1.2.3", "2.0.0", false),
        ("^1.2.3", "2.0.0-alpha.1", false),
        ("^0.2.3", "0.2.9", true),
        ("^0.2.3", "0.3.0", false),
        ("^0.0.3", "0.0.3", true),
        ("^0.0.3", "0.0.4", false),
        ("^0.0.0", "0.0.0", true),
        ("^0.0.0", "0.0.1", false),
        ("^0.0", "0.0.5", true),
        ("^0.0", "0.1.0", false),
        ("^1.2.3-beta.2", "1.2.3-beta.4", true),
        ("^1.2.3-beta.2", "1.2.4-beta.2", false),
        ("^1.2.3-beta.2", "1.2.4", true),
        ("~1.2.3", "1.2.9", true),
        ("~1.2.3", "1.3.0", false),
        ("~1.2", "1.2.9", true),
        ("~1.2", "1.3.0", false),
        ("~1", "1.9.9", true),
        ("~1", "2.0.0", false),
        ("~0.2.3", "0.2.9", true),
        ("~0.2.3", "0.3.0", false),
        ("1.x", "1.9.9", true),
        ("1.x", "2.0.0", false),
        ("1.2.*", "1.2.99", true),
        ("1.2.*", "1.3.0", false),
        ("*", "0.0.0", true),
        ("*", "1.0.0-alpha", false),
        ("1.2.3", "1.2.3", true),
        ("1.2.3", "1.2.3+build.1", true),
        ("1.2.3", "1.2.4", false),
        ("=1.2.3", "1.2.3", true),
        (">=1.0.0 <2.0.0 || >=3.0.0 <4.0.0", "1.5.0", true),
        (">=1.0.0 <2.0.0 || >=3.0.0 <4.0.0", "2.5.0", false),
        (">=1.0.0 <2.0.0 || >=3.0.0 <4.0.0", "3.0.0", true),
        (">1.2.3 <1.2.4", "1.2.3", false),
        (">1.2.3 <1.2.4", "1.2.4", false),
    ];
    for &(spec, ver, expect) in cases {
        let r = VersionRange::parse(spec, RangeEcosystem::SemVer).unwrap();
        let v = Version::semver(ver).unwrap();
        assert_eq!(r.matches(&v), expect, "semver spec={spec:?} ver={ver:?}");
        assert_eq!(
            ref_matches_node_semver(spec, ver),
            expect,
            "ref semver spec={spec:?} ver={ver:?}"
        );
    }
}

#[test]
fn upstream_golden_cargo_vectors() {
    // Transcribed from Cargo's semver crate requirement semantics.
    let cases: &[(&str, &str, bool)] = &[
        ("1.2.3", "1.2.3", true),
        ("1.2.3", "1.9.0", true),
        ("1.2.3", "2.0.0", false),
        ("=1.2.3", "1.2.3", true),
        ("=1.2.3", "1.2.4", false),
        ("0.2.3", "0.2.9", true),
        ("0.2.3", "0.3.0", false),
        ("0.0.3", "0.0.3", true),
        ("0.0.3", "0.0.4", false),
        ("^1.2.3, <1.5.0", "1.4.9", true),
        ("^1.2.3, <1.5.0", "1.5.0", false),
        ("~1.2", "1.2.9", true),
        ("~1.2", "1.3.0", false),
        ("1.*", "1.8.0", true),
        ("1.*", "2.0.0", false),
        ("*", "3.2.1", true),
        ("*", "3.2.1-alpha", false),
        (">=1.2.3-alpha, <2.0.0", "1.2.3-beta", true),
        (">=1.2.3-alpha, <2.0.0", "1.2.4-alpha", false),
    ];
    for &(spec, ver, expect) in cases {
        let r = VersionRange::parse(spec, RangeEcosystem::Cargo).unwrap();
        let v = Version::semver(ver).unwrap();
        assert_eq!(r.matches(&v), expect, "cargo spec={spec:?} ver={ver:?}");
        assert_eq!(
            ref_matches_cargo(spec, ver),
            expect,
            "ref cargo spec={spec:?} ver={ver:?}"
        );
    }
    // Cargo rejects node-semver disjunctions, hyphens, and uncomma'd comparators.
    for bad in [
        "^1.0.0 || ^2.0.0",
        "1.0.0 - 2.0.0",
        ">=1.0.0 <2.0.0",
        "",
        "v1.0.0",
        "^1.*",
    ] {
        assert!(
            matches!(
                VersionRange::parse(bad, RangeEcosystem::Cargo),
                Err(RangeError::Parse(_))
            ),
            "expected Cargo parse error for {bad:?}"
        );
    }
}

#[test]
fn upstream_golden_pep440_packaging25_vectors() {
    // Transcribed from PEP 440 and packaging 25.0 specifier tests, including whole-base_version
    // exclusion rules for `>` / `<` and `!=` pre-release exclusion.
    let cases: &[(&str, &str, bool)] = &[
        ("<1.0", "0.9", true),
        ("<1.0", "1.0rc1", false),
        ("<1.0", "1.0.dev0", false),
        (">1.0", "1.0.post1", false),
        (">1.0", "1.0+abc", false),
        (">1.0", "1.0.0.1", true),
        (">1.0a1", "1.0.post1", false),
        (">1.0a1", "1.0+abc", false),
        (">1.0a1", "1.0a2+abc", false),
        (">1.0a1", "1.0a2", true),
        (">1.0a1", "1.0", true),
        (">1.0.post1", "1.0.post2+abc", false),
        (">1.0.post1", "1.0.post2", true),
        (">1.0.post1", "1.1+abc", true),
        ("<1.0.post1, >=1.0a1", "1.0rc1", false),
        ("<1.0.post1, >=1.0a1", "1.0.post1.dev0", false),
        ("<1.0.post1, >=1.0a1", "1.0", true),
        ("<1.0.post1, >=1.0a1", "1.0.post0", true),
        ("!=1.0a1", "1.0a2", false),
        ("!=1.0a1", "1.0", true),
        ("<=1.0", "1.0+abc", true),
        ("<=1.0", "1.0.post1", false),
        ("==1.0", "1.0.0", true),
        ("==1.0", "1.0+abc", true),
        ("==1.0+abc", "1.0+abc", true),
        ("==1.0+abc", "1.0", false),
        ("==1.0+abc", "1.0+def", false),
        ("!=1.0", "1.0+abc", false),
        ("!=1.0+abc", "1.0+abc", false),
        ("!=1.0+abc", "1.0", true),
        ("~=1.4.2", "1.4.2", true),
        ("~=1.4.2", "1.4.9", true),
        ("~=1.4.2", "1.5.0", false),
        ("~=1.4.2", "1.4.1", false),
        ("~=2.2", "2.2.0", true),
        ("~=2.2", "2.9.9", true),
        ("~=2.2", "3.0.0", false),
        ("==1.1.*", "1.1", true),
        ("==1.1.*", "1.1.0", true),
        ("==1.1.*", "1.1.5", true),
        ("==1.1.*", "1.2.0", false),
        ("!=1.1.*", "1.1.5", false),
        ("!=1.1.*", "1.2.0", true),
        ("===1.0", "1.0", true),
        ("===1.0", "1.0.0", false),
        ("===1.0+AbC", "1.0+abc", true),
    ];
    for &(spec, ver, expect) in cases {
        let r = VersionRange::parse(spec, RangeEcosystem::Pep440).unwrap();
        let v = Version::pep440(ver).unwrap();
        assert_eq!(r.matches(&v), expect, "pep440 spec={spec:?} ver={ver:?}");
        assert_eq!(
            ref_matches_pep440(spec, ver),
            expect,
            "ref pep440 spec={spec:?} ver={ver:?}"
        );
    }

    // Invalid PEP 440 specifier negative vectors.
    for bad in [
        "~=1",
        "~=1.0+local",
        ">=1.0+local",
        "<=1.0+local",
        ">1.0+local",
        "<1.0+local",
        "==1.0.dev1.*",
        "==1.0+abc.*",
        "!=1.0.dev1.*",
        "!=1.0+abc.*",
        "<1.0.*",
        "<=1.0.*",
        ">1.0.*",
        ">=1.0.*",
        "~=1.0.*",
        "===1.0.*",
        "1.0",
        ">=1.0,",
    ] {
        assert!(
            matches!(
                VersionRange::parse(bad, RangeEcosystem::Pep440),
                Err(RangeError::Parse(_))
            ),
            "expected PEP 440 parse error for {bad:?}"
        );
    }
}

// ===========================================================================
// Constructed Infinite-Space Edge & Anti-DoS Tests
// ===========================================================================

#[test]
fn constructed_infinite_space_and_caps() {
    // Dense PEP 440 witness synthesis.
    let a = VersionRange::parse(">1.0", RangeEcosystem::Pep440).unwrap();
    let b = VersionRange::parse("<1.0.0.1", RangeEcosystem::Pep440).unwrap();
    let ab = a.intersect(&b).unwrap();
    assert_eq!(ab.witness().unwrap().canonical_string(), "1.0.0.0.1");

    let c = VersionRange::parse("!=1.0.0.0.1", RangeEcosystem::Pep440).unwrap();
    let abc = ab.intersect(&c).unwrap();
    assert_eq!(abc.witness().unwrap().canonical_string(), "1.0.0.0.2");

    // Equal-padded open interval is empty.
    let eq_empty = VersionRange::parse(">1.0, <1.0.0.0", RangeEcosystem::Pep440).unwrap();
    assert!(eq_empty.is_empty());
    assert!(eq_empty.witness().is_none());

    // SemVer gap & pre-release immediate successor.
    let gap = VersionRange::parse(">1.2.3 <1.2.4", RangeEcosystem::SemVer).unwrap();
    assert!(gap.is_empty());
    assert!(gap.witness().is_none());

    let pre_a = VersionRange::parse(">=1.2.3-alpha", RangeEcosystem::SemVer).unwrap();
    let pre_b = VersionRange::parse(">=1.0.0", RangeEcosystem::SemVer).unwrap();
    let pre_ab = pre_a.intersect(&pre_b).unwrap();
    assert!(!pre_ab.matches(&Version::semver("1.2.3-beta").unwrap()));
    assert!(pre_ab.matches(&Version::semver("1.2.3").unwrap()));

    let pre_gap1 = VersionRange::parse(">1.2.3-alpha <1.2.3-alpha.1", RangeEcosystem::SemVer).unwrap();
    assert_eq!(pre_gap1.witness().unwrap().canonical_string(), "1.2.3-alpha.0");

    let pre_gap0 = VersionRange::parse(">1.2.3-alpha <1.2.3-alpha.0", RangeEcosystem::SemVer).unwrap();
    assert!(pre_gap0.is_empty());
    assert!(pre_gap0.witness().is_none());

    // Cross-ecosystem mismatch returns EcosystemMismatch.
    assert!(matches!(
        a.intersect(&pre_a),
        Err(RangeError::EcosystemMismatch(
            RangeEcosystem::Pep440,
            RangeEcosystem::SemVer
        ))
    ));

    // Anti-DoS range caps.
    let many_or = vec!["^1.0.0"; 300].join(" || ");
    assert!(matches!(
        VersionRange::parse(&many_or, RangeEcosystem::SemVer),
        Err(RangeError::ComplexityLimit(_))
    ));
    let many_and = vec![">=1.0.0"; 200].join(" ");
    assert!(matches!(
        VersionRange::parse(&many_and, RangeEcosystem::SemVer),
        Err(RangeError::ComplexityLimit(_))
    ));
    let huge = " ".repeat(65_536);
    assert!(matches!(
        VersionRange::parse(&huge, RangeEcosystem::SemVer),
        Err(RangeError::ComplexityLimit(_))
    ));
}

// ===========================================================================
// 4,500-Pair Seeded Differential Oracle (bound-centered lattice + coverage floors)
// ===========================================================================

struct Rng(u64);

impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
}

fn gen_semver_atom(rng: &mut Rng, tuples: &mut BTreeSet<(u64, u64, u64)>, cargo: bool) -> String {
    let m = rng.usize(3) as u64;
    let n = rng.usize(3) as u64;
    let p = rng.usize(3) as u64;
    tuples.insert((m, n, p));
    let pre_tag = match rng.usize(6) {
        0 => "-0",
        1 => "-alpha",
        2 => "-alpha.1",
        3 => "-beta.2",
        _ => "",
    };
    let build_tag = match rng.usize(8) {
        0 => "+001",
        1 => "+a",
        _ => "",
    };
    if cargo {
        match rng.usize(10) {
            0 => format!("{m}.{n}.{p}{pre_tag}{build_tag}"),
            1 => format!("={m}.{n}.{p}{pre_tag}"),
            2 => format!("^{m}.{n}.{p}{pre_tag}"),
            3 => format!("~{m}.{n}.{p}{pre_tag}"),
            4 => format!(">={m}.{n}.{p}{pre_tag}"),
            5 => format!(">{m}.{n}.{p}{pre_tag}"),
            6 => format!("<={m}.{n}.{p}{pre_tag}"),
            7 => format!("<{m}.{n}.{p}{pre_tag}"),
            8 => format!("{m}.{n}.*"),
            _ => format!("~{m}.{n}"),
        }
    } else {
        match rng.usize(12) {
            0 => format!("^{m}.{n}.{p}{pre_tag}{build_tag}"),
            1 => format!("~{m}.{n}.{p}{pre_tag}"),
            2 => format!(">={m}.{n}.{p}{pre_tag}"),
            3 => format!(">{m}.{n}.{p}{pre_tag}"),
            4 => format!("<={m}.{n}.{p}{pre_tag}"),
            5 => format!("<{m}.{n}.{p}{pre_tag}"),
            6 => format!("={m}.{n}.{p}{pre_tag}"),
            7 => format!("{m}.{n}.{p}{pre_tag}"),
            8 => format!("{m}.{n}.x"),
            9 => format!("{m}.x"),
            10 => {
                let m2 = m + (rng.usize(2) as u64);
                let n2 = rng.usize(3) as u64;
                let p2 = rng.usize(3) as u64;
                tuples.insert((m2, n2, p2));
                format!("{m}.{n}.{p} - {m2}.{n2}.{p2}")
            }
            _ => "*".to_string(),
        }
    }
}

fn gen_semver_range(rng: &mut Rng, tuples: &mut BTreeSet<(u64, u64, u64)>, cargo: bool) -> String {
    if cargo {
        let count = 1 + rng.usize(3);
        let parts: Vec<String> = (0..count).map(|_| gen_semver_atom(rng, tuples, true)).collect();
        parts.join(", ")
    } else {
        let branches = 1 + rng.usize(2);
        let mut out = Vec::with_capacity(branches);
        for _ in 0..branches {
            let count = 1 + rng.usize(2);
            let parts: Vec<String> = (0..count).map(|_| gen_semver_atom(rng, tuples, false)).collect();
            out.push(parts.join(" "));
        }
        out.join(" || ")
    }
}

fn build_semver_lattice(tuples: &BTreeSet<(u64, u64, u64)>) -> Vec<String> {
    let mut expanded = BTreeSet::new();
    expanded.insert((0, 0, 0));
    for &(m, n, p) in tuples {
        expanded.insert((m, n, p));
        expanded.insert((m, n, p + 1));
        expanded.insert((m, n + 1, 0));
        expanded.insert((m + 1, 0, 0));
        if p > 0 {
            expanded.insert((m, n, p - 1));
        }
        if n > 0 {
            expanded.insert((m, n - 1, 0));
        }
        if m > 0 {
            expanded.insert((m - 1, 0, 0));
        }
    }
    let mut out = Vec::new();
    for (m, n, p) in expanded {
        out.push(format!("{m}.{n}.{p}"));
        out.push(format!("{m}.{n}.{p}+001"));
        out.push(format!("{m}.{n}.{p}-0"));
        out.push(format!("{m}.{n}.{p}-alpha"));
        out.push(format!("{m}.{n}.{p}-alpha.0"));
        out.push(format!("{m}.{n}.{p}-alpha.1"));
        out.push(format!("{m}.{n}.{p}-beta.2"));
        out.push(format!("{m}.{n}.{p}-rc.1"));
    }
    out
}

fn gen_pep440_clause(rng: &mut Rng, bases: &mut BTreeSet<(u64, u64, u64, u64)>) -> String {
    let ep = if rng.usize(10) == 0 { 1u64 } else { 0u64 };
    let a = rng.usize(3) as u64;
    let b = rng.usize(3) as u64;
    let c = rng.usize(3) as u64;
    bases.insert((ep, a, b, c));
    let ep_s = if ep > 0 { format!("{ep}!") } else { String::new() };
    let suffix = match rng.usize(8) {
        0 => "a1",
        1 => "rc1",
        2 => ".dev0",
        3 => ".post1",
        4 => ".post1.dev0",
        _ => "",
    };
    let rel = if rng.usize(3) == 0 {
        format!("{ep_s}{a}.{b}")
    } else {
        format!("{ep_s}{a}.{b}.{c}")
    };
    match rng.usize(11) {
        0 => format!(">={rel}{suffix}"),
        1 => format!(">{rel}{suffix}"),
        2 => format!("<={rel}{suffix}"),
        3 => format!("<{rel}{suffix}"),
        4 => {
            let loc = if rng.usize(5) == 0 { "+abc" } else { "" };
            format!("=={rel}{suffix}{loc}")
        }
        5 => {
            let loc = if rng.usize(5) == 0 { "+abc" } else { "" };
            format!("!={rel}{suffix}{loc}")
        }
        6 => format!("~={ep_s}{a}.{b}.{c}{suffix}"),
        7 => format!("=={ep_s}{a}.{b}.*"),
        8 => format!("!={ep_s}{a}.{b}.*"),
        9 => format!("==={rel}{suffix}"),
        _ => format!(">={ep_s}{a}.{b}"),
    }
}

fn gen_pep440_range(rng: &mut Rng, bases: &mut BTreeSet<(u64, u64, u64, u64)>) -> String {
    let count = 1 + rng.usize(2);
    let parts: Vec<String> = (0..count).map(|_| gen_pep440_clause(rng, bases)).collect();
    parts.join(", ")
}

fn build_pep440_lattice(bases: &BTreeSet<(u64, u64, u64, u64)>) -> Vec<String> {
    let mut expanded = BTreeSet::new();
    expanded.insert((0, 0, 0, 0));
    for &(ep, a, b, c) in bases {
        expanded.insert((ep, a, b, c));
        expanded.insert((ep, a, b, c + 1));
        expanded.insert((ep, a, b + 1, 0));
        expanded.insert((ep, a + 1, 0, 0));
        if c > 0 {
            expanded.insert((ep, a, b, c - 1));
        }
        if b > 0 {
            expanded.insert((ep, a, b - 1, 0));
        }
    }
    let mut out = Vec::new();
    for (ep, a, b, c) in expanded {
        let ep_s = if ep > 0 { format!("{ep}!") } else { String::new() };
        for stem in [
            format!("{ep_s}{a}.{b}"),
            format!("{ep_s}{a}.{b}.{c}"),
            format!("{ep_s}{a}.{b}.{c}.1"),
            format!("{ep_s}{a}.{b}.{c}.0.1"),
        ] {
            out.push(stem.clone());
            out.push(format!("{stem}+abc"));
            out.push(format!("{stem}.dev0"));
            out.push(format!("{stem}a1"));
            out.push(format!("{stem}a2"));
            out.push(format!("{stem}rc1"));
            out.push(format!("{stem}.post0"));
            out.push(format!("{stem}.post1"));
            out.push(format!("{stem}.post1.dev0"));
            out.push(format!("{stem}.post2+abc"));
        }
    }
    out
}

#[test]
fn differential_oracle_4500_pairs_with_coverage_floors() {
    let mut rng = Rng(0x5eed_cafe_1234_5678);
    let mut intersecting = 0usize;
    let mut disjoint = 0usize;
    let mut pre_sensitive = 0usize;
    let mut asym_pre_intersections = 0usize;
    let mut pep_local_post_dev_sensitive = 0usize;

    // 1. 2,500 SemVer (node-semver) + 500 Cargo pairs.
    for (eco, count) in [(RangeEcosystem::SemVer, 2_500usize), (RangeEcosystem::Cargo, 500usize)] {
        let is_cargo = eco == RangeEcosystem::Cargo;
        for idx in 0..count {
            let mut tuples = BTreeSet::new();
            let sa = gen_semver_range(&mut rng, &mut tuples, is_cargo);
            let sb = gen_semver_range(&mut rng, &mut tuples, is_cargo);
            let ra = VersionRange::parse(&sa, eco).unwrap_or_else(|e| panic!("parse A failed ({sa:?}): {e}"));
            let rb = VersionRange::parse(&sb, eco).unwrap_or_else(|e| panic!("parse B failed ({sb:?}): {e}"));
            let rab = ra.intersect(&rb).unwrap();
            let rba = rb.intersect(&ra).unwrap();

            let lattice = build_semver_lattice(&tuples);
            let mut any_both = false;
            let mut saw_pre_diff = false;
            let mut saw_asym_pre = false;
            let mut any_a_not_b = false;
            let mut any_b_not_a = false;
            for vs in &lattice {
                let v = Version::semver(vs).unwrap();
                let exp_a = if is_cargo {
                    ref_matches_cargo(&sa, vs)
                } else {
                    ref_matches_node_semver(&sa, vs)
                };
                let exp_b = if is_cargo {
                    ref_matches_cargo(&sb, vs)
                } else {
                    ref_matches_node_semver(&sb, vs)
                };
                let got_a = ra.matches(&v);
                let got_b = rb.matches(&v);
                let got_ab = rab.matches(&v);
                let got_ba = rba.matches(&v);
                assert_eq!(got_a, exp_a, "{eco} #{idx} A={sa:?} v={vs:?}");
                assert_eq!(got_b, exp_b, "{eco} #{idx} B={sb:?} v={vs:?}");
                assert_eq!(got_ab, exp_a && exp_b, "{eco} #{idx} A∩B A={sa:?} B={sb:?} v={vs:?}");
                assert_eq!(got_ab, got_ba, "{eco} #{idx} commutativity A={sa:?} B={sb:?} v={vs:?}");

                if exp_a && exp_b {
                    any_both = true;
                }
                if exp_a && !exp_b {
                    any_a_not_b = true;
                }
                if exp_b && !exp_a {
                    any_b_not_a = true;
                }
                if v.is_prerelease() {
                    if exp_a != exp_b {
                        saw_pre_diff = true;
                    }
                    // Asymmetric pre-release intersection: one side accepts pre-release `v` while the other
                    // accepts the base normal release `(M, m, p)` but rejects `v` for lacking pre-release opt-in.
                    if (exp_a && !exp_b) || (exp_b && !exp_a) {
                        let (m, n, p) = v.core_triple();
                        let norm_s = format!("{m}.{n}.{p}");
                        let norm_a = if is_cargo {
                            ref_matches_cargo(&sa, &norm_s)
                        } else {
                            ref_matches_node_semver(&sa, &norm_s)
                        };
                        let norm_b = if is_cargo {
                            ref_matches_cargo(&sb, &norm_s)
                        } else {
                            ref_matches_node_semver(&sb, &norm_s)
                        };
                        if norm_a && norm_b {
                            saw_asym_pre = true;
                        }
                    }
                }
            }
            if saw_pre_diff {
                pre_sensitive += 1;
            }
            if saw_asym_pre {
                asym_pre_intersections += 1;
            }

            let w = rab.witness();
            assert_eq!(
                w.is_some(),
                rba.witness().is_some(),
                "{eco} #{idx} witness commutativity"
            );
            if let Some(ref wv) = w {
                intersecting += 1;
                let ws = wv.canonical_string();
                let exp_a = if is_cargo {
                    ref_matches_cargo(&sa, &ws)
                } else {
                    ref_matches_node_semver(&sa, &ws)
                };
                let exp_b = if is_cargo {
                    ref_matches_cargo(&sb, &ws)
                } else {
                    ref_matches_node_semver(&sb, &ws)
                };
                assert!(
                    exp_a && exp_b,
                    "{eco} #{idx} unsound witness {ws:?} for A={sa:?} B={sb:?}"
                );
            } else {
                disjoint += 1;
                assert!(
                    !any_both,
                    "{eco} #{idx} witness()=None but lattice found common version for A={sa:?} B={sb:?}"
                );
            }

            if let Some(dw) = ra.difference_witness(&rb).unwrap() {
                let ds = dw.canonical_string();
                let exp_a = if is_cargo {
                    ref_matches_cargo(&sa, &ds)
                } else {
                    ref_matches_node_semver(&sa, &ds)
                };
                let exp_b = if is_cargo {
                    ref_matches_cargo(&sb, &ds)
                } else {
                    ref_matches_node_semver(&sb, &ds)
                };
                assert!(
                    exp_a && !exp_b,
                    "{eco} #{idx} unsound diff witness {ds:?} for A={sa:?} \\ B={sb:?}"
                );
            } else {
                assert!(
                    !any_a_not_b,
                    "{eco} #{idx} is_subset_of=true but lattice found A\\B for A={sa:?} B={sb:?}"
                );
            }
            if let Some(dw) = rb.difference_witness(&ra).unwrap() {
                let ds = dw.canonical_string();
                let exp_a = if is_cargo {
                    ref_matches_cargo(&sa, &ds)
                } else {
                    ref_matches_node_semver(&sa, &ds)
                };
                let exp_b = if is_cargo {
                    ref_matches_cargo(&sb, &ds)
                } else {
                    ref_matches_node_semver(&sb, &ds)
                };
                assert!(
                    exp_b && !exp_a,
                    "{eco} #{idx} unsound diff witness {ds:?} for B={sb:?} \\ A={sa:?}"
                );
            } else {
                assert!(
                    !any_b_not_a,
                    "{eco} #{idx} is_subset_of=true but lattice found B\\A for B={sb:?} A={sa:?}"
                );
            }
        }
    }

    // 2. 1,500 PEP 440 pairs.
    for idx in 0..1_500usize {
        let mut bases = BTreeSet::new();
        let sa = gen_pep440_range(&mut rng, &mut bases);
        let sb = gen_pep440_range(&mut rng, &mut bases);
        let ra = VersionRange::parse(&sa, RangeEcosystem::Pep440).unwrap_or_else(|e| panic!("parse A ({sa:?}): {e}"));
        let rb = VersionRange::parse(&sb, RangeEcosystem::Pep440).unwrap_or_else(|e| panic!("parse B ({sb:?}): {e}"));
        let rab = ra.intersect(&rb).unwrap();
        let rba = rb.intersect(&ra).unwrap();

        let lattice = build_pep440_lattice(&bases);
        let mut any_both = false;
        let mut any_a_not_b = false;
        let mut any_b_not_a = false;
        let mut saw_pre_diff = false;
        let mut saw_lpd = false;
        for vs in &lattice {
            let v = Version::pep440(vs).unwrap();
            let exp_a = ref_matches_pep440(&sa, vs);
            let exp_b = ref_matches_pep440(&sb, vs);
            let got_a = ra.matches(&v);
            let got_b = rb.matches(&v);
            let got_ab = rab.matches(&v);
            let got_ba = rba.matches(&v);
            assert_eq!(got_a, exp_a, "pep440 #{idx} A={sa:?} v={vs:?}");
            assert_eq!(got_b, exp_b, "pep440 #{idx} B={sb:?} v={vs:?}");
            assert_eq!(got_ab, exp_a && exp_b, "pep440 #{idx} A∩B A={sa:?} B={sb:?} v={vs:?}");
            assert_eq!(got_ab, got_ba, "pep440 #{idx} commutativity A={sa:?} B={sb:?} v={vs:?}");
            if exp_a && exp_b {
                any_both = true;
            }
            if exp_a && !exp_b {
                any_a_not_b = true;
            }
            if exp_b && !exp_a {
                any_b_not_a = true;
            }
            if v.is_prerelease() && exp_a != exp_b {
                saw_pre_diff = true;
            }
            if (v.has_local() || v.is_postrelease() || v.is_devrelease()) && (exp_a != exp_b || (exp_a && exp_b)) {
                saw_lpd = true;
            }
        }
        if saw_pre_diff {
            pre_sensitive += 1;
        }
        if saw_lpd {
            pep_local_post_dev_sensitive += 1;
        }

        let w = rab.witness();
        assert_eq!(
            w.is_some(),
            rba.witness().is_some(),
            "pep440 #{idx} witness commutativity"
        );
        if let Some(ref wv) = w {
            intersecting += 1;
            let ws = &wv.text;
            assert!(
                ref_matches_pep440(&sa, ws) && ref_matches_pep440(&sb, ws),
                "pep440 #{idx} unsound witness {ws:?} for A={sa:?} B={sb:?}"
            );
        } else {
            disjoint += 1;
            assert!(
                !any_both,
                "pep440 #{idx} witness()=None but lattice found common version for A={sa:?} B={sb:?}"
            );
        }

        if let Some(dw) = ra.difference_witness(&rb).unwrap() {
            let ds = &dw.text;
            assert!(
                ref_matches_pep440(&sa, ds) && !ref_matches_pep440(&sb, ds),
                "pep440 #{idx} unsound diff witness {ds:?} for A={sa:?} \\ B={sb:?}"
            );
        } else {
            assert!(
                !any_a_not_b,
                "pep440 #{idx} is_subset_of=true but lattice found A\\B for A={sa:?} B={sb:?}"
            );
        }
        if let Some(dw) = rb.difference_witness(&ra).unwrap() {
            let ds = &dw.text;
            assert!(
                ref_matches_pep440(&sb, ds) && !ref_matches_pep440(&sa, ds),
                "pep440 #{idx} unsound diff witness {ds:?} for B={sb:?} \\ A={sa:?}"
            );
        } else {
            assert!(
                !any_b_not_a,
                "pep440 #{idx} is_subset_of=true but lattice found B\\A for B={sb:?} A={sa:?}"
            );
        }
    }

    // Non-vacuity coverage floors.
    assert!(intersecting >= 500, "too few intersecting pairs: {intersecting}");
    assert!(disjoint >= 500, "too few disjoint pairs: {disjoint}");
    assert!(
        pre_sensitive >= 200,
        "too few pre-release-sensitive pairs: {pre_sensitive}"
    );
    assert!(
        asym_pre_intersections >= 50,
        "too few asymmetric pre-release intersections: {asym_pre_intersections}"
    );
    assert!(
        pep_local_post_dev_sensitive >= 200,
        "too few local/post/dev-sensitive PEP 440 pairs: {pep_local_post_dev_sensitive}"
    );
}

#[test]
fn pep440_subset_and_difference_witness_vectors() {
    // Vectors checked against PEP 440 / `packaging` 25.0 specifier semantics, including
    // dense pre-release intervals, whole-base_version exclusions, local labels, and epochs.
    let cases: &[(&str, &str, bool)] = &[
        (">1.1rc1.dev0", ">1", false),
        ("<1.1.0.1.2.post2,<=1.1.2.1.dev1", "<1!2.2.2", false),
        (">1.1rc1.dev10", ">1", false),
        (">1.0", ">=1.0", true),
        (">=1.0, !=1.0", ">1.0", false),
        (">=1.0, !=1.0.post0", ">1.0", false),
        (">=1.0.post1", ">1.0.post0", false),
        ("==1.0", ">=1.0, <=1.0", true),
        ("~=1.4.2", ">=1.4.2, <1.5.0", true),
        (">=1.4.2, <1.5.0", "~=1.4.2", true),
        (">=1.0a1, <2.0", ">=1.0, <2.0", false),
        (">=1.0, <2.0", ">=1.0a1, <2.0", true),
        (">1.0, <1.0.0.1, >=1.0a0", ">1.0, <1.0.0.1", false),
        ("==1.0+abc", "==1.0", true),
        ("==1.0", "==1.0+abc", false),
        ("===1.0", "==1.0", true),
        ("==1.0", "===1.0", false),
    ];
    for &(sa, sb, expect_subset) in cases {
        let ra = VersionRange::parse(sa, RangeEcosystem::Pep440).unwrap();
        let rb = VersionRange::parse(sb, RangeEcosystem::Pep440).unwrap();
        let got = ra.is_subset_of(&rb).unwrap();
        assert_eq!(got, expect_subset, "pep440 subset A={sa:?} ⊆ B={sb:?}");
        if !expect_subset {
            let dw = ra
                .difference_witness(&rb)
                .unwrap()
                .unwrap_or_else(|| panic!("expected difference witness for A={sa:?} \\ B={sb:?}"));
            assert!(
                ref_matches_pep440(sa, &dw.text) && !ref_matches_pep440(sb, &dw.text),
                "unsound diff witness {:?} for A={sa:?} \\ B={sb:?}",
                dw.text
            );
        }
    }

    // CLI JSON check for `a_subset_b == false` on both pre-release subset repros.
    for (sa, sb) in [(">1.1rc1.dev0", ">1"), ("<1.1.0.1.2.post2,<=1.1.2.1.dev1", "<1!2.2.2")] {
        let r = common::run(&["range", sa, sb, "--ecosystem", "pep440", "--format", "json"]);
        assert_eq!(r.code, 0, "stderr={}", r.stderr);
        let j: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
        assert_eq!(
            j["a_subset_b"], false,
            "expected a_subset_b=false for {sa} vs {sb}: {j}"
        );
    }
}

// ===========================================================================
// CLI End-to-End Tests (`range` subcommand & strict SemVer 2.0 check)
// ===========================================================================

#[test]
fn cli_range_subcommand_and_strict_semver_check() {
    let r = common::run(&["range", ">1.0", "<1.0.0.1", "--ecosystem", "pep440", "--format", "json"]);
    assert_eq!(r.code, 0, "stderr={}", r.stderr);
    let j: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(j["intersects"], true);
    assert_eq!(j["witness"], "1.0.0.0.1");

    let r = common::run(&["range", ">1.2.3", "<1.2.4", "--ecosystem", "semver", "--format", "json"]);
    assert_eq!(r.code, 1, "stderr={}", r.stderr);
    let j: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(j["intersects"], false);
    assert!(j["witness"].is_null());

    // Bare `1.2.3`: exact in `semver`, caret in `cargo`.
    let r_npm = common::run(&["range", "1.2.3", "--ecosystem", "semver", "--version", "1.3.0"]);
    assert_eq!(r_npm.code, 1);
    let r_cargo = common::run(&["range", "1.2.3", "--ecosystem", "cargo", "--version", "1.3.0"]);
    assert_eq!(r_cargo.code, 0);

    // Invalid SemVer rejected with exit 2 by both `range` and `check`.
    for bad in [
        "01.2.3",
        "1.0.0+",
        "2.0.0+bad!!",
        "1.0.0-01",
        "vv1.0.0",
        "1.0.0+a+b",
        "1.0.0-a..b",
    ] {
        let rr = common::run(&["range", "^1.0.0", "--ecosystem", "semver", "--version", bad]);
        assert_eq!(rr.code, 2, "range should reject invalid SemVer {bad:?}");
        let rc = common::run(&[
            "check",
            &common::fixture("ts-types/old"),
            &common::fixture("ts-types/old"),
            "--old-version",
            "1.0.0",
            "--new-version",
            bad,
        ]);
        assert_eq!(rc.code, 2, "check should reject invalid SemVer {bad:?}");
    }
}
