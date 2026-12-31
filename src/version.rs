//! Version parsing, ordering and the bump policy.

use std::cmp::Ordering;

use serde::Serialize;

/// The kind of release between two versions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Bump {
    /// Same release (only pre/post/dev/build parts differ, or identical).
    None,
    /// Patch release.
    Patch,
    /// Minor release (compatible additions allowed).
    Minor,
    /// Major release (breaking changes allowed).
    Major,
}

/// How pre-1.0 versions are interpreted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Pre1 {
    /// Cargo's convention: in `0.y.z`, `y` acts as major and `z` as minor; every `0.0.z` bump is major.
    MinorIsMajor,
    /// SemVer item 4: anything may change before 1.0, so no bump is ever insufficient.
    AnythingGoes,
}

/// Version errors (exit code 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VersionError {
    /// Unparseable version string.
    Invalid(String),
    /// NEW is older than OLD.
    Downgrade(String, String),
    /// Different PEP 440 epochs.
    EpochChanged(String, String),
}

impl std::fmt::Display for VersionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VersionError::Invalid(v) => write!(f, "cannot parse version {v:?}"),
            VersionError::Downgrade(a, b) => write!(f, "NEW version {b} is older than OLD version {a}"),
            VersionError::EpochChanged(a, b) => write!(f, "versions {a} and {b} have different epochs"),
        }
    }
}

/// Extracted PEP 440 pre/post/dev suffix components.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pep440Parts {
    pub(crate) pre: Option<(u8, u64)>,
    pub(crate) post: Option<u64>,
    pub(crate) dev: Option<u64>,
}

/// A parsed version: release components plus an ordering key for everything else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// Original text.
    pub text: String,
    /// PEP 440 epoch (0 for SemVer).
    pub epoch: u64,
    /// Release components.
    pub release: Vec<u64>,
    /// SemVer 2.0 build metadata (text after `+`), ignored for precedence; always `None` for PEP 440.
    pub build: Option<String>,
    /// Suffix ordering key.
    suffix: Suffix,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Suffix {
    /// SemVer prerelease identifiers (empty = release).
    SemVer(Vec<Ident>),
    /// PEP 440 `(pre, post, dev)` and the local version label.
    Pep440 {
        pre: Option<(u8, u64)>,
        post: Option<u64>,
        dev: Option<u64>,
        local: Vec<LocalSeg>,
    },
}

/// A PEP 440 local version segment: numeric segments sort after alphanumeric ones.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LocalSeg {
    Alpha(String),
    Num(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Ident {
    Num(u64),
    Alpha(String),
}

impl Ord for Ident {
    fn cmp(&self, o: &Self) -> Ordering {
        match (self, o) {
            (Ident::Num(a), Ident::Num(b)) => a.cmp(b),
            (Ident::Num(_), Ident::Alpha(_)) => Ordering::Less,
            (Ident::Alpha(_), Ident::Num(_)) => Ordering::Greater,
            (Ident::Alpha(a), Ident::Alpha(b)) => a.cmp(b),
        }
    }
}
impl PartialOrd for Ident {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

pub(crate) fn cmp_release(a: &[u64], b: &[u64]) -> Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    Ordering::Equal
}

fn parse_semver_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn valid_semver_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

impl Version {
    /// Parse a strict SemVer 2.0 version (`1.2.3-rc.1+build`), accepting at most one leading `v`.
    /// Numeric core and pre-release identifiers are bounded to `u64`.
    pub fn semver(text: &str) -> Result<Version, VersionError> {
        let bad = || VersionError::Invalid(text.into());
        let trimmed = text.trim();
        let t = trimmed.strip_prefix('v').unwrap_or(trimmed);
        let (core_pre, build) = match t.split_once('+') {
            Some((cp, meta)) => {
                if meta.contains('+') || meta.is_empty() {
                    return Err(bad());
                }
                if !meta.split('.').all(valid_semver_ident) {
                    return Err(bad());
                }
                (cp, Some(meta.to_string()))
            }
            None => (t, None),
        };
        let (core, pre_raw) = match core_pre.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (core_pre, None),
        };
        let mut release = Vec::with_capacity(3);
        for part in core.split('.') {
            release.push(parse_semver_u64(part).ok_or_else(bad)?);
        }
        if release.len() != 3 {
            return Err(bad());
        }
        let pre = match pre_raw {
            None => Vec::new(),
            Some(p) => {
                if p.is_empty() {
                    return Err(bad());
                }
                let mut idents = Vec::new();
                for ident in p.split('.') {
                    if !valid_semver_ident(ident) {
                        return Err(bad());
                    }
                    if ident.bytes().all(|b| b.is_ascii_digit()) {
                        let n = parse_semver_u64(ident).ok_or_else(bad)?;
                        idents.push(Ident::Num(n));
                    } else {
                        idents.push(Ident::Alpha(ident.to_string()));
                    }
                }
                idents
            }
        };
        Ok(Version {
            text: text.into(),
            epoch: 0,
            release,
            build,
            suffix: Suffix::SemVer(pre),
        })
    }

    /// Parse a PEP 440 version (`1!2.0.1rc1.post2.dev3+local`).
    pub fn pep440(text: &str) -> Result<Version, VersionError> {
        let bad = || VersionError::Invalid(text.into());
        let mut t = text.trim().to_ascii_lowercase();
        if let Some(stripped) = t.strip_prefix('v') {
            t = stripped.to_string();
        }
        let (t, local) = match t.split_once('+') {
            Some((v, l)) => {
                let segs: Vec<LocalSeg> = l
                    .split(['.', '-', '_'])
                    .map(|seg| {
                        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric()) {
                            Err(bad())
                        } else if seg.bytes().all(|b| b.is_ascii_digit()) {
                            seg.parse::<u64>().map(LocalSeg::Num).map_err(|_| bad())
                        } else {
                            Ok(LocalSeg::Alpha(seg.to_string()))
                        }
                    })
                    .collect::<Result<_, _>>()?;
                (v.to_string(), segs)
            }
            None => (t, Vec::new()),
        };
        let (epoch, rest) = match t.split_once('!') {
            Some((e, r)) => (e.parse::<u64>().map_err(|_| bad())?, r.to_string()),
            None => (0, t),
        };
        let bytes = rest.as_bytes();
        let mut i = 0;
        let mut release = Vec::new();
        loop {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if start == i {
                return Err(bad());
            }
            release.push(rest[start..i].parse::<u64>().map_err(|_| bad())?);
            if i < bytes.len() && bytes[i] == b'.' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
                i += 1;
                continue;
            }
            break;
        }
        let mut pre = None;
        let mut post = None;
        let mut dev = None;
        // Implicit post release: `1.0-1` is `1.0.post1`.
        let mut raw = &rest[i..];
        if let Some(r) = raw.strip_prefix('-') {
            let digits = r.bytes().take_while(u8::is_ascii_digit).count();
            if digits > 0 {
                post = Some(r[..digits].parse::<u64>().map_err(|_| bad())?);
                raw = &r[digits..];
            }
        }
        let mut tail = raw.replace(['-', '_'], ".");
        // At most one separator before a number or a segment; numbers must fit in 64 bits.
        let take_num = |s: &mut String| -> Result<u64, VersionError> {
            let s2 = s.strip_prefix('.').unwrap_or(s);
            let digits: String = s2.chars().take_while(char::is_ascii_digit).collect();
            let n = if digits.is_empty() {
                0
            } else {
                digits.parse().map_err(|_| VersionError::Invalid(text.into()))?
            };
            *s = s2[digits.len()..].to_string();
            Ok(n)
        };
        while !tail.is_empty() {
            let tt = tail.strip_prefix('.').unwrap_or(&tail).to_string();
            let mut matched = false;
            for (word, rank) in [
                ("alpha", 0u8),
                ("a", 0),
                ("beta", 1),
                ("b", 1),
                ("preview", 2),
                ("pre", 2),
                ("rc", 2),
                ("c", 2),
            ] {
                if let Some(r) = tt.strip_prefix(word)
                    && pre.is_none()
                    && post.is_none()
                    && dev.is_none()
                {
                    let mut r = r.to_string();
                    pre = Some((rank, take_num(&mut r)?));
                    tail = r;
                    matched = true;
                    break;
                }
            }
            if matched {
                continue;
            }
            if let Some(r) = tt
                .strip_prefix("post")
                .or_else(|| tt.strip_prefix("rev"))
                .or_else(|| tt.strip_prefix('r'))
                && post.is_none()
                && dev.is_none()
            {
                let mut r = r.to_string();
                post = Some(take_num(&mut r)?);
                tail = r;
                continue;
            }
            if let Some(r) = tt.strip_prefix("dev")
                && dev.is_none()
            {
                let mut r = r.to_string();
                dev = Some(take_num(&mut r)?);
                tail = r;
                continue;
            }
            return Err(bad());
        }
        Ok(Version {
            text: text.into(),
            epoch,
            release,
            build: None,
            suffix: Suffix::Pep440 { pre, post, dev, local },
        })
    }

    /// The `(major, minor, patch)` triple, zero-filling missing components.
    pub fn core_triple(&self) -> (u64, u64, u64) {
        (self.comp(0), self.comp(1), self.comp(2))
    }

    /// Whether this version is a pre-release (SemVer: non-empty pre-release; PEP 440: pre or dev segment).
    pub fn is_prerelease(&self) -> bool {
        match &self.suffix {
            Suffix::SemVer(pre) => !pre.is_empty(),
            Suffix::Pep440 { pre, dev, .. } => pre.is_some() || dev.is_some(),
        }
    }

    /// Whether this version has a PEP 440 post-release segment (always `false` for SemVer).
    pub fn is_postrelease(&self) -> bool {
        match &self.suffix {
            Suffix::SemVer(_) => false,
            Suffix::Pep440 { post, .. } => post.is_some(),
        }
    }

    /// Whether this version has a PEP 440 dev-release segment (always `false` for SemVer).
    pub fn is_devrelease(&self) -> bool {
        match &self.suffix {
            Suffix::SemVer(_) => false,
            Suffix::Pep440 { dev, .. } => dev.is_some(),
        }
    }

    /// Whether this version has a PEP 440 local version label (always `false` for SemVer).
    pub fn has_local(&self) -> bool {
        match &self.suffix {
            Suffix::SemVer(_) => false,
            Suffix::Pep440 { local, .. } => !local.is_empty(),
        }
    }

    /// Return this version stripped of any PEP 440 local label or SemVer build metadata.
    pub fn public_version(&self) -> Version {
        let suffix = match &self.suffix {
            Suffix::SemVer(pre) => Suffix::SemVer(pre.clone()),
            Suffix::Pep440 { pre, post, dev, .. } => Suffix::Pep440 {
                pre: *pre,
                post: *post,
                dev: *dev,
                local: Vec::new(),
            },
        };
        let mut v = Version {
            text: String::new(),
            epoch: self.epoch,
            release: self.release.clone(),
            build: None,
            suffix,
        };
        v.text = v.canonical_string();
        v
    }

    /// Whether two versions have equal precedence (`cmp_full == Equal`).
    pub fn same_precedence(&self, other: &Version) -> bool {
        self.cmp_full(other) == Ordering::Equal
    }

    /// For a SemVer pre-release `[a_1, ..., a_k]`, returns its unique immediate successor `[a_1, ..., a_k, 0]`.
    /// Returns `None` for normal SemVer versions and PEP 440 versions.
    pub fn semver_prerelease_successor(&self) -> Option<Version> {
        let Suffix::SemVer(pre) = &self.suffix else {
            return None;
        };
        if pre.is_empty() {
            return None;
        }
        let mut next = pre.clone();
        next.push(Ident::Num(0));
        let mut v = Version {
            text: String::new(),
            epoch: 0,
            release: self.release.clone(),
            build: None,
            suffix: Suffix::SemVer(next),
        };
        v.text = v.canonical_string();
        Some(v)
    }

    /// Canonical string representation of this version.
    pub fn canonical_string(&self) -> String {
        let mut out = String::new();
        match &self.suffix {
            Suffix::SemVer(pre) => {
                let (m, n, p) = self.core_triple();
                out.push_str(&format!("{m}.{n}.{p}"));
                if !pre.is_empty() {
                    out.push('-');
                    for (idx, ident) in pre.iter().enumerate() {
                        if idx > 0 {
                            out.push('.');
                        }
                        match ident {
                            Ident::Num(n) => out.push_str(&n.to_string()),
                            Ident::Alpha(s) => out.push_str(s),
                        }
                    }
                }
                if let Some(b) = &self.build {
                    out.push('+');
                    out.push_str(b);
                }
            }
            Suffix::Pep440 { pre, post, dev, local } => {
                if self.epoch > 0 {
                    out.push_str(&format!("{}!", self.epoch));
                }
                for (idx, seg) in self.release.iter().enumerate() {
                    if idx > 0 {
                        out.push('.');
                    }
                    out.push_str(&seg.to_string());
                }
                if let Some((rank, n)) = pre {
                    let tag = match rank {
                        0 => "a",
                        1 => "b",
                        _ => "rc",
                    };
                    out.push_str(&format!("{tag}{n}"));
                }
                if let Some(n) = post {
                    out.push_str(&format!(".post{n}"));
                }
                if let Some(n) = dev {
                    out.push_str(&format!(".dev{n}"));
                }
                if !local.is_empty() {
                    out.push('+');
                    for (idx, seg) in local.iter().enumerate() {
                        if idx > 0 {
                            out.push('.');
                        }
                        match seg {
                            LocalSeg::Alpha(s) => out.push_str(s),
                            LocalSeg::Num(n) => out.push_str(&n.to_string()),
                        }
                    }
                }
            }
        }
        out
    }

    pub(crate) fn is_semver(&self) -> bool {
        matches!(self.suffix, Suffix::SemVer(_))
    }

    pub(crate) fn is_pep440(&self) -> bool {
        matches!(self.suffix, Suffix::Pep440 { .. })
    }

    pub(crate) fn semver_normal(major: u64, minor: u64, patch: u64) -> Version {
        let mut v = Version {
            text: String::new(),
            epoch: 0,
            release: vec![major, minor, patch],
            build: None,
            suffix: Suffix::SemVer(Vec::new()),
        };
        v.text = v.canonical_string();
        v
    }

    pub(crate) fn semver_pre_zero(major: u64, minor: u64, patch: u64) -> Version {
        let mut v = Version {
            text: String::new(),
            epoch: 0,
            release: vec![major, minor, patch],
            build: None,
            suffix: Suffix::SemVer(vec![Ident::Num(0)]),
        };
        v.text = v.canonical_string();
        v
    }

    pub(crate) fn pep440_from_parts(
        epoch: u64,
        release: Vec<u64>,
        pre: Option<(u8, u64)>,
        post: Option<u64>,
        dev: Option<u64>,
    ) -> Version {
        let mut v = Version {
            text: String::new(),
            epoch,
            release,
            build: None,
            suffix: Suffix::Pep440 {
                pre,
                post,
                dev,
                local: Vec::new(),
            },
        };
        v.text = v.canonical_string();
        v
    }

    pub(crate) fn pep440_parts(&self) -> Option<Pep440Parts> {
        match &self.suffix {
            Suffix::Pep440 { pre, post, dev, .. } => Some(Pep440Parts {
                pre: *pre,
                post: *post,
                dev: *dev,
            }),
            Suffix::SemVer(_) => None,
        }
    }

    /// Normalized `(epoch, release_without_trailing_zeros)` key identifying a PEP 440 base_version family.
    pub(crate) fn base_key(&self) -> (u64, Vec<u64>) {
        let mut rel = self.release.clone();
        while rel.last() == Some(&0) {
            rel.pop();
        }
        (self.epoch, rel)
    }

    /// Total order (SemVer precedence or PEP 440 ordering).
    pub fn cmp_full(&self, o: &Version) -> Ordering {
        self.epoch
            .cmp(&o.epoch)
            .then_with(|| cmp_release(&self.release, &o.release))
            .then_with(|| match (&self.suffix, &o.suffix) {
                (Suffix::SemVer(a), Suffix::SemVer(b)) => match (a.is_empty(), b.is_empty()) {
                    (true, true) => Ordering::Equal,
                    (true, false) => Ordering::Greater,
                    (false, true) => Ordering::Less,
                    (false, false) => a.cmp(b),
                },
                (
                    Suffix::Pep440 {
                        pre: pa,
                        post: qa,
                        dev: da,
                        local: la,
                    },
                    Suffix::Pep440 {
                        pre: pb,
                        post: qb,
                        dev: db,
                        local: lb,
                    },
                ) => {
                    // PEP 440: dev-only release sorts before pre-releases of the same release.
                    let key = |pre: &Option<(u8, u64)>, post: &Option<u64>, dev: &Option<u64>| {
                        let pre_key: (u8, u64) = match (pre, post, dev) {
                            (None, None, Some(_)) => (0, 0),
                            (Some((r, n)), _, _) => (1 + r, *n),
                            (None, _, _) => (9, 0),
                        };
                        let post_key: i128 = post.map_or(-1, i128::from);
                        let dev_key: i128 = dev.map_or(i128::MAX, i128::from);
                        (pre_key, post_key, dev_key)
                    };
                    // Local labels sort after the public version they extend, segment by segment.
                    key(pa, qa, da).cmp(&key(pb, qb, db)).then_with(|| la.cmp(lb))
                }
                _ => Ordering::Equal,
            })
    }

    fn comp(&self, i: usize) -> u64 {
        self.release.get(i).copied().unwrap_or(0)
    }
}

/// Classify the release from OLD to NEW under the policy. Downgrades and epoch changes are errors.
pub fn actual_bump(old: &Version, new: &Version, pre1: Pre1) -> Result<Bump, VersionError> {
    if old.epoch != new.epoch {
        return Err(VersionError::EpochChanged(old.text.clone(), new.text.clone()));
    }
    if new.cmp_full(old) == Ordering::Less {
        return Err(VersionError::Downgrade(old.text.clone(), new.text.clone()));
    }
    let (a0, a1, a2) = (old.comp(0), old.comp(1), old.comp(2));
    let (b0, b1, b2) = (new.comp(0), new.comp(1), new.comp(2));
    let rest_changed =
        cmp_release(old.release.get(3..).unwrap_or(&[]), new.release.get(3..).unwrap_or(&[])) != Ordering::Equal;
    let semver_like = if b0 != a0 {
        Bump::Major
    } else if b1 != a1 {
        Bump::Minor
    } else if b2 != a2 || rest_changed {
        Bump::Patch
    } else {
        Bump::None
    };
    if a0 > 0 || b0 > 0 {
        return Ok(semver_like);
    }
    Ok(match pre1 {
        Pre1::AnythingGoes => Bump::Major,
        Pre1::MinorIsMajor => {
            if a1 == 0 && b1 == 0 {
                if semver_like == Bump::None {
                    Bump::None
                } else {
                    Bump::Major
                }
            } else if b1 != a1 {
                Bump::Major
            } else if semver_like == Bump::None {
                Bump::None
            } else {
                Bump::Minor
            }
        }
    })
}

/// Compute the minimal monotonic clean release version strictly greater than `old` whose
/// [`actual_bump`] satisfies `required` under `pre1`.
///
/// Uses checked arithmetic (returns `None` on `u64` overflow) and never automatically crosses
/// `1.0.0` from a `0.x` version.
pub fn recommend_next(old: &Version, required: Bump, pre1: Pre1, pep440: bool) -> Option<String> {
    let ep = if pep440 && old.epoch > 0 {
        format!("{}!", old.epoch)
    } else {
        String::new()
    };
    let (a0, a1, a2) = old.core_triple();
    let mut raw_candidates: Vec<String> = Vec::with_capacity(6);

    let join_release = |segs: &[u64]| -> String { segs.iter().map(u64::to_string).collect::<Vec<_>>().join(".") };

    // 1. Graduate core release (only when `old` has pre/dev and NO post-release).
    if old.is_prerelease() && !old.is_postrelease() {
        raw_candidates.push(format!("{ep}{}", join_release(&old.release)));
    }
    // 2. Graduate post-dev release (PEP 440 `.postN.devM` -> `.postN`).
    if pep440
        && old.is_postrelease()
        && old.is_devrelease()
        && let Some(Pep440Parts { post: Some(post_n), .. }) = old.pep440_parts()
    {
        raw_candidates.push(format!("{ep}{}.post{post_n}", join_release(&old.release)));
    }
    // 3. Arbitrary-length last-segment bump (PEP 440 releases with > 3 components).
    if pep440 && old.release.len() > 3 {
        let last_idx = old.release.len() - 1;
        if let Some(next_last) = old.release[last_idx].checked_add(1) {
            let mut bumped = old.release.clone();
            bumped[last_idx] = next_last;
            raw_candidates.push(format!("{ep}{}", join_release(&bumped)));
        }
    }
    // 4. Patch bump.
    if let Some(p1) = a2.checked_add(1) {
        raw_candidates.push(format!("{ep}{a0}.{a1}.{p1}"));
    }
    // 5. Minor bump.
    if let Some(m1) = a1.checked_add(1) {
        raw_candidates.push(format!("{ep}{a0}.{m1}.0"));
    }
    // 6. Major bump (ONLY when `a0 >= 1`; never automatically cross `1.0.0` from `0.x`).
    if a0 >= 1
        && let Some(maj1) = a0.checked_add(1)
    {
        raw_candidates.push(format!("{ep}{maj1}.0.0"));
    }

    let mut parsed: Vec<(Version, String)> = Vec::with_capacity(raw_candidates.len());
    for s in raw_candidates {
        let v = if pep440 {
            Version::pep440(&s).ok()
        } else {
            Version::semver(&s).ok()
        };
        if let Some(v) = v {
            parsed.push((v, s));
        }
    }
    parsed.sort_by(|(va, _), (vb, _)| va.cmp_full(vb));

    let needed = match required {
        Bump::None | Bump::Patch => Bump::None,
        Bump::Minor => Bump::Minor,
        Bump::Major => Bump::Major,
    };

    for (cand, text) in parsed {
        if cand.cmp_full(old) != Ordering::Greater {
            continue;
        }
        if let Ok(b) = actual_bump(old, &cand, pre1)
            && b >= needed
        {
            return Some(text);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #[test]
    fn pep440_order_matches_the_reference_implementation() {
        // Sorted by `packaging.version.Version` 25.0.
        let vs = [
            "1.0.dev1",
            "1.0a1",
            "1.0a1.post1",
            "1.0rc1",
            "1.0",
            "1.0+abc",
            "1.0+abc.5",
            "1.0+1",
            "1.0+1.a",
            "1.0+2",
            "1.0-1",
            "1.0.post1+x",
            "1.0.post2",
            "1.1",
        ];
        let parsed: Vec<super::Version> = vs.iter().map(|v| super::Version::pep440(v).unwrap()).collect();
        for w in parsed.windows(2) {
            assert_eq!(
                w[0].cmp_full(&w[1]),
                std::cmp::Ordering::Less,
                "{} < {}",
                w[0].text,
                w[1].text
            );
        }
        let a = super::Version::pep440("1.0-1").unwrap();
        let b = super::Version::pep440("1.0.post1").unwrap();
        assert_eq!(a.cmp_full(&b), std::cmp::Ordering::Equal);
        // A lower local label is a downgrade.
        let o = super::Version::pep440("1.0+2").unwrap();
        let n = super::Version::pep440("1.0+1").unwrap();
        assert!(super::actual_bump(&o, &n, super::Pre1::MinorIsMajor).is_err());
        assert!(super::Version::pep440("1.0+").is_err());
        // Segments must come in PEP 440 order: pre, post, dev.
        assert!(super::Version::pep440("1.0.dev1.post1").is_err());
        assert!(super::Version::pep440("1.0.post1a1").is_err());
        assert!(super::Version::pep440("1.0...rc1").is_err());
        assert!(super::Version::pep440("1.0a18446744073709551616").is_err());
    }

    use super::*;

    fn b(o: &str, n: &str) -> Result<Bump, VersionError> {
        actual_bump(
            &Version::semver(o).unwrap(),
            &Version::semver(n).unwrap(),
            Pre1::MinorIsMajor,
        )
    }
    fn p(o: &str, n: &str) -> Result<Bump, VersionError> {
        actual_bump(
            &Version::pep440(o).unwrap(),
            &Version::pep440(n).unwrap(),
            Pre1::MinorIsMajor,
        )
    }

    #[test]
    fn semver_bumps_and_precedence() {
        assert_eq!(b("1.2.3", "1.3.0"), Ok(Bump::Minor));
        assert_eq!(b("1.2.3", "2.0.0"), Ok(Bump::Major));
        assert_eq!(b("1.2.3", "1.2.4"), Ok(Bump::Patch));
        assert_eq!(b("0.3.1", "0.3.2"), Ok(Bump::Minor));
        assert_eq!(b("0.3.1", "0.4.0"), Ok(Bump::Major));
        assert_eq!(b("0.0.3", "0.0.4"), Ok(Bump::Major));
        assert!(matches!(b("2.0.0", "1.9.0"), Err(VersionError::Downgrade(..))));
        assert!(matches!(
            b("1.2.3-rc.2", "1.2.3-rc.1"),
            Err(VersionError::Downgrade(..))
        ));
        assert_eq!(b("1.2.3-rc.1", "1.2.3"), Ok(Bump::None));
        assert!(
            Version::semver("1.0.0-alpha")
                .unwrap()
                .cmp_full(&Version::semver("1.0.0-alpha.1").unwrap())
                .is_lt()
        );
        assert!(
            Version::semver("1.0.0-beta.11")
                .unwrap()
                .cmp_full(&Version::semver("1.0.0-rc.1").unwrap())
                .is_lt()
        );
        assert!(
            Version::semver("1.0.0-beta.2")
                .unwrap()
                .cmp_full(&Version::semver("1.0.0-beta.11").unwrap())
                .is_lt()
        );
    }

    #[test]
    fn pep440_bumps_and_ordering() {
        assert_eq!(p("2.1", "2.1.0.post1"), Ok(Bump::None));
        assert_eq!(p("2.0.1", "2.1.0"), Ok(Bump::Minor));
        assert_eq!(p("3.3.7", "3.4"), Ok(Bump::Minor));
        assert_eq!(p("1.2.3.4", "1.2.3.5"), Ok(Bump::Patch));
        assert!(matches!(p("1!1.0", "2.0"), Err(VersionError::EpochChanged(..))));
        assert!(matches!(p("1.0rc2", "1.0rc1"), Err(VersionError::Downgrade(..))));
        let order = ["1.0.dev1", "1.0a1", "1.0b2", "1.0rc1", "1.0", "1.0.post1", "1.1.dev0"];
        for w in order.windows(2) {
            assert!(
                Version::pep440(w[0])
                    .unwrap()
                    .cmp_full(&Version::pep440(w[1]).unwrap())
                    .is_lt(),
                "{w:?}"
            );
        }
        assert!(Version::pep440("1.0-beta").is_ok());
        assert!(Version::pep440("banana").is_err());
    }

    #[test]
    fn anything_goes_before_one() {
        let r = actual_bump(
            &Version::semver("0.3.1").unwrap(),
            &Version::semver("0.3.2").unwrap(),
            Pre1::AnythingGoes,
        );
        assert_eq!(r, Ok(Bump::Major));
    }

    #[test]
    fn strict_semver_validation_and_helpers() {
        for bad in [
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "1.0.0+",
            "1.0.0+a..b",
            "2.0.0+bad!!",
            "1.0.0+a+b",
            "1.0.0-01",
            "1.0.0-",
            "1.0.0-a..b",
            "1.0.0-bad!!",
            "vv1.0.0",
            "1.0",
            "1.0.0.0",
            "1.0.0-18446744073709551616",
            "18446744073709551616.0.0",
        ] {
            assert!(Version::semver(bad).is_err(), "expected invalid SemVer: {bad:?}");
        }
        let a = Version::semver("v1.0.0-01a.0+001.build-2").unwrap();
        assert_eq!(a.core_triple(), (1, 0, 0));
        assert!(a.is_prerelease());
        assert_eq!(a.build.as_deref(), Some("001.build-2"));
        assert_eq!(a.canonical_string(), "1.0.0-01a.0+001.build-2");
        assert_eq!(a.public_version().canonical_string(), "1.0.0-01a.0");
        assert_eq!(
            a.semver_prerelease_successor().unwrap().canonical_string(),
            "1.0.0-01a.0.0"
        );

        let b1 = Version::semver("1.0.0+a").unwrap();
        let b2 = Version::semver("1.0.0+b").unwrap();
        assert!(b1.same_precedence(&b2));
        assert_ne!(b1, b2);
        assert!(b1.semver_prerelease_successor().is_none());

        let p = Version::pep440("1.4.0.post1.dev2+abc").unwrap();
        assert!(p.is_prerelease());
        assert!(p.is_postrelease());
        assert!(p.is_devrelease());
        assert!(p.has_local());
        assert_eq!(p.public_version().canonical_string(), "1.4.0.post1.dev2");
    }
}
