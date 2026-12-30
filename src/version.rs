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

/// A parsed version: release components plus an ordering key for everything else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    /// Original text.
    pub text: String,
    /// PEP 440 epoch (0 for SemVer).
    pub epoch: u64,
    /// Release components.
    pub release: Vec<u64>,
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

fn cmp_release(a: &[u64], b: &[u64]) -> Ordering {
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

impl Version {
    /// Parse a SemVer 2.0 version (`1.2.3-rc.1+build`), also accepting a leading `v`.
    pub fn semver(text: &str) -> Result<Version, VersionError> {
        let t = text.trim().trim_start_matches('v');
        let core_pre = t.split('+').next().unwrap_or(t);
        let (core, pre) = match core_pre.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (core_pre, None),
        };
        let release: Vec<u64> = core
            .split('.')
            .map(|p| p.parse::<u64>().map_err(|_| VersionError::Invalid(text.into())))
            .collect::<Result<_, _>>()?;
        if release.len() != 3 {
            return Err(VersionError::Invalid(text.into()));
        }
        let pre = pre
            .map(|p| {
                p.split('.')
                    .map(|i| match i.parse::<u64>() {
                        Ok(n) => Ident::Num(n),
                        Err(_) => Ident::Alpha(i.to_string()),
                    })
                    .collect()
            })
            .unwrap_or_default();
        Ok(Version {
            text: text.into(),
            epoch: 0,
            release,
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
            suffix: Suffix::Pep440 { pre, post, dev, local },
        })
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
}
