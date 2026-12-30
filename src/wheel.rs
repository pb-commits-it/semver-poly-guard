//! Wheel facts: compatibility tags, `Requires-Python`, extension modules and their export tables, and the
//! environment model used to compare a release's artifact sets.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::binary::{self, Format};
use crate::vfs::Tree;

/// One `(python, abi, platform)` compatibility tag.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Tag {
    /// Python tag (`cp312`, `py3`).
    pub python: String,
    /// ABI tag (`cp312`, `abi3`, `none`).
    pub abi: String,
    /// Platform tag (`manylinux_2_17_x86_64`, `any`).
    pub platform: String,
}

/// A compiled module or shared library inside a wheel.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryFacts {
    /// Path inside the wheel.
    pub file: String,
    /// Container format, when readable.
    pub format: Option<Format>,
    /// Exported symbols.
    pub exports: BTreeSet<String>,
    /// Why the export table could not be read.
    pub error: Option<String>,
    /// Universal Mach-O: symbols only some architectures export.
    #[serde(default)]
    pub uneven: BTreeSet<String>,
}

/// One artifact of a release (for artifact-set comparisons).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Artifact {
    /// File name.
    pub filename: String,
    /// `true` for an sdist.
    pub sdist: bool,
    /// Tags (wheels only).
    pub tags: Vec<Tag>,
    /// `Requires-Python`, when declared.
    pub requires_python: Option<String>,
    /// Extension modules of this wheel (wheels only).
    #[serde(default)]
    pub extensions: BTreeMap<String, BinaryFacts>,
    /// Pure-Python modules of this wheel (wheels only).
    #[serde(default)]
    pub python_modules: BTreeSet<String>,
}

/// Facts read from a wheel, or from a directory of a release's artifacts.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WheelFacts {
    /// Wheel file name, when the input was a single wheel.
    pub filename: Option<String>,
    /// Compatibility tags of the wheel.
    pub tags: Vec<Tag>,
    /// `Requires-Python` of the wheel.
    pub requires_python: Option<String>,
    /// Extension modules by dotted module path.
    pub extensions: BTreeMap<String, BinaryFacts>,
    /// Pure-Python modules by dotted module path (`pkg/__init__.py` is `pkg`).
    #[serde(default)]
    pub python_modules: BTreeSet<String>,
    /// Bundled shared libraries (`<dist>.libs/`, `.dylibs/`) by path.
    pub shared_libs: BTreeMap<String, BinaryFacts>,
    /// Every artifact, when the input was a release directory.
    pub artifacts: Vec<Artifact>,
}

/// Expand a compressed tag triple (`py2.py3-none-any`).
pub fn expand_tags(python: &str, abi: &str, platform: &str) -> Vec<Tag> {
    let mut out = Vec::new();
    for p in python.split('.') {
        for a in abi.split('.') {
            for pl in platform.split('.') {
                out.push(Tag {
                    python: p.to_string(),
                    abi: a.to_string(),
                    platform: pl.to_string(),
                });
            }
        }
    }
    out
}

/// Tags from a wheel file name (`name-ver[-build]-py-abi-plat.whl`).
pub fn tags_from_filename(name: &str) -> Vec<Tag> {
    let stem = name.strip_suffix(".whl").unwrap_or(name);
    let parts: Vec<&str> = stem.split('-').collect();
    if parts.len() < 5 {
        return Vec::new();
    }
    let n = parts.len();
    expand_tags(parts[n - 3], parts[n - 2], parts[n - 1])
}

fn read_headers(bytes: &[u8], key: &str) -> Vec<String> {
    let text = String::from_utf8_lossy(bytes);
    text.lines()
        .take_while(|l| !l.is_empty())
        .filter_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string()))
        .collect()
}

fn py_module(path: &str) -> Option<String> {
    let p = path.split_once(".data/").map_or(path, |(_, rest)| {
        rest.strip_prefix("platlib/")
            .or_else(|| rest.strip_prefix("purelib/"))
            .unwrap_or(rest)
    });
    let stem = p.strip_suffix(".py")?;
    let stem = stem.strip_suffix("/__init__").unwrap_or(stem);
    (!stem.is_empty() && !stem.contains('.')).then(|| stem.replace('/', "."))
}

fn ext_module(path: &str) -> Option<String> {
    let p = path.split_once(".data/").map_or(path, |(_, rest)| {
        rest.strip_prefix("platlib/")
            .or_else(|| rest.strip_prefix("purelib/"))
            .unwrap_or(rest)
    });
    let (dir, file) = p.rsplit_once('/').map_or(("", p), |(d, f)| (d, f));
    if !(file.ends_with(".so") || file.ends_with(".pyd")) {
        return None;
    }
    let stem = file.split('.').next()?;
    let ok = |s: &str| {
        !s.is_empty()
            && s.chars().all(|c| c == '_' || c.is_alphanumeric())
            && !s.starts_with(|c: char| c.is_ascii_digit())
    };
    if !ok(stem) || dir.split('/').filter(|d| !d.is_empty()).any(|d| !ok(d)) {
        return None;
    }
    Some(if dir.is_empty() {
        stem.to_string()
    } else {
        format!("{}.{stem}", dir.replace('/', "."))
    })
}

fn binary_facts(file: &str, bytes: &[u8]) -> BinaryFacts {
    match binary::exports(bytes) {
        Ok(e) => BinaryFacts {
            file: file.to_string(),
            format: Some(e.format),
            exports: e.names,
            error: None,
            uneven: e.uneven,
        },
        Err(err) => BinaryFacts {
            file: file.to_string(),
            format: None,
            exports: BTreeSet::new(),
            error: Some(err),
            uneven: BTreeSet::new(),
        },
    }
}

/// Collect wheel facts from an extracted wheel tree.
pub fn facts(tree: &Tree, filename: Option<&str>) -> WheelFacts {
    let mut f = WheelFacts {
        filename: filename.map(str::to_string),
        ..WheelFacts::default()
    };
    for (path, bytes) in &tree.files {
        let first = path.split('/').next().unwrap_or("");
        if first.ends_with(".dist-info") {
            if path.ends_with("/WHEEL") {
                for t in read_headers(bytes, "Tag:") {
                    let parts: Vec<&str> = t.split('-').collect();
                    if parts.len() == 3 {
                        f.tags.extend(expand_tags(parts[0], parts[1], parts[2]));
                    }
                }
            } else if path.ends_with("/METADATA") {
                f.requires_python = read_headers(bytes, "Requires-Python:").into_iter().next();
            }
            continue;
        }
        let in_libs = path
            .split('/')
            .any(|d| d.ends_with(".libs") || d == ".dylibs" || d.ends_with(".dylibs"));
        if in_libs || path.ends_with(".dylib") || path.contains(".so.") || path.ends_with(".dll") {
            f.shared_libs.insert(path.clone(), binary_facts(path, bytes));
            continue;
        }
        if let Some(m) = ext_module(path) {
            f.extensions.entry(m).or_insert_with(|| binary_facts(path, bytes));
        } else if let Some(m) = py_module(path) {
            f.python_modules.insert(m);
        }
    }
    if f.tags.is_empty()
        && let Some(n) = filename
    {
        f.tags = tags_from_filename(n);
    }
    f.tags.sort();
    f.tags.dedup();
    f
}

// ---------------------------------------------------------------------------------------------------------------
// Environments

/// An operating system / architecture / libc level an installer may run on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Platform {
    /// glibc Linux at a glibc version.
    ManyLinux(&'static str, u32, u32),
    /// musl Linux at a musl version.
    MuslLinux(&'static str, u32, u32),
    /// macOS at a version.
    MacOs(&'static str, u32, u32),
    /// Windows (`win_amd64`, `win32`, `win_arm64`).
    Windows(&'static str),
}

impl Platform {
    /// Human description.
    pub fn describe(&self) -> String {
        match self {
            Platform::ManyLinux(a, x, y) => format!("glibc {x}.{y} {a}"),
            Platform::MuslLinux(a, x, y) => format!("musl {x}.{y} {a}"),
            Platform::MacOs(a, x, y) => format!("macOS {x}.{y} {a}"),
            Platform::Windows(t) => t.to_string(),
        }
    }
}

/// The platform grid environments are drawn from.
pub fn platforms() -> Vec<Platform> {
    vec![
        Platform::ManyLinux("x86_64", 2, 17),
        Platform::ManyLinux("x86_64", 2, 28),
        Platform::ManyLinux("x86_64", 2, 35),
        Platform::ManyLinux("aarch64", 2, 17),
        Platform::ManyLinux("aarch64", 2, 28),
        Platform::MuslLinux("x86_64", 1, 1),
        Platform::MuslLinux("x86_64", 1, 2),
        Platform::MacOs("x86_64", 11, 0),
        Platform::MacOs("x86_64", 14, 0),
        Platform::MacOs("arm64", 11, 0),
        Platform::MacOs("arm64", 14, 0),
        Platform::Windows("win_amd64"),
        Platform::Windows("win32"),
        Platform::Windows("win_arm64"),
    ]
}

/// The platform grid extended with every platform version named by the given artifacts' tags, so that a change of
/// a tag's minimum glibc, musl or macOS version is sampled exactly at its boundary.
pub fn platforms_for(artifacts: &[&[Artifact]]) -> Vec<Platform> {
    let mut out = platforms();
    let arch = |a: &str, mac: bool| -> Vec<&'static str> {
        match (a, mac) {
            ("x86_64", _) => vec!["x86_64"],
            ("aarch64", false) => vec!["aarch64"],
            ("arm64", true) => vec!["arm64"],
            ("universal2", true) => vec!["x86_64", "arm64"],
            ("intel" | "universal" | "fat64" | "fat3", true) => vec!["x86_64"],
            _ => vec![],
        }
    };
    let split3 = |rest: &str| -> Option<(u32, u32, String)> {
        let mut parts = rest.splitn(3, '_');
        let mx = parts.next()?.parse().ok()?;
        let mn = parts.next()?.parse().ok()?;
        Some((mx, mn, parts.next()?.to_string()))
    };
    for a in artifacts.iter().flat_map(|s| s.iter()) {
        for t in &a.tags {
            let p = t.platform.as_str();
            let many = if let Some(r) = p.strip_prefix("manylinux1_") {
                Some((2, 5, r.to_string()))
            } else if let Some(r) = p.strip_prefix("manylinux2010_") {
                Some((2, 12, r.to_string()))
            } else if let Some(r) = p.strip_prefix("manylinux2014_") {
                Some((2, 17, r.to_string()))
            } else {
                p.strip_prefix("manylinux_").and_then(split3)
            };
            if let Some((x, y, a)) = many {
                for ar in arch(&a, false) {
                    out.push(Platform::ManyLinux(ar, x, y));
                }
            }
            if let Some((x, y, a)) = p.strip_prefix("musllinux_").and_then(split3) {
                for ar in arch(&a, false) {
                    out.push(Platform::MuslLinux(ar, x, y));
                }
            }
            if let Some((x, y, a)) = p.strip_prefix("macosx_").and_then(split3) {
                for ar in arch(&a, true) {
                    out.push(Platform::MacOs(ar, x, y));
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// CPython `3.minor.patch` on a platform.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Env {
    /// Minor version.
    pub minor: u32,
    /// Patch version.
    pub patch: u32,
    /// Platform.
    pub platform: Platform,
}

impl Env {
    /// Human description, e.g. `CPython 3.12.0 on glibc 2.28 x86_64`.
    pub fn describe(&self) -> String {
        let patch = if self.patch == 99 {
            "x".to_string()
        } else {
            self.patch.to_string()
        };
        format!("CPython 3.{}.{patch} on {}", self.minor, self.platform.describe())
    }
}

fn platform_ok(tag: &str, p: &Platform) -> bool {
    if tag == "any" {
        return true;
    }
    let split3 = |rest: &str| -> Option<(u32, u32, String)> {
        let mut parts = rest.splitn(3, '_');
        let mx = parts.next()?.parse().ok()?;
        let mn = parts.next()?.parse().ok()?;
        Some((mx, mn, parts.next()?.to_string()))
    };
    match p {
        Platform::ManyLinux(arch, x, y) => {
            let parsed = if let Some(rest) = tag.strip_prefix("manylinux1_") {
                Some((2, 5, rest.to_string()))
            } else if let Some(rest) = tag.strip_prefix("manylinux2010_") {
                Some((2, 12, rest.to_string()))
            } else if let Some(rest) = tag.strip_prefix("manylinux2014_") {
                Some((2, 17, rest.to_string()))
            } else if let Some(rest) = tag.strip_prefix("manylinux_") {
                split3(rest)
            } else {
                tag.strip_prefix("linux_").map(|rest| (0, 0, rest.to_string()))
            };
            parsed.is_some_and(|(mx, mn, a)| a == *arch && (mx, mn) <= (*x, *y))
        }
        Platform::MuslLinux(arch, x, y) => match tag.strip_prefix("musllinux_") {
            Some(rest) => split3(rest).is_some_and(|(mx, mn, a)| a == *arch && (mx, mn) <= (*x, *y)),
            None => tag == format!("linux_{arch}"),
        },
        Platform::MacOs(arch, x, y) => {
            let Some((mx, mn, a)) = tag.strip_prefix("macosx_").and_then(split3) else {
                return false;
            };
            let arch_ok = a == *arch
                || a == "universal2"
                || (*arch == "x86_64" && matches!(a.as_str(), "intel" | "universal" | "fat64" | "fat3"));
            arch_ok && (mx, mn) <= (*x, *y)
        }
        Platform::Windows(t) => tag == *t,
    }
}

/// How strongly an installer on CPython 3.`minor` prefers a compatible tag (higher wins), following the order of
/// `packaging.tags.sys_tags`: CPython tags first (newest interpreter version, then `cpXY` over `abi3` over `none`),
/// then platform-specific `py3X`/`py3` tags, then `any` tags; within a tag, the newest platform floor first.
pub fn tag_preference(t: &Tag, minor: u32) -> (u8, u32, u8, u32, u32) {
    let cp = t.python.strip_prefix("cp3").and_then(|m| m.parse::<u32>().ok());
    let py = |p: &str| -> u32 {
        match p.strip_prefix("py3") {
            Some("") => (minor * 2).saturating_sub(1),
            Some(m) => m.parse::<u32>().map_or(0, |m| m * 2),
            None => 0,
        }
    };
    let any = t.platform == "any";
    let (group, ver, abi) = match (cp, any) {
        (Some(m), false) => (
            3,
            m * 2,
            match t.abi.as_str() {
                "none" => 0,
                "abi3" => 1,
                _ => 2,
            },
        ),
        (None, false) => (2, py(&t.python), 0),
        (Some(m), true) => (1, m * 2 + 1, 0),
        (None, true) => (1, py(&t.python), 0),
    };
    let split = |rest: &str| -> (u32, u32) {
        let mut it = rest.splitn(3, '_');
        let a = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        let b = it.next().and_then(|x| x.parse().ok()).unwrap_or(0);
        (a, b)
    };
    let p = t.platform.as_str();
    let floor = if any {
        (0, 0)
    } else if let Some(r) = p
        .strip_prefix("manylinux_")
        .or_else(|| p.strip_prefix("musllinux_"))
        .or_else(|| p.strip_prefix("macosx_"))
    {
        let (a, b) = split(r);
        (a + 1, b)
    } else if p.starts_with("manylinux2014") {
        (3, 17)
    } else if p.starts_with("manylinux2010") {
        (3, 12)
    } else if p.starts_with("manylinux1") {
        (3, 5)
    } else {
        (1, 0)
    };
    // For the same floor, the PEP 600 spelling (`manylinux_2_17`) precedes its legacy alias (`manylinux2014`).
    let pep600 =
        u32::from(!p.starts_with("manylinux1") && !p.starts_with("manylinux2010") && !p.starts_with("manylinux2014"));
    (group, ver, abi, floor.0, floor.1 * 2 + pep600)
}

/// Is a wheel tag installable in an environment (standard, non-free-threaded CPython)?
pub fn tag_ok(t: &Tag, e: &Env) -> bool {
    let cp = |s: &str| s.strip_prefix("cp3").and_then(|m| m.parse::<u32>().ok());
    let py_ok = match t.python.as_str() {
        "py3" => true,
        p if p.starts_with("py3") => p[3..].parse::<u32>().is_ok_and(|m| m <= e.minor),
        p => match cp(p) {
            Some(m) => {
                if t.abi == "abi3" {
                    m <= e.minor
                } else {
                    m == e.minor
                }
            }
            None => false,
        },
    };
    let abi_ok = match t.abi.as_str() {
        "none" | "abi3" => true,
        a => cp(a) == Some(e.minor),
    };
    py_ok && abi_ok && platform_ok(&t.platform, &e.platform)
}

// ---------------------------------------------------------------------------------------------------------------
// Requires-Python

#[derive(Clone, Debug, PartialEq, Eq)]
struct Clause {
    op: String,
    version: Vec<u32>,
    wildcard: bool,
}

fn parse_spec(spec: &str) -> Option<Vec<Clause>> {
    let mut out = Vec::new();
    for raw in spec.split(',') {
        let c = raw.trim();
        if c.is_empty() {
            continue;
        }
        let op_len = c.find(|ch: char| ch.is_ascii_digit())?;
        let op = c[..op_len].trim().to_string();
        let mut v = c[op_len..].trim().to_string();
        let wildcard = v.ends_with(".*");
        if wildcard {
            v.truncate(v.len() - 2);
        }
        let version: Vec<u32> = v.split('.').map(|p| p.parse().ok()).collect::<Option<Vec<u32>>>()?;
        if !matches!(op.as_str(), "==" | "!=" | "<=" | ">=" | "<" | ">" | "~=" | "===") {
            return None;
        }
        out.push(Clause { op, version, wildcard });
    }
    Some(out)
}

fn cmp(a: &[u32], b: &[u32]) -> std::cmp::Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        if x != y {
            return x.cmp(&y);
        }
    }
    std::cmp::Ordering::Equal
}

fn clause_ok(c: &Clause, v: &[u32]) -> bool {
    use std::cmp::Ordering::*;
    let prefix_eq = || v.iter().take(c.version.len()).copied().collect::<Vec<_>>() == c.version;
    match c.op.as_str() {
        "==" if c.wildcard => prefix_eq(),
        "!=" if c.wildcard => !prefix_eq(),
        "==" | "===" => cmp(v, &c.version) == Equal,
        "!=" => cmp(v, &c.version) != Equal,
        "<=" => cmp(v, &c.version) != Greater,
        ">=" => cmp(v, &c.version) != Less,
        "<" => cmp(v, &c.version) == Less,
        ">" => cmp(v, &c.version) == Greater,
        "~=" => {
            if c.version.len() < 2 {
                return false;
            }
            let prefix: Vec<u32> = c.version[..c.version.len() - 1].to_vec();
            cmp(v, &c.version) != Less && v.iter().take(prefix.len()).copied().collect::<Vec<_>>() == prefix
        }
        _ => false,
    }
}

/// Evaluate a `Requires-Python` specifier for CPython `3.minor.patch`. `None` = unparseable.
pub fn requires_python_ok(spec: &str, minor: u32, patch: u32) -> Option<bool> {
    let clauses = parse_spec(spec)?;
    let v = [3, minor, patch];
    Some(clauses.iter().all(|c| clause_ok(c, &v)))
}

/// Interpreter sample points: every minor of 3.8-3.14 at `.0` and a late patch, plus every boundary named by the
/// given specifiers with its neighbours.
pub fn interpreter_points(specs: &[&str]) -> Vec<(u32, u32)> {
    let mut pts: BTreeSet<(u32, u32)> = BTreeSet::new();
    for m in 8..=14 {
        pts.insert((m, 0));
        pts.insert((m, 99));
    }
    for s in specs {
        for c in parse_spec(s).unwrap_or_default() {
            if c.version.first() == Some(&3) && c.version.len() >= 3 {
                let (m, p) = (c.version[1], c.version[2]);
                pts.insert((m, p));
                pts.insert((m, p + 1));
                if p > 0 {
                    pts.insert((m, p - 1));
                }
            }
        }
    }
    pts.into_iter().filter(|(m, _)| (8..=14).contains(m)).collect()
}

/// How a release set serves an environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Install {
    /// A compatible wheel exists and its `Requires-Python` admits the interpreter.
    Binary,
    /// Only an sdist admits it (a build may or may not succeed).
    Build,
    /// Not installable.
    None,
    /// A specifier could not be evaluated.
    Unknown,
}

/// How a set of artifacts serves an environment.
pub fn install(artifacts: &[Artifact], e: &Env) -> Install {
    let mut unknown = false;
    let rp_ok = |a: &Artifact, unknown: &mut bool| match &a.requires_python {
        None => true,
        Some(s) => match requires_python_ok(s, e.minor, e.patch) {
            Some(b) => b,
            None => {
                *unknown = true;
                false
            }
        },
    };
    for a in artifacts.iter().filter(|a| !a.sdist) {
        if a.tags.iter().any(|t| tag_ok(t, e)) && rp_ok(a, &mut unknown) {
            return Install::Binary;
        }
    }
    for a in artifacts.iter().filter(|a| a.sdist) {
        if rp_ok(a, &mut unknown) {
            return Install::Build;
        }
    }
    if unknown { Install::Unknown } else { Install::None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_preference_follows_the_installer_order() {
        let tag = |s: &str| {
            let p: Vec<&str> = s.split('-').collect();
            Tag {
                python: p[0].into(),
                abi: p[1].into(),
                platform: p[2].into(),
            }
        };
        // `packaging.tags.sys_tags()` order on CPython 3.9 / win_amd64, most preferred first.
        let order = [
            "cp39-cp39-win_amd64",
            "cp39-abi3-win_amd64",
            "cp39-none-win_amd64",
            "cp38-abi3-win_amd64",
            "py39-none-win_amd64",
            "py3-none-win_amd64",
            "py38-none-win_amd64",
            "cp39-none-any",
            "py39-none-any",
            "py3-none-any",
            "py38-none-any",
        ];
        for w in order.windows(2) {
            assert!(
                tag_preference(&tag(w[0]), 9) > tag_preference(&tag(w[1]), 9),
                "{} > {}",
                w[0],
                w[1]
            );
        }
    }

    fn env(minor: u32, p: Platform) -> Env {
        Env {
            minor,
            patch: 0,
            platform: p,
        }
    }

    #[test]
    fn tags_and_platforms() {
        let t = tags_from_filename("x-1.0-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl");
        assert_eq!(t.len(), 2);
        let glibc = Platform::ManyLinux("x86_64", 2, 28);
        assert!(tag_ok(&t[0], &env(12, glibc.clone())));
        assert!(!tag_ok(&t[0], &env(13, glibc.clone())));
        assert!(!tag_ok(&t[0], &env(12, Platform::ManyLinux("x86_64", 2, 12))));
        let abi3 = Tag {
            python: "cp38".into(),
            abi: "abi3".into(),
            platform: "macosx_10_9_universal2".into(),
        };
        assert!(tag_ok(&abi3, &env(13, Platform::MacOs("arm64", 11, 0))));
        assert!(!tag_ok(&abi3, &env(13, Platform::Windows("win_amd64"))));
        let pure = &tags_from_filename("x-1.0-py2.py3-none-any.whl")[1];
        assert!(tag_ok(pure, &env(14, Platform::Windows("win32"))));
    }

    #[test]
    fn requires_python() {
        assert_eq!(requires_python_ok(">=3.9", 8, 99), Some(false));
        assert_eq!(requires_python_ok(">=3.9", 9, 0), Some(true));
        assert_eq!(requires_python_ok(">=3.8, !=3.12.5", 12, 5), Some(false));
        assert_eq!(requires_python_ok(">=3.8, !=3.12.5", 12, 6), Some(true));
        assert_eq!(requires_python_ok("~=3.10", 14, 0), Some(true));
        assert_eq!(requires_python_ok("!=3.11.*", 11, 4), Some(false));
        assert_eq!(requires_python_ok("<3.13", 13, 0), Some(false));
        assert_eq!(requires_python_ok("banana", 12, 0), None);
        let pts = interpreter_points(&[">=3.8, !=3.12.5"]);
        assert!(pts.contains(&(12, 5)) && pts.contains(&(12, 4)) && pts.contains(&(12, 6)));
    }

    #[test]
    fn install_prefers_binary_then_build() {
        let wheel = Artifact {
            extensions: BTreeMap::new(),
            python_modules: BTreeSet::new(),
            filename: "x-1.0-cp312-cp312-win_amd64.whl".into(),
            sdist: false,
            tags: tags_from_filename("x-1.0-cp312-cp312-win_amd64.whl"),
            requires_python: Some(">=3.9".into()),
        };
        let sdist = Artifact {
            extensions: BTreeMap::new(),
            python_modules: BTreeSet::new(),
            filename: "x-1.0.tar.gz".into(),
            sdist: true,
            tags: Vec::new(),
            requires_python: Some(">=3.9".into()),
        };
        let set = vec![wheel, sdist];
        assert_eq!(install(&set, &env(12, Platform::Windows("win_amd64"))), Install::Binary);
        assert_eq!(install(&set, &env(13, Platform::Windows("win_amd64"))), Install::Build);
        assert_eq!(install(&set, &env(8, Platform::Windows("win_amd64"))), Install::None);
    }

    #[test]
    fn extension_module_paths() {
        assert_eq!(
            ext_module("pkg/_speedups.cpython-312-x86_64-linux-gnu.so").as_deref(),
            Some("pkg._speedups")
        );
        assert_eq!(ext_module("x-1.0.data/platlib/top.abi3.so").as_deref(), Some("top"));
        assert_eq!(
            ext_module("pkg/sub/mod.cp312-win_amd64.pyd").as_deref(),
            Some("pkg.sub.mod")
        );
        assert_eq!(ext_module("numpy.libs/libopenblas-r0.so"), None);
    }
}
