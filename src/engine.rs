//! End-to-end comparison: load inputs, extract surfaces, diff, decide.

use std::path::Path;

use serde::Serialize;

use crate::finding::{Consumer, Finding, Severity};
use crate::isolate::{WorkerFailure, WorkerReply};
use crate::model::Surface;
use crate::python::extract::{self, Mode};
use crate::version::{Bump, Pre1, Version, VersionError, actual_bump};
use crate::vfs::{InputError, Limits, Tree};

/// Severity threshold for a failing exit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FailOn {
    /// Only definite breaks fail.
    Breaking,
    /// Definite breaks and semantic changes fail (default).
    Semantic,
    /// Anything that needs review fails too.
    Review,
    /// Never fail on findings.
    Never,
}

impl FailOn {
    /// Does a finding of this severity meet the threshold?
    pub fn hits(self, s: Severity) -> bool {
        match self {
            FailOn::Breaking => s == Severity::Breaking,
            FailOn::Semantic => matches!(s, Severity::Breaking | Severity::Semantic),
            FailOn::Review => matches!(s, Severity::Breaking | Severity::Semantic | Severity::Review),
            FailOn::Never => false,
        }
    }

    /// Strictness rank (`Review > Semantic > Breaking > Never`).
    pub fn strictness(self) -> u8 {
        match self {
            FailOn::Never => 0,
            FailOn::Breaking => 1,
            FailOn::Semantic => 2,
            FailOn::Review => 3,
        }
    }

    /// Return the stricter of two failure thresholds.
    pub fn stricter(a: FailOn, b: FailOn) -> FailOn {
        if a.strictness() >= b.strictness() { a } else { b }
    }
}

/// Options for one comparison.
#[derive(Clone, Debug)]
pub struct CheckOptions {
    /// Failure threshold.
    pub fail_on: FailOn,
    /// Do not turn an incomplete analysis into exit code 3.
    pub allow_incomplete: bool,
    /// Restrict Python analysis to these top-level packages.
    pub packages: Option<Vec<String>>,
    /// Extract each side in a bounded worker process (default). Off only for debugging and in-process tests.
    pub isolate: bool,
    /// Worker budgets.
    pub budget: crate::isolate::Budget,
    /// OLD version override.
    pub old_version: Option<String>,
    /// NEW version override.
    pub new_version: Option<String>,
    /// Pre-1.0 policy.
    pub pre1: Pre1,
    /// Repository for `git:` inputs (default: the current directory).
    pub repo: Option<String>,
    /// Reviewed exceptions from the configuration file.
    pub ignores: Vec<crate::config::Ignore>,
    /// Policy-as-code governance gates.
    pub policy: crate::config::PolicyConfig,
    /// Rule severity overrides from the configuration file.
    pub rule_overrides: Vec<crate::config::RuleOverride>,
    /// Effective evaluation date (`YYYY-MM-DD`) for expiring waivers (defaults to UTC today).
    pub as_of: Option<String>,
    /// Out-of-band SHA-256 tamper pin expected for an OLD snapshot input.
    pub expect_old_sha256: Option<String>,
    /// Out-of-band SHA-256 tamper pin expected for a NEW snapshot input.
    pub expect_new_sha256: Option<String>,
}

impl Default for CheckOptions {
    fn default() -> Self {
        CheckOptions {
            fail_on: FailOn::Semantic,
            allow_incomplete: false,
            packages: None,
            isolate: true,
            budget: crate::isolate::Budget::default(),
            old_version: None,
            new_version: None,
            pre1: Pre1::MinorIsMajor,
            repo: None,
            ignores: Vec::new(),
            policy: crate::config::PolicyConfig::default(),
            rule_overrides: Vec::new(),
            as_of: None,
            expect_old_sha256: None,
            expect_new_sha256: None,
        }
    }
}

/// Maximum number of findings kept in a report; beyond it the report is truncated and marked incomplete.
pub const MAX_FINDINGS: usize = 10_000;

/// One side of the comparison, as reported.
#[derive(Clone, Debug, Serialize)]
pub struct Side {
    /// Input as given.
    pub input: String,
    /// Distribution name, when known.
    pub package: Option<String>,
    /// Version, when known.
    pub version: Option<String>,
    /// Number of public modules or entry points.
    pub modules: usize,
    /// Number of public names across them.
    pub names: usize,
}

/// Counts per severity.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Counts {
    /// Definite breaks.
    pub breaking: usize,
    /// Semantic changes.
    pub semantic: usize,
    /// Needs review.
    pub review: usize,
    /// Additions.
    pub additive: usize,
}

/// The result of a comparison.
#[derive(Clone, Debug, Serialize)]
pub struct Report {
    /// Tool name and version.
    pub tool: String,
    /// Language analysed.
    pub language: &'static str,
    /// OLD side.
    pub old: Side,
    /// NEW side.
    pub new: Side,
    /// Findings, most severe first.
    pub findings: Vec<Finding>,
    /// Counts.
    pub counts: Counts,
    /// Analysis completeness.
    pub complete: bool,
    /// Notes explaining incompleteness and skipped inputs.
    pub notes: Vec<String>,
    /// Failure threshold used.
    pub fail_on: FailOn,
    /// Exit code the CLI returns.
    pub exit_code: i32,
    /// One-line verdict.
    pub verdict: String,
    /// Smallest release kind the findings require.
    pub required_bump: Option<Bump>,
    /// Release kind between the two versions, when both are known.
    pub actual_bump: Option<Bump>,
    /// Minimal monotonic recommended next version derived from OLD and `required_bump`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recommended_version: Option<String>,
    /// Up to 5 deterministic `"<RULE> <symbol>"` findings that drove `required_bump`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bump_drivers: Vec<String>,
    /// Pre-1.0 policy used.
    pub pre1: Pre1,
    /// Effective UTC evaluation date (`YYYY-MM-DD`) used for expiring waivers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_of: Option<String>,
    /// Findings removed by reviewed exceptions in the configuration file.
    pub ignored: Vec<Ignored>,
    /// Policy-as-code gate violations (non-waivable; cause exit code 1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policy_violations: Vec<PolicyViolation>,
    /// Configured `[[ignore]]` entries whose `expires` date passed before `as_of`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expired_ignores: Vec<ExpiredIgnore>,
    /// Active `[[ignore]]` entries that matched no finding in this comparison.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unused_ignores: Vec<UnusedIgnore>,
    /// Severity changes applied by `[[rule_override]]` entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_overrides: Vec<AppliedOverride>,
}

/// A policy-as-code violation (never waivable; causes exit code 1).
#[derive(Clone, Debug, Serialize)]
pub struct PolicyViolation {
    /// Machine-readable policy gate identifier.
    pub kind: &'static str,
    /// Human-readable description of the violation.
    pub message: String,
}

/// An expired `[[ignore]]` entry recorded during evaluation.
#[derive(Clone, Debug, Serialize)]
pub struct ExpiredIgnore {
    /// Rule id.
    pub rule: String,
    /// Symbol or prefix pattern.
    pub symbol: String,
    /// Expiration date (`YYYY-MM-DD`).
    pub expires: String,
    /// Original reason.
    pub reason: String,
}

/// An active `[[ignore]]` entry that matched zero findings.
#[derive(Clone, Debug, Serialize)]
pub struct UnusedIgnore {
    /// Rule id.
    pub rule: String,
    /// Symbol or prefix pattern.
    pub symbol: String,
    /// Original reason.
    pub reason: String,
}

/// A rule severity override applied to a concrete finding.
#[derive(Clone, Debug, Serialize)]
pub struct AppliedOverride {
    /// Rule id.
    pub rule: &'static str,
    /// Symbol.
    pub symbol: String,
    /// Consumer.
    pub consumer: Consumer,
    /// Original severity before the override.
    pub from: Severity,
    /// Effective severity after the override.
    pub to: Severity,
    /// Direction (`promote` or `demote`).
    pub mode: crate::config::OverrideMode,
    /// Reason from `[[rule_override]]`.
    pub reason: String,
    /// Expiration date, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// Tracking ticket, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
}

/// A finding suppressed by a configuration exception.
#[derive(Clone, Debug, Serialize)]
pub struct Ignored {
    /// Rule id.
    pub rule: &'static str,
    /// Symbol.
    pub symbol: String,
    /// The exception's reason.
    pub reason: String,
    /// Expiration date from the exception, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// Tracking ticket from the exception, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    /// Consumer of the suppressed finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub consumer: Option<Consumer>,
    /// Full original finding retained internally for SARIF 2.1.0 `suppressions` emission.
    #[serde(skip)]
    pub finding: Option<Finding>,
}

fn severity_rank(s: Severity) -> u8 {
    match s {
        Severity::Additive => 0,
        Severity::Review => 1,
        Severity::Semantic => 2,
        Severity::Breaking => 3,
    }
}

struct PolicyOutcome {
    ignored: Vec<Ignored>,
    policy_violations: Vec<PolicyViolation>,
    expired_ignores: Vec<ExpiredIgnore>,
    unused_ignores: Vec<UnusedIgnore>,
    applied_overrides: Vec<AppliedOverride>,
}

fn apply_waivers_and_overrides(
    findings: &mut Vec<Finding>,
    opts: &CheckOptions,
    as_of_str: &str,
    as_of_ymd: (i32, u8, u8),
) -> PolicyOutcome {
    let mut policy_violations = Vec::new();
    let mut expired_ignores = Vec::new();
    let mut unused_ignores = Vec::new();
    let mut applied_overrides = Vec::new();

    // 1. Evaluate governance policies on configured `[[ignore]]` entries.
    let mut ignore_expired_flags = vec![false; opts.ignores.len()];
    for (idx, ig) in opts.ignores.iter().enumerate() {
        if opts.policy.deny_wildcard_ignores && ig.is_wildcard() {
            policy_violations.push(PolicyViolation {
                kind: "wildcard_ignore",
                message: format!(
                    "ignore for {} ({}) uses a wildcard, which is denied by policy.deny_wildcard_ignores",
                    ig.rule, ig.symbol
                ),
            });
        }
        if opts.policy.require_expires && ig.expires.is_none() {
            policy_violations.push(PolicyViolation {
                kind: "missing_expires",
                message: format!(
                    "ignore for {} ({}) omits `expires`, which is required by policy.require_expires",
                    ig.rule, ig.symbol
                ),
            });
        }
        if opts.policy.require_ticket && ig.ticket.as_deref().is_none_or(|t| t.trim().is_empty()) {
            policy_violations.push(PolicyViolation {
                kind: "missing_ticket",
                message: format!(
                    "ignore for {} ({}) omits `ticket`, which is required by policy.require_ticket",
                    ig.rule, ig.symbol
                ),
            });
        }
        if ig.is_expired(as_of_ymd) {
            ignore_expired_flags[idx] = true;
            let exp = ig.expires.clone().unwrap_or_default();
            expired_ignores.push(ExpiredIgnore {
                rule: ig.rule.clone(),
                symbol: ig.symbol.clone(),
                expires: exp.clone(),
                reason: ig.reason.clone(),
            });
            if opts.policy.deny_expired_ignores {
                policy_violations.push(PolicyViolation {
                    kind: "expired_ignore",
                    message: format!(
                        "ignore for {} ({}) expired on {exp} (as of {as_of_str})",
                        ig.rule, ig.symbol
                    ),
                });
            }
        }
    }

    // 2. Evaluate governance on `[[rule_override]]` demotion expirations, then apply active overrides.
    let mut ov_expired_flags = vec![false; opts.rule_overrides.len()];
    for (idx, ov) in opts.rule_overrides.iter().enumerate() {
        if ov.mode == crate::config::OverrideMode::Demote && ov.is_expired(as_of_ymd) {
            ov_expired_flags[idx] = true;
            let exp = ov.expires.clone().unwrap_or_default();
            if opts.policy.deny_expired_ignores {
                policy_violations.push(PolicyViolation {
                    kind: "expired_override",
                    message: format!(
                        "demotion rule_override for {} expired on {exp} (as of {as_of_str})",
                        ov.rule
                    ),
                });
            }
        }
    }

    for f in findings.iter_mut() {
        for (idx, ov) in opts.rule_overrides.iter().enumerate() {
            if ov_expired_flags[idx] || !ov.matches(f) {
                continue;
            }
            let Some(target) = ov.parsed_severity() else {
                continue;
            };
            let should_apply = match ov.mode {
                crate::config::OverrideMode::Promote => severity_rank(target) > severity_rank(f.severity),
                crate::config::OverrideMode::Demote => severity_rank(target) < severity_rank(f.severity),
            };
            if should_apply {
                let from = f.severity;
                f.severity = target;
                applied_overrides.push(AppliedOverride {
                    rule: f.rule,
                    symbol: f.symbol.clone(),
                    consumer: f.consumer,
                    from,
                    to: target,
                    mode: ov.mode,
                    reason: ov.reason.clone(),
                    expires: ov.expires.clone(),
                    ticket: ov.ticket.clone(),
                });
            }
            break;
        }
    }

    // 3. Apply active (non-expired) `[[ignore]]` entries and record unused ones.
    let mut ignore_matched = vec![false; opts.ignores.len()];
    let mut ignored = Vec::new();
    let mut kept = Vec::with_capacity(findings.len());
    for f in findings.drain(..) {
        let matched_idx = opts
            .ignores
            .iter()
            .enumerate()
            .find(|(idx, ig)| !ignore_expired_flags[*idx] && ig.matches(&f))
            .map(|(idx, _)| idx);
        if let Some(idx) = matched_idx {
            ignore_matched[idx] = true;
            let ig = &opts.ignores[idx];
            ignored.push(Ignored {
                rule: f.rule,
                symbol: f.symbol.clone(),
                reason: ig.reason.clone(),
                expires: ig.expires.clone(),
                ticket: ig.ticket.clone(),
                consumer: Some(f.consumer),
                finding: Some(f),
            });
        } else {
            kept.push(f);
        }
    }
    *findings = kept;

    for (idx, ig) in opts.ignores.iter().enumerate() {
        if !ignore_expired_flags[idx] && !ignore_matched[idx] {
            unused_ignores.push(UnusedIgnore {
                rule: ig.rule.clone(),
                symbol: ig.symbol.clone(),
                reason: ig.reason.clone(),
            });
            if opts.policy.deny_unused_ignores {
                policy_violations.push(PolicyViolation {
                    kind: "unused_ignore",
                    message: format!(
                        "ignore for {} ({}) matched no findings (denied by policy.deny_unused_ignores)",
                        ig.rule, ig.symbol
                    ),
                });
            }
        }
    }

    PolicyOutcome {
        ignored,
        policy_violations,
        expired_ignores,
        unused_ignores,
        applied_overrides,
    }
}

/// What kind of input a path is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputKind {
    /// A source or package directory.
    Dir,
    /// A single wheel.
    Wheel(String),
    /// A `.tar.gz` / `.tgz` (Python sdist or npm package).
    Tarball,
    /// A directory holding a release's artifacts (wheels and sdists).
    ArtifactSet(Vec<std::path::PathBuf>),
    /// `git:<rev>[:<subdir>]`.
    Git(String, Option<String>),
    /// Integrity-checked API surface snapshot (`.spg.json` or `snapshot:<PATH>[#sha256=<HEX>]`).
    Snapshot {
        /// Path to the snapshot file.
        path: std::path::PathBuf,
        /// Optional inline `#sha256=<HEX>` tamper pin.
        expected_sha256: Option<String>,
    },
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Classify an input path.
pub fn classify(input: &str) -> Result<InputKind, InputError> {
    if let Some((path, expected_sha256)) = crate::snapshot::parse_snapshot_spec(input)? {
        return Ok(InputKind::Snapshot { path, expected_sha256 });
    }
    if let Some((rev, sub)) = crate::gitsrc::parse_spec(input) {
        return Ok(InputKind::Git(rev, sub));
    }
    let p = Path::new(input);
    let meta = std::fs::metadata(p).map_err(|e| InputError::Io(format!("{input}: {e}")))?;
    if meta.is_dir() {
        let mut artifacts = Vec::new();
        let mut has_sources = false;
        for e in std::fs::read_dir(p)
            .map_err(|e| InputError::Io(format!("{input}: {e}")))?
            .flatten()
        {
            let name = e.file_name().to_string_lossy().into_owned();
            let is_file = e.file_type().map(|t| t.is_file()).unwrap_or(false);
            if is_file && (name.ends_with(".whl") || name.ends_with(".tar.gz")) {
                artifacts.push(e.path());
            } else if name.ends_with(".py")
                || name == "package.json"
                || e.file_type().map(|t| t.is_dir()).unwrap_or(false)
            {
                has_sources = true;
            }
        }
        if !artifacts.is_empty() && !has_sources {
            artifacts.sort();
            return Ok(InputKind::ArtifactSet(artifacts));
        }
        return Ok(InputKind::Dir);
    }
    let name = file_name(p);
    if name.ends_with(".spg.json") {
        return Ok(InputKind::Snapshot {
            path: p.to_path_buf(),
            expected_sha256: None,
        });
    }
    if name.ends_with(".whl") {
        return Ok(InputKind::Wheel(name));
    }
    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        return Ok(InputKind::Tarball);
    }
    Err(InputError::Invalid(format!(
        "{input}: unsupported input (expected a directory, a .whl, a .tar.gz/.tgz, a .spg.json snapshot, or a directory of release artifacts)"
    )))
}

/// Load an input path into a tree.
pub fn load(input: &str, limits: &Limits, repo: Option<&str>) -> Result<Tree, InputError> {
    let p = Path::new(input);
    match classify(input)? {
        InputKind::Git(rev, sub) => crate::gitsrc::read(Path::new(repo.unwrap_or(".")), &rev, sub.as_deref(), limits),
        InputKind::Dir => Tree::from_dir(p, limits),
        InputKind::Wheel(_) => crate::archive::read_zip(p, limits),
        InputKind::Tarball => crate::archive::read_targz(p, limits, true),
        InputKind::ArtifactSet(_) => Err(InputError::Invalid(format!("{input}: is a directory of artifacts"))),
        InputKind::Snapshot { .. } => Err(InputError::Invalid(format!("{input}: is an API surface snapshot"))),
    }
}

/// Pick the wheel whose API represents a release: a pure wheel if there is one, else a CPython 3.12 manylinux
/// x86_64 wheel, else the first wheel.
fn representative(paths: &[std::path::PathBuf]) -> Option<&std::path::PathBuf> {
    let wheels: Vec<&std::path::PathBuf> = paths.iter().filter(|p| file_name(p).ends_with(".whl")).collect();
    wheels
        .iter()
        .find(|p| file_name(p).ends_with("-none-any.whl"))
        .or_else(|| {
            wheels.iter().find(|p| {
                let n = file_name(p);
                n.contains("-cp312-") && n.contains("manylinux") && n.contains("x86_64")
            })
        })
        .or_else(|| wheels.first())
        .copied()
}

fn artifact_facts(path: &Path, limits: &Limits) -> Result<crate::wheel::Artifact, InputError> {
    let name = file_name(path);
    if name.ends_with(".whl") {
        let tree = crate::archive::read_zip(path, limits)?;
        let f = crate::wheel::facts(&tree, Some(&name));
        Ok(crate::wheel::Artifact {
            filename: name,
            sdist: false,
            tags: f.tags,
            requires_python: f.requires_python,
            extensions: f.extensions,
            python_modules: f.python_modules,
        })
    } else {
        let tree = crate::archive::read_targz(path, limits, true)?;
        let rp = tree.files.get("PKG-INFO").and_then(|b| {
            String::from_utf8_lossy(b)
                .lines()
                .take_while(|l| !l.is_empty())
                .find_map(|l| l.strip_prefix("Requires-Python:").map(|v| v.trim().to_string()))
        });
        Ok(crate::wheel::Artifact {
            filename: name,
            sdist: true,
            tags: Vec::new(),
            requires_python: rp,
            extensions: std::collections::BTreeMap::new(),
            python_modules: std::collections::BTreeSet::new(),
        })
    }
}

fn side(input: &str, s: &crate::model::Surface) -> Side {
    Side {
        input: input.to_string(),
        package: s.package.clone(),
        version: s.version.clone(),
        modules: s.modules.len(),
        names: s.modules.values().map(|m| m.exports.len()).sum(),
    }
}

/// Extract every consumer surface of one input in this process.
pub fn extract_local(
    input: &str,
    packages: Option<Vec<String>>,
    repo: Option<&str>,
) -> Result<Vec<(Consumer, Surface)>, InputError> {
    let limits = Limits::default();
    let kind = classify(input)?;
    if let InputKind::Snapshot { path, expected_sha256 } = &kind {
        let snap = crate::snapshot::SurfaceSnapshot::load(path, expected_sha256.as_deref())?;
        return Ok(snap.surfaces);
    }
    let (tree, wheel) = match &kind {
        InputKind::ArtifactSet(paths) => {
            let mut artifacts = Vec::new();
            for p in paths {
                artifacts.push(artifact_facts(p, &limits)?);
            }
            let rep = representative(paths)
                .ok_or_else(|| InputError::Invalid(format!("{input}: no wheel in the artifact directory")))?;
            let tree = crate::archive::read_zip(rep, &limits)?;
            let mut f = crate::wheel::facts(&tree, Some(&file_name(rep)));
            f.artifacts = artifacts;
            (tree, Some(f))
        }
        InputKind::Wheel(name) => {
            let tree = load(input, &limits, repo)?;
            let f = crate::wheel::facts(&tree, Some(name));
            (tree, Some(f))
        }
        _ => (load(input, &limits, repo)?, None),
    };
    let eco = ecosystem(&tree);
    if let Ecosystem::TypeScript { ignored_python } = eco {
        let (mut surface, meanings) = crate::ts::extract::extract(&tree);
        surface.meanings = meanings;
        if ignored_python {
            // Any of them may be importable (namespace packages need no `__init__.py`).
            surface.notes.push(
                "the input also contains Python files without Python packaging metadata, which were not analysed"
                    .to_string(),
            );
            surface.incomplete = true;
        }
        return Ok(vec![(Consumer::TsTypes, surface)]);
    }
    let xopts = extract::Options { packages };
    let mut runtime = extract::extract(&tree, Mode::Runtime, &xopts);
    let mut typing = extract::extract(&tree, Mode::Typing, &xopts);
    let (name, version) = crate::python::meta::name_version(&tree);
    runtime.package = name.clone();
    runtime.version = version.clone();
    typing.package = name;
    typing.version = version;
    runtime.wheel = wheel;
    if eco
        == (Ecosystem::Python {
            unanalysed_typescript: true,
        })
    {
        // Both ecosystems in one tree: only Python is analysed, so the result cannot be complete.
        runtime.incomplete = true;
        runtime.notes.push(
            "the input also contains a TypeScript declaration package (package.json), which was not analysed; \
             compare its directory separately"
                .to_string(),
        );
    }
    Ok(vec![(Consumer::PyRuntime, runtime), (Consumer::PyTyping, typing)])
}

/// A tree is a TypeScript package when it has a root `package.json` and declaration files, and no Python sources
/// at the top level.
/// A TypeScript declaration package: a root `package.json` (with or without declaration files; a package
/// without them is reported incomplete).
fn has_typescript(tree: &Tree) -> bool {
    tree.files.contains_key("package.json")
}

/// Is a path inside a `node_modules` directory (a whole path component, not a substring)?
fn in_node_modules(path: &str) -> bool {
    path.split('/').rev().skip(1).any(|d| d == "node_modules")
}

/// Declaration files outside `node_modules`.
fn has_declarations(tree: &Tree) -> bool {
    tree.files
        .keys()
        .any(|k| !in_node_modules(k) && (k.ends_with(".d.ts") || k.ends_with(".d.mts") || k.ends_with(".d.cts")))
}

/// Python packaging metadata at the root: a project, an sdist or an installed/wheel distribution.
fn has_python_metadata(tree: &Tree) -> bool {
    tree.files.keys().any(|k| {
        matches!(k.as_str(), "pyproject.toml" | "setup.py" | "setup.cfg" | "PKG-INFO")
            || (k.ends_with(".dist-info/METADATA") && k.matches('/').count() == 1)
    })
}

fn has_python_files(tree: &Tree) -> bool {
    tree.files
        .keys()
        .any(|k| (k.ends_with(".py") || k.ends_with(".pyi")) && !in_node_modules(k))
}

/// Which ecosystem a tree is analysed as. A tree with a root `package.json` and no Python packaging metadata is
/// TypeScript (incomplete if it also carries Python files); a tree with both is analysed as Python and marked
/// incomplete.
#[derive(Debug, PartialEq, Eq)]
enum Ecosystem {
    /// `ignored_python`: Python files were present and not analysed, so the result is incomplete.
    TypeScript {
        ignored_python: bool,
    },
    Python {
        unanalysed_typescript: bool,
    },
}

fn ecosystem(tree: &Tree) -> Ecosystem {
    let ts = has_typescript(tree);
    let py_meta = has_python_metadata(tree);
    if ts && !py_meta {
        Ecosystem::TypeScript {
            ignored_python: has_python_files(tree),
        }
    } else {
        Ecosystem::Python {
            unanalysed_typescript: ts && has_declarations(tree),
        }
    }
}

/// Arguments passed to the extraction worker after the input path.
fn worker_args(opts: &CheckOptions) -> Vec<String> {
    let mut v = Vec::new();
    if let Some(r) = &opts.repo {
        v.push("--repo".to_string());
        v.push(r.clone());
    }
    for p in opts.packages.iter().flatten() {
        v.push("--package".to_string());
        v.push(p.clone());
    }
    v
}

/// Entry point of the hidden `__extract` subcommand: extract and print a [`WorkerReply`] as JSON.
pub fn worker_main(input: &str, packages: Option<Vec<String>>, repo: Option<String>) -> i32 {
    let input = input.to_string();
    // Parsers recurse; give them a large stack in addition to the nesting pre-scan.
    let handle = std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || extract_local(&input, packages, repo.as_deref()));
    let reply = match handle.map(|h| h.join()) {
        Ok(Ok(Ok(surfaces))) => WorkerReply::Ok(surfaces),
        Ok(Ok(Err(e))) => WorkerReply::InputError(e.to_string()),
        Ok(Err(_)) => return 101,
        Err(_) => return 101,
    };
    let text = match serde_json::to_string(&reply) {
        Ok(t) => t,
        Err(_) => return 101,
    };
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    if out.write_all(text.as_bytes()).is_err() {
        return 1;
    }
    0
}

/// Test hook (debug builds only): `SEMVER_POLY_GUARD_WORKER_FAULT` makes the comparison worker misbehave.
#[cfg(debug_assertions)]
pub fn test_fault_hook() {
    if let Some(fault) = std::env::var_os("SEMVER_POLY_GUARD_WORKER_FAULT") {
        // Test hook (debug builds only): simulate a misbehaving worker.
        match fault.to_str() {
            Some("abort") => std::process::abort(),
            Some("hang") => loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            },
            Some("flood") => {
                use std::io::Write;
                let chunk = vec![b'x'; 1 << 20];
                let mut out = std::io::stdout().lock();
                loop {
                    if out.write_all(&chunk).is_err() {
                        std::process::exit(1);
                    }
                }
            }
            Some("alloc") => {
                let v: Vec<u8> = vec![1; 16 << 30];
                std::process::exit(i32::from(v[v.len() - 1]));
            }
            Some("panic") => panic!("simulated worker panic"),
            _ => {}
        }
    }
}

/// The report for a comparison whose worker failed: nothing was compared, so no findings and exit code 3.
pub fn failed_report(old: &str, new: &str, opts: &CheckOptions, why: &str) -> Report {
    let mut r = finish(
        "unknown",
        empty_side(old),
        empty_side(new),
        Vec::new(),
        false,
        vec![why.to_string()],
        opts,
    );
    r.exit_code = 3;
    r.verdict = "analysis failed: the comparison worker did not finish, nothing was compared".into();
    r
}

/// Errors from a comparison.
#[derive(Debug)]
pub enum CheckError {
    /// Unreadable or unsupported input (exit 2).
    Input(InputError),
    /// Invalid, downgraded or unrelated versions (exit 2).
    Version(VersionError),
    /// The two inputs are different distributions.
    Unrelated(String, String),
}

impl std::fmt::Display for CheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckError::Input(e) => write!(f, "{e}"),
            CheckError::Version(e) => write!(f, "{e}"),
            CheckError::Unrelated(a, b) => write!(
                f,
                "OLD is distribution {a:?} but NEW is {b:?}; refusing to compare unrelated packages"
            ),
        }
    }
}

impl From<InputError> for CheckError {
    fn from(e: InputError) -> Self {
        CheckError::Input(e)
    }
}

type SideResult =
    Result<(Vec<(Consumer, Surface)>, Option<crate::snapshot::SnapshotOptions>), Result<WorkerFailure, InputError>>;

enum PreparedInput {
    Live(String),
    Snapshot {
        path: std::path::PathBuf,
        expected_sha256: Option<String>,
    },
}

fn prepare_side_input(input: &str, expect_flag: Option<&str>, flag_name: &str) -> Result<PreparedInput, CheckError> {
    let kind = classify(input)?;
    match kind {
        InputKind::Snapshot { path, expected_sha256 } => {
            let flag_pin = expect_flag.map(crate::snapshot::parse_sha256_pin).transpose()?;
            let effective_pin = match (expected_sha256, flag_pin) {
                (Some(a), Some(b)) if a != b => {
                    return Err(CheckError::Input(InputError::Invalid(format!(
                        "{flag_name} ({b}) conflicts with inline #sha256= pin ({a}) on {input}"
                    ))));
                }
                (a, b) => a.or(b),
            };
            Ok(PreparedInput::Snapshot {
                path,
                expected_sha256: effective_pin,
            })
        }
        _ => {
            if expect_flag.is_some() {
                return Err(CheckError::Input(InputError::Invalid(format!(
                    "{flag_name} requires a snapshot input (.spg.json or snapshot:<PATH>)"
                ))));
            }
            Ok(PreparedInput::Live(input.to_string()))
        }
    }
}

fn extract_side(prep: &PreparedInput, opts: &CheckOptions) -> SideResult {
    match prep {
        PreparedInput::Snapshot { path, expected_sha256 } => {
            let snap = crate::snapshot::SurfaceSnapshot::load(path, expected_sha256.as_deref()).map_err(Err)?;
            Ok((snap.surfaces, Some(snap.options)))
        }
        PreparedInput::Live(input) => {
            if !opts.isolate {
                return extract_local(input, opts.packages.clone(), opts.repo.as_deref())
                    .map(|s| (s, None))
                    .map_err(Err);
            }
            match crate::isolate::run(input, &worker_args(opts), opts.budget) {
                Ok(WorkerReply::Ok(s)) => Ok((s, None)),
                Ok(WorkerReply::InputError(e)) => Err(Err(InputError::Invalid(e))),
                Err(f) => Err(Ok(f)),
            }
        }
    }
}

fn empty_side(input: &str) -> Side {
    Side {
        input: input.to_string(),
        package: None,
        version: None,
        modules: 0,
        names: 0,
    }
}

/// Compare two inputs.
pub fn check(old_input: &str, new_input: &str, opts: &CheckOptions) -> Result<Report, CheckError> {
    let as_of_str = match &opts.as_of {
        Some(d) => {
            crate::config::parse_ymd(d).map_err(|e| CheckError::Input(InputError::Invalid(e)))?;
            d.clone()
        }
        None => crate::config::today_utc_ymd(),
    };
    let as_of_ymd = crate::config::parse_ymd(&as_of_str).map_err(|e| CheckError::Input(InputError::Invalid(e)))?;
    let old_prep = prepare_side_input(old_input, opts.expect_old_sha256.as_deref(), "--expect-old-sha256")?;
    let new_prep = prepare_side_input(new_input, opts.expect_new_sha256.as_deref(), "--expect-new-sha256")?;
    let (old_res, new_res) = std::thread::scope(|s| {
        // Parsers recurse: give each side a large stack in addition to the nesting pre-scan.
        let big = || std::thread::Builder::new().stack_size(256 << 20);
        let o = big()
            .spawn_scoped(s, || extract_side(&old_prep, opts))
            .expect("spawn extraction thread");
        let n = big()
            .spawn_scoped(s, || extract_side(&new_prep, opts))
            .expect("spawn extraction thread");
        (
            o.join()
                .unwrap_or_else(|_| Err(Ok(WorkerFailure("extraction thread panicked".into())))),
            n.join()
                .unwrap_or_else(|_| Err(Ok(WorkerFailure("extraction thread panicked".into())))),
        )
    });
    let ((old_s, old_snap_opts), (new_s, new_snap_opts)) = match (old_res, new_res) {
        (Err(Err(e)), _) | (_, Err(Err(e))) => return Err(CheckError::Input(e)),
        (Ok(o), Ok(n)) => (o, n),
        (o, n) => {
            // At least one side could not be extracted: nothing can be compared, so report no findings.
            let mut notes = Vec::new();
            if let Err(Ok(f)) = &o {
                notes.push(format!("old: {}", f.0));
            }
            if let Err(Ok(f)) = &n {
                notes.push(format!("new: {}", f.0));
            }
            let mut r = finish(
                "python",
                empty_side(old_input),
                empty_side(new_input),
                Vec::new(),
                false,
                notes,
                opts,
            );
            r.exit_code = 3;
            r.verdict = "analysis failed: a side could not be extracted, nothing was compared".into();
            return Ok(r);
        }
    };
    let cli_pkgs = crate::snapshot::normalise_packages(&opts.packages);
    match (&old_snap_opts, &new_snap_opts) {
        (Some(oo), Some(no)) => {
            let op = crate::snapshot::normalise_packages(&oo.packages);
            let np = crate::snapshot::normalise_packages(&no.packages);
            if op != np {
                return Err(CheckError::Input(InputError::Invalid(format!(
                    "snapshot package filters do not match (OLD={op:?}, NEW={np:?})"
                ))));
            }
            if cli_pkgs.is_some() && cli_pkgs != op {
                return Err(CheckError::Input(InputError::Invalid(format!(
                    "--package filter ({cli_pkgs:?}) does not match snapshot options.packages ({op:?})"
                ))));
            }
        }
        (Some(so), None) | (None, Some(so)) => {
            let sp = crate::snapshot::normalise_packages(&so.packages);
            if sp != cli_pkgs {
                return Err(CheckError::Input(InputError::Invalid(format!(
                    "snapshot options.packages ({sp:?}) does not match comparison --package filter ({cli_pkgs:?})"
                ))));
            }
        }
        (None, None) => {}
    }
    if let (Some((_, ots)), Some((_, nts))) = (
        old_s.iter().find(|(c, _)| *c == Consumer::TsTypes),
        new_s.iter().find(|(c, _)| *c == Consumer::TsTypes),
    ) {
        return check_ts(old_input, new_input, ots, nts, opts, &as_of_str, as_of_ymd);
    }
    if old_s.iter().any(|(c, _)| *c == Consumer::TsTypes) != new_s.iter().any(|(c, _)| *c == Consumer::TsTypes) {
        return Err(CheckError::Input(InputError::Invalid(
            "one input is a TypeScript package and the other is not".into(),
        )));
    }
    let old_rt = surface_for(&old_s, Consumer::PyRuntime);
    let new_rt = surface_for(&new_s, Consumer::PyRuntime);
    let rt_diff = crate::diff::python::diff_checked(old_rt, new_rt, Consumer::PyRuntime);
    let mut findings = rt_diff.findings;
    let old_ty = surface_for(&old_s, Consumer::PyTyping);
    let new_ty = surface_for(&new_s, Consumer::PyTyping);
    // The typing surface repeats most runtime findings; keep only what it adds.
    let seen: std::collections::BTreeSet<(&str, String)> =
        findings.iter().map(|f| (f.rule, f.symbol.clone())).collect();
    let ty_diff = crate::diff::python::diff_checked(old_ty, new_ty, Consumer::PyTyping);
    let typing_findings: Vec<Finding> = ty_diff
        .findings
        .into_iter()
        .filter(|f| !seen.contains(&(f.rule, f.symbol.clone())))
        .collect();
    findings.extend(typing_findings);
    let py_budget_exhausted = rt_diff.budget_exhausted || ty_diff.budget_exhausted;
    let py_truncated_incomplete = rt_diff.truncated_incomplete || ty_diff.truncated_incomplete;
    let wd = crate::diff::wheel::diff(old_rt, new_rt);
    let (wheel_findings, wheel_notes) = (wd.findings, wd.notes);
    findings
        .retain(|f| !(matches!(f.rule, "PY-REMOVED-MODULE" | "PY-ADDED") && wd.unjudged_modules.contains(&f.symbol)));
    // A missing extension module is reported once, by the wheel rule, with the richer explanation.
    let ext_missing: std::collections::BTreeSet<String> = wheel_findings
        .iter()
        .filter(|f| f.rule == "WHL-EXT-MODULE-MISSING")
        .map(|f| f.symbol.clone())
        .collect();
    findings.retain(|f| !(f.rule == "PY-REMOVED-MODULE" && ext_missing.contains(&f.symbol)));
    findings.extend(wheel_findings);
    let mut policy_outcome = apply_waivers_and_overrides(&mut findings, opts, &as_of_str, as_of_ymd);
    findings.sort_by(|a, b| (a.severity, &a.symbol, a.rule).cmp(&(b.severity, &b.symbol, b.rule)));
    let mut notes = Vec::new();
    for n in &old_rt.notes {
        notes.push(format!("old: {n}"));
    }
    for n in &new_rt.notes {
        notes.push(format!("new: {n}"));
    }
    for n in &old_ty.notes {
        if !old_rt.notes.contains(n) {
            notes.push(format!("old (typing): {n}"));
        }
    }
    for n in &new_ty.notes {
        if !new_rt.notes.contains(n) {
            notes.push(format!("new (typing): {n}"));
        }
    }
    let wheel_incomplete = !wheel_notes.is_empty();
    notes.extend(wheel_notes);
    let mut complete =
        !(old_rt.incomplete || new_rt.incomplete || old_ty.incomplete || new_ty.incomplete || wheel_incomplete);
    if py_truncated_incomplete {
        notes.push(
            "truncated annotation differed or was truncated on only one side; type comparison is incomplete"
                .to_string(),
        );
        complete = false;
    }
    if py_budget_exhausted {
        notes.push("type-assignability work budget exceeded; remaining type checks reported as review".to_string());
        complete = false;
    }
    if findings.len() > MAX_FINDINGS {
        notes.push(format!(
            "{} findings; only the first {MAX_FINDINGS} are reported",
            findings.len()
        ));
        findings.truncate(MAX_FINDINGS);
        complete = false;
    }
    let old_side = side(old_input, old_rt);
    let mut new_side = side(new_input, new_rt);
    if let (Some(a), Some(b)) = (&old_side.package, &new_side.package)
        && normalise_name(a) != normalise_name(b)
    {
        return Err(CheckError::Unrelated(a.clone(), b.clone()));
    }
    let mut old_side = old_side;
    if let Some(v) = &opts.old_version {
        old_side.version = Some(v.clone());
    }
    if let Some(v) = &opts.new_version {
        new_side.version = Some(v.clone());
    }
    let (actual, old_parsed) = match (&old_side.version, &new_side.version) {
        (Some(a), Some(b)) => {
            let va = Version::pep440(a).map_err(CheckError::Version)?;
            let vb = Version::pep440(b).map_err(CheckError::Version)?;
            let bump = actual_bump(&va, &vb, opts.pre1).map_err(CheckError::Version)?;
            (Some(bump), Some(va))
        }
        (Some(a), None) => (None, Version::pep440(a).ok()),
        _ => (None, None),
    };
    let r = finish_with_policy(
        "python",
        old_side,
        new_side,
        findings,
        complete,
        notes,
        opts,
        actual,
        old_parsed.as_ref(),
        Some(as_of_str),
        &mut policy_outcome,
    );
    Ok(r)
}

#[allow(clippy::too_many_arguments)]
fn check_ts(
    old_input: &str,
    new_input: &str,
    old: &Surface,
    new: &Surface,
    opts: &CheckOptions,
    as_of_str: &str,
    as_of_ymd: (i32, u8, u8),
) -> Result<Report, CheckError> {
    let cx = crate::diff::ts::TsCx::new(old, new);
    let mut findings = crate::diff::ts::diff(&cx);
    let ts_budget_exhausted = cx.budget_exhausted();
    let mut policy_outcome = apply_waivers_and_overrides(&mut findings, opts, as_of_str, as_of_ymd);
    findings.sort_by(|a, b| (a.severity, &a.symbol, a.rule).cmp(&(b.severity, &b.symbol, b.rule)));
    let mut notes: Vec<String> = old.notes.iter().map(|n| format!("old: {n}")).collect();
    notes.extend(new.notes.iter().map(|n| format!("new: {n}")));
    let mut complete = !(old.incomplete || new.incomplete);
    if ts_budget_exhausted {
        notes.push("type-assignability work budget exceeded; remaining type checks reported as review".to_string());
        complete = false;
    }
    if findings.len() > MAX_FINDINGS {
        notes.push(format!(
            "{} findings; only the first {MAX_FINDINGS} are reported",
            findings.len()
        ));
        findings.truncate(MAX_FINDINGS);
        complete = false;
    }
    let mut old_side = side(old_input, old);
    let mut new_side = side(new_input, new);
    if let (Some(a), Some(b)) = (&old_side.package, &new_side.package)
        && a != b
    {
        return Err(CheckError::Unrelated(a.clone(), b.clone()));
    }
    if let Some(v) = &opts.old_version {
        old_side.version = Some(v.clone());
    }
    if let Some(v) = &opts.new_version {
        new_side.version = Some(v.clone());
    }
    let (actual, old_parsed) = match (&old_side.version, &new_side.version) {
        (Some(a), Some(b)) => {
            let va = Version::semver(a).map_err(CheckError::Version)?;
            let vb = Version::semver(b).map_err(CheckError::Version)?;
            let bump = actual_bump(&va, &vb, opts.pre1).map_err(CheckError::Version)?;
            (Some(bump), Some(va))
        }
        (Some(a), None) => (None, Version::semver(a).ok()),
        _ => (None, None),
    };
    let r = finish_with_policy(
        "typescript",
        old_side,
        new_side,
        findings,
        complete,
        notes,
        opts,
        actual,
        old_parsed.as_ref(),
        Some(as_of_str.to_string()),
        &mut policy_outcome,
    );
    Ok(r)
}

/// PEP 503 name normalisation (also fine for npm names, which are already lowercase).
pub fn normalise_name(n: &str) -> String {
    let mut out = String::new();
    let mut last_sep = false;
    for c in n.chars() {
        if matches!(c, '-' | '_' | '.') {
            if !last_sep {
                out.push('-');
            }
            last_sep = true;
        } else {
            out.extend(c.to_lowercase());
            last_sep = false;
        }
    }
    out
}

fn surface_for(s: &[(Consumer, Surface)], c: Consumer) -> &Surface {
    static EMPTY: std::sync::OnceLock<Surface> = std::sync::OnceLock::new();
    s.iter()
        .find(|(k, _)| *k == c)
        .map(|(_, s)| s)
        .unwrap_or_else(|| EMPTY.get_or_init(|| Surface::new(crate::model::Lang::Python)))
}

fn finish(
    language: &'static str,
    old: Side,
    new: Side,
    findings: Vec<Finding>,
    complete: bool,
    notes: Vec<String>,
    opts: &CheckOptions,
) -> Report {
    let mut empty = PolicyOutcome {
        ignored: Vec::new(),
        policy_violations: Vec::new(),
        expired_ignores: Vec::new(),
        unused_ignores: Vec::new(),
        applied_overrides: Vec::new(),
    };
    finish_with_policy(
        language, old, new, findings, complete, notes, opts, None, None, None, &mut empty,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_with_policy(
    language: &'static str,
    old: Side,
    new: Side,
    findings: Vec<Finding>,
    complete: bool,
    notes: Vec<String>,
    opts: &CheckOptions,
    actual: Option<Bump>,
    old_ver: Option<&Version>,
    as_of: Option<String>,
    policy_outcome: &mut PolicyOutcome,
) -> Report {
    let mut counts = Counts::default();
    for f in &findings {
        match f.severity {
            Severity::Breaking => counts.breaking += 1,
            Severity::Semantic => counts.semantic += 1,
            Severity::Review => counts.review += 1,
            Severity::Additive => counts.additive += 1,
        }
    }

    // Evaluate post-override / post-ignore policy count and completeness gates.
    if opts.policy.require_complete && !complete {
        policy_outcome.policy_violations.push(PolicyViolation {
            kind: "require_complete",
            message: "analysis is incomplete and policy.require_complete is enabled".to_string(),
        });
    }
    if let Some(max) = opts.policy.max_breaking
        && counts.breaking > max
    {
        policy_outcome.policy_violations.push(PolicyViolation {
            kind: "max_breaking",
            message: format!(
                "{} breaking finding(s) exceed policy.max_breaking ({max})",
                counts.breaking
            ),
        });
    }
    if let Some(max) = opts.policy.max_semantic
        && counts.semantic > max
    {
        policy_outcome.policy_violations.push(PolicyViolation {
            kind: "max_semantic",
            message: format!(
                "{} semantic finding(s) exceed policy.max_semantic ({max})",
                counts.semantic
            ),
        });
    }
    if let Some(max) = opts.policy.max_review
        && counts.review > max
    {
        policy_outcome.policy_violations.push(PolicyViolation {
            kind: "max_review",
            message: format!("{} review finding(s) exceed policy.max_review ({max})", counts.review),
        });
    }
    if let Some(max) = opts.policy.max_ignored
        && policy_outcome.ignored.len() > max
    {
        policy_outcome.policy_violations.push(PolicyViolation {
            kind: "max_ignored",
            message: format!(
                "{} ignored finding(s) exceed policy.max_ignored ({max})",
                policy_outcome.ignored.len()
            ),
        });
    }

    let failing = findings.iter().filter(|f| opts.fail_on.hits(f.severity)).count();
    let required = if failing > 0 {
        Bump::Major
    } else if counts.additive > 0 {
        Bump::Minor
    } else {
        Bump::Patch
    };
    let bump_drivers: Vec<String> = match required {
        Bump::Major => findings
            .iter()
            .filter(|f| opts.fail_on.hits(f.severity))
            .take(5)
            .map(|f| format!("{} {}", f.rule, f.symbol))
            .collect(),
        Bump::Minor => findings
            .iter()
            .filter(|f| f.severity == Severity::Additive)
            .take(5)
            .map(|f| format!("{} {}", f.rule, f.symbol))
            .collect(),
        Bump::Patch | Bump::None => Vec::new(),
    };
    let suppress_rec = opts.fail_on == FailOn::Never && (counts.breaking + counts.semantic > 0);
    let recommended_version = if suppress_rec {
        None
    } else {
        old_ver.and_then(|va| crate::version::recommend_next(va, required, opts.pre1, language == "python"))
    };
    let bump_desc = |b: Bump| format!("{b:?}").to_lowercase();
    let (exit_code, verdict) = match actual {
        _ if failing > 0 && actual != Some(Bump::Major) => (
            1,
            match actual {
                Some(a) => format!(
                    "{failing} finding(s) at or above the `{}` threshold need a major release; this is a {} release",
                    bump_desc_fail(opts.fail_on),
                    bump_desc(a)
                ),
                None => format!(
                    "{failing} finding(s) at or above the `{}` threshold",
                    bump_desc_fail(opts.fail_on)
                ),
            },
        ),
        Some(a @ (Bump::Patch | Bump::None)) if counts.additive > 0 => (
            1,
            format!(
                "{} addition(s) need at least a minor release; this is a {} release",
                counts.additive,
                if a == Bump::None {
                    "same-version".to_string()
                } else {
                    bump_desc(a)
                }
            ),
        ),
        _ if !policy_outcome.policy_violations.is_empty() => (
            1,
            format!(
                "{} policy violation(s): {}",
                policy_outcome.policy_violations.len(),
                policy_outcome.policy_violations[0].message
            ),
        ),
        _ if !complete => {
            if opts.allow_incomplete {
                (
                    0,
                    "analysis incomplete (allowed): no failing findings among what was analysed".to_string(),
                )
            } else {
                (
                    3,
                    "analysis incomplete: no failing findings, but the result cannot be certified".to_string(),
                )
            }
        }
        Some(Bump::Major) if failing > 0 => (0, format!("{failing} breaking change(s), covered by a major release")),
        _ => (0, "no failing findings".to_string()),
    };
    let mut r = finish_report(
        language, old, new, findings, counts, complete, notes, opts, exit_code, verdict,
    );
    r.required_bump = Some(required);
    r.actual_bump = actual;
    r.recommended_version = recommended_version;
    r.bump_drivers = bump_drivers;
    r.as_of = as_of;
    r.ignored = std::mem::take(&mut policy_outcome.ignored);
    r.policy_violations = std::mem::take(&mut policy_outcome.policy_violations);
    r.expired_ignores = std::mem::take(&mut policy_outcome.expired_ignores);
    r.unused_ignores = std::mem::take(&mut policy_outcome.unused_ignores);
    r.applied_overrides = std::mem::take(&mut policy_outcome.applied_overrides);
    r
}

fn bump_desc_fail(f: FailOn) -> String {
    format!("{f:?}").to_lowercase()
}

#[allow(clippy::too_many_arguments)]
fn finish_report(
    language: &'static str,
    old: Side,
    new: Side,
    findings: Vec<Finding>,
    counts: Counts,
    complete: bool,
    notes: Vec<String>,
    opts: &CheckOptions,
    exit_code: i32,
    verdict: String,
) -> Report {
    Report {
        tool: format!("semver-poly-guard {}", crate::VERSION),
        language,
        old,
        new,
        findings,
        counts,
        complete,
        notes,
        fail_on: opts.fail_on,
        exit_code,
        verdict,
        required_bump: None,
        actual_bump: None,
        recommended_version: None,
        bump_drivers: Vec::new(),
        pre1: opts.pre1,
        as_of: None,
        ignored: Vec::new(),
        policy_violations: Vec::new(),
        expired_ignores: Vec::new(),
        unused_ignores: Vec::new(),
        applied_overrides: Vec::new(),
    }
}
