#![forbid(unsafe_code)]

//! Polyglot dependency constraint solver (SemVer, Cargo, and PEP 440) using linear auxiliary-literal
//! CNF grounding, incremental assumption-based CDCL, deterministic lexicographic-max selection,
//! and sound selector-literal 1-minimal UNSAT core (MUS) extraction.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::io::Read;
use std::path::Path;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};

use crate::range::{RangeEcosystem, VersionRange};
use crate::version::Version;

/// Maximum accepted byte size of a manifest file (`4 MiB`).
pub const MAX_MANIFEST_BYTES: usize = 4 << 20;
/// Maximum number of packages allowed in one manifest.
pub const MAX_PACKAGES: usize = 4_096;
/// Maximum number of versions allowed for a single package.
pub const MAX_VERSIONS_PER_PACKAGE: usize = 1_024;
/// Maximum number of dependencies allowed for a single package version.
pub const MAX_DEPS_PER_VERSION: usize = 512;
/// Maximum number of pairwise incompatibilities allowed in one manifest.
pub const MAX_INCOMPATIBILITIES: usize = 16_384;

/// A polyglot dependency resolution manifest.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Graph {
    /// Root version constraints that must be satisfied.
    pub roots: Vec<RootConstraint>,
    /// Available packages keyed by package name.
    pub packages: BTreeMap<String, PackageSpec>,
    /// Optional pairwise incompatibilities between package version ranges.
    #[serde(default)]
    pub incompatibilities: Vec<Incompatibility>,
}

/// A root requirement on a package.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootConstraint {
    /// Package name (must exist in `Graph::packages`).
    pub package: String,
    /// Version range in the package's ecosystem.
    pub range: String,
}

/// Available versions of a single package.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSpec {
    /// Ecosystem grammar (`semver`, `cargo`, or `pep440`).
    pub ecosystem: RangeEcosystem,
    /// Distinct versions of this package.
    pub versions: Vec<VersionNode>,
}

/// A single version of a package and its dependencies.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionNode {
    /// Concrete version string in the package's ecosystem.
    pub version: String,
    /// Outgoing dependency constraints required when this version is selected.
    #[serde(default)]
    pub dependencies: Vec<DepConstraint>,
}

/// A dependency constraint from one package version onto another package.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DepConstraint {
    /// Target package name.
    pub package: String,
    /// Version range in the target package's ecosystem.
    pub range: String,
}

/// A pairwise incompatibility forbidding simultaneous selection of `(package_a in range_a)` and `(package_b in range_b)`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Incompatibility {
    /// First package name.
    pub package_a: String,
    /// Version range on `package_a`.
    pub range_a: String,
    /// Second package name.
    pub package_b: String,
    /// Version range on `package_b`.
    pub range_b: String,
    /// Optional human-readable explanation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Cumulative grounding and search limits shared across the entire solve, optimization, and MUS extraction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolverBudget {
    /// Maximum total CNF clauses created during grounding.
    pub max_clauses: usize,
    /// Maximum total CNF literals created during grounding.
    pub max_literals: usize,
    /// Maximum total CDCL branching decisions across all phases.
    pub max_decisions: u64,
    /// Maximum total CDCL conflicts across all phases.
    pub max_conflicts: u64,
    /// Maximum total unit propagations across all phases.
    pub max_propagations: u64,
    /// Maximum number of deletion probes during MUS minimization.
    pub max_mus_probes: usize,
}

impl Default for SolverBudget {
    fn default() -> Self {
        SolverBudget {
            max_clauses: 250_000,
            max_literals: 1_500_000,
            max_decisions: 200_000,
            max_conflicts: 50_000,
            max_propagations: 5_000_000,
            max_mus_probes: 512,
        }
    }
}

/// Options controlling a [`solve`] invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SolveOptions {
    /// Cumulative grounding and search budget.
    pub budget: SolverBudget,
    /// Whether to run deletion-based 1-minimal MUS minimization on UNSAT.
    pub minimize: bool,
}

impl Default for SolveOptions {
    fn default() -> Self {
        SolveOptions {
            budget: SolverBudget::default(),
            minimize: true,
        }
    }
}

/// Counters recording the deterministic work performed by the solver.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SolveStats {
    /// Number of propositional variables in the grounded CNF.
    pub variables: usize,
    /// Number of grounded CNF clauses (excluding learned clauses).
    pub grounded_clauses: usize,
    /// Number of grounded CNF literals.
    pub grounded_literals: usize,
    /// Total branching decisions taken.
    pub decisions: u64,
    /// Total conflicts analyzed.
    pub conflicts: u64,
    /// Total unit propagations performed.
    pub propagations: u64,
    /// Total MUS minimization probes executed.
    pub mus_probes: usize,
    /// Total restarts executed.
    pub restarts: u64,
}

/// One tagged constraint participating in an UNSAT conflict witness.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConstraintTag {
    /// A root requirement.
    Root {
        /// Target package name.
        package: String,
        /// Required version range.
        range: String,
    },
    /// A dependency edge from a specific version of a package.
    Dependency {
        /// Source package name.
        package: String,
        /// Source version string.
        version: String,
        /// Target package name.
        target: String,
        /// Required target version range.
        range: String,
    },
    /// A pairwise incompatibility.
    Incompatibility {
        /// First package name.
        package_a: String,
        /// Range on first package.
        range_a: String,
        /// Second package name.
        package_b: String,
        /// Range on second package.
        range_b: String,
        /// Optional explanation.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl fmt::Display for ConstraintTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConstraintTag::Root { package, range } => write!(f, "root requires {package} ({range})"),
            ConstraintTag::Dependency {
                package,
                version,
                target,
                range,
            } => write!(f, "{package}@{version} requires {target} ({range})"),
            ConstraintTag::Incompatibility {
                package_a,
                range_a,
                package_b,
                range_b,
                reason,
            } => {
                write!(
                    f,
                    "incompatibility: {package_a} ({range_a}) conflicts with {package_b} ({range_b})"
                )?;
                if let Some(r) = reason {
                    write!(f, " [{r}]")?;
                }
                Ok(())
            }
        }
    }
}

/// A sound UNSAT conflict witness extracted via selector literals.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictWitness {
    /// Sound UNSAT core constraints.
    pub constraints: Vec<ConstraintTag>,
    /// True iff `constraints` is verified 1-minimal (removing any single constraint makes the core SAT).
    pub is_minimal: bool,
    /// Human-readable summary of the conflict.
    pub explanation: String,
}

/// Result of solving a polyglot dependency graph.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SolveResult {
    /// Satisfiable: selected reachable packages and versions.
    Sat {
        /// Reachable packages mapped to their selected version strings (unused packages omitted).
        selected: BTreeMap<String, String>,
        /// True iff lexicographic-max optimization completed within budget.
        optimal: bool,
        /// Deterministic solver statistics.
        stats: SolveStats,
    },
    /// Unsatisfiable: sound conflict witness.
    Unsat {
        /// Sound (and optionally 1-minimal) conflict witness.
        witness: ConflictWitness,
        /// Deterministic solver statistics.
        stats: SolveStats,
    },
    /// Grounding or initial search exhausted the configured budget (exit code 3).
    BudgetExceeded {
        /// Description of which limit was reached.
        reason: String,
        /// Deterministic solver statistics.
        stats: SolveStats,
    },
}

/// Validation and I/O errors when loading or validating a manifest (exit code 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SolverError {
    /// Manifest could not be parsed or failed structural/semantic validation.
    InvalidGraph(String),
    /// Manifest file could not be read.
    Io(String),
}

impl fmt::Display for SolverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SolverError::InvalidGraph(msg) => write!(f, "invalid dependency graph: {msg}"),
            SolverError::Io(msg) => write!(f, "cannot read manifest: {msg}"),
        }
    }
}

impl std::error::Error for SolverError {}

// ---------------------------------------------------------------------------
// Strict duplicate-key JSON checker & Graph loaders
// ---------------------------------------------------------------------------

/// Validate that a JSON document contains no duplicate keys in any JSON object at any depth.
pub(crate) fn reject_duplicate_json_keys(text: &str) -> Result<(), String> {
    struct NoDup;

    impl<'de> Deserialize<'de> for NoDup {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct NoDupVisitor;
            impl<'de> Visitor<'de> for NoDupVisitor {
                type Value = NoDup;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("any valid JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                    Ok(NoDup)
                }
                fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                    Ok(NoDup)
                }
                fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                    Ok(NoDup)
                }
                fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                    Ok(NoDup)
                }
                fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
                    Ok(NoDup)
                }
                fn visit_string<E>(self, _: String) -> Result<Self::Value, E> {
                    Ok(NoDup)
                }
                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(NoDup)
                }
                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(NoDup)
                }
                fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
                    NoDup::deserialize(d)
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    while seq.next_element::<NoDup>()?.is_some() {}
                    Ok(NoDup)
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut seen = HashSet::new();
                    while let Some(key) = map.next_key::<String>()? {
                        if !seen.insert(key.clone()) {
                            return Err(de::Error::custom(format!("duplicate JSON key {key:?}")));
                        }
                        let _ = map.next_value::<NoDup>()?;
                    }
                    Ok(NoDup)
                }
            }
            deserializer.deserialize_any(NoDupVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_str(text);
    NoDup::deserialize(&mut de).map_err(|e| e.to_string())?;
    de.end().map_err(|e| e.to_string())
}

impl Graph {
    /// Parse a JSON manifest, rejecting duplicate object keys at any nesting depth and validating the graph.
    pub fn from_json(text: &str) -> Result<Graph, SolverError> {
        if text.len() > MAX_MANIFEST_BYTES {
            return Err(SolverError::InvalidGraph(format!(
                "manifest is {} bytes (max {MAX_MANIFEST_BYTES})",
                text.len()
            )));
        }
        reject_duplicate_json_keys(text).map_err(SolverError::InvalidGraph)?;
        let g: Graph = serde_json::from_str(text).map_err(|e| SolverError::InvalidGraph(e.to_string()))?;
        g.validate()?;
        Ok(g)
    }

    /// Parse a TOML manifest and validate the graph.
    pub fn from_toml(text: &str) -> Result<Graph, SolverError> {
        if text.len() > MAX_MANIFEST_BYTES {
            return Err(SolverError::InvalidGraph(format!(
                "manifest is {} bytes (max {MAX_MANIFEST_BYTES})",
                text.len()
            )));
        }
        let g: Graph = toml::from_str(text).map_err(|e| SolverError::InvalidGraph(e.to_string()))?;
        g.validate()?;
        Ok(g)
    }

    /// Load a JSON or TOML manifest from disk with a strict `MAX_MANIFEST_BYTES` read cap.
    pub fn load_file(path: &Path) -> Result<Graph, SolverError> {
        let f = std::fs::File::open(path).map_err(|e| SolverError::Io(format!("{}: {e}", path.display())))?;
        let mut buf = Vec::new();
        f.take((MAX_MANIFEST_BYTES as u64) + 1)
            .read_to_end(&mut buf)
            .map_err(|e| SolverError::Io(format!("{}: {e}", path.display())))?;
        if buf.len() > MAX_MANIFEST_BYTES {
            return Err(SolverError::InvalidGraph(format!(
                "{}: manifest exceeds {MAX_MANIFEST_BYTES} bytes",
                path.display()
            )));
        }
        let text = String::from_utf8(buf)
            .map_err(|e| SolverError::InvalidGraph(format!("{}: manifest is not valid UTF-8: {e}", path.display())))?;
        let is_toml = path
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"));
        if is_toml {
            Self::from_toml(&text)
        } else {
            Self::from_json(&text)
        }
    }

    /// Validate all package/version/range references and structural caps.
    pub fn validate(&self) -> Result<(), SolverError> {
        compile_graph(self).map(|_| ())
    }
}

// ---------------------------------------------------------------------------
// Compiled / Validated Graph Representation
// ---------------------------------------------------------------------------

struct CompiledPkg {
    name: String,
    /// Sorted newest-first by `Version::cmp_full`.
    versions: Vec<CompiledVer>,
}

struct CompiledVer {
    raw: String,
    parsed: Version,
    deps: Vec<CompiledDep>,
}

struct CompiledDep {
    target_pkg: usize,
    raw_range: String,
    range: VersionRange,
}

struct CompiledRoot {
    pkg: usize,
    raw_range: String,
    range: VersionRange,
}

struct CompiledIncompat {
    pkg_a: usize,
    raw_range_a: String,
    range_a: VersionRange,
    pkg_b: usize,
    raw_range_b: String,
    range_b: VersionRange,
    reason: Option<String>,
}

struct CompiledGraph {
    pkgs: Vec<CompiledPkg>,
    roots: Vec<CompiledRoot>,
    incompats: Vec<CompiledIncompat>,
}

fn compile_graph(graph: &Graph) -> Result<CompiledGraph, SolverError> {
    if graph.packages.len() > MAX_PACKAGES {
        return Err(SolverError::InvalidGraph(format!(
            "manifest has {} packages (max {MAX_PACKAGES})",
            graph.packages.len()
        )));
    }
    if graph.incompatibilities.len() > MAX_INCOMPATIBILITIES {
        return Err(SolverError::InvalidGraph(format!(
            "manifest has {} incompatibilities (max {MAX_INCOMPATIBILITIES})",
            graph.incompatibilities.len()
        )));
    }

    // `BTreeMap` iteration order is ascending lexicographic package name.
    let mut name_to_idx: HashMap<&str, usize> = HashMap::with_capacity(graph.packages.len());
    let mut pkg_ecosystems: Vec<RangeEcosystem> = Vec::with_capacity(graph.packages.len());
    for (idx, (name, spec)) in graph.packages.iter().enumerate() {
        if name.is_empty() {
            return Err(SolverError::InvalidGraph("empty package name".into()));
        }
        name_to_idx.insert(name.as_str(), idx);
        pkg_ecosystems.push(spec.ecosystem);
    }

    let mut range_cache: HashMap<(usize, String), VersionRange> = HashMap::new();
    let mut get_range = |pkg_idx: usize, range_str: &str| -> Result<VersionRange, SolverError> {
        let key = (pkg_idx, range_str.to_string());
        if let Some(r) = range_cache.get(&key) {
            return Ok(r.clone());
        }
        let eco = pkg_ecosystems[pkg_idx];
        let parsed = VersionRange::parse(range_str, eco)
            .map_err(|e| SolverError::InvalidGraph(format!("bad range {range_str:?}: {e}")))?;
        range_cache.insert(key, parsed.clone());
        Ok(parsed)
    };

    let mut pkgs = Vec::with_capacity(graph.packages.len());
    for (name, spec) in &graph.packages {
        if spec.versions.len() > MAX_VERSIONS_PER_PACKAGE {
            return Err(SolverError::InvalidGraph(format!(
                "package {name:?} has {} versions (max {MAX_VERSIONS_PER_PACKAGE})",
                spec.versions.len()
            )));
        }
        let mut versions = Vec::with_capacity(spec.versions.len());
        for vnode in &spec.versions {
            if vnode.dependencies.len() > MAX_DEPS_PER_VERSION {
                return Err(SolverError::InvalidGraph(format!(
                    "package {name}@{} has {} dependencies (max {MAX_DEPS_PER_VERSION})",
                    vnode.version,
                    vnode.dependencies.len()
                )));
            }
            let parsed = spec.ecosystem.parse_version(&vnode.version).map_err(|e| {
                SolverError::InvalidGraph(format!("invalid version {:?} for package {name:?}: {e}", vnode.version))
            })?;
            let mut deps = Vec::with_capacity(vnode.dependencies.len());
            for d in &vnode.dependencies {
                let Some(&target_pkg) = name_to_idx.get(d.package.as_str()) else {
                    return Err(SolverError::InvalidGraph(format!(
                        "package {name}@{} depends on unknown package {:?}",
                        vnode.version, d.package
                    )));
                };
                let range = get_range(target_pkg, &d.range)?;
                deps.push(CompiledDep {
                    target_pkg,
                    raw_range: d.range.clone(),
                    range,
                });
            }
            versions.push(CompiledVer {
                raw: vnode.version.clone(),
                parsed,
                deps,
            });
        }
        // Sort newest-first by `Version::cmp_full` and reject duplicate or equal-precedence versions.
        versions.sort_by(|a, b| b.parsed.cmp_full(&a.parsed));
        for w in versions.windows(2) {
            if w[0].parsed.same_precedence(&w[1].parsed) {
                return Err(SolverError::InvalidGraph(format!(
                    "package {name:?} has duplicate or equal-precedence versions {:?} and {:?}",
                    w[0].raw, w[1].raw
                )));
            }
        }
        pkgs.push(CompiledPkg {
            name: name.clone(),
            versions,
        });
    }

    let mut roots = Vec::with_capacity(graph.roots.len());
    for r in &graph.roots {
        let Some(&pkg) = name_to_idx.get(r.package.as_str()) else {
            return Err(SolverError::InvalidGraph(format!(
                "root references unknown package {:?}",
                r.package
            )));
        };
        let range = get_range(pkg, &r.range)?;
        roots.push(CompiledRoot {
            pkg,
            raw_range: r.range.clone(),
            range,
        });
    }

    let mut incompats = Vec::with_capacity(graph.incompatibilities.len());
    for inc in &graph.incompatibilities {
        let Some(&pkg_a) = name_to_idx.get(inc.package_a.as_str()) else {
            return Err(SolverError::InvalidGraph(format!(
                "incompatibility references unknown package {:?}",
                inc.package_a
            )));
        };
        let Some(&pkg_b) = name_to_idx.get(inc.package_b.as_str()) else {
            return Err(SolverError::InvalidGraph(format!(
                "incompatibility references unknown package {:?}",
                inc.package_b
            )));
        };
        let range_a = get_range(pkg_a, &inc.range_a)?;
        let range_b = get_range(pkg_b, &inc.range_b)?;
        incompats.push(CompiledIncompat {
            pkg_a,
            raw_range_a: inc.range_a.clone(),
            range_a,
            pkg_b,
            raw_range_b: inc.range_b.clone(),
            range_b,
            reason: inc.reason.clone(),
        });
    }

    Ok(CompiledGraph { pkgs, roots, incompats })
}

// ---------------------------------------------------------------------------
// Incremental Assumption-Based CDCL SAT Engine
// ---------------------------------------------------------------------------

#[inline]
fn lit_pos(var: u32) -> u32 {
    var << 1
}

#[inline]
fn lit_neg(var: u32) -> u32 {
    (var << 1) | 1
}

#[inline]
fn lit_var(lit: u32) -> usize {
    (lit >> 1) as usize
}

#[inline]
fn lit_sign(lit: u32) -> bool {
    (lit & 1) == 0
}

#[inline]
fn lit_not(lit: u32) -> u32 {
    lit ^ 1
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LBool {
    Undef,
    True,
    False,
}

/// Maximum learned clauses retained before LBD/activity compaction.
const MAX_LEARNED_CLAUSES: usize = 16_384;
/// Base conflict interval for deterministic Luby restarts.
const LUBY_BASE: u64 = 64;

/// 1-indexed deterministic Luby restart sequence: 1, 1, 2, 1, 1, 2, 4, 1, 1, 2, 1, 1, 2, 4, 8, ...
fn luby(mut i: u64) -> u64 {
    let mut size: u64 = 1;
    let mut seq: u64 = 0;
    while size < i + 1 {
        seq += 1;
        size = 2 * size + 1;
    }
    while size - 1 != i {
        size = (size - 1) >> 1;
        seq -= 1;
        i %= size;
    }
    1u64 << seq
}

#[derive(Clone, Debug)]
struct Clause {
    lits: Vec<u32>,
    learned: bool,
    lbd: u32,
    activity: f64,
}

enum SatOutcome {
    Sat,
    Unsat(Vec<u32>),
    BudgetExceeded(String),
}

struct Cdcl {
    num_vars: usize,
    clauses: Vec<Clause>,
    num_learned: usize,
    watches: Vec<Vec<usize>>,
    assigns: Vec<LBool>,
    level: Vec<u32>,
    reason: Vec<Option<usize>>,
    trail: Vec<u32>,
    trail_lim: Vec<usize>,
    qhead: usize,
    ok: bool,
    budget: SolverBudget,
    grounded_clauses: usize,
    grounded_literals: usize,
    decisions: u64,
    conflicts: u64,
    propagations: u64,
    restarts: u64,
    /// VSIDS-lite variable activity scores and deterministic decay step.
    var_activity: Vec<f64>,
    var_inc: f64,
    /// Phase saving: last assigned polarity per variable.
    phase: Vec<bool>,
    /// Clause activity increment for LBD/activity learned-clause compaction.
    clause_inc: f64,
    /// Scratch buffer for 1-UIP conflict analysis.
    seen: Vec<bool>,
}

impl Cdcl {
    fn new(budget: SolverBudget) -> Self {
        Cdcl {
            num_vars: 0,
            clauses: Vec::new(),
            num_learned: 0,
            watches: Vec::new(),
            assigns: Vec::new(),
            level: Vec::new(),
            reason: Vec::new(),
            trail: Vec::new(),
            trail_lim: Vec::new(),
            qhead: 0,
            ok: true,
            budget,
            grounded_clauses: 0,
            grounded_literals: 0,
            decisions: 0,
            conflicts: 0,
            propagations: 0,
            restarts: 0,
            var_activity: Vec::new(),
            var_inc: 1.0,
            phase: Vec::new(),
            clause_inc: 1.0,
            seen: Vec::new(),
        }
    }

    fn new_var(&mut self) -> u32 {
        let v = self.num_vars as u32;
        self.num_vars += 1;
        self.watches.push(Vec::new());
        self.watches.push(Vec::new());
        self.assigns.push(LBool::Undef);
        self.level.push(0);
        self.reason.push(None);
        self.var_activity.push(0.0);
        self.phase.push(false);
        self.seen.push(false);
        v
    }

    fn bump_var_activity(&mut self, v: usize) {
        self.var_activity[v] += self.var_inc;
        if self.var_activity[v] > 1e100 {
            for a in &mut self.var_activity {
                *a *= 1e-100;
            }
            self.var_inc *= 1e-100;
        }
    }

    fn decay_var_activity(&mut self) {
        self.var_inc /= 0.95;
    }

    fn bump_clause_activity(&mut self, c_idx: usize) {
        if !self.clauses[c_idx].learned {
            return;
        }
        self.clauses[c_idx].activity += self.clause_inc;
        if self.clauses[c_idx].activity > 1e20 {
            for c in &mut self.clauses {
                if c.learned {
                    c.activity *= 1e-20;
                }
            }
            self.clause_inc *= 1e-20;
        }
    }

    fn decay_clause_activity(&mut self) {
        self.clause_inc /= 0.999;
    }

    /// Compact the learned-clause database at decision level 0 (where no clause is a trail reason):
    /// keep all structural clauses, unit/binary clauses, glue clauses (`LBD <= 2`), and the
    /// top-activity half of remaining learned clauses.
    fn compact_learned_clauses(&mut self) {
        debug_assert_eq!(self.decision_level(), 0);
        let mut candidates: Vec<(usize, u32, f64)> = self
            .clauses
            .iter()
            .enumerate()
            .filter_map(|(idx, c)| {
                if c.learned && c.lits.len() > 2 && c.lbd > 2 {
                    Some((idx, c.lbd, c.activity))
                } else {
                    None
                }
            })
            .collect();
        if candidates.is_empty() {
            return;
        }
        // Sort worst-first: higher LBD first, then lower activity, then higher index for determinism.
        candidates.sort_by(|a, b| {
            b.1.cmp(&a.1)
                .then_with(|| a.2.total_cmp(&b.2))
                .then_with(|| b.0.cmp(&a.0))
        });
        let drop_count = candidates.len() / 2;
        if drop_count == 0 {
            return;
        }
        let mut drop_flags = vec![false; self.clauses.len()];
        for &(idx, _, _) in candidates.iter().take(drop_count) {
            drop_flags[idx] = true;
        }
        let mut kept = Vec::with_capacity(self.clauses.len() - drop_count);
        let mut learned_count = 0usize;
        for (idx, c) in self.clauses.drain(..).enumerate() {
            if !drop_flags[idx] {
                if c.learned {
                    learned_count += 1;
                }
                kept.push(c);
            }
        }
        self.clauses = kept;
        self.num_learned = learned_count;
        for ws in &mut self.watches {
            ws.clear();
        }
        for (idx, c) in self.clauses.iter().enumerate() {
            if c.lits.len() >= 2 {
                self.watches[c.lits[0] as usize].push(idx);
                self.watches[c.lits[1] as usize].push(idx);
            }
        }
    }

    #[inline]
    fn eval_lit(&self, lit: u32) -> LBool {
        match (self.assigns[lit_var(lit)], lit_sign(lit)) {
            (LBool::Undef, _) => LBool::Undef,
            (LBool::True, true) | (LBool::False, false) => LBool::True,
            (LBool::True, false) | (LBool::False, true) => LBool::False,
        }
    }

    #[inline]
    fn decision_level(&self) -> u32 {
        self.trail_lim.len() as u32
    }

    fn add_ground_clause(&mut self, mut lits: Vec<u32>) -> Result<(), String> {
        if self.grounded_clauses + 1 > self.budget.max_clauses {
            return Err(format!("grounding exceeded max_clauses ({})", self.budget.max_clauses));
        }
        if self.grounded_literals + lits.len() > self.budget.max_literals {
            return Err(format!(
                "grounding exceeded max_literals ({})",
                self.budget.max_literals
            ));
        }
        self.grounded_clauses += 1;
        self.grounded_literals += lits.len();

        if !self.ok {
            return Ok(());
        }
        // Sort, deduplicate, check tautology, and remove level-0 falsified literals.
        lits.sort_unstable();
        lits.dedup();
        let mut clean = Vec::with_capacity(lits.len());
        for &l in &lits {
            if clean.last().is_some_and(|&prev| prev == lit_not(l)) {
                return Ok(()); // Tautology
            }
            match self.eval_lit(l) {
                LBool::True => return Ok(()), // Already satisfied at level 0
                LBool::False => continue,     // Falsified at level 0
                LBool::Undef => clean.push(l),
            }
        }
        match clean.len() {
            0 => {
                self.ok = false;
            }
            1 => {
                if !self.enqueue(clean[0], None) {
                    self.ok = false;
                }
            }
            _ => {
                let idx = self.clauses.len();
                let w0 = clean[0];
                let w1 = clean[1];
                self.clauses.push(Clause {
                    lits: clean,
                    learned: false,
                    lbd: 0,
                    activity: 0.0,
                });
                self.watches[w0 as usize].push(idx);
                self.watches[w1 as usize].push(idx);
            }
        }
        Ok(())
    }

    fn enqueue(&mut self, lit: u32, reason: Option<usize>) -> bool {
        match self.eval_lit(lit) {
            LBool::True => true,
            LBool::False => false,
            LBool::Undef => {
                let v = lit_var(lit);
                self.assigns[v] = if lit_sign(lit) { LBool::True } else { LBool::False };
                self.level[v] = self.decision_level();
                self.reason[v] = reason;
                self.trail.push(lit);
                true
            }
        }
    }

    fn cancel_until(&mut self, target_level: u32) {
        if self.decision_level() > target_level {
            let lim = self.trail_lim[target_level as usize];
            while self.trail.len() > lim {
                let lit = self.trail.pop().unwrap();
                let v = lit_var(lit);
                self.phase[v] = lit_sign(lit);
                self.assigns[v] = LBool::Undef;
                self.reason[v] = None;
                self.level[v] = 0;
            }
            self.qhead = lim;
            self.trail_lim.truncate(target_level as usize);
        }
    }

    fn propagate(&mut self) -> Result<Option<usize>, String> {
        while self.qhead < self.trail.len() {
            if self.propagations >= self.budget.max_propagations {
                return Err(format!(
                    "solver exceeded max_propagations ({})",
                    self.budget.max_propagations
                ));
            }
            let p = self.trail[self.qhead];
            self.qhead += 1;
            self.propagations += 1;

            let false_lit = lit_not(p);
            let mut ws = std::mem::take(&mut self.watches[false_lit as usize]);
            let mut i = 0;
            let mut j = 0;
            let mut conflict = None;

            while i < ws.len() {
                let c_idx = ws[i];
                i += 1;
                let clause = &mut self.clauses[c_idx];
                if clause.lits[0] == false_lit {
                    clause.lits.swap(0, 1);
                }
                let first = clause.lits[0];
                let first_val = match (self.assigns[lit_var(first)], lit_sign(first)) {
                    (LBool::Undef, _) => LBool::Undef,
                    (LBool::True, true) | (LBool::False, false) => LBool::True,
                    (LBool::True, false) | (LBool::False, true) => LBool::False,
                };
                if first_val == LBool::True {
                    ws[j] = c_idx;
                    j += 1;
                    continue;
                }
                let mut found_replacement = false;
                for k in 2..clause.lits.len() {
                    let lk = clause.lits[k];
                    let vk = match (self.assigns[lit_var(lk)], lit_sign(lk)) {
                        (LBool::Undef, _) => LBool::Undef,
                        (LBool::True, true) | (LBool::False, false) => LBool::True,
                        (LBool::True, false) | (LBool::False, true) => LBool::False,
                    };
                    if vk != LBool::False {
                        clause.lits.swap(1, k);
                        let new_watch = clause.lits[1];
                        self.watches[new_watch as usize].push(c_idx);
                        found_replacement = true;
                        break;
                    }
                }
                if found_replacement {
                    continue;
                }
                ws[j] = c_idx;
                j += 1;
                if first_val == LBool::False {
                    conflict = Some(c_idx);
                    while i < ws.len() {
                        ws[j] = ws[i];
                        i += 1;
                        j += 1;
                    }
                    break;
                } else {
                    self.enqueue(first, Some(c_idx));
                }
            }
            ws.truncate(j);
            self.watches[false_lit as usize] = ws;
            if let Some(c) = conflict {
                self.qhead = self.trail.len();
                return Ok(Some(c));
            }
        }
        Ok(None)
    }

    /// 1-UIP conflict analysis returning `(learned_clause, backjump_level, lbd)`.
    fn analyze(&mut self, conflict_idx: usize) -> (Vec<u32>, u32, u32) {
        let cur_level = self.decision_level();
        let mut learnt = vec![0u32]; // Placeholder for UIP at index 0.
        let mut path_c = 0usize;
        let mut p: Option<u32> = None;
        let mut confl = conflict_idx;
        let mut trail_idx = self.trail.len();

        loop {
            self.bump_clause_activity(confl);
            let start = if p.is_some() { 1 } else { 0 };
            let len = self.clauses[confl].lits.len();
            for i in start..len {
                let q = self.clauses[confl].lits[i];
                let v = lit_var(q);
                if !self.seen[v] && self.level[v] > 0 {
                    self.seen[v] = true;
                    self.bump_var_activity(v);
                    if self.level[v] >= cur_level {
                        path_c += 1;
                    } else {
                        learnt.push(q);
                    }
                }
            }

            // Walk backward along the trail to find the next seen literal at `cur_level`.
            let next_lit = loop {
                trail_idx -= 1;
                let tl = self.trail[trail_idx];
                if self.seen[lit_var(tl)] {
                    break tl;
                }
            };
            let v = lit_var(next_lit);
            self.seen[v] = false;
            path_c -= 1;
            p = Some(next_lit);
            if path_c == 0 {
                break;
            }
            confl = self.reason[v].expect("non-UIP literal at current level must have a reason clause");
        }
        learnt[0] = lit_not(p.unwrap());
        self.bump_var_activity(lit_var(learnt[0]));
        self.decay_var_activity();
        self.decay_clause_activity();

        // Clear `seen` marks for all literals added to `learnt`.
        for &l in &learnt[1..] {
            self.seen[lit_var(l)] = false;
        }

        // Compute LBD (number of distinct decision levels in `learnt`).
        let mut distinct_levels: Vec<u32> = learnt.iter().map(|&l| self.level[lit_var(l)]).collect();
        distinct_levels.sort_unstable();
        distinct_levels.dedup();
        let lbd = distinct_levels.len() as u32;

        let bt_level = if learnt.len() == 1 {
            0
        } else {
            let mut max_i = 1;
            let mut max_lv = self.level[lit_var(learnt[1])];
            for (idx, &l) in learnt.iter().enumerate().skip(2) {
                let lv = self.level[lit_var(l)];
                if lv > max_lv {
                    max_lv = lv;
                    max_i = idx;
                }
            }
            learnt.swap(1, max_i);
            max_lv
        };
        (learnt, bt_level, lbd)
    }

    /// MiniSat-style `analyze_final`: given an assumption literal `p` that is already `False`,
    /// trace back through `reason` clauses to collect the exact subset of active assumptions
    /// that implied `¬p` (plus `p` itself).
    fn analyze_final(&mut self, p: u32) -> Vec<u32> {
        let mut core = vec![p];
        if self.level[lit_var(p)] == 0 {
            return core;
        }
        let mut touched = vec![lit_var(p)];
        self.seen[lit_var(p)] = true;
        for &lit in self.trail.iter().rev() {
            let v = lit_var(lit);
            if self.level[v] == 0 {
                break;
            }
            if self.seen[v] {
                if let Some(c_idx) = self.reason[v] {
                    for &clit in &self.clauses[c_idx].lits {
                        let cv = lit_var(clit);
                        if cv != v && self.level[cv] > 0 && !self.seen[cv] {
                            self.seen[cv] = true;
                            touched.push(cv);
                        }
                    }
                } else {
                    core.push(lit);
                }
                self.seen[v] = false;
            }
        }
        for v in touched {
            self.seen[v] = false;
        }
        core
    }

    fn pick_branch_lit(&self, decision_order: &[u32]) -> Option<u32> {
        let mut best_var: Option<usize> = None;
        let mut best_act: f64 = -1.0;
        let mut default_pol = false;

        // First pick highest-activity unassigned version variable (tie-breaking by `decision_order`).
        for &lit in decision_order {
            let v = lit_var(lit);
            if self.assigns[v] == LBool::Undef {
                let act = self.var_activity[v];
                if best_var.is_none() || act > best_act {
                    best_var = Some(v);
                    best_act = act;
                    default_pol = lit_sign(lit);
                }
            }
        }
        if let Some(v) = best_var {
            let pol = if best_act > 0.0 { self.phase[v] } else { default_pol };
            return Some(if pol { lit_pos(v as u32) } else { lit_neg(v as u32) });
        }

        // Fall back to any remaining unassigned auxiliary variable by activity + phase saving.
        for (v, &val) in self.assigns.iter().enumerate() {
            if val == LBool::Undef {
                let act = self.var_activity[v];
                if best_var.is_none() || act > best_act {
                    best_var = Some(v);
                    best_act = act;
                }
            }
        }
        best_var.map(|v| {
            if self.phase[v] {
                lit_pos(v as u32)
            } else {
                lit_neg(v as u32)
            }
        })
    }

    /// Solve under the given assumption literals, preserving learned clauses across calls.
    fn solve_with_assumptions(&mut self, assumptions: &[u32], decision_order: &[u32]) -> SatOutcome {
        self.cancel_until(0);
        if self.num_learned > MAX_LEARNED_CLAUSES {
            self.compact_learned_clauses();
        }
        if !self.ok {
            return SatOutcome::Unsat(Vec::new());
        }
        match self.propagate() {
            Ok(Some(_)) => {
                self.ok = false;
                return SatOutcome::Unsat(Vec::new());
            }
            Ok(None) => {}
            Err(msg) => return SatOutcome::BudgetExceeded(msg),
        }

        let mut restart_idx: u64 = 1;
        let mut conflicts_since_restart: u64 = 0;
        let mut restart_limit: u64 = LUBY_BASE * luby(restart_idx);

        loop {
            match self.propagate() {
                Ok(Some(confl)) => {
                    self.conflicts += 1;
                    conflicts_since_restart += 1;
                    if self.decision_level() == 0 {
                        self.ok = false;
                        return SatOutcome::Unsat(Vec::new());
                    }
                    if self.conflicts > self.budget.max_conflicts {
                        self.cancel_until(0);
                        return SatOutcome::BudgetExceeded(format!(
                            "solver exceeded max_conflicts ({})",
                            self.budget.max_conflicts
                        ));
                    }
                    let (learnt, bt_level, lbd) = self.analyze(confl);
                    self.cancel_until(bt_level);
                    if learnt.len() == 1 {
                        if !self.enqueue(learnt[0], None) {
                            self.ok = false;
                            return SatOutcome::Unsat(Vec::new());
                        }
                    } else {
                        let c_idx = self.clauses.len();
                        let w0 = learnt[0];
                        let w1 = learnt[1];
                        self.clauses.push(Clause {
                            lits: learnt,
                            learned: true,
                            lbd,
                            activity: self.clause_inc,
                        });
                        self.num_learned += 1;
                        self.watches[w0 as usize].push(c_idx);
                        self.watches[w1 as usize].push(c_idx);
                        self.enqueue(w0, Some(c_idx));
                    }

                    // Deterministic Luby restart + safe level-0 learned-clause compaction.
                    if conflicts_since_restart >= restart_limit {
                        conflicts_since_restart = 0;
                        restart_idx += 1;
                        restart_limit = LUBY_BASE * luby(restart_idx);
                        self.restarts += 1;
                        self.cancel_until(0);
                        if self.num_learned > MAX_LEARNED_CLAUSES {
                            self.compact_learned_clauses();
                        }
                    }
                }
                Ok(None) => {
                    // First satisfy all assumption literals at decision levels 1..=assumptions.len().
                    let mut next_lit = None;
                    while (self.decision_level() as usize) < assumptions.len() {
                        let p = assumptions[self.decision_level() as usize];
                        match self.eval_lit(p) {
                            LBool::True => {
                                // Already implied true; create a dummy decision level to keep indices aligned.
                                self.trail_lim.push(self.trail.len());
                            }
                            LBool::False => {
                                let core = self.analyze_final(p);
                                self.cancel_until(0);
                                return SatOutcome::Unsat(core);
                            }
                            LBool::Undef => {
                                next_lit = Some(p);
                                break;
                            }
                        }
                    }

                    if next_lit.is_none() {
                        if self.decisions >= self.budget.max_decisions {
                            self.cancel_until(0);
                            return SatOutcome::BudgetExceeded(format!(
                                "solver exceeded max_decisions ({})",
                                self.budget.max_decisions
                            ));
                        }
                        next_lit = self.pick_branch_lit(decision_order);
                        if next_lit.is_some() {
                            self.decisions += 1;
                        }
                    }

                    match next_lit {
                        Some(lit) => {
                            self.trail_lim.push(self.trail.len());
                            self.enqueue(lit, None);
                        }
                        None => {
                            return SatOutcome::Sat;
                        }
                    }
                }
                Err(msg) => {
                    self.cancel_until(0);
                    return SatOutcome::BudgetExceeded(msg);
                }
            }
        }
    }

    fn model_true(&self, var: u32) -> bool {
        self.assigns[var as usize] == LBool::True
    }

    fn stats(&self, mus_probes: usize) -> SolveStats {
        SolveStats {
            variables: self.num_vars,
            grounded_clauses: self.grounded_clauses,
            grounded_literals: self.grounded_literals,
            decisions: self.decisions,
            conflicts: self.conflicts,
            propagations: self.propagations,
            mus_probes,
            restarts: self.restarts,
        }
    }
}

// ---------------------------------------------------------------------------
// Grounding & Solve Orchestration
// ---------------------------------------------------------------------------

struct GroundedProblem {
    cdcl: Cdcl,
    active_vars: Vec<u32>,
    ver_vars: Vec<Vec<u32>>,
    selectors: Vec<u32>,
    selector_var_to_tag: HashMap<u32, usize>,
    tags: Vec<ConstraintTag>,
    decision_order: Vec<u32>,
}

fn ground_graph(cg: &CompiledGraph, budget: SolverBudget) -> Result<GroundedProblem, (String, SolveStats)> {
    let mut cdcl = Cdcl::new(budget);
    let false_var = cdcl.new_var();
    if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(false_var)]) {
        let st = cdcl.stats(0);
        return Err((msg, st));
    }

    let mut active_vars = Vec::with_capacity(cg.pkgs.len());
    let mut ver_vars = Vec::with_capacity(cg.pkgs.len());
    let mut decision_order = Vec::new();

    for pkg in &cg.pkgs {
        let act = cdcl.new_var();
        active_vars.push(act);
        let mut vs = Vec::with_capacity(pkg.versions.len());
        for _ in &pkg.versions {
            let vv = cdcl.new_var();
            vs.push(vv);
            decision_order.push(lit_pos(vv));
        }
        ver_vars.push(vs);
    }

    // Structural per-package clauses: active <-> exactly-one version (pairwise for k <= 8, Sinz for k > 8).
    for (p, vs) in ver_vars.iter().enumerate() {
        let act = active_vars[p];
        if vs.is_empty() {
            if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(act)]) {
                let st = cdcl.stats(0);
                return Err((msg, st));
            }
            continue;
        }
        let mut at_least_one = Vec::with_capacity(vs.len() + 1);
        at_least_one.push(lit_neg(act));
        for &vv in vs {
            at_least_one.push(lit_pos(vv));
        }
        if let Err(msg) = cdcl.add_ground_clause(at_least_one) {
            let st = cdcl.stats(0);
            return Err((msg, st));
        }
        for &vv in vs {
            if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(vv), lit_pos(act)]) {
                let st = cdcl.stats(0);
                return Err((msg, st));
            }
        }
        let k = vs.len();
        if k <= 8 {
            for i in 0..k {
                for j in (i + 1)..k {
                    if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(vs[i]), lit_neg(vs[j])]) {
                        let st = cdcl.stats(0);
                        return Err((msg, st));
                    }
                }
            }
        } else {
            // Sinz sequential counter: O(k) auxiliary variables and clauses.
            let mut r = Vec::with_capacity(k - 1);
            for _ in 0..(k - 1) {
                r.push(cdcl.new_var());
            }
            if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(vs[0]), lit_pos(r[0])]) {
                let st = cdcl.stats(0);
                return Err((msg, st));
            }
            for i in 1..k {
                if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(vs[i]), lit_neg(r[i - 1])]) {
                    let st = cdcl.stats(0);
                    return Err((msg, st));
                }
                if i < k - 1 {
                    if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(vs[i]), lit_pos(r[i])]) {
                        let st = cdcl.stats(0);
                        return Err((msg, st));
                    }
                    if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(r[i - 1]), lit_pos(r[i])]) {
                        let st = cdcl.stats(0);
                        return Err((msg, st));
                    }
                }
            }
        }
    }

    // Memoised range matching + linear auxiliary literal `in(q, R)`.
    let mut match_cache: HashMap<(usize, String), Vec<usize>> = HashMap::new();
    let mut aux_cache: HashMap<(usize, Vec<usize>), u32> = HashMap::new();

    let mut get_in_lit =
        |cdcl: &mut Cdcl, pkg_idx: usize, raw_range: &str, range: &VersionRange| -> Result<u32, String> {
            let key = (pkg_idx, raw_range.to_string());
            let matched = match_cache.entry(key).or_insert_with(|| {
                cg.pkgs[pkg_idx]
                    .versions
                    .iter()
                    .enumerate()
                    .filter_map(|(i, v)| range.matches(&v.parsed).then_some(i))
                    .collect()
            });
            match matched.as_slice() {
                [] => Ok(lit_pos(false_var)),
                [only] => Ok(lit_pos(ver_vars[pkg_idx][*only])),
                many => {
                    let aux_key = (pkg_idx, many.to_vec());
                    if let Some(&lit) = aux_cache.get(&aux_key) {
                        return Ok(lit);
                    }
                    let aux = cdcl.new_var();
                    let mut rev_clause = Vec::with_capacity(many.len() + 1);
                    rev_clause.push(lit_neg(aux));
                    for &vi in many {
                        let vv = ver_vars[pkg_idx][vi];
                        cdcl.add_ground_clause(vec![lit_neg(vv), lit_pos(aux)])?;
                        rev_clause.push(lit_pos(vv));
                    }
                    cdcl.add_ground_clause(rev_clause)?;
                    let lit = lit_pos(aux);
                    aux_cache.insert(aux_key, lit);
                    Ok(lit)
                }
            }
        };

    let mut selectors = Vec::new();
    let mut selector_var_to_tag = HashMap::new();
    let mut tags = Vec::new();

    // Tagged root constraints.
    for root in &cg.roots {
        let s = cdcl.new_var();
        let tag_idx = tags.len();
        selectors.push(s);
        selector_var_to_tag.insert(s, tag_idx);
        tags.push(ConstraintTag::Root {
            package: cg.pkgs[root.pkg].name.clone(),
            range: root.raw_range.clone(),
        });
        let in_lit = match get_in_lit(&mut cdcl, root.pkg, &root.raw_range, &root.range) {
            Ok(l) => l,
            Err(msg) => {
                let st = cdcl.stats(0);
                return Err((msg, st));
            }
        };
        if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(s), lit_pos(active_vars[root.pkg])]) {
            let st = cdcl.stats(0);
            return Err((msg, st));
        }
        if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(s), in_lit]) {
            let st = cdcl.stats(0);
            return Err((msg, st));
        }
    }

    // Tagged dependency constraints.
    for (p, pkg) in cg.pkgs.iter().enumerate() {
        for (vi, ver) in pkg.versions.iter().enumerate() {
            let vv = ver_vars[p][vi];
            for dep in &ver.deps {
                let s = cdcl.new_var();
                let tag_idx = tags.len();
                selectors.push(s);
                selector_var_to_tag.insert(s, tag_idx);
                tags.push(ConstraintTag::Dependency {
                    package: pkg.name.clone(),
                    version: ver.raw.clone(),
                    target: cg.pkgs[dep.target_pkg].name.clone(),
                    range: dep.raw_range.clone(),
                });
                let in_lit = match get_in_lit(&mut cdcl, dep.target_pkg, &dep.raw_range, &dep.range) {
                    Ok(l) => l,
                    Err(msg) => {
                        let st = cdcl.stats(0);
                        return Err((msg, st));
                    }
                };
                if let Err(msg) =
                    cdcl.add_ground_clause(vec![lit_neg(s), lit_neg(vv), lit_pos(active_vars[dep.target_pkg])])
                {
                    let st = cdcl.stats(0);
                    return Err((msg, st));
                }
                if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(s), lit_neg(vv), in_lit]) {
                    let st = cdcl.stats(0);
                    return Err((msg, st));
                }
            }
        }
    }

    // Tagged incompatibility constraints: ONE ternary clause `¬s_inc ∨ ¬in(p, R_a) ∨ ¬in(q, R_b)`.
    for inc in &cg.incompats {
        let s = cdcl.new_var();
        let tag_idx = tags.len();
        selectors.push(s);
        selector_var_to_tag.insert(s, tag_idx);
        tags.push(ConstraintTag::Incompatibility {
            package_a: cg.pkgs[inc.pkg_a].name.clone(),
            range_a: inc.raw_range_a.clone(),
            package_b: cg.pkgs[inc.pkg_b].name.clone(),
            range_b: inc.raw_range_b.clone(),
            reason: inc.reason.clone(),
        });
        let in_a = match get_in_lit(&mut cdcl, inc.pkg_a, &inc.raw_range_a, &inc.range_a) {
            Ok(l) => l,
            Err(msg) => {
                let st = cdcl.stats(0);
                return Err((msg, st));
            }
        };
        let in_b = match get_in_lit(&mut cdcl, inc.pkg_b, &inc.raw_range_b, &inc.range_b) {
            Ok(l) => l,
            Err(msg) => {
                let st = cdcl.stats(0);
                return Err((msg, st));
            }
        };
        if let Err(msg) = cdcl.add_ground_clause(vec![lit_neg(s), lit_not(in_a), lit_not(in_b)]) {
            let st = cdcl.stats(0);
            return Err((msg, st));
        }
    }

    Ok(GroundedProblem {
        cdcl,
        active_vars,
        ver_vars,
        selectors,
        selector_var_to_tag,
        tags,
        decision_order,
    })
}

fn extract_selected_from_model(cg: &CompiledGraph, gp: &GroundedProblem) -> Vec<Option<usize>> {
    let mut chosen = vec![None; cg.pkgs.len()];
    for (p, vs) in gp.ver_vars.iter().enumerate() {
        if gp.cdcl.model_true(gp.active_vars[p]) {
            for (vi, &vv) in vs.iter().enumerate() {
                if gp.cdcl.model_true(vv) {
                    chosen[p] = Some(vi);
                    break;
                }
            }
        }
    }
    chosen
}

/// Reachability-pruned selection starting strictly from roots (handles cyclic graphs safely via visited set).
fn prune_to_reachable(cg: &CompiledGraph, raw_chosen: &[Option<usize>]) -> BTreeMap<usize, usize> {
    let mut reachable = BTreeMap::new();
    let mut queue: Vec<usize> = cg.roots.iter().map(|r| r.pkg).collect();
    let mut visited = HashSet::new();
    while let Some(p) = queue.pop() {
        if !visited.insert(p) {
            continue;
        }
        if let Some(vi) = raw_chosen[p] {
            reachable.insert(p, vi);
            for dep in &cg.pkgs[p].versions[vi].deps {
                if !visited.contains(&dep.target_pkg) {
                    queue.push(dep.target_pkg);
                }
            }
        }
    }
    reachable
}

/// Independent post-verification of a candidate solution against every root, reachable dependency, and incompatibility.
fn verify_solution(cg: &CompiledGraph, chosen: &BTreeMap<usize, usize>) -> Result<BTreeMap<String, String>, String> {
    // 1. Every root package must be selected and match the root range.
    for root in &cg.roots {
        let Some(&vi) = chosen.get(&root.pkg) else {
            return Err(format!("root package {} was not selected", cg.pkgs[root.pkg].name));
        };
        let ver = &cg.pkgs[root.pkg].versions[vi];
        if !root.range.matches(&ver.parsed) {
            return Err(format!(
                "selected {}@{} violates root range {}",
                cg.pkgs[root.pkg].name, ver.raw, root.raw_range
            ));
        }
    }
    // 2. Every dependency of every selected package version must be selected and match.
    for (&p, &vi) in chosen {
        let ver = &cg.pkgs[p].versions[vi];
        for dep in &ver.deps {
            let Some(&tvi) = chosen.get(&dep.target_pkg) else {
                return Err(format!(
                    "{}@{} requires {} ({}) which was not selected",
                    cg.pkgs[p].name, ver.raw, cg.pkgs[dep.target_pkg].name, dep.raw_range
                ));
            };
            let tver = &cg.pkgs[dep.target_pkg].versions[tvi];
            if !dep.range.matches(&tver.parsed) {
                return Err(format!(
                    "{}@{} requires {} ({}) but {}@{} was selected",
                    cg.pkgs[p].name,
                    ver.raw,
                    cg.pkgs[dep.target_pkg].name,
                    dep.raw_range,
                    cg.pkgs[dep.target_pkg].name,
                    tver.raw
                ));
            }
        }
    }
    // 3. No incompatibility may fire on selected versions.
    for inc in &cg.incompats {
        if let (Some(&via), Some(&vib)) = (chosen.get(&inc.pkg_a), chosen.get(&inc.pkg_b)) {
            let va = &cg.pkgs[inc.pkg_a].versions[via];
            let vb = &cg.pkgs[inc.pkg_b].versions[vib];
            if inc.range_a.matches(&va.parsed) && inc.range_b.matches(&vb.parsed) {
                return Err(format!(
                    "incompatibility violated: {}@{} and {}@{}",
                    cg.pkgs[inc.pkg_a].name, va.raw, cg.pkgs[inc.pkg_b].name, vb.raw
                ));
            }
        }
    }
    // 4. Every selected package must be reachable from roots.
    let mut visited = HashSet::new();
    let mut stack: Vec<usize> = cg.roots.iter().map(|r| r.pkg).collect();
    while let Some(p) = stack.pop() {
        if !visited.insert(p) {
            continue;
        }
        if let Some(&vi) = chosen.get(&p) {
            for dep in &cg.pkgs[p].versions[vi].deps {
                if !visited.contains(&dep.target_pkg) {
                    stack.push(dep.target_pkg);
                }
            }
        }
    }
    for &p in chosen.keys() {
        if !visited.contains(&p) {
            return Err(format!("unreachable package {} selected", cg.pkgs[p].name));
        }
    }

    let mut out = BTreeMap::new();
    for (&p, &vi) in chosen {
        out.insert(cg.pkgs[p].name.clone(), cg.pkgs[p].versions[vi].raw.clone());
    }
    Ok(out)
}

fn core_lits_to_tag_indices(core: &[u32], selector_var_to_tag: &HashMap<u32, usize>) -> BTreeSet<usize> {
    let mut out = BTreeSet::new();
    for &lit in core {
        if !lit_sign(lit) {
            continue;
        }
        let v = lit_var(lit) as u32;
        if let Some(&tag_idx) = selector_var_to_tag.get(&v) {
            out.insert(tag_idx);
        }
    }
    out
}

fn tag_referenced_pkgs(tag: &ConstraintTag, name_to_idx: &HashMap<&str, usize>, out: &mut [bool]) {
    match tag {
        ConstraintTag::Root { package, .. } => {
            if let Some(&p) = name_to_idx.get(package.as_str()) {
                out[p] = true;
            }
        }
        ConstraintTag::Dependency { package, target, .. } => {
            if let Some(&p) = name_to_idx.get(package.as_str()) {
                out[p] = true;
            }
            if let Some(&q) = name_to_idx.get(target.as_str()) {
                out[q] = true;
            }
        }
        ConstraintTag::Incompatibility {
            package_a, package_b, ..
        } => {
            if let Some(&a) = name_to_idx.get(package_a.as_str()) {
                out[a] = true;
            }
            if let Some(&b) = name_to_idx.get(package_b.as_str()) {
                out[b] = true;
            }
        }
    }
}

fn format_conflict_explanation(constraints: &[ConstraintTag], is_minimal: bool) -> String {
    if constraints.is_empty() {
        return "structural package graph has no valid assignment".to_string();
    }
    let prefix = if is_minimal {
        format!("minimal unsatisfiable subset ({} constraints):", constraints.len())
    } else {
        format!(
            "unsatisfiable core ({} constraints, minimization stopped early):",
            constraints.len()
        )
    };
    let mut lines = vec![prefix];
    for c in constraints {
        lines.push(format!("  - {c}"));
    }
    lines.join("\n")
}

/// Solve a polyglot dependency graph with deterministic lexicographic-max SAT selection
/// and sound selector-literal 1-minimal MUS extraction on UNSAT.
pub fn solve(graph: &Graph, options: SolveOptions) -> Result<SolveResult, SolverError> {
    let cg = compile_graph(graph)?;
    let mut gp = match ground_graph(&cg, options.budget) {
        Ok(gp) => gp,
        Err((reason, stats)) => return Ok(SolveResult::BudgetExceeded { reason, stats }),
    };

    let all_assumps: Vec<u32> = gp.selectors.iter().map(|&s| lit_pos(s)).collect();

    match gp.cdcl.solve_with_assumptions(&all_assumps, &gp.decision_order) {
        SatOutcome::BudgetExceeded(reason) => Ok(SolveResult::BudgetExceeded {
            reason,
            stats: gp.cdcl.stats(0),
        }),
        SatOutcome::Sat => {
            // Heuristic-independent lexicographic-max selection driven strictly by fixed choices:
            // start from root packages in ascending name order; each fixed package version introduces
            // its dependencies into the frontier; unreached packages are forced inactive.
            let mut last_model = extract_selected_from_model(&cg, &gp);
            let mut fixed_assumps = all_assumps;
            let mut frontier: BTreeSet<usize> = cg.roots.iter().map(|r| r.pkg).collect();
            let mut decided: BTreeMap<usize, usize> = BTreeMap::new();
            let mut optimal = true;

            'opt: while let Some(p) = frontier.pop_first() {
                if decided.contains_key(&p) {
                    continue;
                }
                let num_vers = cg.pkgs[p].versions.len();
                let cur_choice = last_model[p].unwrap_or(num_vers);
                let mut best_vi = cur_choice;

                for vi in 0..cur_choice {
                    fixed_assumps.push(lit_pos(gp.ver_vars[p][vi]));
                    let res = gp.cdcl.solve_with_assumptions(&fixed_assumps, &gp.decision_order);
                    fixed_assumps.pop();
                    match res {
                        SatOutcome::Sat => {
                            best_vi = vi;
                            last_model = extract_selected_from_model(&cg, &gp);
                            break;
                        }
                        SatOutcome::Unsat(_) => {}
                        SatOutcome::BudgetExceeded(_) => {
                            optimal = false;
                            break 'opt;
                        }
                    }
                }

                // If `last_model` somehow did not have `p` active (cannot happen for root/dep), probe remaining.
                if best_vi >= num_vers {
                    for vi in 0..num_vers {
                        fixed_assumps.push(lit_pos(gp.ver_vars[p][vi]));
                        let res = gp.cdcl.solve_with_assumptions(&fixed_assumps, &gp.decision_order);
                        fixed_assumps.pop();
                        match res {
                            SatOutcome::Sat => {
                                best_vi = vi;
                                last_model = extract_selected_from_model(&cg, &gp);
                                break;
                            }
                            SatOutcome::Unsat(_) => {}
                            SatOutcome::BudgetExceeded(_) => {
                                optimal = false;
                                break 'opt;
                            }
                        }
                    }
                }

                decided.insert(p, best_vi);
                fixed_assumps.push(lit_pos(gp.ver_vars[p][best_vi]));
                for dep in &cg.pkgs[p].versions[best_vi].deps {
                    if !decided.contains_key(&dep.target_pkg) {
                        frontier.insert(dep.target_pkg);
                    }
                }
            }

            let final_chosen = if optimal {
                // Force every unreached package to be inactive, guaranteeing a clean minimal active set.
                for (p, &act) in gp.active_vars.iter().enumerate() {
                    if !decided.contains_key(&p) {
                        fixed_assumps.push(lit_neg(act));
                    }
                }
                let _ = gp.cdcl.solve_with_assumptions(&fixed_assumps, &gp.decision_order);
                decided
            } else {
                prune_to_reachable(&cg, &last_model)
            };

            let selected = verify_solution(&cg, &final_chosen).map_err(SolverError::InvalidGraph)?;
            Ok(SolveResult::Sat {
                selected,
                optimal,
                stats: gp.cdcl.stats(0),
            })
        }
        SatOutcome::Unsat(initial_core) => {
            let mut w: BTreeSet<usize> = core_lits_to_tag_indices(&initial_core, &gp.selector_var_to_tag);
            let mut mus_probes = 0usize;
            let mut is_minimal = w.is_empty();

            if options.minimize && !w.is_empty() {
                let name_to_idx: HashMap<&str, usize> =
                    cg.pkgs.iter().enumerate().map(|(i, p)| (p.name.as_str(), i)).collect();
                let candidates: Vec<usize> = w.iter().copied().collect();
                let mut completed = true;
                for c in candidates {
                    if !w.contains(&c) {
                        continue;
                    }
                    if mus_probes >= options.budget.max_mus_probes {
                        completed = false;
                        break;
                    }
                    mus_probes += 1;
                    let mut referenced = vec![false; cg.pkgs.len()];
                    let mut probe_assumps = Vec::with_capacity(gp.selectors.len() + cg.pkgs.len());
                    for (idx, &sel) in gp.selectors.iter().enumerate() {
                        if idx != c && w.contains(&idx) {
                            probe_assumps.push(lit_pos(sel));
                            tag_referenced_pkgs(&gp.tags[idx], &name_to_idx, &mut referenced);
                        } else {
                            probe_assumps.push(lit_neg(sel));
                        }
                    }
                    for (p, &is_ref) in referenced.iter().enumerate() {
                        if !is_ref {
                            probe_assumps.push(lit_neg(gp.active_vars[p]));
                        }
                    }
                    match gp.cdcl.solve_with_assumptions(&probe_assumps, &gp.decision_order) {
                        SatOutcome::Sat => {
                            // `c` is strictly necessary in the witness subgraph.
                        }
                        SatOutcome::Unsat(sub_core) => {
                            let sub_tags = core_lits_to_tag_indices(&sub_core, &gp.selector_var_to_tag);
                            w = w.intersection(&sub_tags).copied().collect();
                            w.remove(&c);
                        }
                        SatOutcome::BudgetExceeded(_) => {
                            completed = false;
                            break;
                        }
                    }
                }
                is_minimal = completed;
            }

            let mut constraints: Vec<ConstraintTag> = w.iter().map(|&idx| gp.tags[idx].clone()).collect();
            constraints.sort();
            let explanation = format_conflict_explanation(&constraints, is_minimal);
            Ok(SolveResult::Unsat {
                witness: ConflictWitness {
                    constraints,
                    is_minimal,
                    explanation,
                },
                stats: gp.cdcl.stats(mus_probes),
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_json_key_rejected() {
        let json = r#"{
            "roots": [],
            "packages": {
                "a": {"ecosystem": "semver", "versions": []},
                "a": {"ecosystem": "semver", "versions": []}
            }
        }"#;
        assert!(matches!(Graph::from_json(json), Err(SolverError::InvalidGraph(_))));
    }

    #[test]
    fn equal_precedence_versions_rejected() {
        let json = r#"{
            "roots": [{"package": "a", "range": "^1.0.0"}],
            "packages": {
                "a": {
                    "ecosystem": "semver",
                    "versions": [
                        {"version": "1.0.0+a"},
                        {"version": "1.0.0+b"}
                    ]
                }
            }
        }"#;
        assert!(matches!(Graph::from_json(json), Err(SolverError::InvalidGraph(_))));

        let pep = r#"{
            "roots": [{"package": "p", "range": ">=1.0"}],
            "packages": {
                "p": {
                    "ecosystem": "pep440",
                    "versions": [
                        {"version": "1.0"},
                        {"version": "1.0.0"}
                    ]
                }
            }
        }"#;
        assert!(matches!(Graph::from_json(pep), Err(SolverError::InvalidGraph(_))));
    }
}
