#![forbid(unsafe_code)]
//! Deterministic adversarial, fuzz, and anti-DoS regression suite covering:
//! - Chained degenerate-diamond CDCL scaling (SAT & UNSAT)
//! - 1,000 seeded random polyglot graphs checked by a bounded brute-force oracle
//! - Bounded TypeScript generic expansion and whole-comparison assignability budgets
//! - Python recursive alias re-entry, SHA-256 content-fingerprinted truncation, and fan-out safety
//! - Hard solver/range budget bounds and realistic-package step-budget measurements

mod common;

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use semver_poly_guard::assign::{DEFAULT_MAX_TOTAL_ASSIGN_STEPS, PER_CHECK_STEP_BUDGET};
use semver_poly_guard::diff::ts::{TsCx, diff as diff_ts};
use semver_poly_guard::engine;
use semver_poly_guard::finding::Consumer;
use semver_poly_guard::range::{RangeEcosystem, RangeError, VersionRange};
use semver_poly_guard::solver::{
    ConstraintTag, DepConstraint, Graph, Incompatibility, PackageSpec, RootConstraint, SolveOptions, SolveResult,
    VersionNode, solve,
};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("spg-adv-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Construct the exact chained `degenerate_diamond(depth, unsat)` polyglot graph with `2^depth`
/// local pairings across alternating SemVer and PEP 440 layers.
fn degenerate_diamond(depth: usize, unsat: bool) -> Graph {
    assert!(depth >= 1);
    let mut packages = BTreeMap::new();
    let mut incompatibilities = Vec::new();

    for k in 0..depth {
        let is_semver = k % 2 == 0;
        let eco = if is_semver {
            RangeEcosystem::SemVer
        } else {
            RangeEcosystem::Pep440
        };
        let (v2, v1, any_rng, eq2, eq1) = if is_semver {
            ("2.0.0", "1.0.0", ">=1.0.0", "=2.0.0", "=1.0.0")
        } else {
            ("2.0", "1.0", ">=1.0", "==2.0", "==1.0")
        };
        let next_any = if (k + 1) % 2 == 0 { ">=1.0.0" } else { ">=1.0" };

        let left_name = format!("left_{k:02}");
        let right_name = format!("right_{k:02}");
        let gate_name = format!("gate_{k:02}");

        packages.insert(
            left_name.clone(),
            PackageSpec {
                ecosystem: eco,
                versions: vec![
                    VersionNode {
                        version: v2.into(),
                        dependencies: vec![],
                    },
                    VersionNode {
                        version: v1.into(),
                        dependencies: vec![],
                    },
                ],
            },
        );
        packages.insert(
            right_name.clone(),
            PackageSpec {
                ecosystem: eco,
                versions: vec![
                    VersionNode {
                        version: v2.into(),
                        dependencies: vec![],
                    },
                    VersionNode {
                        version: v1.into(),
                        dependencies: vec![],
                    },
                ],
            },
        );
        incompatibilities.push(Incompatibility {
            package_a: left_name.clone(),
            range_a: eq2.into(),
            package_b: right_name.clone(),
            range_b: eq2.into(),
            reason: None,
        });
        incompatibilities.push(Incompatibility {
            package_a: left_name.clone(),
            range_a: eq1.into(),
            package_b: right_name.clone(),
            range_b: eq1.into(),
            reason: None,
        });

        let mut deps = vec![
            DepConstraint {
                package: left_name,
                range: any_rng.into(),
            },
            DepConstraint {
                package: right_name,
                range: any_rng.into(),
            },
        ];
        if k + 1 < depth {
            deps.push(DepConstraint {
                package: format!("gate_{:02}", k + 1),
                range: next_any.into(),
            });
        } else if !unsat {
            deps.push(DepConstraint {
                package: "sink".into(),
                range: ">=1.0".into(),
            });
        } else {
            deps.push(DepConstraint {
                package: "sink_a".into(),
                range: "==1.0".into(),
            });
            deps.push(DepConstraint {
                package: "sink_b".into(),
                range: "==1.0".into(),
            });
        }

        packages.insert(
            gate_name,
            PackageSpec {
                ecosystem: eco,
                versions: vec![
                    VersionNode {
                        version: v2.into(),
                        dependencies: deps.clone(),
                    },
                    VersionNode {
                        version: v1.into(),
                        dependencies: deps,
                    },
                ],
            },
        );
    }

    if !unsat {
        packages.insert(
            "sink".into(),
            PackageSpec {
                ecosystem: RangeEcosystem::Pep440,
                versions: vec![VersionNode {
                    version: "1.0".into(),
                    dependencies: vec![],
                }],
            },
        );
    } else {
        packages.insert(
            "sink_a".into(),
            PackageSpec {
                ecosystem: RangeEcosystem::Pep440,
                versions: vec![VersionNode {
                    version: "1.0".into(),
                    dependencies: vec![DepConstraint {
                        package: "leaf".into(),
                        range: "==1.0".into(),
                    }],
                }],
            },
        );
        packages.insert(
            "sink_b".into(),
            PackageSpec {
                ecosystem: RangeEcosystem::Pep440,
                versions: vec![VersionNode {
                    version: "1.0".into(),
                    dependencies: vec![DepConstraint {
                        package: "leaf".into(),
                        range: "==2.0".into(),
                    }],
                }],
            },
        );
        packages.insert(
            "leaf".into(),
            PackageSpec {
                ecosystem: RangeEcosystem::Pep440,
                versions: vec![
                    VersionNode {
                        version: "1.0".into(),
                        dependencies: vec![],
                    },
                    VersionNode {
                        version: "2.0".into(),
                        dependencies: vec![],
                    },
                ],
            },
        );
    }

    Graph {
        roots: vec![RootConstraint {
            package: "gate_00".into(),
            range: ">=1.0.0".into(),
        }],
        packages,
        incompatibilities,
    }
}

#[test]
fn degenerate_diamond_cdcl_scales_linearly_in_sat_and_unsat() {
    // Conflicts scale linearly (`D + 1`, well within `<= 4 * D`) while branching decisions scale as `D(D + 1) / 2`
    // (bounded by `<= D * (D + 1)` across arbitrary depths).
    for depth in [16usize, 32, 48] {
        // UNSAT core CDCL solve (`minimize: false`) verifies linear conflict and quadratic decision scaling.
        let g_unsat = degenerate_diamond(depth, true);
        let res_core = solve(
            &g_unsat,
            SolveOptions {
                minimize: false,
                ..SolveOptions::default()
            },
        )
        .unwrap();
        let SolveResult::Unsat {
            witness: core_w,
            stats: core_stats,
        } = res_core
        else {
            panic!("expected UNSAT for depth {depth}, got {res_core:?}");
        };
        assert!(!core_w.constraints.is_empty());
        assert!(
            core_stats.conflicts <= (4 * depth) as u64,
            "depth-{depth} UNSAT core took {} conflicts (limit {})",
            core_stats.conflicts,
            4 * depth
        );
        let decision_limit = (depth * (depth + 1)) as u64;
        assert!(
            core_stats.decisions <= decision_limit,
            "depth-{depth} UNSAT core took {} decisions (limit {decision_limit})",
            core_stats.decisions,
        );

        // Full 1-minimal MUS extraction (`minimize: true`) stays within linear conflicts and finishes fast.
        let res_mus = solve(&g_unsat, SolveOptions::default()).unwrap();
        let SolveResult::Unsat { witness, stats } = res_mus else {
            panic!("expected UNSAT MUS for depth {depth}, got {res_mus:?}");
        };
        assert!(witness.is_minimal, "depth {depth} MUS must be minimal");
        assert!(!witness.constraints.is_empty());
        assert!(
            stats.conflicts <= (4 * depth) as u64,
            "depth-{depth} UNSAT+MUS took {} conflicts (limit {})",
            stats.conflicts,
            4 * depth
        );

        // SAT mode
        let g_sat = degenerate_diamond(depth, false);
        let res_sat = solve(&g_sat, SolveOptions::default()).unwrap();
        let SolveResult::Sat {
            selected,
            optimal,
            stats: sat_stats,
        } = res_sat
        else {
            panic!("expected SAT for depth {depth}, got {res_sat:?}");
        };
        assert!(optimal);
        assert_eq!(selected.len(), 3 * depth + 1);
        assert!(
            sat_stats.conflicts <= (4 * depth) as u64,
            "depth-{depth} SAT took {} conflicts",
            sat_stats.conflicts
        );
        assert!(
            sat_stats.decisions <= decision_limit,
            "depth-{depth} SAT took {} decisions (limit {decision_limit})",
            sat_stats.decisions,
        );
    }
}

// ===========================================================================
// 1,000 Seeded Random Polyglot Graphs + Bounded Brute-Force Oracle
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

    fn usize(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

fn induced_subgraph(base: &Graph, witness: &[ConstraintTag]) -> Graph {
    let mut packages: BTreeMap<String, PackageSpec> = base
        .packages
        .iter()
        .map(|(name, spec)| {
            (
                name.clone(),
                PackageSpec {
                    ecosystem: spec.ecosystem,
                    versions: spec
                        .versions
                        .iter()
                        .map(|v| VersionNode {
                            version: v.version.clone(),
                            dependencies: Vec::new(),
                        })
                        .collect(),
                },
            )
        })
        .collect();
    let mut roots = Vec::new();
    let mut incompatibilities = Vec::new();

    for c in witness {
        match c {
            ConstraintTag::Root { package, range } => roots.push(RootConstraint {
                package: package.clone(),
                range: range.clone(),
            }),
            ConstraintTag::Dependency {
                package,
                version,
                target,
                range,
            } => {
                let pkg = packages.get_mut(package).unwrap();
                let vnode = pkg.versions.iter_mut().find(|v| v.version == *version).unwrap();
                vnode.dependencies.push(DepConstraint {
                    package: target.clone(),
                    range: range.clone(),
                });
            }
            ConstraintTag::Incompatibility {
                package_a,
                range_a,
                package_b,
                range_b,
                reason,
            } => incompatibilities.push(Incompatibility {
                package_a: package_a.clone(),
                range_a: range_a.clone(),
                package_b: package_b.clone(),
                range_b: range_b.clone(),
                reason: reason.clone(),
            }),
        }
    }

    Graph {
        roots,
        packages,
        incompatibilities,
    }
}

/// Independent reachability-pruned brute-force satisfiability oracle for small graphs (<= 6 packages, <= 3 versions).
fn brute_force_is_sat(g: &Graph) -> bool {
    let names: Vec<&String> = g.packages.keys().collect();
    let name_to_idx: BTreeMap<&str, usize> = names.iter().enumerate().map(|(i, s)| (s.as_str(), i)).collect();
    let n = names.len();
    let ecos: Vec<RangeEcosystem> = names.iter().map(|nm| g.packages[*nm].ecosystem).collect();
    let parsed_vers: Vec<Vec<_>> = names
        .iter()
        .enumerate()
        .map(|(p, nm)| {
            g.packages[*nm]
                .versions
                .iter()
                .map(|v| ecos[p].parse_version(&v.version).unwrap())
                .collect()
        })
        .collect();

    let roots: Vec<(usize, VersionRange)> = g
        .roots
        .iter()
        .map(|r| {
            let p = name_to_idx[r.package.as_str()];
            (p, VersionRange::parse(&r.range, ecos[p]).unwrap())
        })
        .collect();
    let deps: Vec<Vec<Vec<(usize, VersionRange)>>> = names
        .iter()
        .map(|nm| {
            g.packages[*nm]
                .versions
                .iter()
                .map(|v| {
                    v.dependencies
                        .iter()
                        .map(|d| {
                            let q = name_to_idx[d.package.as_str()];
                            (q, VersionRange::parse(&d.range, ecos[q]).unwrap())
                        })
                        .collect()
                })
                .collect()
        })
        .collect();
    let incompats: Vec<(usize, VersionRange, usize, VersionRange)> = g
        .incompatibilities
        .iter()
        .map(|inc| {
            let a = name_to_idx[inc.package_a.as_str()];
            let b = name_to_idx[inc.package_b.as_str()];
            (
                a,
                VersionRange::parse(&inc.range_a, ecos[a]).unwrap(),
                b,
                VersionRange::parse(&inc.range_b, ecos[b]).unwrap(),
            )
        })
        .collect();

    let mut assign: Vec<Option<usize>> = vec![None; n];
    fn dfs(
        idx: usize,
        n: usize,
        assign: &mut Vec<Option<usize>>,
        parsed_vers: &[Vec<semver_poly_guard::version::Version>],
        roots: &[(usize, VersionRange)],
        deps: &[Vec<Vec<(usize, VersionRange)>>],
        incompats: &[(usize, VersionRange, usize, VersionRange)],
    ) -> bool {
        if idx == n {
            for (p, r) in roots {
                let Some(vi) = assign[*p] else { return false };
                if !r.matches(&parsed_vers[*p][vi]) {
                    return false;
                }
            }
            for (p, opt_vi) in assign.iter().enumerate() {
                if let Some(vi) = *opt_vi {
                    for (q, r) in &deps[p][vi] {
                        let Some(qvi) = assign[*q] else { return false };
                        if !r.matches(&parsed_vers[*q][qvi]) {
                            return false;
                        }
                    }
                }
            }
            for (a, ra, b, rb) in incompats {
                if let (Some(va), Some(vb)) = (assign[*a], assign[*b])
                    && ra.matches(&parsed_vers[*a][va])
                    && rb.matches(&parsed_vers[*b][vb])
                {
                    return false;
                }
            }
            return true;
        }
        // Try unassigned (`None`) first unless a root forces `idx` active.
        let forced_root = roots.iter().any(|(p, _)| *p == idx);
        if !forced_root {
            assign[idx] = None;
            if dfs(idx + 1, n, assign, parsed_vers, roots, deps, incompats) {
                return true;
            }
        }
        for vi in 0..parsed_vers[idx].len() {
            // Quick root prune
            if roots
                .iter()
                .any(|(p, r)| *p == idx && !r.matches(&parsed_vers[idx][vi]))
            {
                continue;
            }
            // Quick pairwise incompatibility prune against earlier packages
            let conflict_earlier = incompats.iter().any(|(a, ra, b, rb)| {
                (*a == idx
                    && *b < idx
                    && assign[*b]
                        .is_some_and(|vb| ra.matches(&parsed_vers[idx][vi]) && rb.matches(&parsed_vers[*b][vb])))
                    || (*b == idx
                        && *a < idx
                        && assign[*a]
                            .is_some_and(|va| ra.matches(&parsed_vers[*a][va]) && rb.matches(&parsed_vers[idx][vi])))
                    || (*a == idx
                        && *b == idx
                        && ra.matches(&parsed_vers[idx][vi])
                        && rb.matches(&parsed_vers[idx][vi]))
            });
            if conflict_earlier {
                continue;
            }
            assign[idx] = Some(vi);
            if dfs(idx + 1, n, assign, parsed_vers, roots, deps, incompats) {
                return true;
            }
        }
        assign[idx] = None;
        false
    }

    dfs(0, n, &mut assign, &parsed_vers, &roots, &deps, &incompats)
}

fn verify_sat_independently(g: &Graph, sel: &BTreeMap<String, String>) {
    for r in &g.roots {
        let ver_s = sel.get(&r.package).expect("root package selected");
        let eco = g.packages[&r.package].ecosystem;
        let v = eco.parse_version(ver_s).unwrap();
        let rng = VersionRange::parse(&r.range, eco).unwrap();
        assert!(rng.matches(&v), "root violated for {}@{}", r.package, ver_s);
    }
    for (p, ver_s) in sel {
        let spec = &g.packages[p];
        let vnode = spec.versions.iter().find(|v| v.version == *ver_s).unwrap();
        for d in &vnode.dependencies {
            let tver_s = sel.get(&d.package).expect("dependency selected");
            let teco = g.packages[&d.package].ecosystem;
            let tv = teco.parse_version(tver_s).unwrap();
            let rng = VersionRange::parse(&d.range, teco).unwrap();
            assert!(rng.matches(&tv), "dep violated: {p}@{ver_s} -> {}@{tver_s}", d.package);
        }
    }
    for inc in &g.incompatibilities {
        if let (Some(va_s), Some(vb_s)) = (sel.get(&inc.package_a), sel.get(&inc.package_b)) {
            let ea = g.packages[&inc.package_a].ecosystem;
            let eb = g.packages[&inc.package_b].ecosystem;
            let va = ea.parse_version(va_s).unwrap();
            let vb = eb.parse_version(vb_s).unwrap();
            let ra = VersionRange::parse(&inc.range_a, ea).unwrap();
            let rb = VersionRange::parse(&inc.range_b, eb).unwrap();
            assert!(!(ra.matches(&va) && rb.matches(&vb)), "incompatibility violated");
        }
    }
    // Check reachability from roots via visited set.
    let mut visited = HashSet::new();
    let mut stack: Vec<String> = g.roots.iter().map(|r| r.package.clone()).collect();
    while let Some(p) = stack.pop() {
        if !visited.insert(p.clone()) {
            continue;
        }
        if let Some(ver_s) = sel.get(&p) {
            let vnode = g.packages[&p].versions.iter().find(|v| v.version == *ver_s).unwrap();
            for d in &vnode.dependencies {
                stack.push(d.package.clone());
            }
        }
    }
    for p in sel.keys() {
        assert!(visited.contains(p), "unreachable package {p} selected");
    }
}

fn gen_random_graph(rng: &mut Rng, idx: usize) -> Graph {
    let force_multi_mus = idx.is_multiple_of(8);
    let num_pkgs = if force_multi_mus { 6 } else { 3 + rng.usize(4) }; // 3..=6 packages
    let ecos_pool = [RangeEcosystem::SemVer, RangeEcosystem::Cargo, RangeEcosystem::Pep440];
    let pkg_names: Vec<String> = (0..num_pkgs).map(|i| format!("p{i}")).collect();
    let pkg_ecos: Vec<RangeEcosystem> = (0..num_pkgs).map(|_| ecos_pool[rng.usize(3)]).collect();

    let rand_range = |rng: &mut Rng, eco: RangeEcosystem| -> String {
        match eco {
            RangeEcosystem::SemVer => match rng.usize(6) {
                0 => "*".into(),
                1 => "=1.0.0".into(),
                2 => "=2.0.0".into(),
                3 => "=3.0.0".into(),
                4 => ">=1.0.0 <=2.0.0".into(),
                _ => ">=2.0.0".into(),
            },
            RangeEcosystem::Cargo => match rng.usize(6) {
                0 => "*".into(),
                1 => "=1.0.0".into(),
                2 => "=2.0.0".into(),
                3 => "=3.0.0".into(),
                4 => ">=1.0.0, <=2.0.0".into(),
                _ => ">=2.0.0".into(),
            },
            RangeEcosystem::Pep440 => match rng.usize(6) {
                0 => ">=0.0".into(),
                1 => "==1.0.0".into(),
                2 => "==2.0.0".into(),
                3 => "==3.0.0".into(),
                4 => ">=1.0.0, <=2.0.0".into(),
                _ => ">=2.0.0".into(),
            },
        }
    };

    let mut packages = BTreeMap::new();
    for p in 0..num_pkgs {
        let num_vers = if force_multi_mus { 2 } else { 2 + rng.usize(2) }; // 2..=3 versions
        let mut versions = Vec::with_capacity(num_vers);
        for v in 1..=num_vers {
            let mut deps = Vec::new();
            let dep_count = if force_multi_mus { 0 } else { rng.usize(3) };
            for _ in 0..dep_count {
                let q = rng.usize(num_pkgs); // Allows cycles & self-loops
                deps.push(DepConstraint {
                    package: pkg_names[q].clone(),
                    range: rand_range(rng, pkg_ecos[q]),
                });
            }
            versions.push(VersionNode {
                version: format!("{v}.0.0"),
                dependencies: deps,
            });
        }
        packages.insert(
            pkg_names[p].clone(),
            PackageSpec {
                ecosystem: pkg_ecos[p],
                versions,
            },
        );
    }

    let mut roots = Vec::new();
    let mut incompatibilities = Vec::new();

    if force_multi_mus {
        // Two independent 3-constraint conflicts:
        //   Conflict 1: root p0 (*), p0 -> p1 == 1.0.0 & p0 -> p1 == 2.0.0 via two roots on p0 & p1 / incompat
        //   Conflict 2: root p2 (*), root p3 (*), incompat (p2 *, p3 *)
        let eq = |eco: RangeEcosystem, v: &str| match eco {
            RangeEcosystem::Pep440 => format!("=={v}"),
            _ => format!("={v}"),
        };
        let any = |eco: RangeEcosystem| match eco {
            RangeEcosystem::Pep440 => ">=1.0.0".to_string(),
            _ => "*".to_string(),
        };
        // Conflict 1 (size 3): root p0 >=1, p0@* -> p1 ==1, incompat(p0 *, p1 ==1)
        roots.push(RootConstraint {
            package: "p0".into(),
            range: any(pkg_ecos[0]),
        });
        for vnode in &mut packages.get_mut("p0").unwrap().versions {
            vnode.dependencies.push(DepConstraint {
                package: "p1".into(),
                range: eq(pkg_ecos[1], "1.0.0"),
            });
        }
        incompatibilities.push(Incompatibility {
            package_a: "p0".into(),
            range_a: any(pkg_ecos[0]),
            package_b: "p1".into(),
            range_b: eq(pkg_ecos[1], "1.0.0"),
            reason: None,
        });
        // Conflict 2 (size 3): root p2 *, root p3 *, incompat(p2 *, p3 *)
        roots.push(RootConstraint {
            package: "p2".into(),
            range: any(pkg_ecos[2]),
        });
        roots.push(RootConstraint {
            package: "p3".into(),
            range: any(pkg_ecos[3]),
        });
        incompatibilities.push(Incompatibility {
            package_a: "p2".into(),
            range_a: any(pkg_ecos[2]),
            package_b: "p3".into(),
            range_b: any(pkg_ecos[3]),
            reason: None,
        });
    } else {
        let root_count = 1 + rng.usize(3);
        for _ in 0..root_count {
            let p = rng.usize(num_pkgs);
            roots.push(RootConstraint {
                package: pkg_names[p].clone(),
                range: rand_range(rng, pkg_ecos[p]),
            });
        }
        let inc_count = rng.usize(3);
        for _ in 0..inc_count {
            let a = rng.usize(num_pkgs);
            let b = rng.usize(num_pkgs);
            incompatibilities.push(Incompatibility {
                package_a: pkg_names[a].clone(),
                range_a: rand_range(rng, pkg_ecos[a]),
                package_b: pkg_names[b].clone(),
                range_b: rand_range(rng, pkg_ecos[b]),
                reason: None,
            });
        }
    }

    Graph {
        roots,
        packages,
        incompatibilities,
    }
}

fn remove_one_constraint_from_full(g: &Graph, target: &ConstraintTag) -> Graph {
    let mut copy = g.clone();
    match target {
        ConstraintTag::Root { package, range } => {
            if let Some(pos) = copy
                .roots
                .iter()
                .position(|r| r.package == *package && r.range == *range)
            {
                copy.roots.remove(pos);
            }
        }
        ConstraintTag::Dependency {
            package,
            version,
            target,
            range,
        } => {
            if let Some(pkg) = copy.packages.get_mut(package)
                && let Some(vnode) = pkg.versions.iter_mut().find(|v| v.version == *version)
                && let Some(pos) = vnode
                    .dependencies
                    .iter()
                    .position(|d| d.package == *target && d.range == *range)
            {
                vnode.dependencies.remove(pos);
            }
        }
        ConstraintTag::Incompatibility {
            package_a,
            range_a,
            package_b,
            range_b,
            ..
        } => {
            if let Some(pos) = copy.incompatibilities.iter().position(|i| {
                i.package_a == *package_a && i.range_a == *range_a && i.package_b == *package_b && i.range_b == *range_b
            }) {
                copy.incompatibilities.remove(pos);
            }
        }
    }
    copy
}

#[test]
fn fuzz_1000_random_polyglot_graphs_against_brute_force_oracle() {
    let mut rng = Rng(0xbad5_eeda_4242_1337);
    let mut sat_count = 0usize;
    let mut unsat_count = 0usize;
    let mut large_mus_count = 0usize;
    let mut multi_mus_count = 0usize;

    for idx in 0..1_000usize {
        let g = gen_random_graph(&mut rng, idx);
        let expected_sat = brute_force_is_sat(&g);
        let res = solve(&g, SolveOptions::default()).unwrap();
        match res {
            SolveResult::Sat { selected, optimal, .. } => {
                assert!(
                    expected_sat,
                    "graph #{idx}: solver returned SAT but brute-force says UNSAT"
                );
                assert!(optimal, "graph #{idx}: small graph must reach optimal");
                verify_sat_independently(&g, &selected);
                sat_count += 1;
            }
            SolveResult::Unsat { witness, .. } => {
                assert!(
                    !expected_sat,
                    "graph #{idx}: solver returned UNSAT but brute-force says SAT"
                );
                assert!(witness.is_minimal, "graph #{idx}: small graph MUS must be 1-minimal");
                unsat_count += 1;
                if witness.constraints.len() >= 3 {
                    large_mus_count += 1;
                }
                // Verify true 1-minimality strictly on the subgraph induced by `W` via brute-force oracle!
                let w_sub = induced_subgraph(&g, &witness.constraints);
                assert!(
                    !brute_force_is_sat(&w_sub),
                    "graph #{idx}: witness subgraph W must be UNSAT"
                );
                for drop_i in 0..witness.constraints.len() {
                    let minus_one: Vec<ConstraintTag> = witness
                        .constraints
                        .iter()
                        .enumerate()
                        .filter_map(|(i, c)| (i != drop_i).then_some(c.clone()))
                        .collect();
                    let sub = induced_subgraph(&g, &minus_one);
                    assert!(
                        brute_force_is_sat(&sub),
                        "graph #{idx}: W \\ {{c_{drop_i}}} must be SAT (witness not 1-minimal)"
                    );
                }
                // Check whether removing a witness constraint from the FULL graph still leaves the full graph UNSAT (multi-MUS).
                if let Some(first) = witness.constraints.first() {
                    let full_minus_one = remove_one_constraint_from_full(&g, first);
                    if !brute_force_is_sat(&full_minus_one) {
                        multi_mus_count += 1;
                    }
                }
            }
            SolveResult::BudgetExceeded { reason, .. } => {
                panic!("graph #{idx}: small graph unexpectedly hit budget: {reason}");
            }
        }
    }

    assert!(sat_count >= 200, "sat_count too low: {sat_count}");
    assert!(unsat_count >= 200, "unsat_count too low: {unsat_count}");
    assert!(
        large_mus_count >= 50,
        "large_mus_count (|W| >= 3) too low: {large_mus_count}"
    );
    assert!(multi_mus_count >= 50, "multi_mus_count too low: {multi_mus_count}");
}

// ===========================================================================
// Bounded TypeScript Generic Expansion & Whole-Comparison Budget Tests
// ===========================================================================

#[test]
fn ts_growing_generic_completes_fast_and_preserves_sibling_breaks() {
    let td = TempDir::new("ts_grow");
    td.write(
        "old/package.json",
        r#"{"name":"boom","version":"1.0.0","types":"index.d.ts"}"#,
    );
    td.write(
        "old/index.d.ts",
        "export type Grow<A, B> = { next: Grow<[A, B], [B, A]>; };\n\
         export type Root = Grow<string, number>;\n\
         export declare function keep(): void;\n\
         export interface Payload { count: number; }\n\
         export declare function send(p: Payload): void;\n",
    );
    td.write(
        "new/package.json",
        r#"{"name":"boom","version":"1.1.0","types":"index.d.ts"}"#,
    );
    td.write(
        "new/index.d.ts",
        "export type Grow<A, B> = { next: Grow<[A, B], [B, A]>; };\n\
         export type Root = Grow<string, boolean>;\n\
         export interface Payload { count: string; }\n\
         export declare function send(p: Payload): void;\n",
    );

    let old = td.0.join("old");
    let new = td.0.join("new");
    let start = Instant::now();
    let (code, j) = common::check_json(
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        &["--worker-timeout", "10"],
    );
    assert!(start.elapsed().as_secs() < 30, "anti-hang guard");
    assert_eq!(code, 1, "{j:#}");
    assert!(common::has(&j, "breaking", "TS-REMOVED-EXPORT", "boom#keep"));
    assert!(common::has(
        &j,
        "breaking",
        "TS-PROP-TYPE-CHANGED",
        "boom#Payload.count"
    ));
    assert!(common::has(&j, "review", "TS-ALIAS-TYPE-CHANGED", "boom#Root"));
    let notes = j["notes"].as_array().unwrap();
    assert!(
        !notes.iter().any(|n| n.as_str().unwrap_or("").contains("wall-clock")),
        "unexpected worker timeout note: {notes:?}"
    );

    // Deterministic assignability step count check via library API.
    let old_s = engine::extract_local(old.to_str().unwrap(), None, None).unwrap();
    let new_s = engine::extract_local(new.to_str().unwrap(), None, None).unwrap();
    let (_, ots) = old_s.iter().find(|(c, _)| *c == Consumer::TsTypes).unwrap();
    let (_, nts) = new_s.iter().find(|(c, _)| *c == Consumer::TsTypes).unwrap();
    let cx = TsCx::new(ots, nts);
    let _ = diff_ts(&cx);
    assert!(
        cx.total_assign_steps() < PER_CHECK_STEP_BUDGET,
        "Grow<A, B> steps should stay tiny due to pre-allocation caps, got {}",
        cx.total_assign_steps()
    );
}

#[test]
fn ts_multi_export_exhausts_whole_comparison_budget_cleanly() {
    let td = TempDir::new("ts_budget");
    // Constant-size permuting recursive generic with 8 params (`8! = 40,320` distinct keys) and 4 branches:
    // keeps type-arg node counts tiny (< 16 << 1,024) so each export burns through PER_CHECK_STEP_BUDGET (50,000),
    // and 50 distinct exports collectively exhaust DEFAULT_MAX_TOTAL_ASSIGN_STEPS (1,000,000) cleanly in-band.
    let mut old_dts = String::from(
        "export type Perm<A, B, C, D, E, F, G, H> = {\n\
         \ta: Perm<B, C, D, E, F, G, H, A>;\n\
         \tb: Perm<B, A, C, D, E, F, G, H>;\n\
         \tc: Perm<A, C, B, E, D, G, F, H>;\n\
         \td: Perm<H, G, F, E, D, C, B, A>;\n\
         };\n\
         export declare function keep(): void;\n",
    );
    let mut new_dts = String::from(
        "export type Perm<A, B, C, D, E, F, G, H> = {\n\
         \ta: Perm<B, C, D, E, F, G, H, A>;\n\
         \tb: Perm<B, A, C, D, E, F, G, H>;\n\
         \tc: Perm<A, C, B, E, D, G, F, H>;\n\
         \td: Perm<H, G, F, E, D, C, B, A>;\n\
         };\n",
    );
    for i in 0..50 {
        old_dts.push_str(&format!(
            "export type Root{i} = Perm<\"a{i}\", \"b{i}\", \"c{i}\", \"d{i}\", \"e{i}\", \"f{i}\", \"g{i}\", \"h{i}\">;\n"
        ));
        new_dts.push_str(&format!(
            "export type Root{i} = Perm<\"x{i}\", \"b{i}\", \"c{i}\", \"d{i}\", \"e{i}\", \"f{i}\", \"g{i}\", \"h{i}\">;\n"
        ));
    }
    td.write(
        "old/package.json",
        r#"{"name":"boom","version":"1.0.0","types":"index.d.ts"}"#,
    );
    td.write("old/index.d.ts", &old_dts);
    td.write(
        "new/package.json",
        r#"{"name":"boom","version":"1.1.0","types":"index.d.ts"}"#,
    );
    td.write("new/index.d.ts", &new_dts);

    let old = td.0.join("old");
    let new = td.0.join("new");
    let start = Instant::now();
    let (code, j) = common::check_json(
        old.to_str().unwrap(),
        new.to_str().unwrap(),
        &["--worker-timeout", "20"],
    );
    assert!(start.elapsed().as_secs() < 30, "anti-hang guard");
    assert_eq!(code, 1, "{j:#}");
    assert_eq!(j["complete"], false, "budget exhaustion must mark report incomplete");
    assert!(common::has(&j, "breaking", "TS-REMOVED-EXPORT", "boom#keep"));
    let notes = j["notes"].as_array().unwrap();
    assert!(
        notes.iter().any(|n| n
            .as_str()
            .unwrap_or("")
            .contains("type-assignability work budget exceeded")),
        "expected budget-exceeded note, got {notes:?}"
    );
    assert!(
        !notes.iter().any(|n| n.as_str().unwrap_or("").contains("wall-clock")),
        "must not hit worker wall-clock timeout: {notes:?}"
    );
}

// ===========================================================================
// Python Recursive Aliases, SHA-256 Content-Fingerprinted Truncation & Fan-Out
// ===========================================================================

#[test]
fn py_recursive_json_aliases_300_functions_self_compare_clean_and_detect_body_change() {
    let td = TempDir::new("py_json_rec");

    // 1. Old-style recursive JSON alias used by 300 functions.
    let mut old_style = String::from(
        "from typing import Union\n\
         JSON = Union[dict[str, \"JSON\"], list[\"JSON\"], str, int, float, bool, None]\n",
    );
    for i in 0..300 {
        old_style.push_str(&format!("def load{i}(s: str) -> JSON:\n    ...\n"));
    }
    td.write("old1/jsonlib/__init__.py", &old_style);
    td.write("old1/jsonlib/py.typed", "");
    td.write("copy1/jsonlib/__init__.py", &old_style);
    td.write("copy1/jsonlib/py.typed", "");

    let (code1, j1) = common::check_json(
        td.0.join("old1").to_str().unwrap(),
        td.0.join("copy1").to_str().unwrap(),
        &[],
    );
    assert_eq!(
        code1, 0,
        "old-style recursive alias x300 self-compare must exit 0: {j1:#}"
    );
    assert_eq!(j1["complete"], true);
    assert_eq!(j1["findings"].as_array().unwrap().len(), 0);

    // 2. PEP 695 recursive JSON alias used by 300 functions.
    let mut pep695 = String::from("type JSON = dict[str, JSON] | list[JSON] | str | int | float | bool | None\n");
    for i in 0..300 {
        pep695.push_str(&format!("def load{i}(s: str) -> JSON:\n    ...\n"));
    }
    td.write("old2/jsonlib/__init__.py", &pep695);
    td.write("old2/jsonlib/py.typed", "");
    td.write("copy2/jsonlib/__init__.py", &pep695);
    td.write("copy2/jsonlib/py.typed", "");

    let (code2, j2) = common::check_json(
        td.0.join("old2").to_str().unwrap(),
        td.0.join("copy2").to_str().unwrap(),
        &[],
    );
    assert_eq!(
        code2, 0,
        "PEP 695 recursive alias x300 self-compare must exit 0: {j2:#}"
    );
    assert_eq!(j2["complete"], true);
    assert_eq!(j2["findings"].as_array().unwrap().len(), 0);

    // 3. Adding `bytes` to the recursive alias body MUST still report `breaking PY-RETURN-TYPE-WIDENED`!
    let old_style_changed = old_style.replacen("None]", "None, bytes]", 1);
    td.write("new1/jsonlib/__init__.py", &old_style_changed);
    td.write("new1/jsonlib/py.typed", "");
    let (c_chg1, j_chg1) = common::check_json(
        td.0.join("old1").to_str().unwrap(),
        td.0.join("new1").to_str().unwrap(),
        &[],
    );
    assert_eq!(c_chg1, 1);
    assert!(common::has(
        &j_chg1,
        "breaking",
        "PY-RETURN-TYPE-WIDENED",
        "jsonlib.load0"
    ));

    let pep695_changed = pep695.replacen("None\n", "None | bytes\n", 1);
    td.write("new2/jsonlib/__init__.py", &pep695_changed);
    td.write("new2/jsonlib/py.typed", "");
    let (c_chg2, j_chg2) = common::check_json(
        td.0.join("old2").to_str().unwrap(),
        td.0.join("new2").to_str().unwrap(),
        &[],
    );
    assert_eq!(c_chg2, 1);
    assert!(common::has(
        &j_chg2,
        "breaking",
        "PY-RETURN-TYPE-WIDENED",
        "jsonlib.load0"
    ));
}

#[test]
fn py_deep_unary_alias_chain_hidden_break_reports_review_and_incomplete() {
    for n in [12usize, 16] {
        let td = TempDir::new(&format!("py_deep_{n}"));
        let build = |leaf: &str| -> String {
            let mut s = format!("_A0 = tuple[{leaf}]\n");
            for k in 1..=n {
                s.push_str(&format!("_A{k} = tuple[_A{}]\n", k - 1));
            }
            s.push_str(&format!("def f(x: _A{n}) -> None:\n    ...\n"));
            s
        };
        td.write("old/boom/__init__.py", &build("int"));
        td.write("old/boom/py.typed", "");
        td.write("new/boom/__init__.py", &build("str"));
        td.write("new/boom/py.typed", "");

        let (code, j) = common::check_json(
            td.0.join("old").to_str().unwrap(),
            td.0.join("new").to_str().unwrap(),
            &[],
        );
        assert_eq!(
            j["complete"], false,
            "n={n}: hidden break behind truncation must be incomplete: {j:#}"
        );
        assert!(
            common::has(&j, "review", "PY-PARAM-TYPE-NARROWED", "boom.f")
                || common::has(&j, "breaking", "PY-PARAM-TYPE-NARROWED", "boom.f"),
            "n={n}: expected review/breaking PY-PARAM-TYPE-NARROWED boom.f, got {:?}",
            common::triples(&j)
        );
        assert_ne!(
            code, 0,
            "n={n}: must never exit 0 clean on hidden break behind truncation"
        );
    }
}

#[test]
fn py_high_fanout_alias_chain_exits_1_fast_without_timeout() {
    let td = TempDir::new("py_fanout");
    let build = |with_gone: bool| -> String {
        let mut s = String::from("_A0 = tuple[int, int, int, int, int, int, int, int]\n");
        for k in 1..=12 {
            let prev = format!("_A{}", k - 1);
            s.push_str(&format!(
                "_A{k} = tuple[{prev}, {prev}, {prev}, {prev}, {prev}, {prev}, {prev}, {prev}]\n"
            ));
        }
        s.push_str("def f(x: _A12) -> None:\n    ...\n");
        if with_gone {
            s.push_str("def gone() -> None:\n    pass\n");
        }
        s
    };
    td.write("old/boom/__init__.py", &build(true));
    td.write("old/boom/py.typed", "");
    td.write("new/boom/__init__.py", &build(false));
    td.write("new/boom/py.typed", "");

    let start = Instant::now();
    let (code, j) = common::check_json(
        td.0.join("old").to_str().unwrap(),
        td.0.join("new").to_str().unwrap(),
        &["--worker-timeout", "10"],
    );
    assert!(start.elapsed().as_secs() < 30, "anti-hang guard");
    assert_eq!(code, 1, "{j:#}");
    assert!(common::has(&j, "breaking", "PY-REMOVED-EXPORT", "boom.gone"));
    // Unchanged `f` has identical SHA-256 content fingerprints -> zero false findings on `f`.
    assert!(
        !common::has(&j, "review", "PY-PARAM-TYPE-NARROWED", "boom.f"),
        "unchanged fan-out function f with identical SHA-256 fingerprint should not emit review: {:?}",
        common::triples(&j)
    );
    let notes = j["notes"].as_array().unwrap();
    assert!(
        !notes.iter().any(|n| n.as_str().unwrap_or("").contains("wall-clock")),
        "must not hit worker timeout: {notes:?}"
    );
}

#[test]
fn py_unchanged_annotations_near_depth_and_node_caps_never_depend_on_other_decls() {
    // Case 1 (depth cap): adding an unrelated earlier-alphabetically function `a` referencing `_A11`
    // at depth 1 must NOT alter the lowering of unchanged `f(x: tuple[_A11])` at depth 2.
    let td1 = TempDir::new("py_cache_depth");
    let mut base_chain = String::from("_A0 = tuple[int]\n");
    for k in 1..=11 {
        base_chain.push_str(&format!("_A{k} = tuple[_A{}]\n", k - 1));
    }
    let old_src = format!("{base_chain}def f(x: tuple[_A11]) -> None:\n    ...\n");
    let new_src = format!("{base_chain}def a(y: _A11) -> None:\n    ...\ndef f(x: tuple[_A11]) -> None:\n    ...\n");
    td1.write("old/boom/__init__.py", &old_src);
    td1.write("old/boom/py.typed", "");
    td1.write("new/boom/__init__.py", &new_src);
    td1.write("new/boom/py.typed", "");

    let (code1, j1) = common::check_json(
        td1.0.join("old").to_str().unwrap(),
        td1.0.join("new").to_str().unwrap(),
        &["--old-version", "1.0.0", "--new-version", "1.1.0"],
    );
    assert_eq!(code1, 0, "depth-cap cache isolation failed: {j1:#}");
    assert_eq!(j1["complete"], true);
    assert!(
        !common::triples(&j1).iter().any(|(_, _, sym)| sym == "boom.f"),
        "unchanged boom.f must have zero findings: {:?}",
        common::triples(&j1)
    );
    assert!(common::has(&j1, "additive", "PY-ADDED", "boom.a"));

    // Case 2 (node cap): `f(x: tuple[<4,000 ints>, X])` is unchanged while NEW gives earlier function `a`
    // an optional parameter `y: X = ...`. Caching `X` when lowering `a` must still charge `X`'s exact node
    // cost when lowering `f` so `f`'s lowering is identical on both sides.
    let td2 = TempDir::new("py_cache_nodes");
    let x_body = vec!["int"; 200].join(", ");
    let ints_4000 = vec!["int"; 4_000].join(", ");
    let old_nodes = format!(
        "X = tuple[{x_body}]\n\
         def a() -> None:\n    ...\n\
         def f(x: tuple[{ints_4000}, X]) -> None:\n    ...\n"
    );
    let new_nodes = format!(
        "X = tuple[{x_body}]\n\
         def a(y: X | None = None) -> None:\n    ...\n\
         def f(x: tuple[{ints_4000}, X]) -> None:\n    ...\n"
    );
    td2.write("old/boom/__init__.py", &old_nodes);
    td2.write("old/boom/py.typed", "");
    td2.write("new/boom/__init__.py", &new_nodes);
    td2.write("new/boom/py.typed", "");

    let (code2, j2) = common::check_json(
        td2.0.join("old").to_str().unwrap(),
        td2.0.join("new").to_str().unwrap(),
        &["--old-version", "1.0.0", "--new-version", "1.1.0"],
    );
    assert_eq!(code2, 0, "node-cap cache isolation failed: {j2:#}");
    assert_eq!(j2["complete"], true);
    assert!(
        !common::triples(&j2).iter().any(|(_, _, sym)| sym == "boom.f"),
        "unchanged boom.f near node cap must have zero findings: {:?}",
        common::triples(&j2)
    );
}

#[test]
fn py_benign_widening_next_to_identical_truncated_part_stays_complete() {
    let td = TempDir::new("py_benign_trunc");
    let mut chain = String::from("from typing import Union\n_D0 = tuple[int]\n");
    for k in 1..=14 {
        chain.push_str(&format!("_D{k} = tuple[_D{}]\n", k - 1));
    }
    let old_src = format!("{chain}def f(x: Union[_D14, int]) -> None:\n    ...\n");
    let new_src = format!("{chain}def f(x: Union[_D14, int, str]) -> None:\n    ...\n");
    td.write("old/boom/__init__.py", &old_src);
    td.write("old/boom/py.typed", "");
    td.write("new/boom/__init__.py", &new_src);
    td.write("new/boom/py.typed", "");

    let (code, j) = common::check_json(
        td.0.join("old").to_str().unwrap(),
        td.0.join("new").to_str().unwrap(),
        &["--old-version", "1.0.0", "--new-version", "1.1.0"],
    );
    assert_eq!(
        code, 0,
        "benign widening next to identical truncated part must exit 0: {j:#}"
    );
    assert_eq!(j["complete"], true);
    assert_eq!(j["findings"].as_array().unwrap().len(), 0);
}

#[test]
fn py_mutually_recursive_cyclic_aliases_fingerprint_in_linear_time() {
    let td = TempDir::new("py_cyclic_scc");

    // k = 8 mutually recursive aliases inside 13 nested `list[...]` layers.
    let mut header = String::from("from typing import Union\n");
    let members: Vec<String> = (0..8).map(|i| format!("'S{i}'")).collect();
    let rhs = format!("Union[{}, int]", members.join(", "));
    for i in 0..8 {
        header.push_str(&format!("S{i} = {rhs}\n"));
    }
    let mut nested = String::from("S0");
    for _ in 0..13 {
        nested = format!("list[{nested}]");
    }
    let old_src = format!("{header}def f(x: {nested}) -> None:\n    ...\n");
    let new_src = format!("{old_src}def g() -> None:\n    pass\n");
    td.write("old/boom/__init__.py", &old_src);
    td.write("old/boom/py.typed", "");
    td.write("copy/boom/__init__.py", &old_src);
    td.write("copy/boom/py.typed", "");
    td.write("new/boom/__init__.py", &new_src);
    td.write("new/boom/py.typed", "");

    // 1. Self-compare of k = 8 nested cyclic aliases finishes quickly with exit 0, complete: true, 0 findings.
    let t0 = Instant::now();
    let (code_self, j_self) = common::check_json(
        td.0.join("old").to_str().unwrap(),
        td.0.join("copy").to_str().unwrap(),
        &["--worker-timeout", "10"],
    );
    assert!(
        t0.elapsed().as_secs_f64() < 5.0,
        "k=8 cyclic alias self-compare took too long: {:?}",
        t0.elapsed()
    );
    assert_eq!(code_self, 0, "{j_self:#}");
    assert_eq!(j_self["complete"], true);
    assert_eq!(j_self["findings"].as_array().unwrap().len(), 0);

    // 2. Patch release adding `def g()` exits 1 (additive in patch release) with no worker kill.
    let t1 = Instant::now();
    let (code_add, j_add) = common::check_json(
        td.0.join("old").to_str().unwrap(),
        td.0.join("new").to_str().unwrap(),
        &[
            "--old-version",
            "1.0.0",
            "--new-version",
            "1.0.1",
            "--worker-timeout",
            "10",
        ],
    );
    assert!(
        t1.elapsed().as_secs_f64() < 5.0,
        "k=8 cyclic alias diff took too long: {:?}",
        t1.elapsed()
    );
    assert_eq!(code_add, 1, "{j_add:#}");
    assert_eq!(j_add["complete"], true);
    assert!(common::has(&j_add, "additive", "PY-ADDED", "boom.g"));

    // 3. Dense k = 9 unnested mutually recursive aliases also finish fast without worker kill.
    let mut header9 = String::from("from typing import Union\n");
    let members9: Vec<String> = (0..9).map(|i| format!("'S{i}'")).collect();
    let rhs9 = format!("Union[{}, int]", members9.join(", "));
    for i in 0..9 {
        header9.push_str(&format!("S{i} = {rhs9}\n"));
    }
    let src9 = format!("{header9}def f(x: S0) -> None:\n    ...\n");
    td.write("old9/boom/__init__.py", &src9);
    td.write("old9/boom/py.typed", "");
    td.write("copy9/boom/__init__.py", &src9);
    td.write("copy9/boom/py.typed", "");
    let t2 = Instant::now();
    let (code9, j9) = common::check_json(
        td.0.join("old9").to_str().unwrap(),
        td.0.join("copy9").to_str().unwrap(),
        &["--worker-timeout", "10"],
    );
    assert!(
        t2.elapsed().as_secs_f64() < 5.0,
        "k=9 unnested cyclic alias self-compare took too long: {:?}",
        t2.elapsed()
    );
    assert_eq!(code9, 0, "{j9:#}");
    assert_eq!(j9["complete"], true);
    assert_eq!(j9["findings"].as_array().unwrap().len(), 0);
}

// ===========================================================================
// Hard Solver Budget, Range Bombs & Realistic-Package Step-Budget Headroom
// ===========================================================================

#[test]
fn hard_solver_budget_and_adversarial_range_bombs() {
    let start = Instant::now();

    // 1. Clique/pigeonhole conflict (7 pigeons in 6 holes) with tight `--max-conflicts 25` -> exit 3.
    let mut packages = BTreeMap::new();
    let mut roots = Vec::new();
    let mut incompatibilities = Vec::new();
    for p in 0..7 {
        let name = format!("pigeon_{p}");
        roots.push(RootConstraint {
            package: name.clone(),
            range: "*".into(),
        });
        packages.insert(
            name,
            PackageSpec {
                ecosystem: RangeEcosystem::SemVer,
                versions: (0..6)
                    .map(|v| VersionNode {
                        version: format!("1.0.{v}"),
                        dependencies: vec![],
                    })
                    .collect(),
            },
        );
    }
    for i in 0..7 {
        for j in (i + 1)..7 {
            for v in 0..6 {
                incompatibilities.push(Incompatibility {
                    package_a: format!("pigeon_{i}"),
                    range_a: format!("=1.0.{v}"),
                    package_b: format!("pigeon_{j}"),
                    range_b: format!("=1.0.{v}"),
                    reason: None,
                });
            }
        }
    }
    let td = TempDir::new("clique");
    let manifest = td.write(
        "clique.json",
        &serde_json::to_string(&Graph {
            roots,
            packages,
            incompatibilities,
        })
        .unwrap(),
    );
    let r = common::run(&[
        "resolve",
        manifest.to_str().unwrap(),
        "--max-conflicts",
        "25",
        "--format",
        "json",
    ]);
    assert_eq!(r.code, 3, "stdout={} stderr={}", r.stdout, r.stderr);

    // 2. Adversarial range bombs rejected quickly with ComplexityLimit.
    let or_bomb = (0..300).map(|i| format!("={i}.0.0")).collect::<Vec<_>>().join(" || ");
    assert!(matches!(
        VersionRange::parse(&or_bomb, RangeEcosystem::SemVer),
        Err(RangeError::ComplexityLimit(_))
    ));
    let and_bomb = (0..200).map(|i| format!(">=1.0.{i}")).collect::<Vec<_>>().join(", ");
    assert!(matches!(
        VersionRange::parse(&and_bomb, RangeEcosystem::Pep440),
        Err(RangeError::ComplexityLimit(_))
    ));
    // Cartesian intersection bomb: 64 OR branches x 64 OR branches = 4,096 > MAX_INTERVALS (2,048).
    let branch64 = (0..64)
        .map(|i| format!(">={i}.0.0 <={i}.9.9"))
        .collect::<Vec<_>>()
        .join(" || ");
    let r64 = VersionRange::parse(&branch64, RangeEcosystem::SemVer).unwrap();
    let r64_overlap = VersionRange::parse(
        &(0..64)
            .map(|i| format!(">=0.0.{i} <99.0.0"))
            .collect::<Vec<_>>()
            .join(" || "),
        RangeEcosystem::SemVer,
    )
    .unwrap();
    assert!(matches!(
        r64.intersect(&r64_overlap),
        Err(RangeError::ComplexityLimit(_))
    ));
    assert!(start.elapsed().as_secs() < 30, "anti-hang guard");
}

#[test]
fn ts_step_budgets_have_ample_headroom_on_fixtures_and_large_package() {
    // 1. Measure built-in TS fixtures (`ts-types`, `ts-graph`).
    for (name, old_rel, new_rel) in [
        ("ts-types", "ts-types/old", "ts-types/new"),
        ("ts-graph", "ts-graph/old", "ts-graph/new"),
    ] {
        let old_s = engine::extract_local(&common::fixture(old_rel), None, None).unwrap();
        let new_s = engine::extract_local(&common::fixture(new_rel), None, None).unwrap();
        let (_, ots) = old_s.iter().find(|(c, _)| *c == Consumer::TsTypes).unwrap();
        let (_, nts) = new_s.iter().find(|(c, _)| *c == Consumer::TsTypes).unwrap();
        let cx = TsCx::new(ots, nts);
        let _ = diff_ts(&cx);
        assert!(!cx.budget_exhausted(), "{name} must not exhaust assignability budget");
        assert!(
            cx.total_assign_steps() < DEFAULT_MAX_TOTAL_ASSIGN_STEPS / 100,
            "{name} used {} steps (expected << 1% of 1M)",
            cx.total_assign_steps()
        );
    }

    // 2. Measure a large real-sized TypeScript package (500 exported interfaces, generic aliases, and functions).
    let td = TempDir::new("ts_large_headroom");
    let mut old_dts = String::from(
        "export interface BaseEntity { id: string; createdAt: number; tags: readonly string[]; }\n\
         export type Result<T, E = Error> = { ok: true; value: T } | { ok: false; error: E };\n",
    );
    let mut new_dts = old_dts.clone();
    for i in 0..250 {
        old_dts.push_str(&format!(
            "export interface Model{i} extends BaseEntity {{ name: string; count: number; meta?: Record<string, string>; }}\n\
             export declare function fetchModel{i}(id: string, opts?: {{ timeout?: number; retry?: boolean }}): Promise<Result<Model{i}, string>>;\n"
        ));
        // Introduce subtle compatible additions on most and breaking changes on every 10th to exercise full diff paths.
        let count_ty = if i % 10 == 0 { "string" } else { "number" };
        new_dts.push_str(&format!(
            "export interface Model{i} extends BaseEntity {{ name: string; count: {count_ty}; meta?: Record<string, string>; extra?: boolean; }}\n\
             export declare function fetchModel{i}(id: string, opts?: {{ timeout?: number; retry?: boolean; trace?: string }}): Promise<Result<Model{i}, string>>;\n"
        ));
    }
    td.write(
        "old/package.json",
        r#"{"name":"bigts","version":"1.0.0","types":"index.d.ts"}"#,
    );
    td.write("old/index.d.ts", &old_dts);
    td.write(
        "new/package.json",
        r#"{"name":"bigts","version":"1.1.0","types":"index.d.ts"}"#,
    );
    td.write("new/index.d.ts", &new_dts);

    let old_s = engine::extract_local(td.0.join("old").to_str().unwrap(), None, None).unwrap();
    let new_s = engine::extract_local(td.0.join("new").to_str().unwrap(), None, None).unwrap();
    let (_, ots) = old_s.iter().find(|(c, _)| *c == Consumer::TsTypes).unwrap();
    let (_, nts) = new_s.iter().find(|(c, _)| *c == Consumer::TsTypes).unwrap();
    let cx = TsCx::new(ots, nts);
    let findings = diff_ts(&cx);
    assert!(
        !cx.budget_exhausted(),
        "500-export realistic TS package must not exhaust budget"
    );
    let steps = cx.total_assign_steps();
    eprintln!(
        "ts_large_headroom (500 exports): total_assign_steps={steps} / {DEFAULT_MAX_TOTAL_ASSIGN_STEPS}, findings={}",
        findings.len()
    );
    assert!(
        steps < DEFAULT_MAX_TOTAL_ASSIGN_STEPS / 5,
        "500-export realistic TS package used too many steps: {steps}"
    );
}
