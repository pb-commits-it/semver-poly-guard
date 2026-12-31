#![forbid(unsafe_code)]
//! End-to-end and library tests for the polyglot CDCL dependency solver, deterministic
//! lexicographic-max selection, linear incompatibility grounding, and 1-minimal MUS extraction.

mod common;

use std::collections::BTreeMap;
use std::path::PathBuf;

use semver_poly_guard::range::RangeEcosystem;
use semver_poly_guard::solver::{
    ConstraintTag, DepConstraint, Graph, Incompatibility, MAX_MANIFEST_BYTES, MAX_PACKAGES, PackageSpec,
    RootConstraint, SolveOptions, SolveResult, SolverBudget, SolverError, VersionNode, solve,
};

struct TempFile(PathBuf);

impl TempFile {
    fn to_str(&self) -> Option<&str> {
        self.0.to_str()
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn tmp_file(name: &str, content: &str) -> TempFile {
    let p = std::env::temp_dir().join(format!("spg-solver-test-{}-{name}", std::process::id()));
    std::fs::write(&p, content).unwrap();
    TempFile(p)
}

/// Build the subgraph induced strictly by a set of witness constraints `W` (preserving all package versions).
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
                let pkg = packages.get_mut(package).expect("witness package exists");
                let vnode = pkg
                    .versions
                    .iter_mut()
                    .find(|v| v.version == *version)
                    .expect("witness version exists");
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

/// Verify true 1-minimality strictly on the subgraph induced by `W`:
/// `W` itself is UNSAT, and removing ANY single constraint `c` from `W` makes `W \ {c}` SAT.
fn assert_subgraph_1_minimal(base: &Graph, witness: &[ConstraintTag]) {
    let opts = SolveOptions {
        budget: SolverBudget::default(),
        minimize: false,
    };
    let w_graph = induced_subgraph(base, witness);
    assert!(
        matches!(solve(&w_graph, opts).unwrap(), SolveResult::Unsat { .. }),
        "witness subgraph W must itself be UNSAT: {witness:?}"
    );
    for drop_idx in 0..witness.len() {
        let reduced: Vec<ConstraintTag> = witness
            .iter()
            .enumerate()
            .filter_map(|(i, c)| (i != drop_idx).then_some(c.clone()))
            .collect();
        let sub = induced_subgraph(base, &reduced);
        assert!(
            matches!(solve(&sub, opts).unwrap(), SolveResult::Sat { .. }),
            "removing constraint #{drop_idx} ({}) from W must make W \\ {{c}} SAT",
            witness[drop_idx]
        );
    }
}

#[test]
fn polyglot_lex_max_selection_pinned_and_unused_omitted() {
    // Polyglot graph mixing node-semver, cargo, and pep440, with a trade-off between `alpha` and `beta`
    // plus an unreachable optional `decoy` package.
    // `alpha@2.0.0` requires `beta <= 1.0.0`, while `alpha@1.0.0` allows `beta == 2.0.0`.
    // Under deterministic lexicographic-max selection (`alpha` precedes `beta`), `alpha` MUST pick 2.0.0
    // and `beta` MUST pick 1.0.0, regardless of CDCL search heuristic.
    let manifest = r#"{
        "roots": [
            {"package": "alpha", "range": "^1.0.0 || ^2.0.0"},
            {"package": "pylib", "range": ">=1.0, <2.0"}
        ],
        "packages": {
            "alpha": {
                "ecosystem": "semver",
                "versions": [
                    {"version": "1.0.0", "dependencies": [{"package": "beta", "range": "2.0.0"}]},
                    {"version": "2.0.0", "dependencies": [{"package": "beta", "range": "=1.0.0"}]}
                ]
            },
            "beta": {
                "ecosystem": "cargo",
                "versions": [
                    {"version": "1.0.0", "dependencies": [{"package": "pylib", "range": "~=1.2.0"}]},
                    {"version": "2.0.0", "dependencies": [{"package": "pylib", "range": ">=1.0"}]}
                ]
            },
            "pylib": {
                "ecosystem": "pep440",
                "versions": [
                    {"version": "1.2.0"},
                    {"version": "1.2.5"},
                    {"version": "1.3.0"},
                    {"version": "2.0.0"}
                ]
            },
            "decoy": {
                "ecosystem": "semver",
                "versions": [
                    {"version": "9.9.9"}
                ]
            }
        }
    }"#;

    let path = tmp_file("polyglot_sat.json", manifest);
    let r = common::run(&["resolve", path.to_str().unwrap(), "--format", "json"]);
    assert_eq!(r.code, 0, "stderr={}", r.stderr);
    let j: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(j["status"], "sat");
    assert_eq!(j["optimal"], true);
    let sel = j["selected"].as_object().unwrap();
    assert_eq!(sel.len(), 3, "unused decoy package must be omitted: {sel:?}");
    assert_eq!(sel["alpha"], "2.0.0");
    assert_eq!(sel["beta"], "1.0.0");
    assert_eq!(sel["pylib"], "1.2.5");
    assert!(!sel.contains_key("decoy"));
}

#[test]
fn single_conflict_diamond_in_30_decoys_is_1_minimal() {
    let mut packages = BTreeMap::new();
    // Conflict diamond: root -> app@1.0.0 -> (left@1.0.0, right@1.0.0), left -> shared ==1.0.0, right -> shared ==2.0.0
    packages.insert(
        "app".into(),
        PackageSpec {
            ecosystem: RangeEcosystem::SemVer,
            versions: vec![VersionNode {
                version: "1.0.0".into(),
                dependencies: vec![
                    DepConstraint {
                        package: "left".into(),
                        range: "1.0.0".into(),
                    },
                    DepConstraint {
                        package: "right".into(),
                        range: "1.0.0".into(),
                    },
                    DepConstraint {
                        package: "decoy_00".into(),
                        range: "^1.0.0".into(),
                    },
                ],
            }],
        },
    );
    packages.insert(
        "left".into(),
        PackageSpec {
            ecosystem: RangeEcosystem::SemVer,
            versions: vec![VersionNode {
                version: "1.0.0".into(),
                dependencies: vec![DepConstraint {
                    package: "shared".into(),
                    range: "1.0.0".into(),
                }],
            }],
        },
    );
    packages.insert(
        "right".into(),
        PackageSpec {
            ecosystem: RangeEcosystem::SemVer,
            versions: vec![VersionNode {
                version: "1.0.0".into(),
                dependencies: vec![DepConstraint {
                    package: "shared".into(),
                    range: "2.0.0".into(),
                }],
            }],
        },
    );
    packages.insert(
        "shared".into(),
        PackageSpec {
            ecosystem: RangeEcosystem::SemVer,
            versions: vec![
                VersionNode {
                    version: "1.0.0".into(),
                    dependencies: vec![],
                },
                VersionNode {
                    version: "2.0.0".into(),
                    dependencies: vec![],
                },
            ],
        },
    );

    // 30 decoy packages and 40 irrelevant edges.
    for i in 0..30 {
        let mut deps = Vec::new();
        if i + 1 < 30 {
            deps.push(DepConstraint {
                package: format!("decoy_{:02}", i + 1),
                range: "^1.0.0".into(),
            });
        }
        if i + 2 < 30 && i < 12 {
            deps.push(DepConstraint {
                package: format!("decoy_{:02}", i + 2),
                range: "^1.0.0".into(),
            });
        }
        packages.insert(
            format!("decoy_{i:02}"),
            PackageSpec {
                ecosystem: RangeEcosystem::SemVer,
                versions: vec![
                    VersionNode {
                        version: "1.0.0".into(),
                        dependencies: deps.clone(),
                    },
                    VersionNode {
                        version: "1.1.0".into(),
                        dependencies: deps,
                    },
                ],
            },
        );
    }

    let graph = Graph {
        roots: vec![RootConstraint {
            package: "app".into(),
            range: "1.0.0".into(),
        }],
        packages,
        incompatibilities: vec![],
    };

    let res = solve(&graph, SolveOptions::default()).unwrap();
    let SolveResult::Unsat { witness, .. } = res else {
        panic!("expected UNSAT, got {res:?}");
    };
    assert!(witness.is_minimal);
    assert_eq!(
        witness.constraints.len(),
        5,
        "diamond MUS has exactly 5 constraints (root + 4 edges): {:?}",
        witness.constraints
    );
    assert_subgraph_1_minimal(&graph, &witness.constraints);
}

#[test]
fn multi_conflict_manifest_extracts_single_1_minimal_mus() {
    // Two independent conflicts: (a == 1.0.0 AND a == 2.0.0) AND (b == 1.0.0 AND b == 2.0.0).
    // Removing one constraint from the FULL manifest remains UNSAT (because of the second conflict),
    // but the extracted witness W has |W| == 2 and IS 1-minimal on the subgraph induced by W!
    let manifest = r#"{
        "roots": [
            {"package": "a", "range": "=1.0.0"},
            {"package": "a", "range": "=2.0.0"},
            {"package": "b", "range": "=1.0.0"},
            {"package": "b", "range": "=2.0.0"}
        ],
        "packages": {
            "a": {
                "ecosystem": "semver",
                "versions": [{"version": "1.0.0"}, {"version": "2.0.0"}]
            },
            "b": {
                "ecosystem": "semver",
                "versions": [{"version": "1.0.0"}, {"version": "2.0.0"}]
            }
        }
    }"#;
    let graph = Graph::from_json(manifest).unwrap();
    let path = tmp_file("multi_conflict.json", manifest);
    let r = common::run(&["resolve", path.to_str().unwrap(), "--format", "json"]);
    assert_eq!(r.code, 1, "stderr={}", r.stderr);
    let j: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(j["status"], "unsat");
    assert_eq!(j["witness"]["is_minimal"], true);
    let constraints: Vec<ConstraintTag> = serde_json::from_value(j["witness"]["constraints"].clone()).unwrap();
    assert_eq!(
        constraints.len(),
        2,
        "expected single 2-constraint MUS: {constraints:?}"
    );
    assert_subgraph_1_minimal(&graph, &constraints);
}

#[test]
fn pairwise_large_incompatibilities_ground_linearly() {
    // 20 packages x 200 versions each with all 190 pairwise `*` incompatibilities.
    // Quadratic encoding would create 190 * 40,000 = 7,600,000 binary clauses;
    // linear auxiliary-literal encoding stays far under 250,000 clauses.
    let mut packages = BTreeMap::new();
    let versions: Vec<VersionNode> = (0..200)
        .map(|i| VersionNode {
            version: format!("1.0.{i}"),
            dependencies: vec![],
        })
        .collect();
    for p in 0..20 {
        packages.insert(
            format!("pkg_{p:02}"),
            PackageSpec {
                ecosystem: RangeEcosystem::SemVer,
                versions: versions.clone(),
            },
        );
    }
    let mut incompatibilities = Vec::new();
    for i in 0..20 {
        for j in (i + 1)..20 {
            incompatibilities.push(Incompatibility {
                package_a: format!("pkg_{i:02}"),
                range_a: "*".into(),
                package_b: format!("pkg_{j:02}"),
                range_b: "*".into(),
                reason: Some("mutually exclusive".into()),
            });
        }
    }
    let graph = Graph {
        roots: vec![RootConstraint {
            package: "pkg_00".into(),
            range: "*".into(),
        }],
        packages,
        incompatibilities,
    };
    let res = solve(&graph, SolveOptions::default()).unwrap();
    let SolveResult::Sat { selected, stats, .. } = res else {
        panic!("expected SAT, got {res:?}");
    };
    assert_eq!(selected.get("pkg_00").map(String::as_str), Some("1.0.199"));
    assert_eq!(selected.len(), 1);
    assert!(
        stats.grounded_clauses < 50_000,
        "expected linear grounding << 250,000 clauses, got {}",
        stats.grounded_clauses
    );
}

#[test]
fn invalid_manifests_duplicate_keys_caps_and_oversized_exit_2() {
    // 1. Duplicate JSON package key.
    let dup_key = tmp_file(
        "dup_key.json",
        r#"{"roots":[],"packages":{"a":{"ecosystem":"semver","versions":[]},"a":{"ecosystem":"semver","versions":[]}}}"#,
    );
    assert_eq!(common::run(&["resolve", dup_key.to_str().unwrap()]).code, 2);

    // 2. Equal-precedence SemVer (+a vs +b) and PEP 440 (1.0 vs 1.0.0).
    let eq_sv = tmp_file(
        "eq_sv.json",
        r#"{"roots":[{"package":"a","range":"*"}],"packages":{"a":{"ecosystem":"semver","versions":[{"version":"1.0.0+a"},{"version":"1.0.0+b"}]}}}"#,
    );
    assert_eq!(common::run(&["resolve", eq_sv.to_str().unwrap()]).code, 2);

    let eq_pep = tmp_file(
        "eq_pep.json",
        r#"{"roots":[{"package":"a","range":">=1.0"}],"packages":{"a":{"ecosystem":"pep440","versions":[{"version":"1.0"},{"version":"1.0.0"}]}}}"#,
    );
    assert_eq!(common::run(&["resolve", eq_pep.to_str().unwrap()]).code, 2);

    // 3. Unknown package and invalid range.
    let unk = tmp_file(
        "unk.json",
        r#"{"roots":[{"package":"missing","range":"*"}],"packages":{}}"#,
    );
    assert_eq!(common::run(&["resolve", unk.to_str().unwrap()]).code, 2);

    let bad_rng = tmp_file(
        "bad_rng.json",
        r#"{"roots":[{"package":"a","range":"~=1"}],"packages":{"a":{"ecosystem":"pep440","versions":[{"version":"1.0"}]}}}"#,
    );
    assert_eq!(common::run(&["resolve", bad_rng.to_str().unwrap()]).code, 2);

    // 4. Structural cap breach (> MAX_PACKAGES).
    let mut too_many = BTreeMap::new();
    for i in 0..=MAX_PACKAGES {
        too_many.insert(
            format!("p{i}"),
            PackageSpec {
                ecosystem: RangeEcosystem::SemVer,
                versions: vec![],
            },
        );
    }
    let big_graph = Graph {
        roots: vec![],
        packages: too_many,
        incompatibilities: vec![],
    };
    assert!(matches!(big_graph.validate(), Err(SolverError::InvalidGraph(_))));

    // 5. Oversized manifest file (> MAX_MANIFEST_BYTES).
    let dir = std::env::temp_dir().join(format!("spg-solver-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let big_path = dir.join("oversized.json");
    let big_bytes = vec![b' '; MAX_MANIFEST_BYTES + 16];
    std::fs::write(&big_path, big_bytes).unwrap();
    let r = common::run(&["resolve", big_path.to_str().unwrap()]);
    let _ = std::fs::remove_file(&big_path);
    assert_eq!(r.code, 2);
}

#[test]
fn budget_exceeded_exits_3_and_mus_probe_cap_exits_1_non_minimal() {
    // Pigeonhole-style 5 packages choosing from 4 mutually-incompatible slots -> requires multiple conflicts.
    let mut packages = BTreeMap::new();
    let mut roots = Vec::new();
    let mut incompatibilities = Vec::new();
    for p in 0..5 {
        let name = format!("hole_{p}");
        roots.push(RootConstraint {
            package: name.clone(),
            range: "*".into(),
        });
        packages.insert(
            name,
            PackageSpec {
                ecosystem: RangeEcosystem::SemVer,
                versions: (0..4)
                    .map(|v| VersionNode {
                        version: format!("1.0.{v}"),
                        dependencies: vec![],
                    })
                    .collect(),
            },
        );
    }
    for i in 0..5 {
        for j in (i + 1)..5 {
            for v in 0..4 {
                incompatibilities.push(Incompatibility {
                    package_a: format!("hole_{i}"),
                    range_a: format!("=1.0.{v}"),
                    package_b: format!("hole_{j}"),
                    range_b: format!("=1.0.{v}"),
                    reason: None,
                });
            }
        }
    }
    let graph = Graph {
        roots,
        packages,
        incompatibilities,
    };
    let json = serde_json::to_string(&graph).unwrap();
    let path = tmp_file("pigeonhole.json", &json);

    // 1. Tight `--max-conflicts 1` on CLI hits BudgetExceeded -> exit 3.
    let r = common::run(&[
        "resolve",
        path.to_str().unwrap(),
        "--max-conflicts",
        "1",
        "--format",
        "json",
    ]);
    assert_eq!(r.code, 3, "stdout={} stderr={}", r.stdout, r.stderr);
    let j: serde_json::Value = serde_json::from_str(&r.stdout).unwrap();
    assert_eq!(j["status"], "budget_exceeded");

    // 2. Tight `max_mus_probes = 1` returns Unsat with `is_minimal == false` (sound core, exit 1).
    let opts = SolveOptions {
        budget: SolverBudget {
            max_mus_probes: 1,
            ..SolverBudget::default()
        },
        minimize: true,
    };
    let res = solve(&graph, opts).unwrap();
    let SolveResult::Unsat { witness, .. } = res else {
        panic!("expected UNSAT with early-stopped minimization, got {res:?}");
    };
    assert!(!witness.is_minimal);
    assert!(!witness.constraints.is_empty());
    // Soundness check: the non-minimal core MUST still be UNSAT.
    let core_graph = induced_subgraph(&graph, &witness.constraints);
    assert!(matches!(
        solve(
            &core_graph,
            SolveOptions {
                budget: SolverBudget::default(),
                minimize: false,
            }
        )
        .unwrap(),
        SolveResult::Unsat { .. }
    ));

    // 3. `--no-minimize` via CLI exits 1 with `is_minimal: false`.
    let r2 = common::run(&["resolve", path.to_str().unwrap(), "--no-minimize", "--format", "json"]);
    assert_eq!(r2.code, 1, "stdout={} stderr={}", r2.stdout, r2.stderr);
    let j2: serde_json::Value = serde_json::from_str(&r2.stdout).unwrap();
    assert_eq!(j2["status"], "unsat");
    assert_eq!(j2["witness"]["is_minimal"], false);
}

#[test]
fn lex_max_order_is_fixed_choice_driven_and_pins_exact_assignments() {
    // `root` has two versions:
    //   2.0.0 -> depends on `mid` (*) and `tail` (*); `mid@2.0.0` conflicts with `tail@2.0.0`
    //   1.0.0 -> depends on `alt` (=1.0.0) only (`alt` must NOT be selected when `root@2.0.0` wins)
    // Fixed-choice frontier order:
    //   1. `root` -> picks 2.0.0, adds {`mid`, `tail`} to frontier (never `alt`)
    //   2. `mid` (< `tail`) -> picks 2.0.0
    //   3. `tail` -> incompatibility with `mid@2.0.0` forces `tail@1.0.0`
    //   4. `alt` is never reached and is forced inactive
    let manifest = r#"{
        "roots": [
            {"package": "root", "range": "*"}
        ],
        "packages": {
            "root": {
                "ecosystem": "semver",
                "versions": [
                    {"version": "1.0.0", "dependencies": [{"package": "alt", "range": "=1.0.0"}]},
                    {"version": "2.0.0", "dependencies": [
                        {"package": "mid", "range": "*"},
                        {"package": "tail", "range": "*"}
                    ]}
                ]
            },
            "mid": {
                "ecosystem": "semver",
                "versions": [{"version": "1.0.0"}, {"version": "2.0.0"}]
            },
            "tail": {
                "ecosystem": "semver",
                "versions": [{"version": "1.0.0"}, {"version": "2.0.0"}]
            },
            "alt": {
                "ecosystem": "semver",
                "versions": [{"version": "1.0.0"}]
            }
        },
        "incompatibilities": [
            {"package_a": "mid", "range_a": "=2.0.0", "package_b": "tail", "range_b": "=2.0.0"}
        ]
    }"#;
    let g = Graph::from_json(manifest).unwrap();
    let res = solve(&g, SolveOptions::default()).unwrap();
    let SolveResult::Sat { selected, optimal, .. } = res else {
        panic!("expected SAT, got {res:?}");
    };
    assert!(optimal);
    let mut expected = BTreeMap::new();
    expected.insert("root".into(), "2.0.0".into());
    expected.insert("mid".into(), "2.0.0".into());
    expected.insert("tail".into(), "1.0.0".into());
    assert_eq!(selected, expected);
}
