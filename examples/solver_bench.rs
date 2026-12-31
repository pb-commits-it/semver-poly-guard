#![forbid(unsafe_code)]
//! CPU-only deterministic benchmark harness for semver-poly-guard v0.2.0.
//!
//! Measures:
//! 1. SemVer, Cargo, and PEP 440 range parsing and intersection throughput (1,000 operations).
//! 2. Chained `degenerate_diamond(D, unsat=true)` CDCL scaling (`D = 8, 16, 24, 32, 48`),
//!    reporting deterministic work counters (`conflicts = D + 1` linear, `decisions = D(D + 1) / 2`,
//!    `propagations`) plus median solve time and 1-minimal MUS time.
//! 3. API surface snapshot serialisation, SHA-256 verification, and fixture diffing across all
//!    five built-in fixtures (`py-names`, `py-classes`, `py-typing`, `ts-graph`, `ts-types`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::Instant;

use serde::Serialize;

use semver_poly_guard::engine::{self, CheckOptions};
use semver_poly_guard::range::{RangeEcosystem, VersionRange};
use semver_poly_guard::snapshot::SurfaceSnapshot;
use semver_poly_guard::solver::{
    DepConstraint, Graph, Incompatibility, PackageSpec, RootConstraint, SolveOptions, SolveResult, VersionNode, solve,
};

const WARMUP: usize = 1;
const ITERS: usize = 5;

#[derive(Serialize)]
struct HostMeta {
    arch: &'static str,
    os: &'static str,
    logical_cpus: usize,
    loadavg_1m: Option<f64>,
}

#[derive(Serialize)]
struct DiamondRow {
    depth: usize,
    conflicts: u64,
    decisions: u64,
    propagations: u64,
    median_ms: f64,
    mus_ms: f64,
    mus_size: usize,
}

#[derive(Serialize)]
struct FixtureRow {
    fixture: &'static str,
    snapshot_verify_ms: f64,
    diff_median_ms: f64,
    findings: usize,
}

#[derive(Serialize)]
struct BenchReport {
    tool: String,
    host: HostMeta,
    range_ops: usize,
    range_median_us_per_op: f64,
    range_ops_per_sec: f64,
    diamonds: Vec<DiamondRow>,
    fixtures: Vec<FixtureRow>,
}

fn median(mut xs: Vec<f64>) -> f64 {
    xs.sort_by(f64::total_cmp);
    if xs.is_empty() {
        return 0.0;
    }
    let mid = xs.len() / 2;
    if xs.len() % 2 == 1 {
        xs[mid]
    } else {
        0.5 * (xs[mid - 1] + xs[mid])
    }
}

fn read_loadavg_1m() -> Option<f64> {
    let text = std::fs::read_to_string("/proc/loadavg").ok()?;
    text.split_whitespace().next()?.parse::<f64>().ok()
}

fn degenerate_diamond(depth: usize) -> Graph {
    let mut packages = BTreeMap::new();
    let mut incompatibilities = Vec::new();

    for k in 0..depth {
        let is_semver = k.is_multiple_of(2);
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
        let next_any = if (k + 1).is_multiple_of(2) { ">=1.0.0" } else { ">=1.0" };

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

    Graph {
        roots: vec![RootConstraint {
            package: "gate_00".into(),
            range: ">=1.0.0".into(),
        }],
        packages,
        incompatibilities,
    }
}

fn bench_ranges() -> (usize, f64, f64) {
    let workload: Vec<(RangeEcosystem, String, String)> = (0..1_000)
        .map(|i| match i % 3 {
            0 => (
                RangeEcosystem::SemVer,
                format!("^{}.{}.0 || ~{}.{}.0", i % 5, (i / 5) % 9, (i % 5) + 1, i % 7),
                format!(">={}.{}.1 <{}.0.0", i % 5, (i / 5) % 9, (i % 5) + 2),
            ),
            1 => (
                RangeEcosystem::Cargo,
                format!("^{}.{}.0, <{}.0.0", i % 4, i % 8, (i % 4) + 2),
                format!(">={}.{}.2, ~{}.{}", i % 4, i % 8, i % 4, i % 8),
            ),
            _ => (
                RangeEcosystem::Pep440,
                format!(">={}.{}, <{}.0, !={}.{}.1", i % 5, i % 7, (i % 5) + 1, i % 5, i % 7),
                format!("~={}.{}.0", i % 5, i % 7),
            ),
        })
        .collect();

    let mut samples_s = Vec::with_capacity(ITERS);
    for iter in 0..(WARMUP + ITERS) {
        let t0 = Instant::now();
        let mut hits = 0usize;
        for (eco, a, b) in &workload {
            let ra = VersionRange::parse(a, *eco).expect("valid bench spec A");
            let rb = VersionRange::parse(b, *eco).expect("valid bench spec B");
            let inter = ra.intersect(&rb).expect("same ecosystem");
            if inter.witness().is_some() {
                hits += 1;
            }
        }
        std::hint::black_box(hits);
        let dt = t0.elapsed().as_secs_f64();
        if iter >= WARMUP {
            samples_s.push(dt);
        }
    }
    let med_s = median(samples_s).max(1e-9);
    let ops = workload.len();
    let us_per_op = (med_s * 1_000_000.0) / (ops as f64);
    let ops_per_sec = (ops as f64) / med_s;
    (ops, us_per_op, ops_per_sec)
}

fn bench_diamonds() -> Vec<DiamondRow> {
    let mut rows = Vec::new();
    for depth in [8usize, 16, 24, 32, 48] {
        let g = degenerate_diamond(depth);
        let core_opts = SolveOptions {
            minimize: false,
            ..SolveOptions::default()
        };
        let mus_opts = SolveOptions {
            minimize: true,
            ..SolveOptions::default()
        };

        let mut core_ms = Vec::with_capacity(ITERS);
        let mut conflicts = 0u64;
        let mut decisions = 0u64;
        let mut propagations = 0u64;
        for iter in 0..(WARMUP + ITERS) {
            let t0 = Instant::now();
            let res = solve(&g, core_opts).expect("valid diamond");
            let dt = t0.elapsed().as_secs_f64() * 1_000.0;
            let SolveResult::Unsat { stats, .. } = res else {
                panic!("diamond must be UNSAT");
            };
            conflicts = stats.conflicts;
            decisions = stats.decisions;
            propagations = stats.propagations;
            if iter >= WARMUP {
                core_ms.push(dt);
            }
        }

        let mut mus_ms = Vec::with_capacity(ITERS);
        let mut mus_size = 0usize;
        for iter in 0..(WARMUP + ITERS) {
            let t0 = Instant::now();
            let res = solve(&g, mus_opts).expect("valid diamond");
            let dt = t0.elapsed().as_secs_f64() * 1_000.0;
            let SolveResult::Unsat { witness, .. } = res else {
                panic!("diamond MUS must be UNSAT");
            };
            assert!(witness.is_minimal, "diamond MUS must be 1-minimal");
            mus_size = witness.constraints.len();
            if iter >= WARMUP {
                mus_ms.push(dt);
            }
        }

        rows.push(DiamondRow {
            depth,
            conflicts,
            decisions,
            propagations,
            median_ms: median(core_ms),
            mus_ms: median(mus_ms),
            mus_size,
        });
    }
    rows
}

fn bench_fixtures() -> Vec<FixtureRow> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let scratch = std::env::temp_dir().join(format!("spg-bench-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).expect("create bench scratch");

    let mut rows = Vec::new();
    for name in ["py-names", "py-classes", "py-typing", "ts-graph", "ts-types"] {
        let old_dir = root.join(name).join("old");
        let new_dir = root.join(name).join("new");
        let old_s = engine::extract_local(old_dir.to_str().unwrap(), None, None).expect("extract old");
        let new_s = engine::extract_local(new_dir.to_str().unwrap(), None, None).expect("extract new");

        let old_snap_path = scratch.join(format!("{name}-old.spg.json"));
        let new_snap_path = scratch.join(format!("{name}-new.spg.json"));
        let mut snap_samples = Vec::with_capacity(ITERS);
        let mut old_pin = String::new();
        let mut new_pin = String::new();

        for iter in 0..(WARMUP + ITERS) {
            let t0 = Instant::now();
            let s_old = SurfaceSnapshot::from_surfaces(old_s.clone(), None).expect("build old snap");
            let s_new = SurfaceSnapshot::from_surfaces(new_s.clone(), None).expect("build new snap");
            old_pin = s_old.sha256.clone();
            new_pin = s_new.sha256.clone();
            s_old.write_atomic(&old_snap_path).expect("write old snap");
            s_new.write_atomic(&new_snap_path).expect("write new snap");
            let _ = SurfaceSnapshot::load(&old_snap_path, Some(&old_pin)).expect("verify old snap");
            let _ = SurfaceSnapshot::load(&new_snap_path, Some(&new_pin)).expect("verify new snap");
            let dt = t0.elapsed().as_secs_f64() * 1_000.0;
            if iter >= WARMUP {
                snap_samples.push(dt);
            }
        }

        let opts = CheckOptions {
            isolate: false,
            expect_old_sha256: Some(old_pin),
            expect_new_sha256: Some(new_pin),
            ..CheckOptions::default()
        };
        let mut diff_samples = Vec::with_capacity(ITERS);
        let mut findings = 0usize;
        for iter in 0..(WARMUP + ITERS) {
            let t0 = Instant::now();
            let rep = engine::check(old_snap_path.to_str().unwrap(), new_snap_path.to_str().unwrap(), &opts)
                .expect("diff snapshots");
            let dt = t0.elapsed().as_secs_f64() * 1_000.0;
            findings = rep.findings.len();
            if iter >= WARMUP {
                diff_samples.push(dt);
            }
        }

        rows.push(FixtureRow {
            fixture: name,
            snapshot_verify_ms: median(snap_samples),
            diff_median_ms: median(diff_samples),
            findings,
        });
    }

    let _ = std::fs::remove_dir_all(&scratch);
    rows
}

fn main() {
    let as_json = std::env::args().any(|a| a == "--json");
    let (range_ops, range_median_us_per_op, range_ops_per_sec) = bench_ranges();
    let diamonds = bench_diamonds();
    let fixtures = bench_fixtures();

    let report = BenchReport {
        tool: format!("semver-poly-guard {}", semver_poly_guard::VERSION),
        host: HostMeta {
            arch: std::env::consts::ARCH,
            os: std::env::consts::OS,
            logical_cpus: std::thread::available_parallelism().map_or(1, usize::from),
            loadavg_1m: read_loadavg_1m(),
        },
        range_ops,
        range_median_us_per_op,
        range_ops_per_sec,
        diamonds,
        fixtures,
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report).unwrap_or_default());
    } else {
        println!(
            "{}  ({}/{}, {} CPUs)",
            report.tool, report.host.os, report.host.arch, report.host.logical_cpus
        );
        println!(
            "range algebra: {} ops  median {:.2} us/op  ({:.0} ops/s)",
            report.range_ops, report.range_median_us_per_op, report.range_ops_per_sec
        );
        println!("degenerate_diamond(D, unsat=true):");
        for row in &report.diamonds {
            println!(
                "  D={:<2}  conflicts={:<4}  decisions={:<4}  props={:<6}  solve={:.3} ms  mus={:.3} ms (|W|={})",
                row.depth, row.conflicts, row.decisions, row.propagations, row.median_ms, row.mus_ms, row.mus_size
            );
        }
        println!("snapshot + diff fixtures:");
        for row in &report.fixtures {
            println!(
                "  {:<12}  snap+sha256={:.3} ms  diff={:.3} ms  findings={}",
                row.fixture, row.snapshot_verify_ms, row.diff_median_ms, row.findings
            );
        }
    }
}
