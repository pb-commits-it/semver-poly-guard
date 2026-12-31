#![forbid(unsafe_code)]
//! End-to-end tests for SHA-256 API surface snapshots, out-of-band tamper pinning,
//! worker memory headroom, and monotonic minimal next-version recommendations.

mod common;

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;

use semver_poly_guard::finding::Consumer;
use semver_poly_guard::model::{Avail, Item, ItemKind, Lang, Loc, Module, Origin, Surface};
use semver_poly_guard::snapshot::SurfaceSnapshot;
use semver_poly_guard::version::{Bump, Pre1, Version, actual_bump, recommend_next};

const GOLDEN_PY_NAMES_OLD_SHA256: &str = "e75e72c331d26b25dcfc36cf84634c8ae008186890f8c0a99154809899bc64eb";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("spg-snap-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn snapshot_to_file(input: &str, out_path: &std::path::Path, extra: &[&str]) -> String {
    let mut args = vec!["snapshot", input, "--output", out_path.to_str().unwrap()];
    args.extend_from_slice(extra);
    let r = common::run(&args);
    assert_eq!(r.code, 0, "snapshot failed: stderr={}", r.stderr);
    let pin = r
        .stderr
        .lines()
        .find_map(|l| l.strip_prefix("sha256: "))
        .expect("sha256 printed on stderr");
    assert_eq!(pin.len(), 64);
    pin.to_string()
}

fn build_test_wheel(path: &std::path::Path, version: &str, body: &str) {
    let file = std::fs::File::create(path).unwrap();
    let mut zw = zip::ZipWriter::new(file);
    let opts = zip::write::SimpleFileOptions::default();
    zw.start_file("demo/__init__.py", opts).unwrap();
    zw.write_all(body.as_bytes()).unwrap();
    let meta = format!("Metadata-Version: 2.1\nName: demo\nVersion: {version}\n");
    zw.start_file(format!("demo-{version}.dist-info/METADATA"), opts)
        .unwrap();
    zw.write_all(meta.as_bytes()).unwrap();
    zw.start_file(format!("demo-{version}.dist-info/WHEEL"), opts).unwrap();
    zw.write_all(b"Wheel-Version: 1.0\nTag: py3-none-any\n").unwrap();
    zw.finish().unwrap();
}

#[test]
fn snapshot_equivalence_across_all_ecosystems_and_wheel() {
    let td = TempDir::new("equiv");
    for (name, old_rel, new_rel) in [
        ("py-names", "py-names/old", "py-names/new"),
        ("py-classes", "py-classes/old", "py-classes/new"),
        ("py-typing", "py-typing/old", "py-typing/new"),
        ("ts-graph", "ts-graph/old", "ts-graph/new"),
        ("ts-types", "ts-types/old", "ts-types/new"),
    ] {
        let old_dir = common::fixture(old_rel);
        let new_dir = common::fixture(new_rel);
        let (live_code, live_json) = common::check_json(&old_dir, &new_dir, &[]);

        let old_snap = td.0.join(format!("{name}-old.spg.json"));
        let new_snap = td.0.join(format!("{name}-new.spg.json"));
        let old_pin = snapshot_to_file(&old_dir, &old_snap, &[]);
        let new_pin = snapshot_to_file(&new_dir, &new_snap, &[]);

        // Snapshot vs snapshot with inline and CLI pins.
        let old_pinned = format!("snapshot:{}#sha256={old_pin}", old_snap.display());
        let (ss_code, ss_json) = common::check_json(
            &old_pinned,
            new_snap.to_str().unwrap(),
            &["--expect-new-sha256", &new_pin],
        );
        assert_eq!(ss_code, live_code, "{name}: snap-vs-snap exit code");
        assert_eq!(
            common::triples(&ss_json),
            common::triples(&live_json),
            "{name}: snap-vs-snap findings"
        );
        assert_eq!(ss_json["required_bump"], live_json["required_bump"], "{name}");
        assert_eq!(
            ss_json["recommended_version"], live_json["recommended_version"],
            "{name}"
        );

        // Snapshot vs live.
        let (sl_code, sl_json) = common::check_json(old_snap.to_str().unwrap(), &new_dir, &[]);
        assert_eq!(sl_code, live_code, "{name}: snap-vs-live exit code");
        assert_eq!(
            common::triples(&sl_json),
            common::triples(&live_json),
            "{name}: snap-vs-live findings"
        );
    }

    // Constructed wheel equivalence.
    let whl_old = td.0.join("demo-1.0.0-py3-none-any.whl");
    let whl_new = td.0.join("demo-1.1.0-py3-none-any.whl");
    build_test_wheel(&whl_old, "1.0.0", "def keep(x): return x\ndef gone(): return 1\n");
    build_test_wheel(&whl_new, "1.1.0", "def keep(x): return x\n");
    let (live_code, live_json) = common::check_json(whl_old.to_str().unwrap(), whl_new.to_str().unwrap(), &[]);
    assert_eq!(live_code, 1);

    let snap_old = td.0.join("whl-old.spg.json");
    let snap_new = td.0.join("whl-new.spg.json");
    let _ = snapshot_to_file(whl_old.to_str().unwrap(), &snap_old, &[]);
    let _ = snapshot_to_file(whl_new.to_str().unwrap(), &snap_new, &[]);
    let (ss_code, ss_json) = common::check_json(snap_old.to_str().unwrap(), snap_new.to_str().unwrap(), &[]);
    assert_eq!(ss_code, live_code);
    assert_eq!(common::triples(&ss_json), common::triples(&live_json));
    assert_eq!(ss_json["recommended_version"], "2.0.0");
}

#[test]
fn tamper_integrity_pin_duplicate_key_and_options_checks() {
    let td = TempDir::new("tamper");
    let old_dir = common::fixture("py-names/old");
    let new_dir = common::fixture("py-names/new");
    let snap_path = td.0.join("old.spg.json");
    let orig_pin = snapshot_to_file(&old_dir, &snap_path, &[]);

    // 1. Content-altering byte edit without updating sha256 -> exit 2.
    let raw = std::fs::read_to_string(&snap_path).unwrap();
    let corrupted = raw.replacen("\"Engine\"", "\"EngineCorrupted\"", 1);
    assert_ne!(corrupted, raw);
    let corrupt_path = td.0.join("corrupt.spg.json");
    std::fs::write(&corrupt_path, &corrupted).unwrap();
    assert_eq!(
        common::run(&["check", corrupt_path.to_str().unwrap(), &new_dir]).code,
        2
    );

    // 2. Content-altering edit WITH recomputed sha256:
    //    accepted without pin, REJECTED (exit 2) under inline `#sha256=` or `--expect-*-sha256`!
    let mut tampered: SurfaceSnapshot = serde_json::from_str(&raw).unwrap();
    tampered.surfaces[0].1.modules.remove("pkg.legacy");
    tampered.surfaces[1].1.modules.remove("pkg.legacy");
    tampered.sha256 = tampered.canonical_digest().unwrap();
    assert_ne!(tampered.sha256, orig_pin);
    let tampered_path = td.0.join("tampered_rehashed.spg.json");
    tampered.write_atomic(&tampered_path).unwrap();

    // Without pin, embedded integrity succeeds (diff runs normally -> exit 1 for remaining breaks).
    let r_unpinned = common::run(&["check", tampered_path.to_str().unwrap(), &new_dir]);
    assert_ne!(
        r_unpinned.code, 2,
        "rehashed snapshot without pin should not fail schema check"
    );

    // With inline `#sha256=<orig_pin>` -> exit 2.
    let inline_pinned = format!("snapshot:{}#sha256={orig_pin}", tampered_path.display());
    assert_eq!(common::run(&["check", &inline_pinned, &new_dir]).code, 2);

    // With `--expect-old-sha256 <orig_pin>` -> exit 2.
    assert_eq!(
        common::run(&[
            "check",
            tampered_path.to_str().unwrap(),
            &new_dir,
            "--expect-old-sha256",
            &orig_pin
        ])
        .code,
        2
    );

    // With `--expect-new-sha256 <orig_pin>` -> exit 2.
    assert_eq!(
        common::run(&[
            "check",
            &old_dir,
            tampered_path.to_str().unwrap(),
            "--expect-new-sha256",
            &orig_pin
        ])
        .code,
        2
    );

    // Conflicting inline pin vs CLI flag -> exit 2.
    let other_pin = "0".repeat(64);
    let good_inline = format!("snapshot:{}#sha256={orig_pin}", snap_path.display());
    assert_eq!(
        common::run(&["check", &good_inline, &new_dir, "--expect-old-sha256", &other_pin]).code,
        2
    );

    // 3. Duplicate JSON key in `.spg.json` -> exit 2.
    let dup_json = raw.replacen(
        "\"schema_version\": 1,",
        "\"schema_version\": 1,\n  \"schema_version\": 1,",
        1,
    );
    let dup_path = td.0.join("dup.spg.json");
    std::fs::write(&dup_path, dup_json).unwrap();
    assert_eq!(common::run(&["check", dup_path.to_str().unwrap(), &new_dir]).code, 2);

    // 4. Mismatched `schema_version` -> exit 2.
    let mut bad_sv: SurfaceSnapshot = serde_json::from_str(&raw).unwrap();
    bad_sv.schema_version = 99;
    bad_sv.sha256 = bad_sv.canonical_digest().unwrap();
    let bad_sv_path = td.0.join("bad_sv.spg.json");
    bad_sv.write_atomic(&bad_sv_path).unwrap();
    assert_eq!(common::run(&["check", bad_sv_path.to_str().unwrap(), &new_dir]).code, 2);

    // 5. Mismatched top-level `ecosystem` / `package` vs inner surfaces -> exit 2.
    let mut bad_eco: SurfaceSnapshot = serde_json::from_str(&raw).unwrap();
    bad_eco.ecosystem = "typescript".into();
    bad_eco.sha256 = bad_eco.canonical_digest().unwrap();
    let bad_eco_path = td.0.join("bad_eco.spg.json");
    bad_eco.write_atomic(&bad_eco_path).unwrap();
    assert_eq!(
        common::run(&["check", bad_eco_path.to_str().unwrap(), &new_dir]).code,
        2
    );

    let mut bad_pkg: SurfaceSnapshot = serde_json::from_str(&raw).unwrap();
    bad_pkg.package = Some("spoofed".into());
    bad_pkg.sha256 = bad_pkg.canonical_digest().unwrap();
    let bad_pkg_path = td.0.join("bad_pkg.spg.json");
    bad_pkg.write_atomic(&bad_pkg_path).unwrap();
    assert_eq!(
        common::run(&["check", bad_pkg_path.to_str().unwrap(), &new_dir]).code,
        2
    );

    // 6. Mismatched `--package` filter between snapshot and live/other snapshot -> exit 2.
    let pkg_snap = td.0.join("pkg_filtered.spg.json");
    let _ = snapshot_to_file(&old_dir, &pkg_snap, &["--package", "pkg"]);
    // Filtered snapshot vs unfiltered live -> exit 2.
    assert_eq!(common::run(&["check", pkg_snap.to_str().unwrap(), &new_dir]).code, 2);
    // Filtered snapshot vs matching `--package pkg` live -> succeeds (exit 1 for real breaks).
    assert_eq!(
        common::run(&["check", pkg_snap.to_str().unwrap(), &new_dir, "--package", "pkg"]).code,
        1
    );
    // Filtered snapshot vs unfiltered snapshot -> exit 2.
    assert_eq!(
        common::run(&["check", pkg_snap.to_str().unwrap(), snap_path.to_str().unwrap()]).code,
        2
    );
}

#[test]
fn golden_schema_v1_fixture_matches_pinned_digest_and_live() {
    let golden = common::fixture("snapshots/py-names-old.spg.json");
    let new_dir = common::fixture("py-names/new");
    let old_dir = common::fixture("py-names/old");

    let (live_code, live_json) = common::check_json(&old_dir, &new_dir, &[]);
    let (gold_code, gold_json) =
        common::check_json(&golden, &new_dir, &["--expect-old-sha256", GOLDEN_PY_NAMES_OLD_SHA256]);
    assert_eq!(gold_code, live_code);
    assert_eq!(common::triples(&gold_json), common::triples(&live_json));
}

#[test]
fn large_5mib_snapshots_fit_within_isolated_worker_memory_budget() {
    let td = TempDir::new("memfit");
    let build_large = |version: &str, drop_last: bool| -> SurfaceSnapshot {
        let mut s = Surface::new(Lang::Python);
        s.package = Some("bigpkg".into());
        s.version = Some(version.into());
        let mut exports = BTreeMap::new();
        let count = if drop_last { 11_000 } else { 11_001 };
        for i in 0..count {
            exports.insert(
                format!("symbol_{i:05}"),
                Item {
                    kind: ItemKind::Variable {
                        ty: None,
                        readonly: false,
                    },
                    loc: Loc {
                        file: "bigpkg/__init__.py".into(),
                        line: (i + 1) as u32,
                        col: 1,
                    },
                    canonical: format!("bigpkg.symbol_{i:05}"),
                    origin: Origin::Defined,
                    avail: Avail::ALWAYS,
                },
            );
        }
        s.modules.insert(
            "bigpkg".into(),
            Module {
                path: "bigpkg".into(),
                file: "bigpkg/__init__.py".into(),
                exports,
                ..Module::default()
            },
        );
        let rt = s.clone();
        SurfaceSnapshot::from_surfaces(vec![(Consumer::PyRuntime, rt), (Consumer::PyTyping, s)], None).unwrap()
    };

    let old_path = td.0.join("big-old.spg.json");
    let new_path = td.0.join("big-new.spg.json");
    build_large("1.0.0", false).write_atomic(&old_path).unwrap();
    build_large("1.0.1", true).write_atomic(&new_path).unwrap();

    let old_sz = std::fs::metadata(&old_path).unwrap().len();
    let new_sz = std::fs::metadata(&new_path).unwrap().len();
    assert!(
        old_sz > 4_000_000,
        "expected ~5 MiB synthetic snapshot, got {old_sz} bytes"
    );
    assert!(
        new_sz > 4_000_000,
        "expected ~5 MiB synthetic snapshot, got {new_sz} bytes"
    );

    let (code, j) = common::check_json(old_path.to_str().unwrap(), new_path.to_str().unwrap(), &[]);
    assert_eq!(code, 1);
    assert_eq!(j["complete"], true);
    assert!(common::has(&j, "breaking", "PY-REMOVED-EXPORT", "bigpkg.symbol_11000"));
    assert_eq!(j["recommended_version"], "2.0.0");
}

#[test]
fn recommend_next_monotonic_lattice_and_report_drivers() {
    // 1. Exact pin checks for edge versions and policies.
    let pep_cases: &[(&str, Bump, Pre1, &str)] = &[
        ("1.4.0", Bump::Patch, Pre1::MinorIsMajor, "1.4.1"),
        ("1.4.0", Bump::Minor, Pre1::MinorIsMajor, "1.5.0"),
        ("1.4.0", Bump::Major, Pre1::MinorIsMajor, "2.0.0"),
        ("1.2.3.4rc1", Bump::Patch, Pre1::MinorIsMajor, "1.2.3.4"),
        ("1.2.3.4rc1", Bump::Minor, Pre1::MinorIsMajor, "1.3.0"),
        ("1.2.3.4rc1", Bump::Major, Pre1::MinorIsMajor, "2.0.0"),
        ("1.4.0.post1.dev2", Bump::Patch, Pre1::MinorIsMajor, "1.4.0.post1"),
        ("1.4.0.post1.dev2", Bump::Minor, Pre1::MinorIsMajor, "1.5.0"),
        ("1.4.0.post1.dev2", Bump::Major, Pre1::MinorIsMajor, "2.0.0"),
        ("1.4.0+local", Bump::Patch, Pre1::MinorIsMajor, "1.4.1"),
        ("2!1.2.3", Bump::Major, Pre1::MinorIsMajor, "2!2.0.0"),
        ("0.3.1a1", Bump::Major, Pre1::AnythingGoes, "0.3.1"),
        ("0.3.1", Bump::Major, Pre1::AnythingGoes, "0.3.2"),
        ("0.0.3a1", Bump::Minor, Pre1::MinorIsMajor, "0.0.4"),
        ("0.3.1a1", Bump::Major, Pre1::MinorIsMajor, "0.4.0"),
        ("0.3.1a1", Bump::Minor, Pre1::MinorIsMajor, "0.3.2"),
    ];
    for &(old_s, req, pre1, expect) in pep_cases {
        let old = Version::pep440(old_s).unwrap();
        let got = recommend_next(&old, req, pre1, true).unwrap();
        assert_eq!(got, expect, "pep440 old={old_s} req={req:?} pre1={pre1:?}");
        let cand = Version::pep440(&got).unwrap();
        assert_eq!(cand.cmp_full(&old), Ordering::Greater);
        let needed = if req == Bump::Patch { Bump::None } else { req };
        assert!(actual_bump(&old, &cand, pre1).unwrap() >= needed);
        if old.core_triple().0 == 0 {
            assert_eq!(cand.core_triple().0, 0, "must never cross 1.0.0 automatically");
        }
    }

    let sv_cases: &[(&str, Bump, Pre1, &str)] = &[
        ("1.4.0", Bump::Patch, Pre1::MinorIsMajor, "1.4.1"),
        ("1.4.0+local", Bump::Patch, Pre1::MinorIsMajor, "1.4.1"),
        ("0.3.1-rc.1", Bump::Major, Pre1::AnythingGoes, "0.3.1"),
        ("0.3.1", Bump::Major, Pre1::AnythingGoes, "0.3.2"),
        ("0.0.3-rc.1", Bump::Minor, Pre1::MinorIsMajor, "0.0.4"),
        ("0.0.3", Bump::Major, Pre1::MinorIsMajor, "0.0.4"),
        ("0.3.1-rc.1", Bump::Major, Pre1::MinorIsMajor, "0.4.0"),
        ("0.3.1-rc.1", Bump::Minor, Pre1::MinorIsMajor, "0.3.2"),
        ("0.3.1-rc.1", Bump::Patch, Pre1::MinorIsMajor, "0.3.1"),
    ];
    for &(old_s, req, pre1, expect) in sv_cases {
        let old = Version::semver(old_s).unwrap();
        let got = recommend_next(&old, req, pre1, false).unwrap();
        assert_eq!(got, expect, "semver old={old_s} req={req:?} pre1={pre1:?}");
        let cand = Version::semver(&got).unwrap();
        assert_eq!(cand.cmp_full(&old), Ordering::Greater);
        let needed = if req == Bump::Patch { Bump::None } else { req };
        assert!(actual_bump(&old, &cand, pre1).unwrap() >= needed);
        if old.core_triple().0 == 0 {
            assert_eq!(cand.core_triple().0, 0, "must never cross 1.0.0 automatically");
        }
    }

    // Overflow safety on u64::MAX components (no panic).
    let max_sv = Version::semver("18446744073709551615.18446744073709551615.18446744073709551615").unwrap();
    assert_eq!(recommend_next(&max_sv, Bump::Major, Pre1::MinorIsMajor, false), None);

    // 2. End-to-end report integration on `py-classes` (1.4.0 -> 1.5.0 with breaking changes).
    let old_cls = common::fixture("py-classes/old");
    let new_cls = common::fixture("py-classes/new");
    let (code, j) = common::check_json(&old_cls, &new_cls, &[]);
    assert_eq!(code, 1);
    assert_eq!(j["required_bump"], "major");
    assert_eq!(j["recommended_version"], "2.0.0");
    let drivers = j["bump_drivers"].as_array().unwrap();
    assert!(!drivers.is_empty() && drivers.len() <= 5);

    // 3. `--fail-on never` MUST omit `recommended_version` when breaking/semantic findings exist.
    let (never_code, never_j) = common::check_json(&old_cls, &new_cls, &["--fail-on", "never"]);
    assert_eq!(never_code, 0);
    assert!(
        never_j.get("recommended_version").is_none(),
        "recommended_version must be omitted under --fail-on never with breaking changes: {never_j}"
    );
}
