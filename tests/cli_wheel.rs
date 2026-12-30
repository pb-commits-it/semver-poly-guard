//! End-to-end: wheels, extension modules and release artifact sets. Wheels are assembled by the test from fixture
//! bytes (the ELF objects under `tests/fixtures/binaries`).

mod common;
use std::io::Write;
use std::path::{Path, PathBuf};

use common::*;

struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let p = std::env::temp_dir().join(format!("spg-wheel-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Scratch(p)
    }
    fn path(&self, rel: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        p
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn binary(name: &str) -> Vec<u8> {
    std::fs::read(Path::new(&fixture("binaries")).join(name)).unwrap()
}

fn wheel(path: &Path, version: &str, tag: &str, requires_python: &str, files: &[(&str, Vec<u8>)]) {
    let f = std::fs::File::create(path).unwrap();
    let mut z = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default();
    for (name, data) in files {
        z.start_file(*name, opts).unwrap();
        z.write_all(data).unwrap();
    }
    let di = format!("demo-{version}.dist-info");
    z.start_file(format!("{di}/METADATA"), opts).unwrap();
    write!(
        z,
        "Metadata-Version: 2.1\nName: demo\nVersion: {version}\nRequires-Python: {requires_python}\n\n"
    )
    .unwrap();
    z.start_file(format!("{di}/WHEEL"), opts).unwrap();
    write!(z, "Wheel-Version: 1.0\nRoot-Is-Purelib: false\nTag: {tag}\n").unwrap();
    z.finish().unwrap();
}

fn sdist(path: &Path, version: &str, requires_python: &str) {
    let f = std::fs::File::create(path).unwrap();
    let gz = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
    let mut b = tar::Builder::new(gz);
    let pkg_info =
        format!("Metadata-Version: 2.1\nName: demo\nVersion: {version}\nRequires-Python: {requires_python}\n\n");
    for (name, data) in [
        (format!("demo-{version}/PKG-INFO"), pkg_info.into_bytes()),
        (format!("demo-{version}/demo/__init__.py"), b"X = 1\n".to_vec()),
    ] {
        let mut h = tar::Header::new_gnu();
        h.set_size(data.len() as u64);
        h.set_mode(0o644);
        h.set_cksum();
        b.append_data(&mut h, name, &data[..]).unwrap();
    }
    b.into_inner().unwrap().finish().unwrap();
}

const LINUX: &str = "cp312-cp312-manylinux_2_17_x86_64";

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

#[test]
fn extension_modules_and_init_symbols() {
    let t = Scratch::new("ext");
    let init = b"from . import _ext\nfrom . import _needed\n".to_vec();
    let old = t.path(&format!("demo-1.0-{LINUX}.whl"));
    wheel(
        &old,
        "1.0",
        LINUX,
        ">=3.8",
        &[
            ("demo/__init__.py", init.clone()),
            ("demo/_ext.cpython-312-x86_64-linux-gnu.so", binary("elf-x86_64-v1.so")),
            ("demo/fast.cpython-312-x86_64-linux-gnu.so", binary("elf-x86_64-v1.so")),
            ("demo/_gone.cpython-312-x86_64-linux-gnu.so", binary("elf-x86_64-v1.so")),
            (
                "demo/_needed.cpython-312-x86_64-linux-gnu.so",
                binary("elf-x86_64-v1.so"),
            ),
        ],
    );
    let new = t.path(&format!("new/demo-1.1-{LINUX}.whl"));
    wheel(
        &new,
        "1.1",
        LINUX,
        ">=3.10",
        &[
            ("demo/__init__.py", init),
            ("demo/_ext.cpython-312-x86_64-linux-gnu.so", binary("elf-x86_64-v2.so")),
        ],
    );
    let (code, v) = check_json(&s(&old), &s(&new), &[]);
    assert_eq!(code, 1, "{v:#}");
    assert!(
        has(&v, "breaking", "WHL-EXT-INIT-MISSING", "demo._ext"),
        "{:#?}",
        triples(&v)
    );
    assert!(
        has(&v, "breaking", "WHL-EXT-MODULE-MISSING", "demo.fast"),
        "{:#?}",
        triples(&v)
    );
    assert!(
        has(&v, "breaking", "WHL-EXT-MODULE-MISSING", "demo._needed"),
        "{:#?}",
        triples(&v)
    );
    assert!(
        has(&v, "review", "WHL-EXT-MODULE-MISSING", "demo._gone"),
        "{:#?}",
        triples(&v)
    );
    assert!(
        has(&v, "review", "WHL-REQUIRES-PYTHON-TIGHTENED", "Requires-Python"),
        "{:#?}",
        triples(&v)
    );
    assert!(
        !has(&v, "breaking", "PY-REMOVED-MODULE", "demo.fast"),
        "reported once, by the wheel rule"
    );
    assert_eq!(v["old"]["version"], "1.0");
    assert_eq!(v["actual_bump"], "minor");
    let f = finding(&v, "WHL-EXT-INIT-MISSING", "demo._ext");
    assert_eq!(f["consumer"], "py-binary");
    assert!(f["message"].as_str().unwrap().contains("PyInit__ext"));
}

#[test]
fn bundled_library_exports() {
    let t = Scratch::new("libs");
    let lib = "demo.libs/libdemo-1a2b3c.so.1";
    let old = t.path(&format!("demo-1.0-{LINUX}.whl"));
    let new = t.path(&format!("n/demo-1.0.1-{LINUX}.whl"));
    let base = || ("demo/__init__.py", b"X = 1\n".to_vec());
    wheel(
        &old,
        "1.0",
        LINUX,
        ">=3.8",
        &[base(), (lib, binary("elf-x86_64-v1.so"))],
    );
    wheel(
        &new,
        "1.0.1",
        LINUX,
        ">=3.8",
        &[base(), (lib, binary("elf-x86_64-v2.so"))],
    );
    let (code, v) = check_json(&s(&old), &s(&new), &[]);
    assert_eq!(code, 0, "review findings alone do not fail: {v:#}");
    let f = finding(&v, "WHL-SHARED-EXPORT-REMOVED", lib);
    assert_eq!(f["severity"], "review");
    assert!(f["message"].as_str().unwrap().contains("ext_api_b"), "{f:#}");
}

#[test]
fn wheels_for_different_platforms_are_not_compared() {
    let t = Scratch::new("mismatch");
    let old = t.path("demo-1.0-cp312-cp312-win_amd64.whl");
    let new = t.path(&format!("n/demo-1.0.1-{LINUX}.whl"));
    let files = |so: &str| {
        vec![
            ("demo/__init__.py", b"X = 1\n".to_vec()),
            ("demo/fast.cp312-win_amd64.pyd", binary(so)),
        ]
    };
    wheel(
        &old,
        "1.0",
        "cp312-cp312-win_amd64",
        ">=3.8",
        &files("pe-amd64-speedups.pyd"),
    );
    wheel(
        &new,
        "1.0.1",
        LINUX,
        ">=3.8",
        &[("demo/__init__.py", b"X = 1\n".to_vec())],
    );
    let (code, v) = check_json(&s(&old), &s(&new), &[]);
    assert_eq!(code, 3, "{v:#}");
    assert!(v["notes"].to_string().contains("different environments"), "{v:#}");
}

#[test]
fn release_artifact_sets_compare_installable_environments() {
    let t = Scratch::new("sets");
    let abi3 = "cp38-abi3-manylinux_2_17_x86_64";
    let win = "cp312-cp312-win_amd64";
    let mac = "cp38-abi3-macosx_11_0_arm64";
    let pkg = || vec![("demo/__init__.py", b"X = 1\n".to_vec())];
    wheel(
        &t.path(&format!("old/demo-1.0-{abi3}.whl")),
        "1.0",
        abi3,
        ">=3.8",
        &pkg(),
    );
    wheel(&t.path(&format!("old/demo-1.0-{mac}.whl")), "1.0", mac, ">=3.8", &pkg());
    wheel(&t.path(&format!("old/demo-1.0-{win}.whl")), "1.0", win, ">=3.8", &pkg());
    sdist(&t.path("old/demo-1.0.tar.gz"), "1.0", ">=3.8");
    wheel(
        &t.path(&format!("new/demo-1.1-{abi3}.whl")),
        "1.1",
        abi3,
        ">=3.10",
        &pkg(),
    );
    sdist(&t.path("new/demo-1.1.tar.gz"), "1.1", ">=3.10");
    let (code, v) = check_json(&s(&t.0.join("old")), &s(&t.0.join("new")), &[]);
    assert_eq!(code, 1, "{v:#}");
    let rp = finding(&v, "WHL-REQUIRES-PYTHON-TIGHTENED", "Requires-Python");
    assert_eq!(rp["severity"], "breaking");
    assert!(
        rp["message"]
            .as_str()
            .unwrap()
            .contains("glibc 2.17 x86_64 (CPython 3.8, 3.9)"),
        "{rp:#}"
    );
    let dropped = finding(&v, "WHL-PLATFORM-DROPPED", "artifacts");
    assert_eq!(dropped["severity"], "breaking");
    assert!(
        dropped["message"]
            .as_str()
            .unwrap()
            .contains("macOS 11.0 arm64 (CPython 3.8, 3.9)"),
        "{dropped:#}"
    );
    let build = finding(&v, "WHL-NOW-SOURCE-ONLY", "artifacts");
    assert_eq!(build["severity"], "review");
    assert!(build["message"].as_str().unwrap().contains("win_amd64"), "{build:#}");
}

#[test]
fn hostile_wheel_is_a_usage_error() {
    let t = Scratch::new("hostile");
    let p = t.path("evil-1.0-py3-none-any.whl");
    let f = std::fs::File::create(&p).unwrap();
    let mut z = zip::ZipWriter::new(f);
    z.start_file("../../outside.py", zip::write::SimpleFileOptions::default())
        .unwrap();
    z.write_all(b"X = 1").unwrap();
    z.finish().unwrap();
    let r = run(&["check", &s(&p), &s(&p)]);
    assert_eq!(r.code, 2, "{}{}", r.stdout, r.stderr);
    assert!(r.stderr.contains("traversal"), "{}", r.stderr);
}

#[test]
fn every_wheel_of_a_release_is_compared_not_only_the_representative() {
    let t = Scratch::new("perenv");
    let win = "cp312-cp312-win_amd64";
    let linux_files = || {
        vec![
            ("demo/__init__.py", b"X = 1\n".to_vec()),
            ("demo/fast.cpython-312-x86_64-linux-gnu.so", binary("elf-x86_64-v1.so")),
        ]
    };
    for (dir, v) in [("old", "1.0"), ("new", "1.1")] {
        wheel(
            &t.path(&format!("{dir}/demo-{v}-{LINUX}.whl")),
            v,
            LINUX,
            ">=3.8",
            &linux_files(),
        );
    }
    wheel(
        &t.path(&format!("old/demo-1.0-{win}.whl")),
        "1.0",
        win,
        ">=3.8",
        &[
            ("demo/__init__.py", b"X = 1\n".to_vec()),
            ("demo/fast.cp312-win_amd64.pyd", binary("pe-amd64-speedups.pyd")),
        ],
    );
    wheel(
        &t.path(&format!("new/demo-1.1-{win}.whl")),
        "1.1",
        win,
        ">=3.8",
        &[("demo/__init__.py", b"X = 1\n".to_vec())],
    );
    let (code, v) = check_json(&s(&t.0.join("old")), &s(&t.0.join("new")), &[]);
    assert_eq!(code, 1, "{v:#}");
    let f = finding(&v, "WHL-EXT-MODULE-MISSING", "demo.fast");
    assert_eq!(f["severity"], "breaking", "{f:#}");
    assert!(f["message"].as_str().unwrap().contains("win"), "{f:#}");
}

#[test]
fn an_unreadable_extension_makes_the_run_incomplete() {
    let t = Scratch::new("unreadable");
    let old = t.path(&format!("demo-1.0-{LINUX}.whl"));
    let new = t.path(&format!("new/demo-1.0.1-{LINUX}.whl"));
    let files = |so: Vec<u8>| {
        vec![
            ("demo/__init__.py", b"X = 1\n".to_vec()),
            ("demo/fast.cpython-312-x86_64-linux-gnu.so", so),
        ]
    };
    wheel(&old, "1.0", LINUX, ">=3.8", &files(binary("elf-x86_64-v1.so")));
    wheel(&new, "1.0.1", LINUX, ">=3.8", &files(b"\x7fELF truncated".to_vec()));
    let (code, v) = check_json(&s(&old), &s(&new), &[]);
    assert_eq!(code, 3, "{v:#}");
    assert_eq!(v["complete"], false);
    assert!(v["notes"].to_string().contains("could not be read"), "{v:#}");
}

#[test]
fn a_raised_glibc_floor_between_grid_points_is_found() {
    let t = Scratch::new("glibc");
    let pkg = || vec![("demo/__init__.py", b"X = 1\n".to_vec())];
    let o = "cp312-cp312-manylinux_2_20_x86_64";
    let n = "cp312-cp312-manylinux_2_21_x86_64";
    wheel(&t.path(&format!("old/demo-1.0-{o}.whl")), "1.0", o, ">=3.8", &pkg());
    wheel(&t.path(&format!("new/demo-1.0.1-{n}.whl")), "1.0.1", n, ">=3.8", &pkg());
    let (code, v) = check_json(&s(&t.0.join("old")), &s(&t.0.join("new")), &[]);
    assert_eq!(code, 1, "{v:#}");
    let f = finding(&v, "WHL-PLATFORM-DROPPED", "artifacts");
    assert!(f["message"].as_str().unwrap().contains("glibc 2.20 x86_64"), "{f:#}");
}

#[test]
fn a_pure_python_module_in_another_wheel_does_not_hide_a_lost_extension() {
    let t = Scratch::new("pureother");
    let win = "cp312-cp312-win_amd64";
    let any = "py3-none-any";
    let pure = || {
        vec![
            ("demo/__init__.py", b"X = 1\n".to_vec()),
            ("demo/fast.py", b"def f():\n    pass\n".to_vec()),
        ]
    };
    for (dir, v) in [("old", "1.0"), ("new", "1.1")] {
        wheel(&t.path(&format!("{dir}/demo-{v}-{any}.whl")), v, any, ">=3.8", &pure());
    }
    wheel(
        &t.path(&format!("old/demo-1.0-{win}.whl")),
        "1.0",
        win,
        ">=3.8",
        &[
            ("demo/__init__.py", b"X = 1\n".to_vec()),
            ("demo/fast.cp312-win_amd64.pyd", binary("pe-amd64-speedups.pyd")),
        ],
    );
    wheel(
        &t.path(&format!("new/demo-1.1-{win}.whl")),
        "1.1",
        win,
        ">=3.8",
        &[("demo/__init__.py", b"X = 1\n".to_vec())],
    );
    let (code, v) = check_json(&s(&t.0.join("old")), &s(&t.0.join("new")), &[]);
    assert_eq!(code, 1, "{v:#}");
    let f = finding(&v, "WHL-EXT-MODULE-MISSING", "demo.fast");
    assert!(f["message"].as_str().unwrap().contains("win"), "{f:#}");
}

#[test]
fn the_wheel_an_installer_prefers_is_the_one_compared() {
    let t = Scratch::new("abi3pref");
    let any = "py3-none-any";
    let cp38 = "cp38-abi3-win_amd64";
    let cp39 = "cp39-abi3-win_amd64";
    let init = || ("demo/__init__.py", b"X = 1\n".to_vec());
    for (dir, v) in [("old", "1.0"), ("new", "1.1")] {
        wheel(
            &t.path(&format!("{dir}/demo-{v}-{any}.whl")),
            v,
            any,
            ">=3.8",
            &[init()],
        );
        wheel(
            &t.path(&format!("{dir}/demo-{v}-{cp38}.whl")),
            v,
            cp38,
            ">=3.8",
            &[init()],
        );
    }
    wheel(
        &t.path(&format!("old/demo-1.0-{cp39}.whl")),
        "1.0",
        cp39,
        ">=3.8",
        &[init(), ("demo/fast.pyd", binary("pe-amd64-speedups.pyd"))],
    );
    wheel(
        &t.path(&format!("new/demo-1.1-{cp39}.whl")),
        "1.1",
        cp39,
        ">=3.8",
        &[init()],
    );
    let (code, v) = check_json(&s(&t.0.join("old")), &s(&t.0.join("new")), &[]);
    assert_eq!(code, 1, "{v:#}");
    let f = finding(&v, "WHL-EXT-MODULE-MISSING", "demo.fast");
    assert!(f["message"].as_str().unwrap().contains("win_amd64"), "{f:#}");
}

#[test]
fn the_pep600_spelling_is_preferred_and_ties_are_not_guessed() {
    let t = Scratch::new("aliases");
    let any = "py3-none-any";
    let legacy = "cp39-abi3-manylinux2014_x86_64";
    let modern = "cp39-abi3-manylinux_2_17_x86_64";
    let init = || ("demo/__init__.py", b"X = 1\n".to_vec());
    let so = || ("demo/fast.abi3.so", binary("elf-x86_64-v1.so"));
    for (dir, v) in [("old", "1.0"), ("new", "1.1")] {
        wheel(
            &t.path(&format!("{dir}/demo-{v}-{any}.whl")),
            v,
            any,
            ">=3.8",
            &[init()],
        );
        wheel(
            &t.path(&format!("{dir}/demo-{v}-{legacy}.whl")),
            v,
            legacy,
            ">=3.8",
            &[init()],
        );
    }
    wheel(
        &t.path(&format!("old/demo-1.0-{modern}.whl")),
        "1.0",
        modern,
        ">=3.8",
        &[init(), so()],
    );
    wheel(
        &t.path(&format!("new/demo-1.1-{modern}.whl")),
        "1.1",
        modern,
        ">=3.8",
        &[init()],
    );
    let (code, v) = check_json(&s(&t.0.join("old")), &s(&t.0.join("new")), &[]);
    assert_eq!(code, 1, "{v:#}");
    assert!(
        has(&v, "breaking", "WHL-EXT-MODULE-MISSING", "demo.fast"),
        "{:#?}",
        triples(&v)
    );

    // Two artifacts with the same best tag: whichever the installer takes, the result depends on it.
    let t = Scratch::new("ties");
    for (dir, v) in [("old", "1.0"), ("new", "1.1")] {
        wheel(
            &t.path(&format!("{dir}/demo-{v}-{any}.whl")),
            v,
            any,
            ">=3.8",
            &[init()],
        );
    }
    wheel(
        &t.path(&format!("old/demo-1.0-{modern}.whl")),
        "1.0",
        modern,
        ">=3.8",
        &[init(), so()],
    );
    wheel(
        &t.path(&format!("new/demo-1.1-{modern}.whl")),
        "1.1",
        modern,
        ">=3.8",
        &[init(), so()],
    );
    wheel(
        &t.path(&format!("new/demo-1.1-1build-{modern}.whl")),
        "1.1",
        modern,
        ">=3.8",
        &[init()],
    );
    let (code, v) = check_json(&s(&t.0.join("old")), &s(&t.0.join("new")), &[]);
    assert_eq!(code, 3, "{v:#}");
    assert!(v["notes"].to_string().contains("equally preferred"), "{v:#}");
}
