//! Repository hygiene invariants: no GitHub Actions or composite action files/references, local verification script
//! guards and relative `CARGO_TARGET_DIR` handling, and third-party notice coverage with SHA-256 digests for all
//! vendored binary fixtures and bundled fonts.

#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    std::env::var_os("CARGO_MANIFEST_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().expect("resolve current directory"))
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.file_name().is_some_and(|n| n == ".git") {
            continue;
        }
        let meta = fs::symlink_metadata(&path).unwrap_or_else(|e| panic!("symlink_metadata {}: {e}", path.display()));
        if meta.file_type().is_dir() {
            collect_files_recursive(&path, out);
        } else if meta.file_type().is_file() {
            out.push(path);
        }
    }
}

fn collect_top_level_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()))
        .map(|entry| entry.expect("dir entry").path())
        .collect();
    entries.sort();
    for path in entries {
        if path.file_name().is_some_and(|n| n == ".git") {
            continue;
        }
        let meta = fs::symlink_metadata(&path).unwrap_or_else(|e| panic!("symlink_metadata {}: {e}", path.display()));
        if meta.file_type().is_file() {
            out.push(path);
        }
    }
}

fn rel_slash(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .expect("path inside repo root")
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Pure-Rust FIPS 180-4 SHA-256 returning lowercase hex.
fn sha256_hex(data: &[u8]) -> String {
    #[rustfmt::skip]
    const K: [u32; 64] = [
        0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5, 0x3956_c25b, 0x59f1_11f1, 0x923f_82a4, 0xab1c_5ed5,
        0xd807_aa98, 0x1283_5b01, 0x2431_85be, 0x550c_7dc3, 0x72be_5d74, 0x80de_b1fe, 0x9bdc_06a7, 0xc19b_f174,
        0xe49b_69c1, 0xefbe_4786, 0x0fc1_9dc6, 0x240c_a1cc, 0x2de9_2c6f, 0x4a74_84aa, 0x5cb0_a9dc, 0x76f9_88da,
        0x983e_5152, 0xa831_c66d, 0xb003_27c8, 0xbf59_7fc7, 0xc6e0_0bf3, 0xd5a7_9147, 0x06ca_6351, 0x1429_2967,
        0x27b7_0a85, 0x2e1b_2138, 0x4d2c_6dfc, 0x5338_0d13, 0x650a_7354, 0x766a_0abb, 0x81c2_c92e, 0x9272_2c85,
        0xa2bf_e8a1, 0xa81a_664b, 0xc24b_8b70, 0xc76c_51a3, 0xd192_e819, 0xd699_0624, 0xf40e_3585, 0x106a_a070,
        0x19a4_c116, 0x1e37_6c08, 0x2748_774c, 0x34b0_bcb5, 0x391c_0cb3, 0x4ed8_aa4a, 0x5b9c_ca4f, 0x682e_6ff3,
        0x748f_82ee, 0x78a5_636f, 0x84c8_7814, 0x8cc7_0208, 0x90be_fffa, 0xa450_6ceb, 0xbef9_a3f7, 0xc671_78f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];
    let mut buf = Vec::with_capacity(data.len() + 72);
    buf.extend_from_slice(data);
    buf.push(0x80);
    while buf.len() % 64 != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in buf.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (slot, bytes) in w.iter_mut().take(16).zip(chunk.as_chunks::<4>().0) {
            *slot = u32::from_be_bytes(*bytes);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    let mut hex = String::with_capacity(64);
    for word in state {
        let _ = write!(&mut hex, "{word:08x}");
    }
    hex
}

#[test]
fn no_github_actions_or_composite_action_files() {
    let root = repo_root();
    for forbidden in [".github", "action.yml", "action.yaml", "scripts/action-entrypoint.sh"] {
        let path = root.join(forbidden);
        assert!(
            fs::symlink_metadata(&path).is_err(),
            "forbidden path must not exist: {forbidden}"
        );
    }

    let mut files = vec![root.join("README.md")];
    if root.join("docs").is_dir() {
        collect_top_level_files(&root.join("docs"), &mut files);
    }
    for dir in ["examples", "scripts", "src", "tests"] {
        let p = root.join(dir);
        if p.is_dir() {
            collect_files_recursive(&p, &mut files);
        }
    }

    let forbidden_refs = [
        "action.yml",
        "action.yaml",
        "scripts/action-entrypoint.sh",
        "GITHUB_ACTION_PATH",
        "GITHUB_OUTPUT",
        "GITHUB_STEP_SUMMARY",
        "github/codeql-action",
    ];
    let mut violations = Vec::new();
    for path in files {
        let rel = rel_slash(&root, &path);
        if rel == "tests/repo_hygiene.rs" {
            continue;
        }
        let text = match fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::InvalidData => continue,
            Err(e) => panic!("read {rel}: {e}"),
        };
        for (idx, line) in text.lines().enumerate() {
            if rel == "scripts/verify.sh"
                && line.trim_start().starts_with("for forbidden in ")
                && line.contains("\".github\"")
            {
                continue;
            }
            for token in forbidden_refs {
                if line.contains(token) {
                    violations.push(format!("{rel}:{}: contains `{token}`", idx + 1));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "unexpected GitHub Actions / composite action references:\n{}",
        violations.join("\n")
    );
}

#[test]
fn verify_sh_guards_against_github_dir_and_action_yml() {
    let root = repo_root();
    let verify = fs::read_to_string(root.join("scripts/verify.sh")).expect("read scripts/verify.sh");

    assert!(
        !verify.contains(".github/workflows"),
        "scripts/verify.sh must guard all of .github, not only .github/workflows"
    );
    for token in [
        "\".github\"",
        "\"action.yml\"",
        "\"action.yaml\"",
        "\"scripts/action-entrypoint.sh\"",
    ] {
        assert!(
            verify.contains(token),
            "scripts/verify.sh must reject forbidden path {token}"
        );
    }
    assert!(
        verify.contains("[ -e ") && verify.contains("[ -L "),
        "scripts/verify.sh must check both existing entries and symlinks"
    );
    assert!(
        !verify.contains("unset CARGO_TARGET_DIR"),
        "scripts/verify.sh must never unset caller CARGO_TARGET_DIR"
    );

    let rel_check = verify
        .find("[[ \"${CARGO_TARGET_DIR}\" != /* ]]")
        .expect("scripts/verify.sh must check for relative CARGO_TARGET_DIR");
    let canon_pos = verify
        .find("export CARGO_TARGET_DIR=\"${PWD}/${CARGO_TARGET_DIR}\"")
        .expect("scripts/verify.sh must canonicalize relative CARGO_TARGET_DIR against PWD");
    let cd_pos = verify
        .find("cd \"${ROOT}\"")
        .expect("scripts/verify.sh must cd to ROOT");
    assert!(
        rel_check < canon_pos && canon_pos < cd_pos,
        "scripts/verify.sh must canonicalize relative CARGO_TARGET_DIR before `cd \"${{ROOT}}\"`"
    );
}

#[test]
fn third_party_notices_covers_all_vendored_artifacts() {
    // Sanity-check FIPS 180-4 SHA-256 vectors before hashing repository artifacts.
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    let root = repo_root();
    let notices_path = root.join("THIRD_PARTY_NOTICES.md");
    assert!(
        notices_path.is_file(),
        "THIRD_PARTY_NOTICES.md must exist at repository root"
    );
    let notices = fs::read_to_string(&notices_path).expect("read THIRD_PARTY_NOTICES.md");

    let readme = fs::read_to_string(root.join("README.md")).expect("read README.md");
    assert!(
        readme.contains("THIRD_PARTY_NOTICES.md"),
        "README.md must reference THIRD_PARTY_NOTICES.md"
    );
    let sources = fs::read_to_string(root.join("tests/fixtures/binaries/SOURCES.md"))
        .expect("read tests/fixtures/binaries/SOURCES.md");
    assert!(
        sources.contains("THIRD_PARTY_NOTICES.md"),
        "tests/fixtures/binaries/SOURCES.md must reference THIRD_PARTY_NOTICES.md"
    );

    // Every vendored or compiled binary under tests/fixtures/binaries/ must be indexed with its on-disk SHA-256.
    let bin_dir = root.join("tests/fixtures/binaries");
    let mut binaries = Vec::new();
    collect_files_recursive(&bin_dir, &mut binaries);
    let binaries: Vec<PathBuf> = binaries
        .into_iter()
        .filter(|p| matches!(p.extension().and_then(|e| e.to_str()), Some("so" | "pyd")))
        .collect();
    assert!(
        !binaries.is_empty(),
        "expected binary fixtures under tests/fixtures/binaries"
    );

    let mut saw_third_party_binary = false;
    let mut saw_first_party_binary = false;
    for path in binaries {
        let name = path.file_name().expect("file name").to_string_lossy();
        let rel = rel_slash(&root, &path);
        let digest = sha256_hex(&fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}")));
        assert!(
            notices
                .lines()
                .any(|line| line.contains(&rel) && line.contains(&digest)),
            "THIRD_PARTY_NOTICES.md must list `{rel}` with current SHA-256 `{digest}` on the same row"
        );
        if name.starts_with("elf-x86_64-") {
            saw_first_party_binary = true;
            assert!(
                notices.contains("tests/fixtures/binaries/build-elf.sh"),
                "THIRD_PARTY_NOTICES.md must document build-elf.sh origin for `{rel}`"
            );
            assert!(
                notices.to_ascii_lowercase().contains("first-party"),
                "THIRD_PARTY_NOTICES.md must classify `{rel}` as first-party"
            );
        } else {
            saw_third_party_binary = true;
        }
    }
    assert!(saw_first_party_binary, "expected first-party ELF fixtures");
    assert!(saw_third_party_binary, "expected third-party simplejson fixtures");
    for required in [
        "simplejson",
        "3.19.3",
        "Copyright",
        "Permission is hereby granted, free of charge",
        "The above copyright notice and this permission notice shall be included",
    ] {
        assert!(
            notices.contains(required),
            "THIRD_PARTY_NOTICES.md missing required simplejson notice text: `{required}`"
        );
    }
    assert!(
        notices.contains("AFL-2.1") || notices.contains("Academic Free License"),
        "THIRD_PARTY_NOTICES.md must note upstream dual MIT / AFL-2.1 license for simplejson"
    );

    // Every bundled WOFF2 font under assets/fonts/ must be indexed with its on-disk SHA-256 and companion license.
    let font_dir = root.join("assets/fonts");
    let mut font_entries = Vec::new();
    collect_files_recursive(&font_dir, &mut font_entries);
    let woff2_files: Vec<PathBuf> = font_entries
        .iter()
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("woff2"))
        .cloned()
        .collect();
    assert!(!woff2_files.is_empty(), "expected WOFF2 fonts under assets/fonts");

    for path in woff2_files {
        let name = path.file_name().expect("file name").to_string_lossy();
        let rel = rel_slash(&root, &path);
        let digest = sha256_hex(&fs::read(&path).unwrap_or_else(|e| panic!("read {rel}: {e}")));
        assert!(
            notices
                .lines()
                .any(|line| line.contains(&rel) && line.contains(&digest)),
            "THIRD_PARTY_NOTICES.md must list `{rel}` with current SHA-256 `{digest}` on the same row"
        );
        let family = name.split("-latin-").next().expect("font filename contains -latin-");
        let license_rel = format!("assets/fonts/LICENSE-{family}.txt");
        assert!(
            root.join(&license_rel).is_file(),
            "companion font license file must exist on disk: {license_rel}"
        );
        assert!(
            notices.contains(&license_rel),
            "THIRD_PARTY_NOTICES.md must reference companion font license `{license_rel}`"
        );
    }

    let license_files: Vec<PathBuf> = font_entries
        .into_iter()
        .filter(|p| {
            let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            name.starts_with("LICENSE-") && name.ends_with(".txt")
        })
        .collect();
    assert!(!license_files.is_empty(), "expected font LICENSE-*.txt files");
    for path in license_files {
        let rel = rel_slash(&root, &path);
        assert!(notices.contains(&rel), "THIRD_PARTY_NOTICES.md must reference `{rel}`");
    }
}

#[test]
fn strict_top_level_tree_allowlist_when_enabled() {
    if std::env::var("SPG_STRICT_TREE").as_deref() != Ok("1") {
        return;
    }
    let root = repo_root();
    let mut actual: Vec<String> = fs::read_dir(&root)
        .unwrap_or_else(|e| panic!("read_dir {}: {e}", root.display()))
        .map(|entry| entry.expect("dir entry").file_name().to_string_lossy().into_owned())
        .filter(|name| name != ".git")
        .collect();
    actual.sort();
    let mut expected: Vec<String> = [
        ".gitignore",
        ".gitleaks.toml",
        "Cargo.lock",
        "Cargo.toml",
        "LICENSE",
        "README.md",
        "THIRD_PARTY_NOTICES.md",
        "assets",
        "corpus",
        "deny.toml",
        "docs",
        "examples",
        "rustfmt.toml",
        "scripts",
        "src",
        "tests",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    expected.sort();
    assert_eq!(
        actual, expected,
        "SPG_STRICT_TREE=1 top-level entries do not match public allowlist"
    );
}
