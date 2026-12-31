#![forbid(unsafe_code)]

//! Integrity-checked API surface snapshots (`.spg.json`) with pure-Rust FIPS 180-4 SHA-256
//! digests and out-of-band tamper pinning.
//!
//! # Threat Model
//!
//! Each snapshot file embeds a `sha256` digest computed over the canonical compact JSON of
//! `(schema_version, ecosystem, package, version, options, surfaces)`. Because this digest is
//! unkeyed and stored inside the same file, it detects accidental corruption, truncation, or
//! uncoordinated edits, but does **not** by itself prevent an adversary with write access to the
//! snapshot from modifying `surfaces` and recomputing `sha256`.
//!
//! For **tamper rejection** in CI, pin the reviewed baseline digest out-of-band via
//! `snapshot:<PATH>#sha256=<64-hex>` or `--expect-old-sha256` / `--expect-new-sha256`.

use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::finding::Consumer;
use crate::model::Surface;
use crate::vfs::InputError;

/// Current snapshot wire-format schema version.
pub const SCHEMA_VERSION: u32 = 1;

/// Maximum snapshot file size accepted by [`SurfaceSnapshot::load`] (`32 MiB`).
///
/// Sized with headroom to deserialize two snapshots alongside two 256 MiB worker thread stacks
/// within the isolated comparison worker's 4 GiB `RLIMIT_AS`.
pub const MAX_SNAPSHOT_BYTES: u64 = 32 << 20;

/// Extraction options recorded in a snapshot so incompatible slices cannot be silently diffed.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotOptions {
    /// Normalised (sorted, deduplicated) `--package` filter used during extraction, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packages: Option<Vec<String>>,
}

/// A self-describing, integrity-checked API surface snapshot.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SurfaceSnapshot {
    /// Wire-format schema version (`SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Tool name and version that generated the snapshot (excluded from `sha256` for forward compatibility).
    pub tool: String,
    /// Ecosystem identifier: `"python"` or `"typescript"`.
    pub ecosystem: String,
    /// Distribution or package name, when known.
    pub package: Option<String>,
    /// Version string from metadata, when known.
    pub version: Option<String>,
    /// Extraction options used to capture these surfaces.
    #[serde(default)]
    pub options: SnapshotOptions,
    /// Extracted consumer surfaces.
    pub surfaces: Vec<(Consumer, Surface)>,
    /// Lowercase hex SHA-256 over canonical compact JSON of
    /// `(schema_version, ecosystem, package, version, options, surfaces)`.
    pub sha256: String,
}

/// Normalise an optional `--package` filter into a canonical sorted, deduplicated list (or `None` when empty).
pub fn normalise_packages(packages: &Option<Vec<String>>) -> Option<Vec<String>> {
    let list = packages.as_ref()?;
    if list.is_empty() {
        return None;
    }
    let mut out = list.clone();
    out.sort();
    out.dedup();
    Some(out)
}

/// Validate a 64-character hexadecimal SHA-256 digest pin and return it in canonical lowercase form.
pub fn parse_sha256_pin(hex: &str) -> Result<String, InputError> {
    let t = hex.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InputError::Invalid(format!(
            "invalid SHA-256 pin {hex:?} (expected exactly 64 hexadecimal characters)"
        )));
    }
    Ok(t.to_ascii_lowercase())
}

/// Parse an explicit `snapshot:<PATH>[#sha256=<HEX>]` input specifier.
/// Returns `Ok(None)` when `spec` does not begin with `"snapshot:"`.
pub fn parse_snapshot_spec(spec: &str) -> Result<Option<(PathBuf, Option<String>)>, InputError> {
    let Some(rest) = spec.strip_prefix("snapshot:") else {
        return Ok(None);
    };
    if let Some((path_str, frag)) = rest.split_once('#') {
        if path_str.is_empty() {
            return Err(InputError::Invalid(format!("empty snapshot path in {spec:?}")));
        }
        let Some(hex) = frag.strip_prefix("sha256=") else {
            return Err(InputError::Invalid(format!(
                "unsupported snapshot fragment #{frag} in {spec:?} (expected #sha256=<64-hex>)"
            )));
        };
        let pin = parse_sha256_pin(hex)?;
        Ok(Some((PathBuf::from(path_str), Some(pin))))
    } else {
        if rest.is_empty() {
            return Err(InputError::Invalid(format!("empty snapshot path in {spec:?}")));
        }
        Ok(Some((PathBuf::from(rest), None)))
    }
}

impl SurfaceSnapshot {
    /// Construct a new snapshot from extracted consumer surfaces and compute its canonical SHA-256 digest.
    pub fn from_surfaces(
        surfaces: Vec<(Consumer, Surface)>,
        packages: Option<Vec<String>>,
    ) -> Result<SurfaceSnapshot, InputError> {
        let (ecosystem, package, version) = inspect_surfaces(&surfaces)?;
        let options = SnapshotOptions {
            packages: normalise_packages(&packages),
        };
        let mut snap = SurfaceSnapshot {
            schema_version: SCHEMA_VERSION,
            tool: format!("semver-poly-guard {}", crate::VERSION),
            ecosystem: ecosystem.to_string(),
            package,
            version,
            options,
            surfaces,
            sha256: String::new(),
        };
        snap.sha256 = snap.canonical_digest()?;
        Ok(snap)
    }

    /// Compute the canonical SHA-256 digest of `(schema_version, ecosystem, package, version, options, surfaces)`.
    pub fn canonical_digest(&self) -> Result<String, InputError> {
        let payload = (
            self.schema_version,
            &self.ecosystem,
            &self.package,
            &self.version,
            &self.options,
            &self.surfaces,
        );
        let bytes = serde_json::to_vec(&payload)
            .map_err(|e| InputError::Invalid(format!("cannot serialise snapshot payload: {e}")))?;
        Ok(sha256_hex(&bytes))
    }

    /// Load and verify a snapshot file from disk, enforcing byte cap, duplicate-key rejection,
    /// schema/metadata consistency, embedded SHA-256 integrity, and optional out-of-band SHA-256 pin.
    pub fn load(path: &Path, expected_sha256: Option<&str>) -> Result<SurfaceSnapshot, InputError> {
        let expected_pin = expected_sha256.map(parse_sha256_pin).transpose()?;
        let f = std::fs::File::open(path).map_err(|e| InputError::Io(format!("{}: {e}", path.display())))?;
        let mut buf = Vec::new();
        f.take(MAX_SNAPSHOT_BYTES + 1)
            .read_to_end(&mut buf)
            .map_err(|e| InputError::Io(format!("{}: {e}", path.display())))?;
        if (buf.len() as u64) > MAX_SNAPSHOT_BYTES {
            return Err(InputError::Invalid(format!(
                "{}: snapshot exceeds {MAX_SNAPSHOT_BYTES} bytes",
                path.display()
            )));
        }
        let text = String::from_utf8(buf)
            .map_err(|e| InputError::Invalid(format!("{}: snapshot is not valid UTF-8: {e}", path.display())))?;
        crate::solver::reject_duplicate_json_keys(&text)
            .map_err(|e| InputError::Invalid(format!("{}: {e}", path.display())))?;
        let snap: SurfaceSnapshot = serde_json::from_str(&text)
            .map_err(|e| InputError::Invalid(format!("{}: invalid snapshot JSON: {e}", path.display())))?;

        if snap.schema_version != SCHEMA_VERSION {
            return Err(InputError::Invalid(format!(
                "{}: unsupported snapshot schema_version {} (expected {SCHEMA_VERSION})",
                path.display(),
                snap.schema_version
            )));
        }
        let (inner_eco, inner_pkg, inner_ver) = inspect_surfaces(&snap.surfaces)?;
        if snap.ecosystem != inner_eco {
            return Err(InputError::Invalid(format!(
                "{}: snapshot ecosystem {:?} does not match inner surfaces ({:?})",
                path.display(),
                snap.ecosystem,
                inner_eco
            )));
        }
        if snap.package != inner_pkg {
            return Err(InputError::Invalid(format!(
                "{}: snapshot package {:?} does not match inner surfaces ({:?})",
                path.display(),
                snap.package,
                inner_pkg
            )));
        }
        if snap.version != inner_ver {
            return Err(InputError::Invalid(format!(
                "{}: snapshot version {:?} does not match inner surfaces ({:?})",
                path.display(),
                snap.version,
                inner_ver
            )));
        }

        let recomputed = snap.canonical_digest()?;
        if snap.sha256 != recomputed {
            return Err(InputError::Invalid(format!(
                "{}: snapshot integrity mismatch (embedded {}, computed {})",
                path.display(),
                snap.sha256,
                recomputed
            )));
        }
        if let Some(pin) = expected_pin
            && recomputed != pin
        {
            return Err(InputError::Invalid(format!(
                "{}: snapshot SHA-256 pin mismatch (expected {pin}, got {recomputed})",
                path.display()
            )));
        }
        Ok(snap)
    }

    /// Write this snapshot as pretty JSON atomically via a temporary sibling file and rename.
    pub fn write_atomic(&self, path: &Path) -> Result<(), InputError> {
        let mut json = serde_json::to_string_pretty(self)
            .map_err(|e| InputError::Invalid(format!("cannot serialise snapshot: {e}")))?;
        json.push('\n');
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("snapshot.spg.json");
        let tmp_name = format!(".{file_name}.tmp.{}", std::process::id());
        let tmp_path = parent.join(tmp_name);
        std::fs::write(&tmp_path, json.as_bytes())
            .map_err(|e| InputError::Io(format!("{}: {e}", tmp_path.display())))?;
        if let Err(e) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(InputError::Io(format!("{}: {e}", path.display())));
        }
        Ok(())
    }
}

fn inspect_surfaces(
    surfaces: &[(Consumer, Surface)],
) -> Result<(&'static str, Option<String>, Option<String>), InputError> {
    match surfaces {
        [(Consumer::TsTypes, s)] => Ok(("typescript", s.package.clone(), s.version.clone())),
        [(Consumer::PyRuntime, rt), (Consumer::PyTyping, ty)] => {
            if rt.package != ty.package || rt.version != ty.version {
                return Err(InputError::Invalid(
                    "snapshot Python runtime and typing surfaces disagree on package/version metadata".into(),
                ));
            }
            Ok(("python", rt.package.clone(), rt.version.clone()))
        }
        _ => Err(InputError::Invalid(
            "snapshot must contain either [ts-types] or [py-runtime, py-typing] surfaces".into(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Pure-Rust FIPS 180-4 SHA-256
// ---------------------------------------------------------------------------

const K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// Compute the FIPS 180-4 SHA-256 digest of `data` as 32 raw bytes.
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut state = H0;
    let bit_len = (data.len() as u64).wrapping_mul(8);

    let (blocks, rem) = data.as_chunks::<64>();
    for block in blocks {
        compress(&mut state, block);
    }

    let mut pad = [0u8; 128];
    pad[..rem.len()].copy_from_slice(rem);
    pad[rem.len()] = 0x80;
    let pad_len = if rem.len() < 56 { 64 } else { 128 };
    pad[pad_len - 8..pad_len].copy_from_slice(&bit_len.to_be_bytes());
    let (pad_blocks, _) = pad[..pad_len].as_chunks::<64>();
    for block in pad_blocks {
        compress(&mut state, block);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute the lowercase 64-character hexadecimal FIPS 180-4 SHA-256 digest of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = sha256_bytes(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
        w[i] = u32::from_be_bytes(*chunk);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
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

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_fips_180_4_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
        let million_a = vec![b'a'; 1_000_000];
        assert_eq!(
            sha256_hex(&million_a),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    #[test]
    fn snapshot_spec_parsing() {
        assert_eq!(parse_snapshot_spec("dir/old").unwrap(), None);
        let (p, pin) = parse_snapshot_spec("snapshot:foo/bar.spg.json").unwrap().unwrap();
        assert_eq!(p, PathBuf::from("foo/bar.spg.json"));
        assert_eq!(pin, None);
        let hex = "A".repeat(64);
        let (p2, pin2) = parse_snapshot_spec(&format!("snapshot:bar.spg.json#sha256={hex}"))
            .unwrap()
            .unwrap();
        assert_eq!(p2, PathBuf::from("bar.spg.json"));
        assert_eq!(pin2, Some("a".repeat(64)));
        assert!(parse_snapshot_spec("snapshot:bar.spg.json#sha256=deadbeef").is_err());
        assert!(parse_snapshot_spec("snapshot:bar.spg.json#other=123").is_err());
    }
}
