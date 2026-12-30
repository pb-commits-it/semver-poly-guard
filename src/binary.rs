//! Exported symbols of ELF, Mach-O and PE shared objects (extension modules and bundled libraries).

use std::collections::BTreeSet;

use goblin::Object;
use goblin::elf::sym::{STB_GLOBAL, STB_WEAK, STV_DEFAULT, STV_PROTECTED};
use goblin::mach::Mach;
use serde::{Deserialize, Serialize};

/// Binary container format.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Format {
    /// ELF (Linux).
    Elf,
    /// Mach-O (macOS), thin or universal.
    MachO,
    /// PE/COFF (Windows).
    Pe,
}

/// The dynamic exports of one binary.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Exports {
    /// Format.
    pub format: Format,
    /// Exported symbol names, normalised (Mach-O's leading underscore removed; ELF version as `name@VERSION`
    /// when the symbol has a non-base version definition).
    pub names: BTreeSet<String>,
    /// Universal Mach-O: symbols exported by some architectures but not all (not in `names`).
    pub uneven: BTreeSet<String>,
}

/// Parse the export table of a shared object. Errors are descriptions, never panics.
pub fn exports(bytes: &[u8]) -> Result<Exports, String> {
    match Object::parse(bytes).map_err(|e| format!("not a readable binary: {e}"))? {
        Object::Elf(elf) => {
            let mut names = BTreeSet::new();
            let versions: Vec<Option<String>> = match (&elf.versym, &elf.verdef) {
                (Some(vs), Some(vd)) => {
                    // Map version index -> name from the version definitions.
                    let mut by_index = std::collections::BTreeMap::new();
                    for d in vd.iter() {
                        if let Some(aux) = d.iter().next()
                            && let Some(n) = elf.dynstrtab.get_at(aux.vda_name)
                        {
                            by_index.insert(d.vd_ndx, n.to_string());
                        }
                    }
                    vs.iter()
                        .map(|v| {
                            let idx = v.vs_val & 0x7fff;
                            if idx > 1 { by_index.get(&idx).cloned() } else { None }
                        })
                        .collect()
                }
                _ => Vec::new(),
            };
            for (i, sym) in elf.dynsyms.iter().enumerate() {
                let bind = sym.st_bind();
                let vis = sym.st_visibility();
                if sym.st_shndx == 0 || !(bind == STB_GLOBAL || bind == STB_WEAK) {
                    continue;
                }
                if vis != STV_DEFAULT && vis != STV_PROTECTED {
                    continue;
                }
                let Some(name) = elf.dynstrtab.get_at(sym.st_name) else {
                    continue;
                };
                if name.is_empty() {
                    continue;
                }
                match versions.get(i).cloned().flatten() {
                    Some(v) if v != name => names.insert(format!("{name}@{v}")),
                    _ => names.insert(name.to_string()),
                };
            }
            Ok(Exports {
                format: Format::Elf,
                names,
                uneven: BTreeSet::new(),
            })
        }
        Object::Mach(mach) => {
            let trie = |m: &goblin::mach::MachO| -> Result<BTreeSet<String>, String> {
                Ok(m.exports()
                    .map_err(|e| format!("unreadable Mach-O export trie: {e}"))?
                    .into_iter()
                    .map(|e| e.name.strip_prefix('_').unwrap_or(&e.name).to_string())
                    .collect())
            };
            let (names, uneven) = match mach {
                Mach::Binary(m) => (trie(&m)?, BTreeSet::new()),
                Mach::Fat(fat) => {
                    // Universal binary: a symbol counts as exported only if every architecture exports it; symbols
                    // that only some architectures export are kept apart so a comparison can tell.
                    let mut all: Option<BTreeSet<String>> = None;
                    let mut any: BTreeSet<String> = BTreeSet::new();
                    for i in 0..fat.narches {
                        match fat.get(i) {
                            Ok(goblin::mach::SingleArch::MachO(m)) => {
                                let names = trie(&m)?;
                                any.extend(names.iter().cloned());
                                all = Some(match all {
                                    None => names,
                                    Some(prev) => prev.intersection(&names).cloned().collect(),
                                });
                            }
                            _ => return Err(format!("universal binary: architecture {i} is unreadable")),
                        }
                    }
                    let all = all.ok_or_else(|| "universal binary without architectures".to_string())?;
                    let uneven = any.difference(&all).cloned().collect();
                    (all, uneven)
                }
            };
            Ok(Exports {
                format: Format::MachO,
                names,
                uneven,
            })
        }
        Object::PE(pe) => Ok(Exports {
            format: Format::Pe,
            uneven: BTreeSet::new(),
            names: pe.exports.iter().filter_map(|e| e.name.map(str::to_string)).collect(),
        }),
        _ => Err("unsupported binary format".into()),
    }
}

/// The `PyInit_*` symbol CPython looks up for an extension module named `last` (PEP 489: non-ASCII names use
/// `PyInitU_` with the punycode-encoded name).
pub fn init_symbol(last: &str) -> String {
    if last.is_ascii() {
        format!("PyInit_{last}")
    } else {
        format!("PyInitU_{}", punycode(last).replace('-', "_"))
    }
}

/// RFC 3492 punycode encoding (only used for non-ASCII extension-module names).
fn punycode(input: &str) -> String {
    const BASE: u32 = 36;
    const TMIN: u32 = 1;
    const TMAX: u32 = 26;
    let adapt = |mut delta: u32, num: u32, first: bool| -> u32 {
        delta = if first { delta / 700 } else { delta / 2 };
        delta += delta / num;
        let mut k = 0;
        while delta > ((BASE - TMIN) * TMAX) / 2 {
            delta /= BASE - TMIN;
            k += BASE;
        }
        k + (BASE - TMIN + 1) * delta / (delta + 38)
    };
    let digit = |d: u32| -> char {
        if d < 26 {
            char::from(b'a' + d as u8)
        } else {
            char::from(b'0' + (d - 26) as u8)
        }
    };
    let chars: Vec<u32> = input.chars().map(u32::from).collect();
    let mut out: String = input.chars().filter(char::is_ascii).collect();
    let basic = out.len() as u32;
    let mut h = basic;
    if basic > 0 {
        out.push('-');
    }
    let (mut n, mut delta, mut bias) = (128u32, 0u32, 72u32);
    while (h as usize) < chars.len() {
        let m = chars.iter().copied().filter(|&c| c >= n).min().unwrap_or(n);
        delta = delta.saturating_add((m - n).saturating_mul(h + 1));
        n = m;
        for &c in &chars {
            if c < n {
                delta = delta.saturating_add(1);
            }
            if c == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    out.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                out.push(digit(q));
                bias = adapt(delta, h + 1, h == basic);
                delta = 0;
                h += 1;
            }
        }
        delta += 1;
        n += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!("{}/tests/fixtures/binaries/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn elf_exports_skip_hidden_and_undefined() {
        let e = exports(&fixture("elf-x86_64-v1.so")).unwrap();
        assert_eq!(e.format, Format::Elf);
        assert!(e.names.contains("PyInit__ext"));
        assert!(e.names.contains("ext_api_b"));
        assert!(!e.names.contains("hidden"));
        let e2 = exports(&fixture("elf-x86_64-v2.so")).unwrap();
        assert!(!e2.names.contains("PyInit__ext"));
    }

    #[test]
    fn macho_and_pe_exports() {
        let m = exports(&fixture("macho-arm64-speedups.so")).unwrap();
        assert_eq!(m.format, Format::MachO);
        assert!(m.names.contains("PyInit__speedups"), "{:?}", m.names);
        let p = exports(&fixture("pe-amd64-speedups.pyd")).unwrap();
        assert_eq!(p.format, Format::Pe);
        assert!(p.names.contains("PyInit__speedups"), "{:?}", p.names);
    }

    #[test]
    fn garbage_is_an_error_not_a_panic() {
        assert!(exports(b"not a binary at all").is_err());
        assert!(exports(&[0x7f, b'E', b'L', b'F', 2, 1, 1, 0]).is_err());
        let mut truncated = fixture("elf-x86_64-v1.so");
        truncated.truncate(200);
        let _ = exports(&truncated);
    }

    #[test]
    fn non_ascii_init_names_use_punycode() {
        assert_eq!(init_symbol("spam"), "PyInit_spam");
        // PEP 489 example: "lančmít" -> PyInitU_lanmt_2sa6t
        assert_eq!(init_symbol("lančmít"), "PyInitU_lanmt_2sa6t");
    }
}
