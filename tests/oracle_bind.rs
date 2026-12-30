//! Differential test: the call-set comparison and the binder against CPython's own argument binding.
//!
//! The oracle is a real call of a generated function whose body is `pass`, so a `TypeError` can only come from
//! argument binding. (`inspect.Signature.bind` is not used: it disagrees with real calls on positional-only
//! parameters in some CPython releases, in both directions, e.g. 3.12.3 vs 3.12.12.)
//!
//! Random signature pairs are generated deterministically. For every pair, CPython binds every call shape over a
//! small universe of positional counts and keyword sets against both signatures; the brute-force answer to "does
//! every call OLD accepts still bind against NEW?" must equal [`missing_calls`]' verdict, and the binder must agree
//! with CPython on every single call. The interpreter is `$SPG_ORACLE_PYTHON` (set by `scripts/verify.sh` for
//! CPython 3.12 and 3.13), else `python3`.

use std::io::Write;
use std::process::{Command, Stdio};

use semver_poly_guard::calls::{CallShape, EXTRA_KEYWORD, bind, missing_calls};
use semver_poly_guard::model::{Param, ParamKind, Signature};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

const NAMES: [&str; 4] = ["a", "b", "c", "d"];

fn random_sig(rng: &mut Rng) -> Signature {
    let mut pool: Vec<&str> = NAMES.to_vec();
    // shuffle
    for i in (1..pool.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        pool.swap(i, j);
    }
    let count = rng.below(5) as usize;
    let names = &pool[..count];
    let mut params = Vec::new();
    let mut seen_default = false;
    let mut kw_phase = false;
    let varpos_at = if rng.below(3) == 0 {
        Some(rng.below(count as u64 + 1) as usize)
    } else {
        None
    };
    let posonly_upto = if rng.below(3) == 0 {
        rng.below(count as u64 + 1) as usize
    } else {
        0
    };
    for (i, name) in names.iter().enumerate() {
        if varpos_at == Some(i) && !kw_phase {
            params.push(Param {
                name: "args".into(),
                kind: ParamKind::VarPos,
                optional: true,
                ty: None,
            });
            kw_phase = true;
        } else if !kw_phase && rng.below(6) == 0 {
            kw_phase = true; // bare `*`
        }
        let kind = if kw_phase {
            ParamKind::KwOnly
        } else if i < posonly_upto {
            ParamKind::PosOnly
        } else {
            ParamKind::PosOrKw
        };
        let optional = if kind == ParamKind::KwOnly {
            rng.below(2) == 0
        } else if seen_default {
            true
        } else {
            let o = rng.below(2) == 0;
            seen_default |= o;
            o
        };
        params.push(Param {
            name: (*name).into(),
            kind,
            optional,
            ty: None,
        });
    }
    if varpos_at == Some(count) && !kw_phase {
        params.push(Param {
            name: "args".into(),
            kind: ParamKind::VarPos,
            optional: true,
            ty: None,
        });
    }
    if rng.below(3) == 0 {
        params.push(Param {
            name: "kw".into(),
            kind: ParamKind::VarKw,
            optional: true,
            ty: None,
        });
    }
    Signature {
        params,
        ..Signature::default()
    }
}

fn python_def(sig: &Signature, fname: &str) -> String {
    let mut parts = Vec::new();
    let mut posonly_done = false;
    let mut star_done = false;
    let has_posonly = sig.params.iter().any(|p| p.kind == ParamKind::PosOnly);
    for p in &sig.params {
        if has_posonly && !posonly_done && p.kind != ParamKind::PosOnly {
            parts.push("/".to_string());
            posonly_done = true;
        }
        match p.kind {
            ParamKind::VarPos => {
                parts.push(format!("*{}", p.name));
                star_done = true;
            }
            ParamKind::VarKw => parts.push(format!("**{}", p.name)),
            ParamKind::KwOnly => {
                if !star_done {
                    parts.push("*".to_string());
                    star_done = true;
                }
                parts.push(if p.optional {
                    format!("{}=0", p.name)
                } else {
                    p.name.clone()
                });
            }
            _ => parts.push(if p.optional {
                format!("{}=0", p.name)
            } else {
                p.name.clone()
            }),
        }
    }
    if has_posonly && !posonly_done {
        parts.push("/".to_string());
    }
    format!("def {fname}({}): pass", parts.join(", "))
}

fn shapes() -> Vec<CallShape> {
    let universe: Vec<&str> = NAMES.iter().copied().chain(std::iter::once(EXTRA_KEYWORD)).collect();
    let mut out = Vec::new();
    for p in 0..=6 {
        for mask in 0u32..(1 << universe.len()) {
            let keywords = universe
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << i) != 0)
                .map(|(_, n)| (*n).to_string())
                .collect();
            out.push(CallShape {
                positional: p,
                keywords,
            });
        }
    }
    out
}

#[test]
fn comparison_and_binder_match_cpython() {
    let python = std::env::var("SPG_ORACLE_PYTHON").unwrap_or_else(|_| "python3".into());
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    let pairs: Vec<(Signature, Signature)> = (0..1500)
        .map(|_| (random_sig(&mut rng), random_sig(&mut rng)))
        .collect();
    let calls = shapes();
    let mut script = String::from("import sys\nshapes = [\n");
    for c in &calls {
        script.push_str(&format!("  ({}, {:?}),\n", c.positional, c.keywords));
    }
    script.push_str("]\ndef binds(f, p, ks):\n  try:\n    f(*range(p), **{k: 0 for k in ks})\n    return '1'\n  except TypeError:\n    return '0'\n");
    script.push_str("sigs = []\n");
    for (i, (o, n)) in pairs.iter().enumerate() {
        script.push_str(&python_def(o, &format!("o{i}")));
        script.push('\n');
        script.push_str(&python_def(n, &format!("n{i}")));
        script.push('\n');
        script.push_str(&format!("sigs.append((o{i}, n{i}))\n"));
    }
    script.push_str("out = sys.stdout\nfor o, n in sigs:\n  out.write(''.join(binds(o, p, ks) for p, ks in shapes) + ' ' + ''.join(binds(n, p, ks) for p, ks in shapes) + '\\n')\n");
    if let Ok(path) = std::env::var("SPG_ORACLE_DUMP") {
        std::fs::write(path, &script).unwrap();
    }
    let mut child = Command::new(&python)
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("cannot run {python}: {e} (set SPG_ORACLE_PYTHON)"));
    child.stdin.take().unwrap().write_all(script.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), pairs.len());
    let mut excluded = 0;
    for (i, ((o, n), line)) in pairs.iter().zip(lines).enumerate() {
        let (ob, nb) = line.split_once(' ').unwrap();
        for (j, c) in calls.iter().enumerate() {
            let py_o = ob.as_bytes()[j] == b'1';
            let py_n = nb.as_bytes()[j] == b'1';
            assert_eq!(
                bind(o, c).is_ok(),
                py_o,
                "pair {i} OLD {} call {c:?}",
                python_def(o, "f")
            );
            assert_eq!(
                bind(n, c).is_ok(),
                py_n,
                "pair {i} NEW {} call {c:?}",
                python_def(n, "f")
            );
        }
        let brute_included = ob.bytes().zip(nb.bytes()).all(|(x, y)| !(x == b'1' && y == b'0'));
        let ours = missing_calls(o, n);
        assert_eq!(
            ours.is_empty(),
            brute_included,
            "pair {i}: OLD {} NEW {} ours {ours:?}",
            python_def(o, "f"),
            python_def(n, "f")
        );
        if !brute_included {
            excluded += 1;
        }
    }
    // The generator must exercise both outcomes substantially.
    assert!(
        excluded > 300 && excluded < 1400,
        "{excluded} of {} pairs not included",
        pairs.len()
    );
}
