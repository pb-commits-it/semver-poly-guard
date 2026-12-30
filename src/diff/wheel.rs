//! Wheel, extension-module and artifact-set comparisons.

use std::collections::BTreeMap;

use crate::finding::{Consumer, Finding, Severity};
use crate::model::{Loc, Surface};
use crate::wheel::{self, Env, Install, WheelFacts};

fn finding(rule: &'static str, severity: Severity, consumer: Consumer, symbol: String, message: String) -> Finding {
    Finding {
        rule,
        severity,
        consumer,
        symbol,
        message,
        witness: None,
        old: None,
        new: None,
        aliases: Vec::new(),
    }
}

fn public(module: &str) -> bool {
    module.split('.').all(|p| !p.starts_with('_'))
}

/// Do two single wheels target an overlapping set of environments?
fn overlapping(a: &WheelFacts, b: &WheelFacts) -> bool {
    let pts = wheel::interpreter_points(&[]);
    wheel::platforms().into_iter().any(|p| {
        pts.iter().any(|(m, patch)| {
            let e = Env {
                minor: *m,
                patch: *patch,
                platform: p.clone(),
            };
            a.tags.iter().any(|t| wheel::tag_ok(t, &e)) && b.tags.iter().any(|t| wheel::tag_ok(t, &e))
        })
    })
}

/// Result of the wheel comparison.
#[derive(Default)]
pub struct WheelDiff {
    /// Findings.
    pub findings: Vec<Finding>,
    /// Notes; any note marks the run incomplete.
    pub notes: Vec<String>,
    /// Modules whose presence depends on the platform and must not be judged from these two wheels.
    pub unjudged_modules: std::collections::BTreeSet<String>,
}

/// Compare wheel facts of two Python surfaces.
pub fn diff(old: &Surface, new: &Surface) -> WheelDiff {
    let mut r = WheelDiff::default();
    let (Some(ow), Some(nw)) = (&old.wheel, &new.wheel) else {
        return r;
    };
    let (out, notes) = (&mut r.findings, &mut r.notes);
    if !ow.artifacts.is_empty() && !nw.artifacts.is_empty() {
        artifact_sets(ow, nw, out, notes);
    }
    if !ow.tags.is_empty() && !nw.tags.is_empty() && !overlapping(ow, nw) {
        notes.push(format!(
            "the two wheels target different environments ({} vs {}); extension modules were not compared",
            ow.filename.as_deref().unwrap_or("OLD"),
            nw.filename.as_deref().unwrap_or("NEW")
        ));
        r.unjudged_modules = ow.extensions.keys().chain(nw.extensions.keys()).cloned().collect();
        return r;
    }
    extensions(ow, nw, new, out, notes);
    if !ow.artifacts.is_empty() && !nw.artifacts.is_empty() {
        per_environment_extensions(ow, nw, new, out, notes);
    }
    if ow.artifacts.is_empty() || nw.artifacts.is_empty() {
        single_requires_python(ow, nw, out, notes);
    }
    r
}

fn extensions(ow: &WheelFacts, nw: &WheelFacts, new: &Surface, out: &mut Vec<Finding>, notes: &mut Vec<String>) {
    // Pure-Python modules of the NEW wheel being compared (not of another wheel of the release).
    let new_python = &nw.python_modules;
    for (m, ob) in &ow.extensions {
        match nw.extensions.get(m) {
            None => {
                if new_python.contains(m) {
                    continue; // replaced by a pure-Python module of the same name
                }
                let imported = new.imported_modules.contains(m);
                let (severity, why) = if public(m) {
                    (Severity::Breaking, format!("`import {m}` fails"))
                } else if imported {
                    (
                        Severity::Breaking,
                        format!("NEW's own code imports `{m}` unconditionally, so importing the package fails"),
                    )
                } else {
                    (
                        Severity::Review,
                        "it is private, and no unconditional import of it was found".to_string(),
                    )
                };
                let mut f = finding(
                    "WHL-EXT-MODULE-MISSING",
                    severity,
                    Consumer::PyBinary,
                    m.clone(),
                    format!("extension module `{m}` ({}) is not in the NEW wheel; {why}", ob.file),
                );
                f.witness = Some(format!("import {m}"));
                f.old = Some(Loc {
                    file: ob.file.clone(),
                    line: 0,
                    col: 0,
                });
                out.push(f);
            }
            Some(nb) if nb.error.is_some() || ob.error.is_some() => {
                // An extension that cannot be read may not be importable either: the result is not certified.
                let (side, b) = if nb.error.is_some() { ("NEW", nb) } else { ("OLD", ob) };
                notes.push(format!(
                    "extension module `{m}` in {side} ({}) could not be read: {}",
                    b.file,
                    b.error.as_deref().unwrap_or("")
                ));
            }
            Some(nb) => {
                let last = m.rsplit('.').next().unwrap_or(m);
                let sym = crate::binary::init_symbol(last);
                if ob.uneven.contains(&sym) || nb.uneven.contains(&sym) {
                    // Some architectures of a universal binary export it and some do not: not comparable as one.
                    notes.push(format!(
                        "extension module `{m}`: only some architectures of a universal binary export `{sym}`"
                    ));
                    continue;
                }
                if ob.exports.contains(&sym) && nb.error.is_none() && !nb.exports.contains(&sym) {
                    let mut f = finding(
                        "WHL-EXT-INIT-MISSING",
                        Severity::Breaking,
                        Consumer::PyBinary,
                        m.clone(),
                        format!(
                            "`{}` no longer exports `{sym}`; CPython cannot initialise `{m}`",
                            nb.file
                        ),
                    );
                    f.witness = Some(format!("import {m}"));
                    out.push(f);
                }
            }
        }
    }
    for (path, ob) in &ow.shared_libs {
        let base = |p: &str| {
            p.rsplit('/')
                .next()
                .unwrap_or(p)
                .split('-')
                .next()
                .unwrap_or(p)
                .to_string()
        };
        let Some(nb) = nw
            .shared_libs
            .iter()
            .find(|(p, _)| base(p) == base(path))
            .map(|(_, b)| b)
        else {
            continue;
        };
        if nb.error.is_some() || ob.error.is_some() {
            continue;
        }
        let removed: Vec<&String> = ob.exports.difference(&nb.exports).collect();
        if !removed.is_empty() {
            let sample: Vec<String> = removed.iter().take(5).map(|s| format!("`{s}`")).collect();
            out.push(finding(
                "WHL-SHARED-EXPORT-REMOVED",
                Severity::Review,
                Consumer::PyBinary,
                path.clone(),
                format!(
                    "bundled library `{}` exports {} fewer symbol(s) ({}{}); only code linking against it directly is affected",
                    nb.file,
                    removed.len(),
                    sample.join(", "),
                    if removed.len() > 5 { ", …" } else { "" }
                ),
            ));
        }
    }
}

/// Compare the extension modules of the wheels each environment installs, for every wheel of the two releases (the
/// representative pair is compared above). Findings name the environments where they apply.
fn per_environment_extensions(
    ow: &WheelFacts,
    nw: &WheelFacts,
    new: &Surface,
    out: &mut Vec<Finding>,
    notes: &mut Vec<String>,
) {
    let specs: Vec<&str> = ow
        .artifacts
        .iter()
        .chain(nw.artifacts.iter())
        .filter_map(|a| a.requires_python.as_deref())
        .collect();
    let pts = wheel::interpreter_points(&specs);
    // The wheels an installer may pick: Requires-Python must admit the interpreter, then the most specific tag wins.
    // Several artifacts can tie for the best tag; any of them may be installed.
    let pick = |arts: &'_ [wheel::Artifact], e: &Env| -> Vec<usize> {
        let scored: Vec<(_, usize)> = arts
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                !a.sdist
                    && a.requires_python
                        .as_deref()
                        .is_none_or(|rp| wheel::requires_python_ok(rp, e.minor, e.patch) != Some(false))
            })
            .filter_map(|(i, a)| {
                a.tags
                    .iter()
                    .filter(|t| wheel::tag_ok(t, e))
                    .map(|t| wheel::tag_preference(t, e.minor))
                    .max()
                    .map(|p| (p, i))
            })
            .collect();
        let Some(best) = scored.iter().map(|(p, _)| *p).max() else {
            return Vec::new();
        };
        scored.into_iter().filter(|(p, _)| *p == best).map(|(_, i)| i).collect()
    };
    let mut pairs: BTreeMap<(Vec<usize>, Vec<usize>), Vec<String>> = BTreeMap::new();
    for p in wheel::platforms_for(&[&ow.artifacts, &nw.artifacts]) {
        for (m, patch) in &pts {
            let e = Env {
                minor: *m,
                patch: *patch,
                platform: p.clone(),
            };
            let (o, n) = (pick(&ow.artifacts, &e), pick(&nw.artifacts, &e));
            if !o.is_empty() && !n.is_empty() {
                pairs.entry((o, n)).or_default().push(e.describe());
            }
        }
    }
    let already: std::collections::BTreeSet<(&'static str, String)> =
        out.iter().map(|f| (f.rule, f.symbol.clone())).collect();
    let mut found: BTreeMap<(&'static str, String), (Finding, Vec<String>)> = BTreeMap::new();
    for ((os, ns_), envs) in pairs {
        // Compare every combination of the wheels that may be installed; a finding is kept only if every
        // combination shows it, and a finding that depends on the installer's choice makes the run incomplete.
        let mut per_pair: Vec<Vec<Finding>> = Vec::new();
        for &o in &os {
            for &n in &ns_ {
                let (oa, na) = (&ow.artifacts[o], &nw.artifacts[n]);
                let of = WheelFacts {
                    filename: Some(oa.filename.clone()),
                    extensions: oa.extensions.clone(),
                    python_modules: oa.python_modules.clone(),
                    ..WheelFacts::default()
                };
                let nf = WheelFacts {
                    filename: Some(na.filename.clone()),
                    extensions: na.extensions.clone(),
                    python_modules: na.python_modules.clone(),
                    ..WheelFacts::default()
                };
                let mut fs = Vec::new();
                let mut nts = Vec::new();
                extensions(&of, &nf, new, &mut fs, &mut nts);
                for note in nts {
                    let note = format!("{note} ({})", na.filename);
                    if !notes.contains(&note) {
                        notes.push(note);
                    }
                }
                per_pair.push(fs);
            }
        }
        let keys = |fs: &Vec<Finding>| -> std::collections::BTreeSet<(&'static str, String)> {
            fs.iter().map(|f| (f.rule, f.symbol.clone())).collect()
        };
        let all: std::collections::BTreeSet<_> = per_pair.iter().flat_map(&keys).collect();
        let common: std::collections::BTreeSet<_> = per_pair
            .iter()
            .map(&keys)
            .reduce(|a, b| a.intersection(&b).cloned().collect())
            .unwrap_or_default();
        for (rule, sym) in all.difference(&common) {
            let note = format!(
                "`{sym}` ({rule}) depends on which of several equally preferred wheels an installer picks on {}",
                envs.first().cloned().unwrap_or_default()
            );
            if !notes.contains(&note) {
                notes.push(note);
            }
        }
        for f in per_pair.into_iter().next().unwrap_or_default() {
            let key = (f.rule, f.symbol.clone());
            if already.contains(&key) || !common.contains(&key) {
                continue;
            }
            let entry = found.entry(key).or_insert_with(|| (f, Vec::new()));
            entry.1.extend(envs.iter().cloned());
        }
    }
    for (_, (mut f, envs)) in found {
        let mut envs = envs;
        envs.sort();
        envs.dedup();
        let shown: Vec<String> = envs.iter().take(6).cloned().collect();
        f.message = format!(
            "{} (on {}{})",
            f.message,
            shown.join(", "),
            if envs.len() > 6 { ", …" } else { "" }
        );
        out.push(f);
    }
}

fn single_requires_python(ow: &WheelFacts, nw: &WheelFacts, out: &mut Vec<Finding>, notes: &mut Vec<String>) {
    let (Some(o), Some(n)) = (&ow.requires_python, &nw.requires_python) else {
        return;
    };
    if o == n {
        return;
    }
    let mut lost = Vec::new();
    for (m, p) in wheel::interpreter_points(&[o, n]) {
        match (wheel::requires_python_ok(o, m, p), wheel::requires_python_ok(n, m, p)) {
            (Some(true), Some(false)) => lost.push(if p == 99 {
                format!("3.{m}.x")
            } else {
                format!("3.{m}.{p}")
            }),
            (None, _) | (_, None) => {
                notes.push(format!("cannot evaluate Requires-Python `{o}` / `{n}`"));
                return;
            }
            _ => {}
        }
    }
    if !lost.is_empty() {
        out.push(finding(
            "WHL-REQUIRES-PYTHON-TIGHTENED",
            Severity::Review,
            Consumer::PyPackaging,
            "Requires-Python".into(),
            format!(
                "Requires-Python changed from `{o}` to `{n}`, excluding {}; compare the whole release (a directory of its artifacts) to decide whether those interpreters lost every installable artifact",
                lost.join(", ")
            ),
        ));
    }
}

fn artifact_sets(ow: &WheelFacts, nw: &WheelFacts, out: &mut Vec<Finding>, notes: &mut Vec<String>) {
    let specs: Vec<&str> = ow
        .artifacts
        .iter()
        .chain(nw.artifacts.iter())
        .filter_map(|a| a.requires_python.as_deref())
        .collect();
    let pts = wheel::interpreter_points(&specs);
    // Group lost environments by cause.
    let mut dropped: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut rp: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut to_build: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let ver = |m: u32, patch: u32| {
        if patch == 99 || patch == 0 {
            format!("3.{m}")
        } else {
            format!("3.{m}.{patch}")
        }
    };
    let mut unknown = false;
    for p in wheel::platforms_for(&[&ow.artifacts, &nw.artifacts]) {
        for (m, patch) in &pts {
            let e = Env {
                minor: *m,
                patch: *patch,
                platform: p.clone(),
            };
            let (o, n) = (wheel::install(&ow.artifacts, &e), wheel::install(&nw.artifacts, &e));
            match (o, n) {
                (Install::Unknown, _) | (_, Install::Unknown) => unknown = true,
                (Install::Binary, Install::None) => {
                    // Is it the interpreter constraint or the platform coverage?
                    let platform_still_built = nw
                        .artifacts
                        .iter()
                        .any(|a| !a.sdist && a.tags.iter().any(|t| wheel::tag_ok(t, &e)));
                    if platform_still_built {
                        rp.entry(p.describe()).or_default().push(ver(*m, *patch));
                    } else {
                        dropped.entry(p.describe()).or_default().push(format!("3.{m}"));
                    }
                }
                (Install::Binary, Install::Build) => to_build.entry(p.describe()).or_default().push(ver(*m, *patch)),
                _ => {}
            }
        }
    }
    if unknown {
        notes.push("some Requires-Python specifiers could not be evaluated; artifact coverage is incomplete".into());
    }
    if !dropped.is_empty() {
        let desc: Vec<String> = dropped
            .iter()
            .map(|(plat, minors)| {
                let mut ms = minors.clone();
                ms.dedup();
                format!("{plat} (CPython {})", ms.join(", "))
            })
            .collect();
        out.push(finding(
            "WHL-PLATFORM-DROPPED",
            Severity::Breaking,
            Consumer::PyPackaging,
            "artifacts".into(),
            format!(
                "no NEW artifact installs on environments OLD's wheels served: {}",
                desc.join("; ")
            ),
        ));
    }
    if !rp.is_empty() {
        out.push(finding(
            "WHL-REQUIRES-PYTHON-TIGHTENED",
            Severity::Breaking,
            Consumer::PyPackaging,
            "Requires-Python".into(),
            format!(
                "NEW's Requires-Python excludes interpreters OLD's wheels installed on, with no other artifact left: {}",
                summarize(&rp)
            ),
        ));
    }
    if !to_build.is_empty() {
        out.push(finding(
            "WHL-NOW-SOURCE-ONLY",
            Severity::Review,
            Consumer::PyPackaging,
            "artifacts".into(),
            format!(
                "environments OLD served with a wheel now need a source build: {}",
                summarize(&to_build)
            ),
        ));
    }
}

fn summarize(v: &BTreeMap<String, Vec<String>>) -> String {
    v.iter()
        .map(|(plat, vers)| {
            let mut vs = vers.clone();
            vs.dedup();
            format!("{plat} (CPython {})", vs.join(", "))
        })
        .collect::<Vec<_>>()
        .join("; ")
}
