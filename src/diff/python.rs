//! Python surface comparison.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::rc::Rc;

use super::pycall::{self, Callee};
use super::pytypes;
use crate::assign::ComparisonBudget;
use crate::finding::{Consumer, Finding, Severity};
use crate::model::*;
use crate::python::conds;

/// Findings plus whole-comparison budget / diff-time truncation status for a Python surface diff.
pub struct DiffOutput {
    /// Emitted findings.
    pub findings: Vec<Finding>,
    /// True if the whole-comparison assignability work budget was exhausted.
    pub budget_exhausted: bool,
    /// True if a differing or one-sided truncated annotation was encountered during diffing.
    pub truncated_incomplete: bool,
}

/// Compare two Python surfaces of the same consumer kind.
pub fn diff(old: &Surface, new: &Surface, consumer: Consumer) -> Vec<Finding> {
    diff_checked(old, new, consumer).findings
}

/// Compare two Python surfaces, also reporting assignability budget exhaustion and diff-time truncation.
pub fn diff_checked(old: &Surface, new: &Surface, consumer: Consumer) -> DiffOutput {
    let mut out = Vec::new();
    let cx = DiffCx {
        old,
        new,
        public_old: old
            .modules
            .values()
            .flat_map(|m| m.exports.values())
            .filter(|i| matches!(i.kind, ItemKind::Class(_)))
            .map(|i| i.canonical.clone())
            .collect(),
        budget: Rc::new(ComparisonBudget::default()),
        truncated_incomplete: Rc::new(Cell::new(false)),
    };
    let mut compared: BTreeSet<(String, String)> = BTreeSet::new();
    // Each declaration is compared once, under its preferred public name: the defining path when it is public,
    // else the shortest re-export.
    let mut preferred: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    let mut aliases: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    for (path, m) in &old.modules {
        for (name, item) in &m.exports {
            let sym = format!("{path}.{name}");
            let better = |cur: &String| {
                // Users know a declaration by its shortest public name (`flask.Flask`, not `flask.app.Flask`).
                let key = |s: &str| (s.matches('.').count(), s.len(), s != item.canonical);
                key(&sym) < key(cur)
            };
            aliases.entry(item.canonical.clone()).or_default().push(sym.clone());
            match preferred.get(&item.canonical) {
                Some(cur) if !better(cur) => {}
                _ => {
                    preferred.insert(item.canonical.clone(), sym);
                }
            }
        }
    }
    for (path, om) in &old.modules {
        let Some(nm) = new.modules.get(path) else {
            out.push(Finding {
                rule: "PY-REMOVED-MODULE",
                severity: Severity::Breaking,
                consumer,
                symbol: path.clone(),
                message: format!("public module `{path}` no longer exists"),
                witness: Some(format!("import {path}")),
                old: Some(Loc {
                    file: om.file.clone(),
                    line: 1,
                    col: 1,
                }),
                new: None,
                aliases: Vec::new(),
            });
            continue;
        };
        diff_module(&cx, om, nm, consumer, &mut compared, (&preferred, &aliases), &mut out);
    }
    for (path, nm) in &new.modules {
        if !old.modules.contains_key(path) {
            out.push(Finding {
                rule: "PY-ADDED",
                severity: Severity::Additive,
                consumer,
                symbol: path.clone(),
                message: format!("new public module `{path}`"),
                witness: None,
                old: None,
                new: Some(Loc {
                    file: nm.file.clone(),
                    line: 1,
                    col: 1,
                }),
                aliases: Vec::new(),
            });
        }
    }
    DiffOutput {
        findings: out,
        budget_exhausted: cx.budget.is_exhausted(),
        truncated_incomplete: cx.truncated_incomplete.get(),
    }
}

fn loc_opt(l: &Loc) -> Option<Loc> {
    if l.file.is_empty() { None } else { Some(l.clone()) }
}

/// Context shared by a comparison.
struct DiffCx<'a> {
    old: &'a Surface,
    new: &'a Surface,
    /// Canonical paths of classes that OLD exports publicly (and that are therefore compared themselves).
    public_old: BTreeSet<String>,
    budget: Rc<ComparisonBudget>,
    truncated_incomplete: Rc<Cell<bool>>,
}

impl DiffCx<'_> {
    fn types(&self) -> pytypes::TypeCx<'_> {
        pytypes::TypeCx {
            old: self.old,
            new: self.new,
            budget: self.budget.clone(),
            truncated_incomplete: self.truncated_incomplete.clone(),
        }
    }

    /// Untyped call comparison plus, on the typing surface, typed comparison.
    fn callables(&self, callee: &Callee<'_>, of: &Callable, nf: &Callable, out: &mut Vec<Finding>) {
        let overloaded = of.sigs.len() > 1 || nf.sigs.len() > 1;
        if !(callee.consumer == Consumer::PyTyping && overloaded) {
            out.extend(pycall::compare(callee, of, nf));
        }
        if callee.consumer == Consumer::PyTyping {
            out.extend(pytypes::compare_callable(
                &self.types(),
                callee.symbol,
                callee.display,
                of,
                nf,
                (callee.old.clone(), callee.new.clone()),
            ));
        }
    }

    /// Is a change on class `c` already reported at a public ancestor `p` present in both MROs?
    fn covered(&self, oc: &Class, nc: &Class, pred: impl Fn(&Class) -> bool) -> bool {
        oc.mro.iter().filter(|p| nc.mro.contains(p)).any(|p| {
            self.public_old.contains(p)
                && matches!(self.old.decls.get(p), Some(Item { kind: ItemKind::Class(pc), .. }) if pred(pc))
        })
    }
}

fn diff_module(
    cx: &DiffCx<'_>,
    om: &Module,
    nm: &Module,
    consumer: Consumer,
    compared: &mut BTreeSet<(String, String)>,
    names: (
        &std::collections::BTreeMap<String, String>,
        &std::collections::BTreeMap<String, Vec<String>>,
    ),
    out: &mut Vec<Finding>,
) {
    let (preferred, aliases) = names;
    let m = &om.path;
    // A module that now raises when imported has, in those configurations, no API at all.
    let newly_certain = nm.raises.certain & !om.raises.possible & conds::ALL;
    let newly_possible = nm.raises.possible & !om.raises.possible & conds::ALL;
    if newly_certain != 0 || newly_possible != 0 {
        let definite = newly_certain != 0;
        out.push(Finding {
            rule: "PY-MODULE-RAISES-ON-IMPORT",
            severity: if definite { Severity::Breaking } else { Severity::Review },
            consumer,
            symbol: m.clone(),
            message: if definite {
                format!(
                    "importing `{m}` now always raises{}",
                    if newly_certain == conds::ALL { String::new() } else { format!(" on {}", conds::describe(newly_certain)) }
                )
            } else {
                format!("importing `{m}` may now raise (a module-level `raise` is reachable, for example when an optional dependency is missing)")
            },
            witness: Some(format!("import {m}")),
            old: None,
            new: Some(Loc { file: nm.file.clone(), line: 1, col: 1 }),
            aliases: Vec::new(),
        });
        if definite && newly_certain == conds::ALL {
            return;
        }
    }
    for (name, oi) in &om.exports {
        let symbol = format!("{m}.{name}");
        let witness = Some(format!("from {m} import {name}"));
        let what = oi.kind.describe();
        match nm.exports.get(name) {
            None => {
                if oi.origin == Origin::AllOnly && !om.dynamic_getattr {
                    // Listed in OLD's `__all__` but never bound: `from m import *` already failed in OLD.
                    continue;
                }
                let (severity, message) = if nm.dynamic_getattr {
                    (
                        Severity::Review,
                        format!(
                            "`{name}` is no longer bound in `{m}`; NEW defines a module `__getattr__` that may still provide it"
                        ),
                    )
                } else if nm.open {
                    (
                        Severity::Review,
                        format!("`{name}` is no longer bound in `{m}`, but NEW's names cannot be fully determined"),
                    )
                } else if oi.origin == Origin::InternalImport
                    && !om.file.ends_with("__init__.py")
                    && !om.file.ends_with("__init__.pyi")
                    && !om.all.as_ref().is_some_and(|a| a.contains(name))
                {
                    // PEP 8: imported names are implementation details unless the module is a package `__init__`
                    // that exposes its submodules, or lists them in `__all__`.
                    (
                        Severity::Review,
                        format!(
                            "`{name}` was only imported into `{m}` (from `{}`), not defined or listed in `__all__` there; it is gone",
                            oi.canonical
                        ),
                    )
                } else if oi.origin == Origin::InternalImport && om.all.as_ref().is_some_and(|a| !a.contains(name)) {
                    (
                        Severity::Review,
                        format!("`{name}` was imported into `{m}` but not listed in its `__all__`; it is gone"),
                    )
                } else if oi.origin == Origin::ExternalImport {
                    (
                        Severity::Review,
                        format!(
                            "`{name}` (imported from outside the distribution as `{}`) is no longer reachable from `{m}`",
                            oi.canonical
                        ),
                    )
                } else if oi.origin == Origin::AllOnly {
                    (
                        Severity::Review,
                        format!(
                            "`{name}` was listed in OLD's `__all__` and served by its `__getattr__`; it is gone from `{m}`"
                        ),
                    )
                } else if oi.avail.certain == 0 {
                    (
                        Severity::Review,
                        format!("{what} `{name}` was bound only on some code paths in `{m}` and is gone in NEW"),
                    )
                } else {
                    let scope = if oi.avail.certain == conds::ALL {
                        String::new()
                    } else {
                        format!(" (it was always bound on {})", conds::describe(oi.avail.certain))
                    };
                    (
                        Severity::Breaking,
                        format!("{what} `{name}` is no longer importable from `{m}`{scope}"),
                    )
                };
                out.push(Finding {
                    rule: "PY-REMOVED-EXPORT",
                    severity,
                    consumer,
                    symbol,
                    message,
                    witness,
                    old: loc_opt(&oi.loc),
                    new: None,
                    aliases: Vec::new(),
                });
            }
            Some(ni) => {
                // Present, but no longer bound on some configurations where it always was.
                let lost = oi.avail.certain & !ni.avail.possible & conds::ALL;
                if lost != 0 && !nm.dynamic_getattr && !nm.open {
                    out.push(Finding {
                        rule: "PY-REMOVED-EXPORT",
                        severity: Severity::Breaking,
                        consumer,
                        symbol: symbol.clone(),
                        message: format!(
                            "{what} `{name}` is no longer bound in `{m}` on {}",
                            conds::describe(lost)
                        ),
                        witness,
                        old: loc_opt(&oi.loc),
                        new: loc_opt(&ni.loc),
                        aliases: Vec::new(),
                    });
                }
                // Compare each declaration once, however many modules re-export it, under its preferred name.
                if preferred.get(&oi.canonical).is_some_and(|p| {
                    *p != symbol
                        && p.rsplit_once('.')
                            .is_some_and(|(pm, _)| cx.new.modules.contains_key(pm))
                }) && ni.canonical == oi.canonical
                {
                    continue;
                }
                if !compared.insert((oi.canonical.clone(), ni.canonical.clone())) {
                    continue;
                }
                let start = out.len();
                diff_item(cx, &symbol, oi, ni, consumer, out);
                if let Some(all) = aliases.get(&oi.canonical) {
                    for f in &mut out[start..] {
                        if let Some(suffix) = f.symbol.strip_prefix(symbol.as_str()) {
                            f.aliases = all
                                .iter()
                                .filter(|a| **a != symbol)
                                .map(|a| format!("{a}{suffix}"))
                                .collect();
                        }
                    }
                }
            }
        }
    }
    for (name, ni) in &nm.exports {
        if !om.exports.contains_key(name) && ni.origin != Origin::ExternalImport && ni.origin != Origin::AllOnly {
            out.push(Finding {
                rule: "PY-ADDED",
                severity: Severity::Additive,
                consumer,
                symbol: format!("{m}.{name}"),
                message: format!("new public {} `{name}` in `{m}`", ni.kind.describe()),
                witness: None,
                old: None,
                new: loc_opt(&ni.loc),
                aliases: Vec::new(),
            });
        }
    }
}

fn callable_kind(k: &ItemKind) -> bool {
    matches!(k, ItemKind::Function(_) | ItemKind::Class(_))
}

fn diff_item(cx: &DiffCx<'_>, symbol: &str, oi: &Item, ni: &Item, consumer: Consumer, out: &mut Vec<Finding>) {
    match (&oi.kind, &ni.kind) {
        (ItemKind::Function(of), ItemKind::Function(nf)) => {
            let callee = Callee {
                symbol,
                display: symbol,
                consumer,
                old: loc_opt(&oi.loc),
                new: loc_opt(&ni.loc),
            };
            cx.callables(&callee, of, nf, out);
        }
        (ItemKind::Variable { ty: Some(ot), .. }, ItemKind::Variable { ty: Some(nt), .. })
            if consumer == Consumer::PyTyping =>
        {
            out.extend(pytypes::compare_attribute(
                &cx.types(),
                symbol,
                symbol,
                ot,
                nt,
                true,
                (loc_opt(&oi.loc), loc_opt(&ni.loc)),
            ));
        }
        (ItemKind::Class(oc), ItemKind::Class(nc)) => {
            diff_class(
                cx,
                symbol,
                &oi.canonical,
                oc,
                nc,
                consumer,
                loc_opt(&oi.loc),
                loc_opt(&ni.loc),
                0,
                out,
            );
        }
        (ItemKind::Class(oc), nk) if !matches!(nk, ItemKind::External(_)) => {
            let callable_now = matches!(nk, ItemKind::Function(_));
            out.push(Finding {
                rule: "PY-KIND-CHANGED",
                severity: if matches!(nk, ItemKind::Variable { .. }) {
                    Severity::Review
                } else {
                    Severity::Breaking
                },
                consumer,
                symbol: symbol.to_string(),
                message: format!(
                    "`{symbol}` changed from a {} to a {}{}",
                    oc.kind.describe(),
                    nk.describe(),
                    if callable_now {
                        "; `isinstance` checks, subclassing and annotations break"
                    } else {
                        ""
                    }
                ),
                witness: Some(format!("isinstance(x, {symbol})")),
                old: loc_opt(&oi.loc),
                new: loc_opt(&ni.loc),
                aliases: Vec::new(),
            });
        }
        (ItemKind::Function(_), nk) if !callable_kind(nk) && !matches!(nk, ItemKind::External(_)) => {
            out.push(Finding {
                rule: "PY-KIND-CHANGED",
                severity: if matches!(nk, ItemKind::Variable { .. }) {
                    Severity::Review
                } else {
                    Severity::Breaking
                },
                consumer,
                symbol: symbol.to_string(),
                message: format!("`{symbol}` changed from a function to a {}", nk.describe()),
                witness: Some(format!("{symbol}(...)")),
                old: loc_opt(&oi.loc),
                new: loc_opt(&ni.loc),
                aliases: Vec::new(),
            });
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn member_finding(
    rule: &'static str,
    severity: Severity,
    consumer: Consumer,
    symbol: String,
    message: String,
    witness: Option<String>,
    old: Option<Loc>,
    new: Option<Loc>,
) -> Finding {
    Finding {
        rule,
        severity,
        consumer,
        symbol,
        message,
        witness,
        old,
        new,
        aliases: Vec::new(),
    }
}

fn binding_name(b: MethodKind) -> &'static str {
    match b {
        MethodKind::Instance => "an instance method",
        MethodKind::Class => "a classmethod",
        MethodKind::Static => "a staticmethod",
    }
}

/// How a member is used, for witnesses.
fn access(class: &str, name: &str, m: &MemberKind) -> String {
    match m {
        MemberKind::Method { binding, .. } if *binding != MethodKind::Instance => format!("{class}.{name}(...)"),
        MemberKind::Method { .. } => format!("<{class} instance>.{name}(...)"),
        MemberKind::EnumMember { .. } | MemberKind::Class(_) => format!("{class}.{name}"),
        MemberKind::Attribute { is_static: true, .. } => format!("{class}.{name}"),
        MemberKind::Attribute { .. } => format!("<{class} instance>.{name}"),
    }
}

#[allow(clippy::too_many_arguments)]
fn diff_class(
    cx: &DiffCx<'_>,
    symbol: &str,
    canonical: &str,
    oc: &Class,
    nc: &Class,
    consumer: Consumer,
    old_loc: Option<Loc>,
    new_loc: Option<Loc>,
    depth: usize,
    out: &mut Vec<Finding>,
) {
    if depth > 16 {
        return;
    }
    // Bases: isinstance/issubclass/except clauses against a removed ancestor break.
    for anc in &oc.mro {
        if !nc.mro.contains(anc) && !cx.covered(oc, nc, |pc| pc.mro.contains(anc)) {
            out.push(member_finding(
                "PY-BASE-REMOVED",
                Severity::Breaking,
                consumer,
                symbol.to_string(),
                format!("`{symbol}` no longer derives from `{anc}`"),
                Some(format!("issubclass({symbol}, {anc})")),
                old_loc.clone(),
                new_loc.clone(),
            ));
        }
    }
    // Constructor.
    let ctor_inherited = oc.ctor_owner != canonical && cx.covered(oc, nc, |pc| pc.ctor_owner == oc.ctor_owner);
    if oc.kind != ClassKind::Enum
        && oc.kind != ClassKind::TypedDict
        && oc.kind != ClassKind::Protocol
        && !ctor_inherited
    {
        match (&oc.ctor, &nc.ctor) {
            (Some(o), Some(n)) => {
                let callee = Callee {
                    symbol,
                    display: symbol,
                    consumer,
                    old: o.sigs.first().map(|s| s.loc.clone()).filter(|l| !l.file.is_empty()),
                    new: n.sigs.first().map(|s| s.loc.clone()).filter(|l| !l.file.is_empty()),
                };
                for mut f in pycall::compare(&callee, o, n) {
                    f.message = format!("constructor: {}", f.message);
                    out.push(f);
                }
            }
            (Some(_), None) if nc.external_base => out.push(member_finding(
                "PY-PARAM-REMOVED",
                Severity::Review,
                consumer,
                symbol.to_string(),
                format!("the constructor of `{symbol}` is now inherited from outside the distribution and cannot be compared"),
                None,
                old_loc.clone(),
                new_loc.clone(),
            )),
            _ => {}
        }
    }
    // TypedDict keys and Protocol members are not runtime attributes users access.
    let structural = matches!(oc.kind, ClassKind::TypedDict | ClassKind::Protocol);
    if structural && consumer == Consumer::PyRuntime {
        return;
    }
    if structural {
        structural_changes(cx, symbol, canonical, oc, nc, out);
    }
    for (name, om) in &oc.members {
        let msym = format!("{symbol}.{name}");
        if om.owner != canonical && cx.covered(oc, nc, |pc| pc.members.contains_key(name)) {
            continue;
        }
        let Some(nm) = nc.members.get(name) else {
            let (rule, what) = match om.kind {
                MemberKind::EnumMember { .. } => ("PY-ENUM-MEMBER-REMOVED", "enum member"),
                _ => ("PY-REMOVED-MEMBER", om.kind.describe()),
            };
            let declared_only = matches!(
                om.kind,
                MemberKind::Attribute {
                    declared_only: true,
                    ..
                }
            );
            let (severity, why) = if nc.open {
                (
                    Severity::Review,
                    " (NEW inherits from outside the distribution or defines `__getattr__`, so it may still resolve)",
                )
            } else if declared_only {
                (Severity::Review, " (OLD only declared it by annotation)")
            } else {
                (Severity::Breaking, "")
            };
            out.push(member_finding(
                rule,
                severity,
                consumer,
                msym,
                format!("{what} `{name}` was removed from `{symbol}`{why}"),
                Some(access(symbol, name, &om.kind)),
                Some(om.loc.clone()).filter(|l| !l.file.is_empty()),
                None,
            ));
            continue;
        };
        let (ol, nl) = (
            Some(om.loc.clone()).filter(|l| !l.file.is_empty()),
            Some(nm.loc.clone()).filter(|l| !l.file.is_empty()),
        );
        match (&om.kind, &nm.kind) {
            (
                MemberKind::Method {
                    callable: of,
                    binding: ob,
                    ..
                },
                MemberKind::Method {
                    callable: nf,
                    binding: nb,
                    ..
                },
            ) => {
                if ob != nb {
                    let both_bind_like = !(*ob == MethodKind::Instance) && *nb == MethodKind::Instance;
                    out.push(member_finding(
                        "PY-KIND-CHANGED",
                        if both_bind_like {
                            Severity::Breaking
                        } else {
                            Severity::Review
                        },
                        consumer,
                        msym.clone(),
                        format!("`{msym}` changed from {} to {}", binding_name(*ob), binding_name(*nb)),
                        Some(access(symbol, name, &om.kind)),
                        ol.clone(),
                        nl.clone(),
                    ));
                }
                let display = match nb {
                    MethodKind::Instance => format!("<{symbol} instance>.{name}"),
                    _ => format!("{symbol}.{name}"),
                };
                let callee = Callee {
                    symbol: &msym,
                    display: &display,
                    consumer,
                    old: ol,
                    new: nl,
                };
                cx.callables(&callee, of, nf, out);
            }
            (
                MemberKind::Attribute {
                    readonly: false,
                    property: op,
                    ..
                },
                MemberKind::Attribute { readonly: true, .. },
            ) => {
                out.push(member_finding(
                    "PY-ATTR-NOW-READONLY",
                    Severity::Breaking,
                    consumer,
                    msym.clone(),
                    format!(
                        "`{name}` on `{symbol}` can no longer be assigned{}",
                        if *op {
                            " (its property lost its setter)"
                        } else {
                            " (it became a read-only property)"
                        }
                    ),
                    Some(format!("{} = <value>", access(symbol, name, &om.kind))),
                    ol,
                    nl,
                ));
            }
            (
                MemberKind::Attribute {
                    ty: Some(ot),
                    readonly: or,
                    ..
                },
                MemberKind::Attribute {
                    ty: Some(nt),
                    readonly: nr,
                    ..
                },
            ) if consumer == Consumer::PyTyping => {
                out.extend(pytypes::compare_attribute(
                    &cx.types(),
                    &msym,
                    &access(symbol, name, &om.kind),
                    ot,
                    nt,
                    *or || *nr,
                    (ol, nl),
                ));
            }
            (MemberKind::Class(oi), MemberKind::Class(ni)) => {
                let inner = format!("{canonical}.{name}");
                diff_class(cx, &msym, &inner, oi, ni, consumer, ol, nl, depth + 1, out);
            }
            (MemberKind::Method { .. }, MemberKind::Attribute { property, .. })
            | (MemberKind::Attribute { property, .. }, MemberKind::Method { .. }) => {
                let was_method = matches!(om.kind, MemberKind::Method { .. });
                out.push(member_finding(
                    "PY-KIND-CHANGED",
                    if *property || was_method {
                        Severity::Breaking
                    } else {
                        Severity::Review
                    },
                    consumer,
                    msym.clone(),
                    if was_method {
                        format!("`{msym}` changed from a method to an attribute; calling it fails")
                    } else {
                        format!("`{msym}` changed from an attribute to a method; reading it returns a bound method")
                    },
                    Some(access(symbol, name, &om.kind)),
                    ol,
                    nl,
                ));
            }
            (MemberKind::EnumMember { .. }, MemberKind::EnumMember { .. }) => {}
            (ok, nk) if std::mem::discriminant(ok) != std::mem::discriminant(nk) => {
                out.push(member_finding(
                    "PY-KIND-CHANGED",
                    Severity::Review,
                    consumer,
                    msym.clone(),
                    format!("`{msym}` changed from a {} to a {}", ok.describe(), nk.describe()),
                    Some(access(symbol, name, &om.kind)),
                    ol,
                    nl,
                ));
            }
            _ => {}
        }
    }
    for (name, nm) in &nc.members {
        if !oc.members.contains_key(name) && (nm.owner == canonical || nm.owner.is_empty()) {
            out.push(member_finding(
                "PY-ADDED",
                Severity::Additive,
                consumer,
                format!("{symbol}.{name}"),
                format!("new {} `{name}` on `{symbol}`", nm.kind.describe()),
                None,
                None,
                Some(nm.loc.clone()).filter(|l| !l.file.is_empty()),
            ));
        }
    }
}

/// TypedDict and Protocol changes that matter to consumers that build or implement the type.
fn structural_changes(cx: &DiffCx<'_>, symbol: &str, canonical: &str, oc: &Class, nc: &Class, out: &mut Vec<Finding>) {
    let _ = cx;
    let loc = |m: &Member| Some(m.loc.clone()).filter(|l| !l.file.is_empty());
    for (name, nm) in &nc.members {
        if nm.owner != canonical && !nm.owner.is_empty() && oc.mro.contains(&nm.owner) {
            continue;
        }
        let om = oc.members.get(name);
        let n_opt = matches!(nm.kind, MemberKind::Attribute { optional: true, .. });
        match (oc.kind, om) {
            (ClassKind::TypedDict, None) if !n_opt => out.push(member_finding(
                "PY-TYPEDDICT-KEY-REQUIRED-ADDED",
                Severity::Breaking,
                Consumer::PyTyping,
                format!("{symbol}.{name}"),
                format!("new required key `{name}`: dictionaries built for OLD no longer type-check as `{symbol}`"),
                Some(format!("d: {symbol} = {{...}}  # without \"{name}\"")),
                None,
                loc(nm),
            )),
            (ClassKind::Protocol, None) => out.push(member_finding(
                "PY-PROTOCOL-MEMBER-ADDED",
                Severity::Breaking,
                Consumer::PyTyping,
                format!("{symbol}.{name}"),
                format!("new protocol member `{name}`: classes that implemented OLD `{symbol}` no longer match it"),
                None,
                None,
                loc(nm),
            )),
            (ClassKind::TypedDict, Some(om)) => {
                let o_opt = matches!(om.kind, MemberKind::Attribute { optional: true, .. });
                if o_opt && !n_opt {
                    out.push(member_finding(
                        "PY-TYPEDDICT-KEY-NOW-REQUIRED",
                        Severity::Breaking,
                        Consumer::PyTyping,
                        format!("{symbol}.{name}"),
                        format!("key `{name}` is now required: dictionaries that omit it no longer type-check"),
                        None,
                        loc(om),
                        loc(nm),
                    ));
                } else if !o_opt && n_opt {
                    out.push(member_finding(
                        "PY-TYPEDDICT-KEY-NOW-OPTIONAL",
                        Severity::Breaking,
                        Consumer::PyTyping,
                        format!("{symbol}.{name}"),
                        format!("key `{name}` is now optional: `d[\"{name}\"]` on a `{symbol}` no longer type-checks"),
                        Some(format!("d[\"{name}\"]  # d: {symbol}")),
                        loc(om),
                        loc(nm),
                    ));
                }
            }
            _ => {}
        }
    }
}
