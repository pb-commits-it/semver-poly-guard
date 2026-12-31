//! TypeScript surface comparison: entries, exports and their meanings, call arity, members, enums and generic
//! parameter counts. Typed comparisons are added on top of these.

use std::collections::BTreeSet;
use std::rc::Rc;

use crate::assign::{Checker, ComparisonBudget, Tri};
use crate::finding::{Consumer, Finding, Severity};
use crate::model::*;
use crate::ts::extract::{MeaningMap, Meanings};

/// Inputs of a TypeScript comparison.
pub struct TsCx<'a> {
    /// OLD surface.
    pub old: &'a Surface,
    /// NEW surface.
    pub new: &'a Surface,
    /// OLD meanings per entry and export.
    pub old_meanings: &'a MeaningMap,
    /// NEW meanings per entry and export.
    pub new_meanings: &'a MeaningMap,
    /// Canonical paths of OLD's exported declarations.
    pub trusted: BTreeSet<String>,
    /// Shared whole-comparison assignability step budget.
    pub budget: Rc<ComparisonBudget>,
}

fn f(
    rule: &'static str,
    severity: Severity,
    symbol: String,
    message: String,
    witness: Option<String>,
    old: Option<Loc>,
    new: Option<Loc>,
) -> Finding {
    Finding {
        rule,
        severity,
        consumer: Consumer::TsTypes,
        symbol,
        message,
        witness,
        old,
        new,
        aliases: Vec::new(),
    }
}

fn loc(l: &Loc) -> Option<Loc> {
    if l.file.is_empty() { None } else { Some(l.clone()) }
}

/// The subpath part of an entry key (`. [node16-import]` -> `.`).
fn subpath(key: &str) -> &str {
    key.split(" [").next().unwrap_or(key)
}

/// The module specifier consumers write for an entry (`pkg`, `pkg/sub`, an ambient module name), with the
/// scenario list when the entry resolves differently per scenario.
fn specifier(entry: &str, pkg: &str) -> String {
    if let Some(m) = entry.strip_prefix("module \"") {
        return m.trim_end_matches('"').to_string();
    }
    let sp = subpath(entry);
    let base = if sp == "." {
        pkg.to_string()
    } else {
        format!("{pkg}/{}", sp.trim_start_matches("./"))
    };
    match entry.split_once(" [") {
        Some((_, scen)) => format!("{base} [{scen}"),
        None => base,
    }
}

fn import_witness(entry: &str, pkg: &str, name: &str) -> String {
    let full = specifier(entry, pkg);
    let spec = full.split(" [").next().unwrap_or(&full).to_string();
    match name {
        "default" => format!("import x from \"{spec}\""),
        "export=" => format!("import x = require(\"{spec}\")"),
        n if n.contains('.') => {
            let (head, rest) = n.split_once('.').unwrap_or((n, ""));
            format!("import {{ {head} }} from \"{spec}\"; {head}.{rest}")
        }
        n => format!("import {{ {n} }} from \"{spec}\""),
    }
}

/// Compare two TypeScript surfaces.
pub fn diff(cx: &TsCx<'_>) -> Vec<Finding> {
    let mut out = Vec::new();
    let pkg = cx.old.package.clone().unwrap_or_else(|| "pkg".into());
    let mut compared: BTreeSet<(String, String)> = BTreeSet::new();
    for (key, om) in &cx.old.modules {
        // An entry key may carry a scenario list; match NEW by exact key, else by subpath.
        let nm = cx.new.modules.get(key).or_else(|| {
            cx.new
                .modules
                .iter()
                .find(|(k, _)| subpath(k) == subpath(key))
                .map(|(_, m)| m)
        });
        let Some(nm) = nm else {
            out.push(f(
                "TS-REMOVED-ENTRY",
                Severity::Breaking,
                specifier(key, &pkg),
                format!("entry point `{key}` no longer resolves to declarations"),
                Some(import_witness(key, &pkg, "*").replace("{ * }", "* as m")),
                Some(Loc {
                    file: om.file.clone(),
                    line: 1,
                    col: 1,
                }),
                None,
            ));
            continue;
        };
        let nkey = cx
            .new
            .modules
            .iter()
            .find(|(_, m)| std::ptr::eq(*m, nm))
            .map(|(k, _)| k.clone())
            .unwrap_or_default();
        let no = cx.old_meanings.get(key);
        let nn = cx.new_meanings.get(&nkey);
        for (name, oi) in &om.exports {
            let symbol = format!("{}#{name}", specifier(key, &pkg));
            let witness = import_witness(key, &pkg, name);
            let Some(ni) = nm.exports.get(name) else {
                let severity = if nm.open { Severity::Review } else { Severity::Breaking };
                out.push(f(
                    "TS-REMOVED-EXPORT",
                    severity,
                    symbol,
                    format!(
                        "{} `{name}` is no longer exported from `{key}`{}",
                        oi.kind.describe(),
                        if nm.open {
                            " (NEW re-exports another package with `export *`, which may still provide it)"
                        } else {
                            ""
                        }
                    ),
                    Some(witness),
                    loc(&oi.loc),
                    None,
                ));
                continue;
            };
            let om_ = no.and_then(|m| m.get(name)).copied().unwrap_or_default();
            let nm_ = nn.and_then(|m| m.get(name)).copied().unwrap_or_default();
            meanings(&symbol, name, om_, nm_, &witness, oi, ni, &mut out);
            if !compared.insert((oi.canonical.clone(), ni.canonical.clone())) {
                continue;
            }
            item(&symbol, name, oi, ni, &mut out);
            typed_item(cx, &symbol, name, oi, ni, &mut out);
        }
    }
    for (key, nm) in &cx.new.modules {
        if !cx.old.modules.keys().any(|k| subpath(k) == subpath(key)) {
            out.push(f(
                "TS-ADDED",
                Severity::Additive,
                key.clone(),
                format!("new entry point `{key}`"),
                None,
                None,
                Some(Loc {
                    file: nm.file.clone(),
                    line: 1,
                    col: 1,
                }),
            ));
            continue;
        }
        if let Some(om) = cx.old.modules.get(key).or_else(|| {
            cx.old
                .modules
                .iter()
                .find(|(k, _)| subpath(k) == subpath(key))
                .map(|(_, m)| m)
        }) {
            for (name, ni) in &nm.exports {
                if !om.exports.contains_key(name) {
                    out.push(f(
                        "TS-ADDED",
                        Severity::Additive,
                        format!("{}#{name}", specifier(key, &pkg)),
                        format!("new export `{name}`"),
                        None,
                        None,
                        loc(&ni.loc),
                    ));
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn meanings(
    symbol: &str,
    name: &str,
    o: Meanings,
    n: Meanings,
    witness: &str,
    oi: &Item,
    ni: &Item,
    out: &mut Vec<Finding>,
) {
    let mut lost = Vec::new();
    if o.value && !n.value {
        lost.push("value (calls, `new`, reads)");
    }
    if o.ty && !n.ty {
        lost.push("type (annotations)");
    }
    if o.ns && !n.ns {
        lost.push("namespace (`Name.member`)");
    }
    if !lost.is_empty() {
        out.push(f(
            "TS-MEANING-REMOVED",
            Severity::Breaking,
            symbol.to_string(),
            format!("`{name}` is still exported but lost its {} meaning", lost.join(" and ")),
            Some(witness.to_string()),
            loc(&oi.loc),
            loc(&ni.loc),
        ));
    }
}

/// Arity interval of a TypeScript signature: (required, max or None for rest).
fn arity(s: &Signature) -> (usize, Option<usize>) {
    let required = s
        .params
        .iter()
        .filter(|p| !p.optional && p.kind != ParamKind::VarPos)
        .count();
    let rest = s.params.iter().any(|p| p.kind == ParamKind::VarPos);
    let total = s.params.iter().filter(|p| p.kind != ParamKind::VarPos).count();
    (required, if rest { None } else { Some(total) })
}

fn accepts(s: &Signature, k: usize) -> bool {
    let (req, max) = arity(s);
    k >= req && max.is_none_or(|m| k <= m)
}

fn args(s: &Signature, k: usize) -> String {
    let names: Vec<String> = s
        .params
        .iter()
        .filter(|p| p.kind != ParamKind::VarPos)
        .map(|p| format!("<{}>", p.name))
        .collect();
    (0..k)
        .map(|i| names.get(i).cloned().unwrap_or_else(|| format!("<arg{}>", i + 1)))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Every argument count an OLD overload accepts must be accepted by some NEW overload.
fn call_arity(symbol: &str, display: &str, old: &Callable, new: &Callable, ctor: bool, out: &mut Vec<Finding>) {
    if new.sigs.is_empty() || old.sigs.is_empty() {
        return;
    }
    let mut reported: BTreeSet<&'static str> = BTreeSet::new();
    for os in &old.sigs {
        let (req, max) = arity(os);
        let top = max.unwrap_or(req.max(os.params.len()) + 1);
        for k in req..=top {
            if new.sigs.iter().any(|ns| accepts(ns, k)) {
                continue;
            }
            let min_new = new.sigs.iter().map(|s| arity(s).0).min().unwrap_or(0);
            let (rule, msg) = if k < min_new {
                (
                    "TS-PARAM-REQUIRED-ADDED",
                    format!("now needs at least {min_new} argument(s); OLD accepted {k}"),
                )
            } else {
                let max_new = new.sigs.iter().filter_map(|s| arity(s).1).max().unwrap_or(0);
                (
                    "TS-PARAM-REMOVED",
                    format!("accepts at most {max_new} argument(s); OLD accepted {k}"),
                )
            };
            if reported.insert(rule) {
                let call = if ctor {
                    format!("new {display}({})", args(os, k))
                } else {
                    format!("{display}({})", args(os, k))
                };
                out.push(f(
                    rule,
                    Severity::Breaking,
                    symbol.to_string(),
                    msg,
                    Some(call),
                    Some(os.loc.clone()),
                    new.sigs.first().map(|s| s.loc.clone()),
                ));
            }
        }
    }
}

fn type_params(symbol: &str, old: &[TypeParam], new: &[TypeParam], o: &Loc, n: &Loc, out: &mut Vec<Finding>) {
    let req = |v: &[TypeParam]| v.iter().filter(|p| !p.has_default).count();
    if req(new) > req(old) {
        out.push(f(
            "TS-TYPEPARAM-REQUIRED-ADDED",
            Severity::Breaking,
            symbol.to_string(),
            format!("now requires {} type argument(s); OLD required {}", req(new), req(old)),
            None,
            loc(o),
            loc(n),
        ));
    }
    if new.len() < old.len() {
        out.push(f(
            "TS-TYPEPARAM-REMOVED",
            Severity::Breaking,
            symbol.to_string(),
            format!("accepts {} type argument(s); OLD accepted {}", new.len(), old.len()),
            None,
            loc(o),
            loc(n),
        ));
    }
}

fn item(symbol: &str, name: &str, oi: &Item, ni: &Item, out: &mut Vec<Finding>) {
    let display = name.trim_start_matches("export=");
    match (&oi.kind, &ni.kind) {
        (ItemKind::Function(of), ItemKind::Function(nf)) => {
            call_arity(symbol, display, of, nf, false, out);
            for (os, ns) in of.sigs.iter().zip(nf.sigs.iter()) {
                if of.sigs.len() == 1 && nf.sigs.len() == 1 {
                    type_params(symbol, &os.type_params, &ns.type_params, &oi.loc, &ni.loc, out);
                }
            }
        }
        (ItemKind::Class(oc), ItemKind::Class(nc)) => class(symbol, display, oc, nc, &oi.loc, &ni.loc, out),
        (ItemKind::TypeAlias { type_params: ot, .. }, ItemKind::TypeAlias { type_params: nt, .. }) => {
            type_params(symbol, ot, nt, &oi.loc, &ni.loc, out);
        }
        (ItemKind::External(_), _) | (_, ItemKind::External(_)) => {}
        (ItemKind::Namespace(_), ItemKind::Namespace(_)) => {}
        (ItemKind::Variable { .. }, ItemKind::Variable { .. }) => {}
        (ok, nk) => {
            if std::mem::discriminant(ok) != std::mem::discriminant(nk) {
                out.push(f(
                    "TS-KIND-CHANGED",
                    Severity::Review,
                    symbol.to_string(),
                    format!("`{display}` changed from a {} to a {}", ok.describe(), nk.describe()),
                    None,
                    loc(&oi.loc),
                    loc(&ni.loc),
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn class(symbol: &str, display: &str, oc: &Class, nc: &Class, ol: &Loc, nl: &Loc, out: &mut Vec<Finding>) {
    if oc.kind != nc.kind {
        out.push(f(
            "TS-KIND-CHANGED",
            if oc.kind == ClassKind::Class || oc.kind == ClassKind::Enum {
                Severity::Breaking
            } else {
                Severity::Review
            },
            symbol.to_string(),
            format!(
                "`{display}` changed from {} to {}",
                oc.kind.describe(),
                nc.kind.describe()
            ),
            None,
            loc(ol),
            loc(nl),
        ));
        return;
    }
    type_params(symbol, &oc.type_params, &nc.type_params, ol, nl, out);
    if oc.kind == ClassKind::Class && !oc.is_abstract && nc.is_abstract {
        out.push(f(
            "TS-ABSTRACT-ADDED",
            Severity::Breaking,
            symbol.to_string(),
            format!("`{display}` became abstract; `new {display}()` no longer compiles"),
            Some(format!("new {display}(...)")),
            loc(ol),
            loc(nl),
        ));
    }
    if let (Some(octor), Some(nctor)) = (&oc.ctor, &nc.ctor) {
        call_arity(symbol, display, octor, nctor, oc.kind == ClassKind::Class, out);
    }
    for (mname, om) in &oc.members {
        let msym = format!("{symbol}.{}", mname.trim_start_matches("static "));
        let Some(nm) = nc.members.get(mname) else {
            let (rule, what) = match om.kind {
                MemberKind::EnumMember { .. } => ("TS-ENUM-MEMBER-REMOVED", "enum member"),
                _ => ("TS-MEMBER-REMOVED", om.kind.describe()),
            };
            let severity = if nc.open || nc.external_base {
                Severity::Review
            } else {
                Severity::Breaking
            };
            out.push(f(
                rule,
                severity,
                msym,
                format!(
                    "{what} `{mname}` was removed from `{display}`{}",
                    if severity == Severity::Review {
                        " (NEW has an index signature or inherits members, so it may still resolve)"
                    } else {
                        ""
                    }
                ),
                Some(match om.kind {
                    MemberKind::EnumMember { .. } => format!("{display}.{mname}"),
                    MemberKind::Method { .. } => format!("x.{}(...)", mname.trim_start_matches("static ")),
                    _ => format!("x.{}", mname.trim_start_matches("static ")),
                }),
                loc(&om.loc),
                None,
            ));
            continue;
        };
        match (&om.kind, &nm.kind) {
            (MemberKind::Method { callable: of, .. }, MemberKind::Method { callable: nf, .. }) => {
                call_arity(
                    &msym,
                    &format!("x.{}", mname.trim_start_matches("static ")),
                    of,
                    nf,
                    false,
                    out,
                );
            }
            (MemberKind::Attribute { readonly: false, .. }, MemberKind::Attribute { readonly: true, .. })
                if oc.kind != ClassKind::Enum =>
            {
                out.push(f(
                    "TS-READONLY-ADDED",
                    Severity::Breaking,
                    msym,
                    format!("`{mname}` became readonly; assignments no longer compile"),
                    Some(format!("x.{mname} = value")),
                    loc(&om.loc),
                    loc(&nm.loc),
                ));
            }
            (MemberKind::EnumMember { value: ov }, MemberKind::EnumMember { value: nv }) => {
                if ov.is_some() && nv.is_some() && ov != nv {
                    out.push(f(
                        "TS-ENUM-VALUE-CHANGED",
                        Severity::Semantic,
                        msym,
                        format!(
                            "`{display}.{mname}` changed value from {} to {}; code that stores or compares raw values changes meaning",
                            ov.as_deref().unwrap_or("?"),
                            nv.as_deref().unwrap_or("?")
                        ),
                        None,
                        loc(&om.loc),
                        loc(&nm.loc),
                    ));
                }
            }
            (MemberKind::Method { .. }, MemberKind::Attribute { .. })
            | (MemberKind::Attribute { .. }, MemberKind::Method { .. }) => {
                out.push(f(
                    "TS-KIND-CHANGED",
                    Severity::Review,
                    msym,
                    format!("`{mname}` changed between a method and a property"),
                    None,
                    loc(&om.loc),
                    loc(&nm.loc),
                ));
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Typed comparisons (strict mode)

use crate::ty::{Prim, Ty};

impl<'a> TsCx<'a> {
    /// Build a context; exported declarations of OLD are trusted at use sites.
    pub fn new(old: &'a Surface, new: &'a Surface) -> Self {
        TsCx {
            old,
            new,
            old_meanings: &old.meanings,
            new_meanings: &new.meanings,
            trusted: old
                .modules
                .values()
                .flat_map(|m| m.exports.values())
                .map(|i| i.canonical.clone())
                .collect(),
            budget: Rc::new(ComparisonBudget::default()),
        }
    }

    /// Override the whole-comparison assignability budget.
    pub fn with_budget(mut self, budget: Rc<ComparisonBudget>) -> Self {
        self.budget = budget;
        self
    }

    /// Whether the whole-comparison assignability step budget was exhausted.
    pub fn budget_exhausted(&self) -> bool {
        self.budget.is_exhausted()
    }

    /// Total assignability steps consumed across all checkers in this comparison.
    pub fn total_assign_steps(&self) -> u64 {
        self.budget.total_steps()
    }

    fn flows_into_new(&self) -> Checker<'_> {
        Checker::new(self.old, self.new, Lang::TypeScript)
            .with_trusted(&self.trusted)
            .with_budget(self.budget.clone())
    }
    fn flows_into_old(&self) -> Checker<'_> {
        Checker::new(self.new, self.old, Lang::TypeScript)
            .with_trusted(&self.trusted)
            .with_budget(self.budget.clone())
    }
}

fn sev(t: Tri) -> Option<Severity> {
    match t {
        Tri::Yes => None,
        Tri::No => Some(Severity::Breaking),
        Tri::Unknown => Some(Severity::Review),
    }
}

fn undecided(t: Tri) -> &'static str {
    if t == Tri::Unknown {
        " (assignability could not be decided)"
    } else {
        ""
    }
}

fn param_ty(p: &Param) -> Ty {
    p.ty.clone().unwrap_or(Ty::Any)
}

/// TypeScript overload resolution for a call with OLD's argument types: the first NEW overload whose arity fits
/// and whose parameters accept every argument (no union expansion).
fn typed_calls(cx: &TsCx<'_>, symbol: &str, display: &str, old: &Callable, new: &Callable, out: &mut Vec<Finding>) {
    let mut reported: BTreeSet<&'static str> = BTreeSet::new();
    for (k_idx, os) in old.sigs.iter().enumerate() {
        let (req, max) = arity(os);
        let fixed: Vec<&Param> = os.params.iter().filter(|p| p.kind != ParamKind::VarPos).collect();
        let full = max.unwrap_or(fixed.len());
        for k in [full, req] {
            let args: Vec<Ty> = fixed.iter().take(k).map(|p| param_ty(p)).collect();
            // TypeScript picks the first overload that accepts the call: if, in OLD, an earlier overload already
            // takes these arguments, this overload does not own the call.
            let own = Checker::new(cx.old, cx.old, Lang::TypeScript)
                .with_trusted(&cx.trusted)
                .with_budget(cx.budget.clone());
            let earlier = old.sigs[..k_idx].iter().any(|prev| {
                accepts(prev, k) && {
                    let pf: Vec<&Param> = prev.params.iter().filter(|p| p.kind != ParamKind::VarPos).collect();
                    args.iter().enumerate().all(|(i, a)| match pf.get(i) {
                        Some(p) => own.check(a, &param_ty(p)) == Tri::Yes,
                        None => true,
                    })
                }
            });
            if earlier {
                continue;
            }
            let mut best = Tri::No;
            let mut selected: Option<&Signature> = None;
            let mut failing_param: Option<(String, Ty, Ty)> = None;
            for ns in &new.sigs {
                if !accepts(ns, k) {
                    continue;
                }
                let nfixed: Vec<&Param> = ns.params.iter().filter(|p| p.kind != ParamKind::VarPos).collect();
                let rest = ns.params.iter().find(|p| p.kind == ParamKind::VarPos);
                let mut r = Tri::Yes;
                for (i, a) in args.iter().enumerate() {
                    let target = match nfixed.get(i) {
                        Some(p) => param_ty(p),
                        None => match rest.map(param_ty) {
                            Some(Ty::Array { elem, .. }) => *elem,
                            _ => Ty::Any,
                        },
                    };
                    let t = cx.flows_into_new().check(a, &target);
                    if t != Tri::Yes && failing_param.is_none() {
                        failing_param = Some((fixed[i].name.clone(), a.clone(), target.clone()));
                    }
                    r = match (r, t) {
                        (_, Tri::No) => Tri::No,
                        (Tri::Yes, Tri::Yes) => Tri::Yes,
                        (Tri::No, _) => Tri::No,
                        _ => Tri::Unknown,
                    };
                }
                if r == Tri::Yes {
                    selected = Some(ns);
                    best = Tri::Yes;
                    break;
                }
                if r == Tri::Unknown {
                    best = Tri::Unknown;
                }
            }
            let call = format!("{display}({})", self::args(os, k));
            match (selected, best) {
                (Some(ns), _) => {
                    if let (Some(or), Some(nr)) = (&os.ret, &ns.ret)
                        && or != nr
                        && !matches!(or, Ty::Prim(Prim::Void))
                    {
                        let t = cx.flows_into_old().check(nr, or);
                        if let Some(severity) = sev(t)
                            && reported.insert("TS-RETURN-TYPE-WIDENED")
                        {
                            out.push(f(
                                "TS-RETURN-TYPE-WIDENED",
                                severity,
                                symbol.to_string(),
                                format!("returns `{nr}`; OLD returned `{or}`{}", undecided(t)),
                                Some(format!("const r: {or} = {call};")),
                                Some(os.loc.clone()),
                                Some(ns.loc.clone()),
                            ));
                        }
                    }
                }
                (None, t) => {
                    // Arity failures are reported by the untyped check; only type failures here.
                    if !new.sigs.iter().any(|ns| accepts(ns, k)) {
                        continue;
                    }
                    if let Some(severity) = sev(t)
                        && reported.insert("TS-PARAM-TYPE-NARROWED")
                    {
                        let detail = match &failing_param {
                            Some((n, a, b)) if a.to_string() == b.to_string() => format!(
                                "parameter `{n}` still has type `{b}`, but that declaration (not exported itself) changed and no longer accepts OLD values"
                            ),
                            Some((n, a, b)) => format!("parameter `{n}` now accepts `{b}`; OLD accepted `{a}`"),
                            None => "no NEW overload accepts the argument types OLD accepted".into(),
                        };
                        out.push(f(
                            "TS-PARAM-TYPE-NARROWED",
                            severity,
                            symbol.to_string(),
                            format!(
                                "{detail}{}{}",
                                if old.sigs.len() > 1 {
                                    format!(" (OLD overload {})", k_idx + 1)
                                } else {
                                    String::new()
                                },
                                undecided(t)
                            ),
                            Some(call),
                            Some(os.loc.clone()),
                            new.sigs.first().map(|s| s.loc.clone()),
                        ));
                    }
                }
            }
        }
    }
}

fn typed_item(cx: &TsCx<'_>, symbol: &str, name: &str, oi: &Item, ni: &Item, out: &mut Vec<Finding>) {
    let display = name.trim_start_matches("export=");
    match (&oi.kind, &ni.kind) {
        (ItemKind::Function(of), ItemKind::Function(nf)) => typed_calls(cx, symbol, display, of, nf, out),
        (ItemKind::Variable { ty: Some(ot), .. }, ItemKind::Variable { ty: Some(nt), .. }) if ot != nt => {
            let t = cx.flows_into_old().check(nt, ot);
            if let Some(severity) = sev(t) {
                out.push(f(
                    "TS-VALUE-TYPE-CHANGED",
                    severity,
                    symbol.to_string(),
                    format!("`{display}` now has type `{nt}`; OLD had `{ot}`{}", undecided(t)),
                    Some(format!("const v: {ot} = {display};")),
                    loc(&oi.loc),
                    loc(&ni.loc),
                ));
            }
        }
        (ItemKind::TypeAlias { ty: ot, .. }, ItemKind::TypeAlias { ty: nt, .. }) => {
            if let (Ty::Object(oo), Ty::Object(no)) = (ot, nt) {
                object_members(cx, symbol, display, oo, no, true, &oi.loc, &ni.loc, out);
            } else if ot != nt {
                alias_change(cx, symbol, display, ot, nt, &oi.loc, &ni.loc, out);
            }
        }
        (ItemKind::Class(oc), ItemKind::Class(nc)) if oc.kind == nc.kind => {
            let iface = oc.kind == ClassKind::Interface;
            for (mname, om) in &oc.members {
                let Some(nm) = nc.members.get(mname) else { continue };
                let msym = format!("{symbol}.{}", mname.trim_start_matches("static "));
                match (&om.kind, &nm.kind) {
                    (
                        MemberKind::Method {
                            callable: of,
                            optional: oo,
                            ..
                        },
                        MemberKind::Method {
                            callable: nf,
                            optional: no,
                            ..
                        },
                    ) => {
                        typed_calls(
                            cx,
                            &msym,
                            &format!("x.{}", mname.trim_start_matches("static ")),
                            of,
                            nf,
                            out,
                        );
                        if iface && *oo && !*no {
                            out.push(f(
                                "TS-PROP-OPTIONAL-CHANGED",
                                Severity::Breaking,
                                msym.clone(),
                                format!(
                                    "method `{mname}` became required: objects and classes implementing `{display}` without it no longer type-check"
                                ),
                                None,
                                loc(&om.loc),
                                loc(&nm.loc),
                            ));
                        } else if *no && !*oo {
                            out.push(f(
                                "TS-PROP-OPTIONAL-CHANGED",
                                Severity::Breaking,
                                msym.clone(),
                                format!("method `{mname}` became optional: calling it now needs a check for undefined"),
                                Some(format!("x.{mname}(...)")),
                                loc(&om.loc),
                                loc(&nm.loc),
                            ));
                        }
                    }
                    (
                        MemberKind::Attribute {
                            ty: ot,
                            optional: oo,
                            readonly: or,
                            ..
                        },
                        MemberKind::Attribute {
                            ty: nt,
                            optional: no,
                            readonly: nr,
                            ..
                        },
                    ) => property(
                        cx,
                        &msym,
                        mname,
                        ot.as_ref(),
                        nt.as_ref(),
                        (*oo, *no),
                        (*or, *nr),
                        iface,
                        &om.loc,
                        &nm.loc,
                        out,
                    ),
                    _ => {}
                }
            }
            if iface && !nc.open {
                for (mname, nm) in &nc.members {
                    if oc.members.contains_key(mname) {
                        continue;
                    }
                    let required = match &nm.kind {
                        MemberKind::Attribute { optional, .. } => !optional,
                        MemberKind::Method { optional, .. } => !optional,
                        _ => false,
                    };
                    if required {
                        out.push(f(
                            "TS-PROP-REQUIRED-ADDED",
                            Severity::Breaking,
                            format!("{symbol}.{mname}"),
                            format!(
                                "new required member `{mname}` on interface `{display}`: object literals and classes that implemented OLD `{display}` no longer type-check"
                            ),
                            Some(format!("const v: {display} = {{ /* OLD members */ }};")),
                            None,
                            loc(&nm.loc),
                        ));
                    }
                }
            }
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn property(
    cx: &TsCx<'_>,
    msym: &str,
    mname: &str,
    ot: Option<&Ty>,
    nt: Option<&Ty>,
    optional: (bool, bool),
    readonly: (bool, bool),
    iface: bool,
    ol: &Loc,
    nl: &Loc,
    out: &mut Vec<Finding>,
) {
    let (oo, no) = optional;
    if !oo && no {
        out.push(f(
            "TS-PROP-OPTIONAL-CHANGED",
            Severity::Breaking,
            msym.to_string(),
            format!("`{mname}` became optional: reading it now gives a possibly-undefined value"),
            Some(format!("const v = x.{mname}.valueOf();")),
            loc(ol),
            loc(nl),
        ));
    } else if oo && !no && iface {
        out.push(f(
            "TS-PROP-OPTIONAL-CHANGED",
            Severity::Breaking,
            msym.to_string(),
            format!("`{mname}` became required: object literals that omitted it no longer type-check"),
            None,
            loc(ol),
            loc(nl),
        ));
    }
    let (Some(ot), Some(nt)) = (ot, nt) else { return };
    if ot == nt {
        return;
    }
    let read = cx.flows_into_old().check(nt, ot);
    if let Some(severity) = sev(read) {
        out.push(f(
            "TS-PROP-TYPE-CHANGED",
            severity,
            msym.to_string(),
            format!("reading `{mname}` now gives `{nt}`; OLD gave `{ot}`{}", undecided(read)),
            Some(format!("const v: {ot} = x.{mname};")),
            loc(ol),
            loc(nl),
        ));
        return;
    }
    let writable = !readonly.0 && !readonly.1;
    if writable || iface {
        let write = cx.flows_into_new().check(ot, nt);
        if let Some(severity) = sev(write) {
            out.push(f(
                "TS-PROP-TYPE-CHANGED",
                severity,
                msym.to_string(),
                format!(
                    "`{mname}` now only accepts `{nt}`; OLD accepted `{ot}` ({}){}",
                    if iface {
                        "object literals and assignments"
                    } else {
                        "assignments"
                    },
                    undecided(write)
                ),
                Some(format!("x.{mname} = <{ot}>;")),
                loc(ol),
                loc(nl),
            ));
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn object_members(
    cx: &TsCx<'_>,
    symbol: &str,
    display: &str,
    o: &crate::ty::ObjTy,
    n: &crate::ty::ObjTy,
    constructible: bool,
    ol: &Loc,
    nl: &Loc,
    out: &mut Vec<Finding>,
) {
    for (name, om) in &o.members {
        let msym = format!("{symbol}.{name}");
        match n.members.get(name) {
            None => {
                if n.index.is_empty() {
                    out.push(f(
                        "TS-MEMBER-REMOVED",
                        Severity::Breaking,
                        msym,
                        format!("member `{name}` was removed from `{display}`"),
                        Some(format!("x.{name}")),
                        loc(ol),
                        loc(nl),
                    ));
                }
            }
            Some(nm) => property(
                cx,
                &msym,
                name,
                Some(&om.ty),
                Some(&nm.ty),
                (om.optional, nm.optional),
                (om.readonly, nm.readonly),
                constructible,
                ol,
                nl,
                out,
            ),
        }
    }
    if constructible && n.index.is_empty() {
        for (name, nm) in &n.members {
            if !o.members.contains_key(name) && !nm.optional {
                out.push(f(
                    "TS-PROP-REQUIRED-ADDED",
                    Severity::Breaking,
                    format!("{symbol}.{name}"),
                    format!("new required member `{name}` on `{display}`: object literals built for OLD no longer type-check"),
                    None,
                    None,
                    loc(nl),
                ));
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn alias_change(
    cx: &TsCx<'_>,
    symbol: &str,
    display: &str,
    ot: &Ty,
    nt: &Ty,
    ol: &Loc,
    nl: &Loc,
    out: &mut Vec<Finding>,
) {
    // Consumers both read values of an exported alias and build their own (annotations, arguments): either
    // direction failing is a break, and the finding names the operation.
    let read = cx.flows_into_old().check(nt, ot);
    let build = cx.flows_into_new().check(ot, nt);
    let mut ops = Vec::new();
    if read != Tri::Yes {
        ops.push(("read", read));
    }
    if build != Tri::Yes {
        ops.push(("construct", build));
    }
    if ops.is_empty() {
        return;
    }
    let worst = if ops.iter().any(|(_, t)| *t == Tri::No) {
        Tri::No
    } else {
        Tri::Unknown
    };
    let what: Vec<String> = ops
        .iter()
        .map(|(op, t)| match (*op, t) {
            ("read", Tri::No) => format!("values read as `{display}` may now be outside `{ot}`"),
            ("construct", Tri::No) => format!("values of OLD `{ot}` are no longer accepted as `{display}`"),
            (op, _) => format!("{op}: undecided"),
        })
        .collect();
    out.push(f(
        "TS-ALIAS-TYPE-CHANGED",
        sev(worst).unwrap_or(Severity::Review),
        symbol.to_string(),
        format!("`{display}` changed from `{ot}` to `{nt}`: {}", what.join("; ")),
        Some(format!("const v: {display} = <{ot}>;")),
        loc(ol),
        loc(nl),
    ));
}
