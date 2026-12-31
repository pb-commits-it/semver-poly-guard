//! Typed comparisons on the Python typing surface: parameter and return types, overload selection, attributes,
//! TypedDict keys and module variables.

use std::cell::Cell;
use std::rc::Rc;

use crate::assign::{Checker, ComparisonBudget, Tri};
use crate::calls::{self, CallShape};
use crate::finding::{Consumer, Finding, Severity};
use crate::model::{Callable, Lang, Loc, Param, ParamKind, Signature, Surface};
use crate::ty::{Py, Ty};

/// The two worlds being compared.
pub struct TypeCx<'a> {
    /// OLD surface.
    pub old: &'a Surface,
    /// NEW surface.
    pub new: &'a Surface,
    /// Shared whole-comparison assignability step budget.
    pub budget: Rc<ComparisonBudget>,
    /// Set to `true` whenever a differing or one-sided truncated annotation is encountered at diff time.
    pub truncated_incomplete: Rc<Cell<bool>>,
}

impl<'a> TypeCx<'a> {
    /// Create a typing comparison context with a shared budget and diff-time truncation tracker.
    pub fn new(old: &'a Surface, new: &'a Surface) -> Self {
        TypeCx {
            old,
            new,
            budget: Rc::new(ComparisonBudget::default()),
            truncated_incomplete: Rc::new(Cell::new(false)),
        }
    }

    /// Values produced by OLD-typed code flowing into NEW (inputs).
    fn old_into_new(&self) -> Checker<'a> {
        Checker::new(self.old, self.new, Lang::Python).with_budget(self.budget.clone())
    }
    /// Values produced by NEW flowing into OLD-typed consumer code (outputs).
    fn new_into_old(&self) -> Checker<'a> {
        Checker::new(self.new, self.old, Lang::Python).with_budget(self.budget.clone())
    }

    /// Check `sub <: sup` from OLD into NEW, marking the comparison incomplete only when the
    /// checker's `Unknown` answer depended on a truncated annotation leaf without an equal counterpart.
    fn check_old_into_new(&self, sub: &Ty, sup: &Ty) -> Tri {
        let c = self.old_into_new();
        let tri = c.check(sub, sup);
        if tri == Tri::Unknown && c.used_truncated_unknown() {
            self.truncated_incomplete.set(true);
        }
        tri
    }

    /// Check `sub <: sup` from NEW into OLD, marking the comparison incomplete only when the
    /// checker's `Unknown` answer depended on a truncated annotation leaf without an equal counterpart.
    fn check_new_into_old(&self, sub: &Ty, sup: &Ty) -> Tri {
        let c = self.new_into_old();
        let tri = c.check(sub, sup);
        if tri == Tri::Unknown && c.used_truncated_unknown() {
            self.truncated_incomplete.set(true);
        }
        tri
    }
}

struct Out<'b> {
    symbol: &'b str,
    old: Option<Loc>,
    new: Option<Loc>,
    findings: Vec<Finding>,
}

impl Out<'_> {
    fn push(&mut self, rule: &'static str, tri: Tri, message: String, witness: Option<String>) {
        let severity = match tri {
            Tri::No => Severity::Breaking,
            Tri::Unknown => Severity::Review,
            Tri::Yes => return,
        };
        let message = if tri == Tri::Unknown {
            format!("{message} (assignability could not be decided)")
        } else {
            message
        };
        self.findings.push(Finding {
            rule,
            severity,
            consumer: Consumer::PyTyping,
            symbol: self.symbol.to_string(),
            message,
            witness,
            old: self.old.clone(),
            new: self.new.clone(),
            aliases: Vec::new(),
        });
    }
}

fn counterpart<'s>(old: &Signature, op: &Param, new: &'s Signature) -> Option<&'s Param> {
    match op.kind {
        ParamKind::VarPos | ParamKind::VarKw => new.params.iter().find(|p| p.kind == op.kind),
        ParamKind::PosOrKw | ParamKind::KwOnly => new.params.iter().find(|p| p.name == op.name && p.kind.keyword()),
        ParamKind::PosOnly => {
            let i = old
                .params
                .iter()
                .filter(|p| p.kind.positional())
                .position(|p| std::ptr::eq(p, op))?;
            new.params.iter().filter(|p| p.kind.positional()).nth(i)
        }
    }
}

/// Compare one OLD/NEW signature pair by matching parameters.
fn compare_single(cx: &TypeCx<'_>, display: &str, os: &Signature, ns: &Signature, out: &mut Out<'_>) {
    for op in &os.params {
        let (Some(np), Some(ot)) = (counterpart(os, op, ns), &op.ty) else {
            continue;
        };
        let Some(nt) = &np.ty else { continue };
        if ot == nt && !ot.has_unbounded_truncated() {
            continue;
        }
        let tri = cx.check_old_into_new(ot, nt);
        let witness = match op.kind {
            ParamKind::PosOrKw | ParamKind::KwOnly => format!("{display}({}=<{}>)", op.name, Py(ot)),
            _ => format!("{display}(<{}>)", Py(ot)),
        };
        out.push(
            "PY-PARAM-TYPE-NARROWED",
            tri,
            format!(
                "parameter `{}` now accepts `{}`; OLD accepted `{}`",
                op.name,
                Py(nt),
                Py(ot)
            ),
            Some(witness),
        );
    }
    if let (Some(or), Some(nr)) = (&os.ret, &ns.ret)
        && (or != nr || or.has_unbounded_truncated())
    {
        let tri = cx.check_new_into_old(nr, or);
        out.push(
            "PY-RETURN-TYPE-WIDENED",
            tri,
            format!(
                "returns `{}`; OLD returned `{}`, and callers relying on that may break",
                Py(nr),
                Py(or)
            ),
            Some(format!("x: {} = {display}(...)", Py(or))),
        );
    }
}

/// Argument types of a call shape under an OLD signature.
fn arg_types(os: &Signature, call: &CallShape) -> Option<Vec<Ty>> {
    let m = calls::bind_mapping(os, call).ok()?;
    Some(
        m.positional
            .iter()
            .chain(m.keywords.iter())
            .map(|&i| os.params.get(i).and_then(|p| p.ty.clone()).unwrap_or(Ty::Any))
            .collect(),
    )
}

/// Does NEW overload `ns` accept a call with these argument types? Returns `(outcome, used_truncated_unknown)`.
fn accepts(cx: &TypeCx<'_>, ns: &Signature, call: &CallShape, types: &[Ty]) -> (Tri, bool) {
    let Ok(m) = calls::bind_mapping(ns, call) else {
        return (Tri::No, false);
    };
    let c = cx.old_into_new();
    let mut r = Tri::Yes;
    for (arg, &pi) in types.iter().zip(m.positional.iter().chain(m.keywords.iter())) {
        let Some(pt) = ns.params.get(pi).and_then(|p| p.ty.as_ref()) else {
            continue;
        };
        r = match (r, c.check(arg, pt)) {
            (_, Tri::No) => return (Tri::No, false),
            (Tri::Yes, Tri::Yes) => Tri::Yes,
            _ => Tri::Unknown,
        };
    }
    (r, r == Tri::Unknown && c.used_truncated_unknown())
}

/// Overload evaluation: first overload whose parameters accept every argument; if none, union arguments are expanded
/// (Python typing spec) and every expansion must be accepted. Returns `(outcome, return_types, used_truncated_unknown)`.
fn select(cx: &TypeCx<'_>, new: &[Signature], call: &CallShape, types: &[Ty]) -> (Tri, Vec<Option<Ty>>, bool) {
    let mut unknown = false;
    let mut trunc_unknown = false;
    for ns in new {
        let (t, tu) = accepts(cx, ns, call, types);
        match t {
            Tri::Yes => return (Tri::Yes, vec![ns.ret.clone()], false),
            Tri::Unknown => {
                unknown = true;
                trunc_unknown |= tu;
            }
            Tri::No => {}
        }
    }
    // Union expansion, one argument at a time, left to right, capped at 64 combinations.
    let mut combos: Vec<Vec<Ty>> = vec![types.to_vec()];
    for i in 0..types.len() {
        if let Ty::Union(items) = &types[i] {
            let mut next = Vec::new();
            for c in &combos {
                for it in items {
                    let mut c2 = c.clone();
                    c2[i] = it.clone();
                    next.push(c2);
                }
            }
            if next.len() > 64 {
                return (Tri::Unknown, Vec::new(), trunc_unknown);
            }
            combos = next;
        }
    }
    if combos.len() <= 1 {
        return (
            if unknown { Tri::Unknown } else { Tri::No },
            Vec::new(),
            unknown && trunc_unknown,
        );
    }
    let mut rets = Vec::new();
    let mut overall = Tri::Yes;
    let mut combo_trunc = false;
    for c in &combos {
        let mut found = Tri::No;
        let mut found_trunc = false;
        for ns in new {
            let (t, tu) = accepts(cx, ns, call, c);
            match t {
                Tri::Yes => {
                    found = Tri::Yes;
                    rets.push(ns.ret.clone());
                    break;
                }
                Tri::Unknown => {
                    found = Tri::Unknown;
                    found_trunc |= tu;
                }
                Tri::No => {}
            }
        }
        overall = match (overall, found) {
            (_, Tri::No) => {
                return (
                    if unknown { Tri::Unknown } else { Tri::No },
                    Vec::new(),
                    unknown && trunc_unknown,
                );
            }
            (Tri::Yes, Tri::Yes) => Tri::Yes,
            _ => {
                combo_trunc |= found_trunc;
                Tri::Unknown
            }
        };
    }
    (overall, rets, overall == Tri::Unknown && (trunc_unknown || combo_trunc))
}

/// Typed comparison of a callable on the typing surface.
pub fn compare_callable(
    cx: &TypeCx<'_>,
    symbol: &str,
    display: &str,
    old: &Callable,
    new: &Callable,
    locs: (Option<Loc>, Option<Loc>),
) -> Vec<Finding> {
    let mut out = Out {
        symbol,
        old: locs.0,
        new: locs.1,
        findings: Vec::new(),
    };
    if old.opaque_decorator.is_some() || new.opaque_decorator.is_some() {
        return out.findings;
    }
    if old.sigs.len() == 1 && new.sigs.len() == 1 {
        compare_single(cx, display, &old.sigs[0], &new.sigs[0], &mut out);
        return out.findings;
    }
    // Overloads: every OLD call shape (with OLD's argument types) must still select a NEW overload whose return
    // type is acceptable where OLD's was.
    for (k, os) in old.sigs.iter().enumerate() {
        let names: Vec<String> = os
            .params
            .iter()
            .filter(|p| p.kind.positional())
            .map(|p| p.name.clone())
            .collect();
        let old_cx = TypeCx {
            old: cx.old,
            new: cx.old,
            budget: cx.budget.clone(),
            truncated_incomplete: Rc::new(Cell::new(false)),
        };
        for call in calls::extreme_shapes(os) {
            let Some(types) = arg_types(os, &call) else { continue };
            // The call must select this overload in OLD too; otherwise an earlier overload owns it.
            let (otri, orets, _) = select(&old_cx, &old.sigs, &call, &types);
            if otri == Tri::Yes && orets.first().cloned().flatten() != os.ret {
                continue;
            }
            let (tri, rets, trunc_unknown) = select(cx, &new.sigs, &call, &types);
            if tri == Tri::Unknown && trunc_unknown {
                cx.truncated_incomplete.set(true);
            }
            let w = call.render(display, &names);
            match tri {
                Tri::Yes => {
                    if let Some(or) = &os.ret {
                        let rets: Vec<Ty> = rets.into_iter().flatten().collect();
                        if !rets.is_empty() {
                            let got = Ty::union(rets);
                            if &got != or || got.has_unbounded_truncated() {
                                let t = cx.check_new_into_old(&got, or);
                                out.push(
                                    "PY-RETURN-TYPE-WIDENED",
                                    t,
                                    format!("for this call, NEW selects an overload returning `{}`; OLD overload {} returned `{}`", Py(&got), k + 1, Py(or)),
                                    Some(w.clone()),
                                );
                            }
                        }
                    }
                }
                t => out.push(
                    "PY-OVERLOAD-NOT-ACCEPTED",
                    t,
                    format!(
                        "a call accepted by OLD overload {} is accepted by no NEW overload",
                        k + 1
                    ),
                    Some(w),
                ),
            }
        }
    }
    // Keep one finding per rule: the first failing call is the witness.
    let mut seen = Vec::new();
    out.findings.retain(|f| {
        let key = f.rule;
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
    out.findings
}

/// Typed comparison of an attribute or variable. `readonly` attributes are covariant; writable ones invariant.
#[allow(clippy::too_many_arguments)]
pub fn compare_attribute(
    cx: &TypeCx<'_>,
    symbol: &str,
    access: &str,
    ot: &Ty,
    nt: &Ty,
    readonly: bool,
    locs: (Option<Loc>, Option<Loc>),
) -> Vec<Finding> {
    let mut out = Out {
        symbol,
        old: locs.0,
        new: locs.1,
        findings: Vec::new(),
    };
    if ot == nt && !ot.has_unbounded_truncated() {
        return out.findings;
    }
    let read = cx.check_new_into_old(nt, ot);
    if read != Tri::Yes {
        out.push(
            "PY-ATTR-TYPE-CHANGED",
            read,
            format!("reading it now gives `{}`; OLD gave `{}`", Py(nt), Py(ot)),
            Some(format!("x: {} = {access}", Py(ot))),
        );
        return out.findings;
    }
    if !readonly {
        let write = cx.check_old_into_new(ot, nt);
        out.push(
            "PY-ATTR-TYPE-CHANGED",
            write,
            format!(
                "it now only accepts `{}` on assignment; OLD accepted `{}`",
                Py(nt),
                Py(ot)
            ),
            Some(format!("{access} = <{}>", Py(ot))),
        );
    }
    out.findings
}
