//! Class extraction: members, properties, constructors (including dataclass-style synthesis), bases and MRO.

use std::rc::Rc;

use super::super::sig;
use super::super::syntax::*;
use super::{Acc, BindDef, Ctx, Mode, resolve_canonical};
use crate::model::*;

/// Dunder methods that implement protocols users rely on (`len(x)`, `with x:`, `x[i]`...).
pub(super) const PROTOCOL_DUNDERS: &[&str] = &[
    "__call__",
    "__iter__",
    "__next__",
    "__aiter__",
    "__anext__",
    "__await__",
    "__enter__",
    "__exit__",
    "__aenter__",
    "__aexit__",
    "__getitem__",
    "__setitem__",
    "__delitem__",
    "__len__",
    "__contains__",
    "__bool__",
    "__fspath__",
    "__index__",
    "__int__",
    "__float__",
    "__add__",
    "__sub__",
    "__mul__",
    "__truediv__",
    "__or__",
    "__and__",
];

const ENUM_BASES: &[&str] = &[
    "enum.Enum",
    "enum.IntEnum",
    "enum.StrEnum",
    "enum.Flag",
    "enum.IntFlag",
    "enum.ReprEnum",
];
const TYPEDDICT_BASES: &[&str] = &["typing.TypedDict", "typing_extensions.TypedDict"];
const PROTOCOL_BASES: &[&str] = &["typing.Protocol", "typing_extensions.Protocol"];
const NAMEDTUPLE_BASES: &[&str] = &["typing.NamedTuple", "typing_extensions.NamedTuple"];
/// Bases that add no members users rely on beyond `object`'s.
const NEUTRAL_BASES: &[&str] = &[
    "builtins.object",
    "typing.Generic",
    "typing_extensions.Generic",
    "abc.ABC",
];

/// Is a member name part of the public surface?
pub fn public_member(name: &str) -> bool {
    !name.starts_with('_') || PROTOCOL_DUNDERS.contains(&name)
}

fn is_dataclass_like(cd: &ClassDef) -> Option<DataclassStyle> {
    for d in &cd.decorators {
        let Some(name) = sig::decorator_name(d) else { continue };
        let last = name.rsplit('.').next().unwrap_or(&name).to_string();
        let kw_only = matches!(d, Expr::Call(_, _, kws) if kws.iter().any(|(k, v)| k.as_deref() == Some("kw_only") && *v == Expr::Bool(true)));
        let init_false = matches!(d, Expr::Call(_, _, kws) if kws.iter().any(|(k, v)| k.as_deref() == Some("init") && *v == Expr::Bool(false)));
        if init_false {
            return None;
        }
        match last.as_str() {
            "dataclass" => {
                return Some(DataclassStyle { kw_only, attrs: false });
            }
            "define" | "frozen" | "mutable" | "attrs" if name.starts_with("attr") || !name.contains('.') => {
                return Some(DataclassStyle { kw_only, attrs: true });
            }
            "s" if name == "attr.s" || name == "attr.attrs" => {
                return Some(DataclassStyle { kw_only, attrs: true });
            }
            _ => {}
        }
    }
    None
}

#[derive(Clone, Copy)]
struct DataclassStyle {
    kw_only: bool,
    attrs: bool,
}

/// A class definition with the module it lives in.
pub(super) struct ClassSite<'a> {
    pub module: &'a str,
    pub canonical: &'a str,
    pub file: &'a str,
    pub def: &'a ClassDef,
    pub loc: &'a Loc,
}

fn flatten(stmts: &[Stmt]) -> Vec<&Stmt> {
    let mut out = Vec::new();
    for s in stmts {
        match &s.kind {
            StmtKind::If { body, orelse, .. } => {
                out.extend(flatten(body));
                out.extend(flatten(orelse));
            }
            StmtKind::Try {
                body,
                handlers,
                orelse,
                finalbody,
            } => {
                out.extend(flatten(body));
                for (_, h) in handlers {
                    out.extend(flatten(h));
                }
                out.extend(flatten(orelse));
                out.extend(flatten(finalbody));
            }
            StmtKind::With(b) => out.extend(flatten(b)),
            _ => out.push(s),
        }
    }
    out
}

fn is_classvar(ann: &Expr) -> bool {
    let head = match ann {
        Expr::Subscript(v, _) => v.dotted(),
        other => other.dotted(),
    };
    head.is_some_and(|h| h == "ClassVar" || h.ends_with(".ClassVar"))
}

fn is_kw_only_sentinel(ann: &Expr) -> bool {
    ann.dotted().is_some_and(|h| h == "KW_ONLY" || h.ends_with(".KW_ONLY"))
}

fn field_call_flags(value: &Expr) -> Option<(bool, bool, Option<bool>)> {
    // dataclasses.field(...) / attr.ib(...) / attrs.field(...): (has_default, init, kw_only)
    if let Expr::Call(f, _, kws) = value {
        let name = f.dotted()?;
        let last = name.rsplit('.').next().unwrap_or(&name);
        if matches!(last, "field" | "ib" | "attrib") {
            let has_default = kws
                .iter()
                .any(|(k, _)| matches!(k.as_deref(), Some("default" | "default_factory" | "factory")));
            let init = !kws
                .iter()
                .any(|(k, v)| k.as_deref() == Some("init") && *v == Expr::Bool(false));
            let kw_only = kws
                .iter()
                .find(|(k, _)| k.as_deref() == Some("kw_only"))
                .map(|(_, v)| *v == Expr::Bool(true));
            return Some((has_default, init, kw_only));
        }
    }
    None
}

impl Ctx<'_> {
    /// Resolve a base or annotation expression to a canonical dotted path in `module`'s scope.
    pub(super) fn resolve_expr(&self, module: &str, e: &Expr) -> Option<String> {
        match e {
            Expr::Name(n) => {
                let ns = self.namespace(module);
                match ns.bindings.get(n).and_then(Acc::best) {
                    Some((
                        BindDef::From {
                            module: m2, name: n2, ..
                        },
                        _,
                    )) => Some(resolve_canonical(self, m2, n2)),
                    Some((BindDef::Import { module: m2, .. }, _)) => Some(m2.clone()),
                    Some(_) => Some(format!("{module}.{n}")),
                    None => Some(format!("builtins.{n}")),
                }
            }
            Expr::Attr(b, a) => {
                let base = self.resolve_expr(module, b)?;
                if self.modules.contains_key(&base) {
                    Some(resolve_canonical(self, &base, a))
                } else {
                    Some(format!("{base}.{a}"))
                }
            }
            Expr::Subscript(v, _) => self.resolve_expr(module, v),
            Expr::Call(f, _, _) => self.resolve_expr(module, f),
            _ => None,
        }
    }

    /// Look up a class by canonical path (memoised, cycle-safe).
    pub(super) fn class_by_path(&self, canonical: &str) -> Option<Rc<Class>> {
        if let Some(c) = self.classes.borrow().get(canonical) {
            return c.clone();
        }
        if self.class_in_progress.borrow().contains(canonical) {
            return None;
        }
        let (module, name) = canonical.rsplit_once('.')?;
        if !self.modules.contains_key(module) {
            return None;
        }
        let ns = self.namespace(module);
        let (def, loc) = ns.bindings.get(name).and_then(Acc::best)?.clone();
        let BindDef::Class(cd) = def else { return None };
        let file = self.file_for(module).cloned().unwrap_or_default();
        self.class_in_progress.borrow_mut().insert(canonical.to_string());
        let built = self.build_class(&ClassSite {
            module,
            canonical,
            file: &file,
            def: &cd,
            loc: &loc,
        });
        self.class_in_progress.borrow_mut().remove(canonical);
        let rc = Rc::new(built);
        self.classes
            .borrow_mut()
            .insert(canonical.to_string(), Some(rc.clone()));
        Some(rc)
    }

    pub(super) fn build_class(&self, site: &ClassSite<'_>) -> Class {
        let cd = site.def;
        let mut class = Class::new(ClassKind::Class);
        let mut base_paths: Vec<String> = Vec::new();
        for b in &cd.bases {
            if let Some(p) = self.resolve_expr(site.module, b) {
                base_paths.push(p);
            } else {
                class.external_base = true;
            }
        }
        // Kind from bases.
        for b in &base_paths {
            if ENUM_BASES.contains(&b.as_str()) {
                class.kind = ClassKind::Enum;
            } else if TYPEDDICT_BASES.contains(&b.as_str()) {
                class.kind = ClassKind::TypedDict;
            } else if PROTOCOL_BASES.contains(&b.as_str()) {
                class.kind = ClassKind::Protocol;
            } else if let Some(bc) = self.class_by_path(b)
                && matches!(bc.kind, ClassKind::Enum | ClassKind::TypedDict)
            {
                class.kind = bc.kind;
            }
        }
        if let Some((_, Expr::Bool(false))) = cd.keywords.iter().find(|(k, _)| k == "total") {
            class.total = false;
        }
        let namedtuple = base_paths.iter().any(|b| NAMEDTUPLE_BASES.contains(&b.as_str()));
        // MRO (C3 over in-distribution bases; external bases are leaves).
        let mut seqs: Vec<Vec<String>> = Vec::new();
        for b in &base_paths {
            if NEUTRAL_BASES.contains(&b.as_str()) {
                continue;
            }
            match self.class_by_path(b) {
                Some(bc) => {
                    let mut s = vec![b.clone()];
                    s.extend(bc.mro.iter().cloned());
                    if bc.external_base {
                        class.external_base = true;
                    }
                    seqs.push(s);
                }
                None => {
                    if !ENUM_BASES.contains(&b.as_str())
                        && !TYPEDDICT_BASES.contains(&b.as_str())
                        && !PROTOCOL_BASES.contains(&b.as_str())
                        && !NAMEDTUPLE_BASES.contains(&b.as_str())
                    {
                        class.external_base = true;
                    }
                    seqs.push(vec![b.clone()]);
                }
            }
        }
        seqs.push(
            base_paths
                .iter()
                .filter(|b| !NEUTRAL_BASES.contains(&b.as_str()))
                .cloned()
                .collect(),
        );
        class.mro = c3(seqs);
        class.bases = base_paths.iter().map(|b| crate::ty::Ty::named(b.clone())).collect();

        // Own members.
        let mut ctor: Option<Callable> = None;
        let mut new_ctor: Option<Callable> = None;
        let mut fields: Vec<(String, bool, bool)> = Vec::new(); // (init name, optional, kw_only)
        let dc = is_dataclass_like(cd);
        let mut kw_only_after = false;
        let typing = self.mode == Mode::Typing;
        let class_params: Vec<String> = cd.type_params.iter().map(|t| t.name.clone()).collect();
        let lower = |e: &Expr| self.lower(site.module, e, &class_params, 0);
        // Overload groups by method name (typing surface).
        let body = flatten(&cd.body);
        let mut overloads: std::collections::BTreeMap<String, Vec<(&Def, Loc)>> = std::collections::BTreeMap::new();
        let mut has_impl: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for s in &body {
            if let StmtKind::Def(d) = &s.kind {
                if sig::has_decorator(d, "overload") {
                    overloads.entry(d.name.clone()).or_default().push((
                        d,
                        Loc {
                            file: site.file.to_string(),
                            line: s.line,
                            col: s.col,
                        },
                    ));
                } else {
                    has_impl.insert(d.name.clone());
                }
            }
        }
        for s in body {
            let loc = Loc {
                file: site.file.to_string(),
                line: s.line,
                col: s.col,
            };
            match &s.kind {
                StmtKind::Def(d) => {
                    if sig::has_decorator(d, "overload") {
                        // Runtime: overload stubs are replaced by the implementation. Typing: the group is built
                        // once, at the implementation or (stubs) at the last overload.
                        let group = overloads.get(&d.name).map(Vec::len).unwrap_or(0);
                        let is_last = overloads
                            .get(&d.name)
                            .and_then(|g| g.last())
                            .is_some_and(|(o, l)| std::ptr::eq(*o, &**d) && l.line == s.line);
                        if !typing || has_impl.contains(&d.name) || !is_last || group == 0 {
                            continue;
                        }
                    }
                    if d.name == "__getattr__" || d.name == "__getattribute__" {
                        class.open = true;
                    }
                    if d.decorators.iter().any(|e| {
                        matches!(sig::decorator_name(e), Some(n) if n.ends_with(".setter") || n.ends_with(".deleter"))
                    }) {
                        if let Some(Member {
                            kind: MemberKind::Attribute { readonly, .. },
                            ..
                        }) = class.members.get_mut(&d.name)
                            && d.decorators.iter().any(|e| matches!(sig::decorator_name(e), Some(n) if n.ends_with(".setter")))
                        {
                            *readonly = false;
                        }
                        continue;
                    }
                    let is_static = sig::has_decorator(d, "staticmethod");
                    let is_cls = sig::has_decorator(d, "classmethod");
                    let is_prop = sig::has_decorator(d, "property")
                        || sig::has_decorator(d, "abstractproperty")
                        || sig::has_decorator(d, "cached_property");
                    if is_prop {
                        class.members.insert(
                            d.name.clone(),
                            Member {
                                kind: MemberKind::Attribute {
                                    ty: d.returns.as_ref().filter(|_| typing).map(lower),
                                    readonly: !sig::has_decorator(d, "cached_property"),
                                    optional: false,
                                    is_static: false,
                                    property: true,
                                    declared_only: false,
                                },
                                loc: loc.clone(),
                                owner: site.canonical.to_string(),
                            },
                        );
                        continue;
                    }
                    let group: &[(&Def, Loc)] = if typing {
                        overloads.get(&d.name).map(Vec::as_slice).unwrap_or(&[])
                    } else {
                        &[]
                    };
                    let mut tparams = class_params.clone();
                    tparams.extend(d.type_params.iter().map(|t| t.name.clone()));
                    let lower_m = |e: &Expr| self.lower(site.module, e, &tparams, 0);
                    let callable =
                        sig::callable(d, group, !is_static, &loc, if typing { Some(&lower_m) } else { None });
                    match d.name.as_str() {
                        "__init__" => ctor = Some(callable.clone()),
                        "__new__" => new_ctor = Some(callable.clone()),
                        _ => {}
                    }
                    if matches!(
                        d.name.as_str(),
                        "__init__" | "__post_init__" | "__new__" | "__attrs_post_init__"
                    ) {
                        for (attr, ann, line, col) in &d.self_attrs {
                            class.members.entry(attr.clone()).or_insert(Member {
                                kind: MemberKind::Attribute {
                                    ty: ann.as_ref().filter(|_| typing).map(lower),
                                    readonly: false,
                                    optional: false,
                                    is_static: false,
                                    property: false,
                                    declared_only: false,
                                },
                                loc: Loc {
                                    file: site.file.to_string(),
                                    line: *line,
                                    col: *col,
                                },
                                owner: site.canonical.to_string(),
                            });
                        }
                    }
                    let binding = if is_static {
                        MethodKind::Static
                    } else if is_cls {
                        MethodKind::Class
                    } else {
                        MethodKind::Instance
                    };
                    class.members.insert(
                        d.name.clone(),
                        Member {
                            kind: MemberKind::Method {
                                callable,
                                binding,
                                optional: false,
                            },
                            loc,
                            owner: site.canonical.to_string(),
                        },
                    );
                }
                StmtKind::Class(nested) => {
                    let canonical = format!("{}.{}", site.canonical, nested.name);
                    let inner = self.build_class(&ClassSite {
                        module: site.module,
                        canonical: &canonical,
                        file: site.file,
                        def: nested,
                        loc: &loc,
                    });
                    class.members.insert(
                        nested.name.clone(),
                        Member {
                            kind: MemberKind::Class(Box::new(inner)),
                            loc,
                            owner: site.canonical.to_string(),
                        },
                    );
                }
                StmtKind::Assign {
                    targets,
                    value,
                    annotation,
                } => {
                    if let Some(a) = annotation
                        && is_kw_only_sentinel(a)
                    {
                        kw_only_after = true;
                        continue;
                    }
                    for t in targets {
                        let Target::Name(n) = t else { continue };
                        if n.starts_with("__") && n.ends_with("__") {
                            continue;
                        }
                        let classvar = annotation.as_ref().is_some_and(is_classvar);
                        if class.kind == ClassKind::Enum && value.is_some() && annotation.is_none() {
                            class.members.insert(
                                n.clone(),
                                Member {
                                    kind: MemberKind::EnumMember {
                                        value: value.as_ref().map(|v| format!("{v:?}")),
                                    },
                                    loc: loc.clone(),
                                    owner: site.canonical.to_string(),
                                },
                            );
                            continue;
                        }
                        let declared_only = value.is_none()
                            && dc.is_none()
                            && !namedtuple
                            && class.kind != ClassKind::TypedDict
                            && class.kind != ClassKind::Protocol;
                        let qual = annotation.as_ref().map(qualifiers).unwrap_or_default();
                        let optional = class.kind == ClassKind::TypedDict
                            && (qual.not_required || (!class.total && !qual.required));
                        class.members.insert(
                            n.clone(),
                            Member {
                                kind: MemberKind::Attribute {
                                    ty: annotation.as_ref().filter(|_| typing).map(lower),
                                    readonly: qual.read_only || qual.final_,
                                    optional,
                                    is_static: classvar,
                                    property: false,
                                    declared_only,
                                },
                                loc: loc.clone(),
                                owner: site.canonical.to_string(),
                            },
                        );
                        // Dataclass / attrs / NamedTuple fields, in order.
                        if (dc.is_some() || namedtuple) && annotation.is_some() && !classvar {
                            let (has_default, init, kw) = match value {
                                Some(v) => field_call_flags(v).unwrap_or((true, true, None)),
                                None => (false, true, None),
                            };
                            if init {
                                let style = dc.unwrap_or(DataclassStyle {
                                    kw_only: false,
                                    attrs: false,
                                });
                                let name = if style.attrs {
                                    n.strip_prefix('_').unwrap_or(n).to_string()
                                } else {
                                    n.clone()
                                };
                                let kw_only = kw.unwrap_or(style.kw_only || kw_only_after);
                                fields.retain(|(f, _, _)| *f != name);
                                fields.push((name, has_default, kw_only));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        class.ctor = ctor.or(new_ctor);
        if class.ctor.is_some() {
            class.ctor_owner = site.canonical.to_string();
        }
        if class.ctor.is_none() && (dc.is_some() || namedtuple) {
            // Inherited dataclass fields come first.
            let mut all_fields: Vec<(String, bool, bool)> = Vec::new();
            for anc in class.mro.iter().rev() {
                if let Some(ac) = self.class_by_path(anc)
                    && let Some(c) = &ac.ctor
                    && let Some(s) = c.sigs.first()
                    && self.synthesized.borrow().contains(anc)
                {
                    for p in &s.params {
                        all_fields.retain(|(f, _, _)| *f != p.name);
                        all_fields.push((p.name.clone(), p.optional, p.kind == ParamKind::KwOnly));
                    }
                }
            }
            for f in fields {
                all_fields.retain(|(n, _, _)| *n != f.0);
                all_fields.push(f);
            }
            let mut params: Vec<Param> = all_fields
                .iter()
                .filter(|f| !f.2)
                .map(|(n, opt, _)| Param {
                    name: n.clone(),
                    kind: ParamKind::PosOrKw,
                    optional: *opt,
                    ty: None,
                })
                .collect();
            params.extend(all_fields.iter().filter(|f| f.2).map(|(n, opt, _)| Param {
                name: n.clone(),
                kind: ParamKind::KwOnly,
                optional: *opt,
                ty: None,
            }));
            class.ctor = Some(Callable {
                sigs: vec![Signature {
                    type_params: Vec::new(),
                    params,
                    ret: None,
                    loc: site.loc.clone(),
                }],
                is_async: false,
                opaque_decorator: None,
            });
            self.synthesized.borrow_mut().insert(site.canonical.to_string());
            class.ctor_owner = site.canonical.to_string();
        }
        // Inherit members and the constructor along the MRO.
        let mut ctor_blocked = false;
        for anc in class.mro.clone() {
            match self.class_by_path(&anc) {
                Some(ac) => {
                    for (k, m) in &ac.members {
                        class.members.entry(k.clone()).or_insert_with(|| m.clone());
                    }
                    if class.ctor.is_none() && !ctor_blocked && ac.ctor.is_some() {
                        class.ctor = ac.ctor.clone();
                        class.ctor_owner = ac.ctor_owner.clone();
                    }
                    if ac.open {
                        class.open = true;
                    }
                }
                None => {
                    if !ENUM_BASES.contains(&anc.as_str())
                        && !TYPEDDICT_BASES.contains(&anc.as_str())
                        && !PROTOCOL_BASES.contains(&anc.as_str())
                        && !NAMEDTUPLE_BASES.contains(&anc.as_str())
                    {
                        ctor_blocked = true;
                    }
                }
            }
        }
        class.members.retain(|k, _| public_member(k) || k == "__init__");
        class.members.remove("__init__");
        if class.external_base {
            class.open = true;
        }
        class
    }
}

#[derive(Default)]
struct Qualifiers {
    required: bool,
    not_required: bool,
    read_only: bool,
    final_: bool,
}

/// Type qualifiers wrapped around an annotation (`Final[...]`, `NotRequired[ReadOnly[...]]`, ...).
fn qualifiers(e: &Expr) -> Qualifiers {
    let mut q = Qualifiers::default();
    let mut cur = e;
    loop {
        let (head, inner) = match cur {
            Expr::Subscript(v, args) => (v.dotted(), args.first()),
            other => (other.dotted(), None),
        };
        let last = head.as_deref().map(|h| h.rsplit('.').next().unwrap_or(h).to_string());
        match last.as_deref() {
            Some("Required") => q.required = true,
            Some("NotRequired") => q.not_required = true,
            Some("ReadOnly") => q.read_only = true,
            Some("Final") => q.final_ = true,
            Some("Annotated") => {}
            _ => return q,
        }
        match inner {
            Some(i) => cur = i,
            None => return q,
        }
    }
}

/// C3 linearisation; falls back to depth-first order when the hierarchy is inconsistent.
fn c3(mut seqs: Vec<Vec<String>>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let fallback: Vec<String> = seqs.iter().flatten().cloned().collect();
    loop {
        seqs.retain(|s| !s.is_empty());
        if seqs.is_empty() {
            return out;
        }
        let head = seqs.iter().find_map(|s| {
            let h = &s[0];
            (!seqs.iter().any(|t| t[1..].contains(h))).then(|| h.clone())
        });
        match head {
            Some(h) => {
                for s in seqs.iter_mut() {
                    if s[0] == h {
                        s.remove(0);
                    }
                }
                out.push(h);
            }
            None => {
                let mut seen = Vec::new();
                for f in fallback {
                    if !seen.contains(&f) {
                        seen.push(f);
                    }
                }
                return seen;
            }
        }
    }
}
