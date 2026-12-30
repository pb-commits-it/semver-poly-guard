//! Python signatures and decorators.

use super::syntax::{Def, Expr, ParamSyn};
use crate::model::{Callable, Loc, Param, ParamKind, Signature};
use crate::ty::Ty;

/// Decorators known not to change how a function is called (matched on the last dotted component).
const PRESERVING: &[&str] = &[
    "wraps",
    "cache",
    "lru_cache",
    "cached_property",
    "property",
    "staticmethod",
    "classmethod",
    "abstractmethod",
    "abstractproperty",
    "abstractclassmethod",
    "abstractstaticmethod",
    "final",
    "override",
    "overload",
    "no_type_check",
    "deprecated",
    "contextmanager",
    "asynccontextmanager",
    "singledispatch",
    "singledispatchmethod",
    "setter",
    "getter",
    "deleter",
    "register",
    "coroutine",
    "type_check_only",
];

/// Name of a decorator expression (`a.b.c(...)` -> `a.b.c`).
pub fn decorator_name(e: &Expr) -> Option<String> {
    match e {
        Expr::Call(f, _, _) => f.dotted(),
        other => other.dotted(),
    }
}

/// Last dotted component of a decorator.
pub fn decorator_last(e: &Expr) -> Option<String> {
    decorator_name(e).map(|n| n.rsplit('.').next().unwrap_or(&n).to_string())
}

/// The first decorator whose effect on the call signature is unknown, if any.
pub fn opaque_decorator(d: &Def) -> Option<String> {
    d.decorators.iter().find_map(|e| match decorator_last(e) {
        Some(last) if PRESERVING.contains(&last.as_str()) => None,
        Some(_) => decorator_name(e),
        None => Some("<expression>".into()),
    })
}

/// Is the definition decorated with `name` (last component)?
pub fn has_decorator(d: &Def, name: &str) -> bool {
    d.decorators.iter().any(|e| decorator_last(e).as_deref() == Some(name))
}

/// Annotation lowering callback (typing surface only).
pub type Lower<'a> = Option<&'a dyn Fn(&Expr) -> Ty>;

fn param(p: &ParamSyn, kind: ParamKind, lower: Lower<'_>) -> Param {
    Param {
        name: p.name.clone(),
        kind,
        optional: p.has_default || matches!(kind, ParamKind::VarPos | ParamKind::VarKw),
        ty: match (lower, &p.annotation) {
            (Some(f), Some(a)) => Some(f(a)),
            _ => None,
        },
    }
}

/// Build the caller-visible signature; `drop_first` removes `self`/`cls` for bound methods.
pub fn signature(d: &Def, drop_first: bool, loc: &Loc, lower: Lower<'_>) -> Signature {
    let mut params = Vec::new();
    params.extend(d.params.posonly.iter().map(|p| param(p, ParamKind::PosOnly, lower)));
    params.extend(d.params.args.iter().map(|p| param(p, ParamKind::PosOrKw, lower)));
    if let Some(v) = &d.params.vararg {
        params.push(param(v, ParamKind::VarPos, lower));
    }
    params.extend(d.params.kwonly.iter().map(|p| param(p, ParamKind::KwOnly, lower)));
    if let Some(k) = &d.params.kwarg {
        params.push(param(k, ParamKind::VarKw, lower));
    }
    if drop_first && !params.is_empty() && params[0].kind.positional() {
        params.remove(0);
    }
    Signature {
        type_params: Vec::new(),
        params,
        ret: match (lower, &d.returns) {
            (Some(f), Some(r)) => Some(f(r)),
            _ => None,
        },
        loc: loc.clone(),
    }
}

/// The callable of a function definition; `overloads` (typing surface) replace the implementation signature.
pub fn callable(d: &Def, overloads: &[(&Def, Loc)], drop_first: bool, loc: &Loc, lower: Lower<'_>) -> Callable {
    let sigs = if overloads.is_empty() {
        vec![signature(d, drop_first, loc, lower)]
    } else {
        overloads
            .iter()
            .map(|(o, l)| signature(o, drop_first, l, lower))
            .collect()
    };
    Callable {
        sigs,
        is_async: d.is_async,
        opaque_decorator: opaque_decorator(d),
    }
}
