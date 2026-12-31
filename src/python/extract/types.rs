//! Lowering Python annotations to the shared type algebra, with names resolved in their module's scope.

use std::collections::BTreeSet;

use super::super::syntax::Expr;
use super::{Acc, BindDef, Ctx};
use crate::ty::{FnParam, FnTy, Lit, Prim, TupleElem, Ty};

/// Maximum recursion depth for lowering a single Python annotation before truncating with a SHA-256 fingerprint.
const MAX_LOWER_DEPTH: usize = 24;
/// Maximum type AST nodes constructed while lowering a single Python annotation.
const MAX_LOWER_NODES: usize = 4_096;

/// ABCs that live in `collections.abc` whatever module they were imported from.
const ABCS: &[&str] = &[
    "Iterable",
    "Iterator",
    "Mapping",
    "MutableMapping",
    "Sequence",
    "MutableSequence",
    "Collection",
    "Container",
    "MutableSet",
    "Callable",
    "Awaitable",
    "Coroutine",
    "AsyncIterator",
    "AsyncIterable",
    "Generator",
    "AsyncGenerator",
    "Hashable",
    "Sized",
    "Reversible",
    "KeysView",
    "ItemsView",
    "ValuesView",
    "ByteString",
];

/// Map spellings of the same type onto one canonical path.
pub fn normalise_path(p: &str) -> String {
    let p = p
        .strip_prefix("typing_extensions.")
        .map_or_else(|| p.to_string(), |r| format!("typing.{r}"));
    if let Some(name) = p.strip_prefix("typing.") {
        match name {
            "List" => return "builtins.list".into(),
            "Dict" => return "builtins.dict".into(),
            "Set" => return "builtins.set".into(),
            "FrozenSet" => return "builtins.frozenset".into(),
            "Tuple" => return "builtins.tuple".into(),
            "Type" => return "builtins.type".into(),
            "Text" => return "builtins.str".into(),
            "AbstractSet" => return "collections.abc.Set".into(),
            "DefaultDict" => return "collections.defaultdict".into(),
            "OrderedDict" => return "collections.OrderedDict".into(),
            "Counter" => return "collections.Counter".into(),
            "Deque" => return "collections.deque".into(),
            "ChainMap" => return "collections.ChainMap".into(),
            n if ABCS.contains(&n) => return format!("collections.abc.{n}"),
            _ => {}
        }
    }
    p
}

impl Ctx<'_> {
    /// Lower an annotation expression written in `module`. `params` are type-parameter names in scope.
    pub(super) fn lower(&self, module: &str, e: &Expr, params: &[String], depth: usize) -> Ty {
        let mut remaining = MAX_LOWER_NODES;
        self.lower_bounded(module, e, params, depth, &mut remaining)
    }

    fn lower_bounded(&self, module: &str, e: &Expr, params: &[String], depth: usize, remaining: &mut usize) -> Ty {
        if depth > MAX_LOWER_DEPTH {
            let digest = self.expr_fingerprint(module, e, params);
            return Ty::Opaque(format!("<truncated:depth:{digest}>"));
        }
        if *remaining == 0 {
            let digest = self.expr_fingerprint(module, e, params);
            return Ty::Opaque(format!("<truncated:nodes:{digest}>"));
        }
        *remaining -= 1;
        let d = depth + 1;
        match e {
            Expr::None => Ty::Prim(Prim::None),
            Expr::Str(s) => {
                // Forward reference: parse the string as an expression.
                match super::super::parse::parse_expression(s) {
                    Some(inner) => self.lower_bounded(module, &inner, params, d, remaining),
                    None => Ty::Opaque(s.clone()),
                }
            }
            Expr::BinOp(a, "|", b) => Ty::union(vec![
                self.lower_bounded(module, a, params, d, remaining),
                self.lower_bounded(module, b, params, d, remaining),
            ]),
            Expr::Name(n) if params.iter().any(|p| p == n) => Ty::Param(n.clone()),
            Expr::Name(_) | Expr::Attr(_, _) => self.lower_ref(module, e, &[], params, d, remaining),
            Expr::Subscript(base, args) => self.lower_ref(module, base, args, params, d, remaining),
            Expr::Other(t) => Ty::Opaque(t.clone()),
            other => Ty::Opaque(format!("{other:?}")),
        }
    }

    fn lower_ref(
        &self,
        module: &str,
        base: &Expr,
        args: &[Expr],
        params: &[String],
        d: usize,
        remaining: &mut usize,
    ) -> Ty {
        let Some(raw) = self.resolve_expr(module, base) else {
            return Ty::Opaque(format!("{base:?}"));
        };
        let path = normalise_path(&raw);
        let lower_all = |xs: &[Expr], rem: &mut usize| -> Vec<Ty> {
            xs.iter()
                .map(|x| self.lower_bounded(module, x, params, d, rem))
                .collect()
        };
        match path.as_str() {
            "typing.Any" => Ty::Any,
            "builtins.object" => Ty::Top,
            "typing.NoReturn" | "typing.Never" => Ty::Never,
            "builtins.None" => Ty::Prim(Prim::None),
            "typing.LiteralString" => Ty::named("builtins.str"),
            "typing.Optional" => match args.first() {
                Some(a) => Ty::union(vec![
                    self.lower_bounded(module, a, params, d, remaining),
                    Ty::Prim(Prim::None),
                ]),
                None => Ty::Any,
            },
            "typing.Union" => Ty::union(lower_all(args, remaining)),
            "typing.Annotated" | "typing.Final" | "typing.ClassVar" | "typing.Required" | "typing.NotRequired"
            | "typing.ReadOnly" => match args.first() {
                Some(a) => self.lower_bounded(module, a, params, d, remaining),
                None => Ty::Any,
            },
            "typing.Literal" => Ty::union(args.iter().map(|a| self.literal(module, a, remaining)).collect()),
            "collections.abc.Callable" => match args {
                [Expr::List(ps), ret] => Ty::Fn(Box::new(FnTy {
                    type_params: Vec::new(),
                    params: Some(
                        ps.iter()
                            .enumerate()
                            .map(|(i, p)| FnParam {
                                name: format!("p{i}"),
                                ty: self.lower_bounded(module, p, params, d, remaining),
                                optional: false,
                                rest: false,
                            })
                            .collect(),
                    ),
                    ret: self.lower_bounded(module, ret, params, d, remaining),
                    construct: false,
                })),
                [Expr::Ellipsis, ret] => Ty::Fn(Box::new(FnTy {
                    type_params: Vec::new(),
                    params: None,
                    ret: self.lower_bounded(module, ret, params, d, remaining),
                    construct: false,
                })),
                [] => Ty::Fn(Box::new(FnTy {
                    type_params: Vec::new(),
                    params: None,
                    ret: Ty::Any,
                    construct: false,
                })),
                _ => Ty::Opaque(format!("Callable{args:?}")),
            },
            "builtins.tuple" if !args.is_empty() => match args {
                [Expr::Tuple(empty)] if empty.is_empty() => Ty::Tuple(Vec::new()),
                [one, Expr::Ellipsis] => Ty::Tuple(vec![TupleElem {
                    ty: self.lower_bounded(module, one, params, d, remaining),
                    optional: false,
                    rest: true,
                }]),
                _ => Ty::Tuple(
                    args.iter()
                        .map(|a| TupleElem {
                            ty: self.lower_bounded(module, a, params, d, remaining),
                            optional: false,
                            rest: false,
                        })
                        .collect(),
                ),
            },
            _ => {
                // Type variables and in-distribution aliases.
                if let Some(t) = self.lower_alias(&raw, params, d, remaining) {
                    return t;
                }
                Ty::Named {
                    path,
                    args: lower_all(args, remaining),
                }
            }
        }
    }

    fn literal(&self, module: &str, e: &Expr, remaining: &mut usize) -> Ty {
        match e {
            Expr::Str(s) => Ty::Lit(Lit::Str(s.clone())),
            Expr::Int(n) => Ty::Lit(Lit::Num(n.clone())),
            Expr::Neg(inner) => match &**inner {
                Expr::Int(n) => Ty::Lit(Lit::Num(format!("-{n}"))),
                other => Ty::Opaque(format!("-{other:?}")),
            },
            Expr::Bool(b) => Ty::Lit(Lit::Bool(*b)),
            Expr::Bytes(b) => Ty::Lit(Lit::Bytes(b.clone())),
            Expr::None => Ty::Prim(Prim::None),
            Expr::Attr(base, member) => match self.resolve_expr(module, base) {
                Some(p) => Ty::Lit(Lit::Enum(p, member.clone())),
                None => Ty::Opaque(format!("{e:?}")),
            },
            Expr::Subscript(..) => self.lower_bounded(module, e, &[], 1, remaining),
            other => Ty::Opaque(format!("{other:?}")),
        }
    }

    /// Expand `X = TypeVar(...)` to a type parameter and module-level aliases to what they alias.
    /// Re-entering an alias currently being expanded lowers to a nominal `Ty::Named` reference
    /// so recursive aliases do not truncate and body changes remain visible at the first level.
    fn lower_alias(&self, canonical: &str, params: &[String], d: usize, remaining: &mut usize) -> Option<Ty> {
        if self.alias_in_progress.borrow().contains(canonical) {
            return Some(Ty::named(canonical));
        }
        let was_empty = self.alias_in_progress.borrow().is_empty();
        if was_empty && d <= 2 {
            let key = (canonical.to_string(), params.to_vec());
            if let Some(cached) = self.alias_cache.borrow().get(&key) {
                return Some(cached.clone());
            }
        }

        let (m, name) = canonical.rsplit_once('.')?;
        if !self.modules.contains_key(m) {
            return None;
        }
        let ns = self.namespace(m);
        let (def, _) = ns.bindings.get(name).and_then(Acc::best)?.clone();
        let target_expr = match def {
            BindDef::Value {
                value: Some(Expr::Call(f, _, _)),
                ..
            } if f
                .dotted()
                .is_some_and(|n| n.ends_with("TypeVar") || n.ends_with("ParamSpec") || n.ends_with("TypeVarTuple")) =>
            {
                return Some(Ty::Param(name.to_string()));
            }
            BindDef::TypeAlias { value } => value,
            BindDef::Value {
                value: Some(v),
                annotation,
            } => {
                let explicit = annotation
                    .as_ref()
                    .and_then(Expr::dotted)
                    .is_some_and(|a| a.ends_with("TypeAlias"));
                let typelike = matches!(v, Expr::Subscript(..) | Expr::BinOp(_, "|", _));
                if !(explicit || typelike) {
                    return None;
                }
                v
            }
            _ => return None,
        };

        self.alias_in_progress.borrow_mut().insert(canonical.to_string());
        let ty = self.lower_bounded(m, &target_expr, params, d, remaining);
        self.alias_in_progress.borrow_mut().remove(canonical);

        if was_empty && d <= 2 && !ty.has_truncated() {
            let key = (canonical.to_string(), params.to_vec());
            self.alias_cache.borrow_mut().insert(key, ty.clone());
        }
        Some(ty)
    }

    /// Cycle-safe, DAG-memoised FIPS 180-4 SHA-256 content fingerprint of an unexpanded annotation
    /// expression in `module`'s scope.
    fn expr_fingerprint(&self, module: &str, e: &Expr, params: &[String]) -> String {
        let mut fp_in_progress = BTreeSet::new();
        let mut hit_cycle = false;
        self.expr_fingerprint_inner(module, e, params, &mut fp_in_progress, &mut hit_cycle)
    }

    fn alias_fingerprint(
        &self,
        canonical: &str,
        params: &[String],
        fp_in_progress: &mut BTreeSet<String>,
        hit_cycle: &mut bool,
    ) -> Option<String> {
        if fp_in_progress.contains(canonical) {
            *hit_cycle = true;
            return Some(format!("CYCLE:{canonical}"));
        }
        let cache_key = (canonical.to_string(), params.to_vec());
        if let Some(cached) = self.alias_fingerprints.borrow().get(&cache_key) {
            return Some(cached.clone());
        }

        let (m, name) = canonical.rsplit_once('.')?;
        if !self.modules.contains_key(m) {
            return None;
        }
        let ns = self.namespace(m);
        let (def, _) = ns.bindings.get(name).and_then(Acc::best)?.clone();
        let target_expr = match def {
            BindDef::Value {
                value: Some(Expr::Call(f, _, _)),
                ..
            } if f
                .dotted()
                .is_some_and(|n| n.ends_with("TypeVar") || n.ends_with("ParamSpec") || n.ends_with("TypeVarTuple")) =>
            {
                return Some(format!("PARAM:{name}"));
            }
            BindDef::TypeAlias { value } => value,
            BindDef::Value {
                value: Some(v),
                annotation,
            } => {
                let explicit = annotation
                    .as_ref()
                    .and_then(Expr::dotted)
                    .is_some_and(|a| a.ends_with("TypeAlias"));
                let typelike = matches!(v, Expr::Subscript(..) | Expr::BinOp(_, "|", _));
                if !(explicit || typelike) {
                    return None;
                }
                v
            }
            _ => return None,
        };

        fp_in_progress.insert(canonical.to_string());
        let mut local_cycle = false;
        let body_fp = self.expr_fingerprint_inner(m, &target_expr, params, fp_in_progress, &mut local_cycle);
        fp_in_progress.remove(canonical);
        *hit_cycle |= local_cycle;

        let digest = crate::snapshot::sha256_hex(format!("ALIAS:{body_fp}").as_bytes());
        if !local_cycle {
            self.alias_fingerprints.borrow_mut().insert(cache_key, digest.clone());
        }
        Some(digest)
    }

    fn expr_fingerprint_inner(
        &self,
        module: &str,
        e: &Expr,
        params: &[String],
        fp_in_progress: &mut BTreeSet<String>,
        hit_cycle: &mut bool,
    ) -> String {
        let repr = match e {
            Expr::None => "None".to_string(),
            Expr::Bool(b) => format!("Bool({b})"),
            Expr::Int(n) => format!("Int({n})"),
            Expr::Bytes(b) => format!("Bytes({b:?})"),
            Expr::Ellipsis => "Ellipsis".to_string(),
            Expr::Str(s) => match super::super::parse::parse_expression(s) {
                Some(inner) => {
                    let sub = self.expr_fingerprint_inner(module, &inner, params, fp_in_progress, hit_cycle);
                    format!("Fwd({sub})")
                }
                None => format!("Str({s:?})"),
            },
            Expr::Neg(inner) => {
                let sub = self.expr_fingerprint_inner(module, inner, params, fp_in_progress, hit_cycle);
                format!("Neg({sub})")
            }
            Expr::BinOp(a, op, b) => {
                let fa = self.expr_fingerprint_inner(module, a, params, fp_in_progress, hit_cycle);
                let fb = self.expr_fingerprint_inner(module, b, params, fp_in_progress, hit_cycle);
                format!("Bin({op},{fa},{fb})")
            }
            Expr::Name(n) if params.iter().any(|p| p == n) => format!("Param({n})"),
            Expr::Name(_) | Expr::Attr(_, _) => self.ref_fingerprint(module, e, params, fp_in_progress, hit_cycle),
            Expr::Subscript(base, args) => {
                let fb = self.ref_fingerprint(module, base, params, fp_in_progress, hit_cycle);
                let fargs: Vec<String> = args
                    .iter()
                    .map(|a| self.expr_fingerprint_inner(module, a, params, fp_in_progress, hit_cycle))
                    .collect();
                format!("Sub({fb},[{}])", fargs.join(","))
            }
            Expr::List(xs) => {
                let items: Vec<String> = xs
                    .iter()
                    .map(|x| self.expr_fingerprint_inner(module, x, params, fp_in_progress, hit_cycle))
                    .collect();
                format!("List([{}])", items.join(","))
            }
            Expr::Tuple(xs) => {
                let items: Vec<String> = xs
                    .iter()
                    .map(|x| self.expr_fingerprint_inner(module, x, params, fp_in_progress, hit_cycle))
                    .collect();
                format!("Tuple([{}])", items.join(","))
            }
            Expr::Call(f, args, kwargs) => {
                let ff = self.expr_fingerprint_inner(module, f, params, fp_in_progress, hit_cycle);
                let fargs: Vec<String> = args
                    .iter()
                    .map(|a| self.expr_fingerprint_inner(module, a, params, fp_in_progress, hit_cycle))
                    .collect();
                let fkw: Vec<String> = kwargs
                    .iter()
                    .map(|(k, v)| {
                        format!(
                            "{k:?}={}",
                            self.expr_fingerprint_inner(module, v, params, fp_in_progress, hit_cycle)
                        )
                    })
                    .collect();
                format!("Call({ff},[{}],[{}])", fargs.join(","), fkw.join(","))
            }
            Expr::Float(f) => format!("Float({f})"),
            Expr::Not(inner) => {
                let sub = self.expr_fingerprint_inner(module, inner, params, fp_in_progress, hit_cycle);
                format!("Not({sub})")
            }
            Expr::BoolOp(op, xs) => {
                let items: Vec<String> = xs
                    .iter()
                    .map(|x| self.expr_fingerprint_inner(module, x, params, fp_in_progress, hit_cycle))
                    .collect();
                format!("BoolOp({op},[{}])", items.join(","))
            }
            Expr::Compare(lhs, ops) => {
                let fl = self.expr_fingerprint_inner(module, lhs, params, fp_in_progress, hit_cycle);
                let fops: Vec<String> = ops
                    .iter()
                    .map(|(op, rhs)| {
                        format!(
                            "{op}:{}",
                            self.expr_fingerprint_inner(module, rhs, params, fp_in_progress, hit_cycle)
                        )
                    })
                    .collect();
                format!("Cmp({fl},[{}])", fops.join(","))
            }
            Expr::Other(t) => format!("Other({t:?})"),
        };
        crate::snapshot::sha256_hex(repr.as_bytes())
    }

    fn ref_fingerprint(
        &self,
        module: &str,
        base: &Expr,
        params: &[String],
        fp_in_progress: &mut BTreeSet<String>,
        hit_cycle: &mut bool,
    ) -> String {
        let Some(raw) = self.resolve_expr(module, base) else {
            return format!("Unresolved({base:?})");
        };
        if let Some(afp) = self.alias_fingerprint(&raw, params, fp_in_progress, hit_cycle) {
            format!("Alias({afp})")
        } else {
            format!("Ref({})", normalise_path(&raw))
        }
    }
}
