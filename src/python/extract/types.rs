//! Lowering Python annotations to the shared type algebra, with names resolved in their module's scope.

use super::super::syntax::Expr;
use super::{Acc, BindDef, Ctx};
use crate::ty::{FnParam, FnTy, Lit, Prim, TupleElem, Ty};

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
        if depth > 24 {
            return Ty::Opaque("<deeply nested annotation>".into());
        }
        let d = depth + 1;
        match e {
            Expr::None => Ty::Prim(Prim::None),
            Expr::Str(s) => {
                // Forward reference: parse the string as an expression.
                match super::super::parse::parse_expression(s) {
                    Some(inner) => self.lower(module, &inner, params, d),
                    None => Ty::Opaque(s.clone()),
                }
            }
            Expr::BinOp(a, "|", b) => {
                Ty::union(vec![self.lower(module, a, params, d), self.lower(module, b, params, d)])
            }
            Expr::Name(n) if params.iter().any(|p| p == n) => Ty::Param(n.clone()),
            Expr::Name(_) | Expr::Attr(_, _) => self.lower_ref(module, e, &[], params, d),
            Expr::Subscript(base, args) => self.lower_ref(module, base, args, params, d),
            Expr::Other(t) => Ty::Opaque(t.clone()),
            other => Ty::Opaque(format!("{other:?}")),
        }
    }

    fn lower_ref(&self, module: &str, base: &Expr, args: &[Expr], params: &[String], d: usize) -> Ty {
        let Some(raw) = self.resolve_expr(module, base) else {
            return Ty::Opaque(format!("{base:?}"));
        };
        let path = normalise_path(&raw);
        let lower_all = |xs: &[Expr]| xs.iter().map(|x| self.lower(module, x, params, d)).collect::<Vec<_>>();
        match path.as_str() {
            "typing.Any" => Ty::Any,
            "builtins.object" => Ty::Top,
            "typing.NoReturn" | "typing.Never" => Ty::Never,
            "builtins.None" => Ty::Prim(Prim::None),
            "typing.LiteralString" => Ty::named("builtins.str"),
            "typing.Optional" => match args.first() {
                Some(a) => Ty::union(vec![self.lower(module, a, params, d), Ty::Prim(Prim::None)]),
                None => Ty::Any,
            },
            "typing.Union" => Ty::union(lower_all(args)),
            "typing.Annotated" | "typing.Final" | "typing.ClassVar" | "typing.Required" | "typing.NotRequired"
            | "typing.ReadOnly" => match args.first() {
                Some(a) => self.lower(module, a, params, d),
                None => Ty::Any,
            },
            "typing.Literal" => Ty::union(args.iter().map(|a| self.literal(module, a)).collect()),
            "collections.abc.Callable" => match args {
                [Expr::List(ps), ret] => Ty::Fn(Box::new(FnTy {
                    type_params: Vec::new(),
                    params: Some(
                        ps.iter()
                            .enumerate()
                            .map(|(i, p)| FnParam {
                                name: format!("p{i}"),
                                ty: self.lower(module, p, params, d),
                                optional: false,
                                rest: false,
                            })
                            .collect(),
                    ),
                    ret: self.lower(module, ret, params, d),
                    construct: false,
                })),
                [Expr::Ellipsis, ret] => Ty::Fn(Box::new(FnTy {
                    type_params: Vec::new(),
                    params: None,
                    ret: self.lower(module, ret, params, d),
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
                    ty: self.lower(module, one, params, d),
                    optional: false,
                    rest: true,
                }]),
                _ => Ty::Tuple(
                    args.iter()
                        .map(|a| TupleElem {
                            ty: self.lower(module, a, params, d),
                            optional: false,
                            rest: false,
                        })
                        .collect(),
                ),
            },
            _ => {
                // Type variables and in-distribution aliases.
                if let Some(t) = self.lower_alias(&raw, params, d) {
                    return t;
                }
                Ty::Named {
                    path,
                    args: lower_all(args),
                }
            }
        }
    }

    fn literal(&self, module: &str, e: &Expr) -> Ty {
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
            Expr::Subscript(..) => self.lower(module, e, &[], 1),
            other => Ty::Opaque(format!("{other:?}")),
        }
    }

    /// Expand `X = TypeVar(...)` to a type parameter and module-level aliases to what they alias.
    fn lower_alias(&self, canonical: &str, params: &[String], d: usize) -> Option<Ty> {
        let (m, name) = canonical.rsplit_once('.')?;
        if !self.modules.contains_key(m) {
            return None;
        }
        let ns = self.namespace(m);
        let (def, _) = ns.bindings.get(name).and_then(Acc::best)?.clone();
        match def {
            BindDef::Value {
                value: Some(Expr::Call(f, _, _)),
                ..
            } if f
                .dotted()
                .is_some_and(|n| n.ends_with("TypeVar") || n.ends_with("ParamSpec") || n.ends_with("TypeVarTuple")) =>
            {
                Some(Ty::Param(name.to_string()))
            }
            BindDef::TypeAlias { value } => Some(self.lower(m, &value, params, d)),
            BindDef::Value {
                value: Some(v),
                annotation,
            } => {
                let explicit = annotation
                    .as_ref()
                    .and_then(Expr::dotted)
                    .is_some_and(|a| a.ends_with("TypeAlias"));
                let typelike = matches!(v, Expr::Subscript(..) | Expr::BinOp(_, "|", _));
                (explicit || typelike).then(|| self.lower(m, &v, params, d))
            }
            _ => None,
        }
    }
}
