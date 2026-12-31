//! Tri-state assignability between types from two versions of a package.
//!
//! `check(sub, sup)` answers "is every value of `sub` (read in the world `sub_w`) acceptable where `sup` (in world
//! `sup_w`) is expected?" with `Yes`, `No` or `Unknown`. Only `No` supports a definite finding; anything the model
//! cannot decide is `Unknown`.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use crate::model::{ItemKind, Lang, Surface};
use crate::ty::{FnTy, Lit, Prim, Ty};

/// Maximum structural recursion depth for `named_ts` / `Named` expansions.
pub const MAX_NAMED_DEPTH: usize = 32;
/// Maximum combined AST node count of type arguments before `named_ts` aborts expansion.
pub const MAX_TYPE_ARG_NODES: usize = 1_024;
/// Maximum AST nodes produced by a single `expand()` / `substitute()` call.
pub const MAX_EXPAND_NODES: usize = 4_096;
/// Maximum assignability steps allowed for a single `Checker` before answering `Unknown`.
pub const PER_CHECK_STEP_BUDGET: u64 = 50_000;
/// Default cumulative assignability step budget across an entire comparison.
pub const DEFAULT_MAX_TOTAL_ASSIGN_STEPS: u64 = 1_000_000;

/// Cumulative assignability step budget shared across all [`Checker`] instances of one comparison.
#[derive(Debug)]
pub struct ComparisonBudget {
    max_total_steps: u64,
    total_steps: Cell<u64>,
    exhausted: Cell<bool>,
}

impl Default for ComparisonBudget {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_TOTAL_ASSIGN_STEPS)
    }
}

impl ComparisonBudget {
    /// Create a whole-comparison budget allowing at most `max_total_steps` assignability steps.
    pub fn new(max_total_steps: u64) -> Self {
        ComparisonBudget {
            max_total_steps,
            total_steps: Cell::new(0),
            exhausted: Cell::new(false),
        }
    }

    /// Consume one step; returns `false` and latches `exhausted` once the budget is exceeded.
    #[inline]
    pub fn consume(&self) -> bool {
        if self.exhausted.get() {
            return false;
        }
        let next = self.total_steps.get().saturating_add(1);
        self.total_steps.set(next);
        if next > self.max_total_steps {
            self.exhausted.set(true);
            false
        } else {
            true
        }
    }

    /// Whether the whole-comparison assignability budget was exhausted.
    pub fn is_exhausted(&self) -> bool {
        self.exhausted.get()
    }

    /// Total assignability steps consumed across all checkers sharing this budget.
    pub fn total_steps(&self) -> u64 {
        self.total_steps.get()
    }

    /// Configured step limit.
    pub fn max_total_steps(&self) -> u64 {
        self.max_total_steps
    }
}

/// Tri-state answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tri {
    /// Definitely assignable.
    Yes,
    /// Definitely not assignable.
    No,
    /// Cannot be decided.
    Unknown,
}

impl Tri {
    fn and(self, o: Tri) -> Tri {
        match (self, o) {
            (Tri::No, _) | (_, Tri::No) => Tri::No,
            (Tri::Yes, Tri::Yes) => Tri::Yes,
            _ => Tri::Unknown,
        }
    }
    fn or(self, o: Tri) -> Tri {
        match (self, o) {
            (Tri::Yes, _) | (_, Tri::Yes) => Tri::Yes,
            (Tri::No, Tri::No) => Tri::No,
            _ => Tri::Unknown,
        }
    }
    fn all(it: impl IntoIterator<Item = Tri>) -> Tri {
        it.into_iter().fold(Tri::Yes, Tri::and)
    }
    fn any(it: impl IntoIterator<Item = Tri>) -> Tri {
        it.into_iter().fold(Tri::No, Tri::or)
    }
}

/// Variance of a generic parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Var {
    Co,
    Contra,
    Inv,
}

/// Variance of known generic classes' parameters (Python).
fn py_variance(path: &str) -> Option<&'static [Var]> {
    use Var::*;
    Some(match path {
        "builtins.list"
        | "builtins.set"
        | "collections.abc.MutableSequence"
        | "collections.abc.MutableSet"
        | "collections.deque" => &[Inv],
        "builtins.dict" | "collections.abc.MutableMapping" | "collections.defaultdict" | "collections.OrderedDict" => {
            &[Inv, Inv]
        }
        "builtins.frozenset"
        | "collections.abc.Sequence"
        | "collections.abc.Iterable"
        | "collections.abc.Iterator"
        | "collections.abc.Collection"
        | "collections.abc.Container"
        | "collections.abc.Set"
        | "collections.abc.KeysView"
        | "collections.abc.ValuesView"
        | "collections.abc.AsyncIterator"
        | "collections.abc.AsyncIterable"
        | "collections.abc.Awaitable"
        | "collections.abc.Reversible"
        | "builtins.type" => &[Co],
        "collections.abc.Mapping" => &[Inv, Co],
        "collections.abc.ItemsView" => &[Co, Co],
        "collections.abc.Generator" => &[Co, Contra, Co],
        "collections.abc.AsyncGenerator" => &[Co, Contra],
        "collections.abc.Coroutine" => &[Co, Contra, Co],
        _ => return None,
    })
}

/// Direct nominal supertypes of builtin classes, with how type arguments map (`None` = drop arguments).
fn py_builtin_supers(path: &str) -> &'static [&'static str] {
    match path {
        "builtins.bool" => &["builtins.int"],
        "builtins.list" => &["collections.abc.MutableSequence"],
        "collections.abc.MutableSequence" => &["collections.abc.Sequence"],
        "builtins.tuple" | "builtins.str" | "builtins.bytes" | "builtins.range" => &["collections.abc.Sequence"],
        "collections.abc.Sequence" => &["collections.abc.Reversible", "collections.abc.Collection"],
        "collections.abc.Reversible" | "collections.abc.Collection" => &["collections.abc.Iterable"],
        "builtins.dict" => &["collections.abc.MutableMapping"],
        "collections.defaultdict" | "collections.OrderedDict" => &["builtins.dict"],
        "collections.abc.MutableMapping" => &["collections.abc.Mapping"],
        "collections.abc.Mapping" => &["collections.abc.Collection"],
        "builtins.set" => &["collections.abc.MutableSet"],
        "collections.abc.MutableSet" => &["collections.abc.Set"],
        "builtins.frozenset" => &["collections.abc.Set"],
        "collections.abc.Set" => &["collections.abc.Collection"],
        "collections.abc.Iterator" => &["collections.abc.Iterable"],
        "collections.abc.Generator" => &["collections.abc.Iterator"],
        _ => &[],
    }
}

fn is_closed_builtin(path: &str) -> bool {
    matches!(
        path,
        "builtins.int"
            | "builtins.float"
            | "builtins.complex"
            | "builtins.bool"
            | "builtins.str"
            | "builtins.bytes"
            | "builtins.bytearray"
            | "builtins.list"
            | "builtins.dict"
            | "builtins.set"
            | "builtins.frozenset"
            | "builtins.tuple"
            | "builtins.type"
            | "builtins.range"
            | "builtins.memoryview"
            | "builtins.slice"
    )
}

/// Does builtin `sub` reach `sup` through the builtin hierarchy (ignoring type arguments)?
fn builtin_reaches(sub: &str, sup: &str, depth: usize) -> bool {
    if sub == sup {
        return true;
    }
    depth < 12
        && py_builtin_supers(sub)
            .iter()
            .any(|s| builtin_reaches(s, sup, depth + 1))
}

/// Type arguments of `sub[args]` viewed as its builtin ancestor `sup` (e.g. `dict[K, V]` as `Iterable[K]`).
fn upcast_args(sub: &str, args: &[Ty], sup: &str) -> Option<Vec<Ty>> {
    let one_arg_target = matches!(
        sup,
        "collections.abc.MutableSequence"
            | "collections.abc.Sequence"
            | "collections.abc.Reversible"
            | "collections.abc.Collection"
            | "collections.abc.Iterable"
            | "collections.abc.Container"
            | "collections.abc.MutableSet"
            | "collections.abc.Set"
            | "collections.abc.Iterator"
    );
    let two_arg_target = matches!(
        sup,
        "collections.abc.MutableMapping" | "collections.abc.Mapping" | "builtins.dict"
    );
    match sub {
        "builtins.str" if one_arg_target => Some(vec![Ty::named("builtins.str")]),
        "builtins.bytes" | "builtins.range" if one_arg_target => Some(vec![Ty::named("builtins.int")]),
        "builtins.list"
        | "builtins.set"
        | "builtins.frozenset"
        | "collections.deque"
        | "collections.abc.MutableSequence"
        | "collections.abc.Sequence"
        | "collections.abc.MutableSet"
        | "collections.abc.Set"
        | "collections.abc.Collection"
        | "collections.abc.Reversible"
        | "collections.abc.Iterator"
        | "collections.abc.Generator"
            if one_arg_target && !args.is_empty() =>
        {
            Some(vec![args[0].clone()])
        }
        "builtins.dict"
        | "collections.defaultdict"
        | "collections.OrderedDict"
        | "collections.abc.MutableMapping"
        | "collections.abc.Mapping"
            if args.len() == 2 =>
        {
            if two_arg_target {
                Some(args.to_vec())
            } else if one_arg_target {
                Some(vec![args[0].clone()])
            } else {
                None
            }
        }
        _ => None,
    }
}

/// The assignability checker for one comparison direction.
pub struct Checker<'a> {
    /// World of the sub type.
    pub sub_w: &'a Surface,
    /// World of the super type.
    pub sup_w: &'a Surface,
    /// Language rules.
    pub lang: Lang,
    /// TypeScript: declarations that are themselves exported and diffed, so a same-name reference to them is
    /// treated as identical at use sites (their changes are reported once, at the declaration). References to any
    /// other declaration are compared structurally when the declaration changed.
    pub trusted: Option<&'a std::collections::BTreeSet<String>>,
    shared: std::rc::Rc<Shared>,
}

/// State shared by a checker and its flipped copies: comparisons in progress (assumed related, coinductively),
/// finished comparisons (memoised), recursion depth, and step budgets so pathological type graphs end in `Unknown`.
#[derive(Default)]
struct Shared {
    in_progress: RefCell<std::collections::HashSet<(usize, String, String)>>,
    memo: RefCell<std::collections::HashMap<(usize, String, String), Tri>>,
    steps: Cell<u64>,
    named_depth: Cell<usize>,
    truncated_unknown: Cell<bool>,
    comparison_budget: Option<Rc<ComparisonBudget>>,
}

impl<'a> Checker<'a> {
    /// A checker for values of `sub_w` flowing into `sup_w`.
    pub fn new(sub_w: &'a Surface, sup_w: &'a Surface, lang: Lang) -> Self {
        Checker {
            sub_w,
            sup_w,
            lang,
            trusted: None,
            shared: Rc::new(Shared::default()),
        }
    }

    /// Set the trusted declarations (TypeScript).
    pub fn with_trusted(mut self, trusted: &'a std::collections::BTreeSet<String>) -> Self {
        self.trusted = Some(trusted);
        self
    }

    /// Attach a whole-comparison assignability budget shared across all checkers in one diff.
    pub fn with_budget(mut self, budget: Rc<ComparisonBudget>) -> Self {
        self.shared = Rc::new(Shared {
            comparison_budget: Some(budget),
            ..Shared::default()
        });
        self
    }

    /// Number of assignability steps executed by this checker.
    pub fn steps(&self) -> u64 {
        self.shared.steps.get()
    }

    /// True when this checker encountered a truncated annotation leaf (`<truncated:...>`)
    /// without an equal counterpart and returned `Tri::Unknown` on that leaf.
    pub fn used_truncated_unknown(&self) -> bool {
        self.shared.truncated_unknown.get()
    }

    #[inline]
    fn consume_step(&self) -> bool {
        if let Some(cb) = &self.shared.comparison_budget
            && !cb.consume()
        {
            return false;
        }
        let steps = self.shared.steps.get().saturating_add(1);
        self.shared.steps.set(steps);
        steps <= PER_CHECK_STEP_BUDGET
    }

    /// The same checker with worlds swapped (for contravariant positions).
    fn flipped(&self) -> Checker<'a> {
        Checker {
            sub_w: self.sup_w,
            sup_w: self.sub_w,
            lang: self.lang,
            trusted: self.trusted,
            shared: self.shared.clone(),
        }
    }

    fn equiv(&self, a: &Ty, b: &Ty) -> Tri {
        self.check(a, b).and(self.flipped().check(b, a))
    }

    /// Is `sub` assignable to `sup`?
    pub fn check(&self, sub: &Ty, sup: &Ty) -> Tri {
        if !self.consume_step() {
            return Tri::Unknown;
        }
        // Equal Python types are equal (including identical SHA-256 content-fingerprinted truncation markers).
        // Equal TypeScript types can still differ through a changed declaration they reference, which `named_ts` resolves.
        if sub == sup
            && (!sub.has_opaque() || (self.lang == Lang::Python && sub.only_truncated_opaque()))
            && (self.lang == Lang::Python || !has_named(sub))
        {
            return Tri::Yes;
        }
        match (sub, sup) {
            (Ty::Any, _) | (_, Ty::Any) => Tri::Yes,
            (_, Ty::Top) => Tri::Yes,
            (Ty::Never, _) => Tri::Yes,
            (Ty::Opaque(a), _) if a.starts_with("<truncated:") => {
                self.shared.truncated_unknown.set(true);
                Tri::Unknown
            }
            (_, Ty::Opaque(b)) if b.starts_with("<truncated:") => {
                self.shared.truncated_unknown.set(true);
                Tri::Unknown
            }
            (Ty::Opaque(_), _) | (_, Ty::Opaque(_)) => Tri::Unknown,
            (Ty::Union(items), _) => Tri::all(items.iter().map(|t| self.check(t, sup))),
            (_, Ty::Union(items)) => {
                let direct = Tri::any(items.iter().map(|t| self.check(sub, t)));
                // `bool` is the union of its two literals.
                if direct != Tri::Yes
                    && matches!(sub, Ty::Named { path, .. } if path == "builtins.bool")
                    && items.contains(&Ty::Lit(Lit::Bool(true)))
                    && items.contains(&Ty::Lit(Lit::Bool(false)))
                {
                    return Tri::Yes;
                }
                direct
            }
            (Ty::Inter(items), _) => {
                let r = Tri::any(items.iter().map(|t| self.check(t, sup)));
                if r == Tri::No { Tri::Unknown } else { r }
            }
            (_, Ty::Inter(items)) => Tri::all(items.iter().map(|t| self.check(sub, t))),
            (Ty::Param(a), Ty::Param(b)) => {
                if a == b {
                    Tri::Yes
                } else {
                    Tri::Unknown
                }
            }
            (Ty::Param(_), _) | (_, Ty::Param(_)) => Tri::Unknown,
            _ if self.lang == Lang::TypeScript => self.check_ts(sub, sup),
            (Ty::Top, _) => match sup {
                Ty::Named { path, .. } if is_closed_builtin(path) => Tri::No,
                Ty::Prim(_) | Ty::Lit(_) => Tri::No,
                _ => Tri::Unknown,
            },
            (_, Ty::Never) => Tri::No,
            (Ty::Lit(a), Ty::Lit(b)) => {
                if a == b {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            (Ty::Lit(l), _) => self.check(&self.widen(l), sup),
            (Ty::Prim(a), Ty::Prim(b)) => {
                if a == b {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            (Ty::Prim(Prim::None), Ty::Named { path, .. }) | (Ty::Named { path, .. }, Ty::Prim(Prim::None)) => {
                if is_closed_builtin(path) || self.known_class(path) {
                    Tri::No
                } else {
                    Tri::Unknown
                }
            }
            (_, Ty::Lit(_)) => match sub {
                Ty::Named { path, .. } if is_closed_builtin(path) => Tri::No,
                Ty::Prim(_) => Tri::No,
                _ => Tri::Unknown,
            },
            (Ty::Named { path: a, args: aa }, Ty::Named { path: b, args: ba }) => self.named(a, aa, b, ba),
            (Ty::Tuple(a), Ty::Tuple(b)) => self.tuples(a, b),
            (Ty::Tuple(elems), Ty::Named { path, args }) => {
                if builtin_reaches("builtins.tuple", path, 0) {
                    match args.first() {
                        None => Tri::Yes,
                        Some(t) => Tri::all(elems.iter().map(|e| self.check(&e.ty, t))),
                    }
                } else if is_closed_builtin(path) {
                    Tri::No
                } else {
                    Tri::Unknown
                }
            }
            (Ty::Named { path, .. }, Ty::Tuple(_)) => {
                if is_closed_builtin(path) && path != "builtins.tuple" {
                    Tri::No
                } else {
                    Tri::Unknown
                }
            }
            (Ty::Fn(a), Ty::Fn(b)) => self.functions(a, b),
            (Ty::Named { path, .. }, Ty::Fn(_)) | (Ty::Fn(_), Ty::Named { path, .. }) => {
                if is_closed_builtin(path) && path != "builtins.type" {
                    Tri::No
                } else {
                    Tri::Unknown
                }
            }
            (Ty::Prim(_), Ty::Named { path, .. }) | (Ty::Named { path, .. }, Ty::Prim(_)) => {
                if is_closed_builtin(path) { Tri::No } else { Tri::Unknown }
            }
            (Ty::Prim(_), Ty::Tuple(_) | Ty::Fn(_)) | (Ty::Tuple(_) | Ty::Fn(_), Ty::Prim(_)) => Tri::No,
            _ => Tri::Unknown,
        }
    }

    fn widen(&self, l: &Lit) -> Ty {
        match l {
            Lit::Str(_) => Ty::named("builtins.str"),
            Lit::Num(_) => Ty::named("builtins.int"),
            Lit::Bool(_) => Ty::named("builtins.bool"),
            Lit::Bytes(_) => Ty::named("builtins.bytes"),
            Lit::BigInt(_) => Ty::Prim(Prim::BigInt),
            Lit::Enum(p, _) => Ty::named(p.clone()),
        }
    }

    fn known_class(&self, path: &str) -> bool {
        matches!(self.sub_w.decls.get(path).or_else(|| self.sup_w.decls.get(path)),
            Some(i) if matches!(&i.kind, ItemKind::Class(c) if !c.external_base))
    }

    fn named(&self, a: &str, aa: &[Ty], b: &str, ba: &[Ty]) -> Tri {
        if a == b {
            if aa.is_empty() || ba.is_empty() {
                return Tri::Yes;
            }
            if aa.len() != ba.len() {
                return Tri::Unknown;
            }
            return match py_variance(a) {
                Some(vars) if vars.len() == aa.len() => {
                    Tri::all(aa.iter().zip(ba).zip(vars).map(|((x, y), v)| match v {
                        Var::Co => self.check(x, y),
                        Var::Contra => self.flipped().check(y, x),
                        Var::Inv => self.equiv(x, y),
                    }))
                }
                _ => {
                    // Unknown variance: equal arguments are fine, anything else is undecidable.
                    let eq = Tri::all(aa.iter().zip(ba).map(|(x, y)| self.equiv(x, y)));
                    if eq == Tri::Yes { Tri::Yes } else { Tri::Unknown }
                }
            };
        }
        // Typing-spec promotions: int is acceptable where float or complex is expected, float where complex is.
        if self.lang == Lang::Python
            && matches!(
                (a, b),
                ("builtins.int", "builtins.float")
                    | ("builtins.int", "builtins.complex")
                    | ("builtins.float", "builtins.complex")
                    | ("builtins.bool", "builtins.float")
                    | ("builtins.bool", "builtins.complex")
            )
        {
            return Tri::Yes;
        }
        if builtin_reaches(a, b, 0) {
            if ba.is_empty() {
                return Tri::Yes;
            }
            return match upcast_args(a, aa, b) {
                Some(mapped) => self.named(b, &mapped, b, ba),
                None => Tri::Unknown,
            };
        }
        // In-distribution classes: nominal ancestry.
        if let Some(item) = self.sub_w.decls.get(a)
            && let ItemKind::Class(c) = &item.kind
        {
            if c.mro.iter().any(|m| m == b || builtin_reaches(m, b, 0)) {
                return if ba.is_empty() { Tri::Yes } else { Tri::Unknown };
            }
            let sup_is_protocol = matches!(self.sup_w.decls.get(b), Some(i) if matches!(&i.kind, ItemKind::Class(sc) if sc.kind == crate::model::ClassKind::Protocol));
            if c.external_base || sup_is_protocol || b.starts_with("collections.abc.") || b.starts_with("typing.") {
                return Tri::Unknown;
            }
            return Tri::No;
        }
        if is_closed_builtin(a) && (is_closed_builtin(b) || self.known_class(b)) {
            return Tri::No;
        }
        if is_closed_builtin(a) && b.starts_with("collections.abc.") {
            return Tri::No;
        }
        Tri::Unknown
    }

    fn tuples(&self, a: &[crate::ty::TupleElem], b: &[crate::ty::TupleElem]) -> Tri {
        let a_rest = a.iter().any(|e| e.rest);
        let b_rest = b.iter().any(|e| e.rest);
        match (a_rest, b_rest) {
            (false, false) => {
                if a.len() != b.len() {
                    return Tri::No;
                }
                Tri::all(a.iter().zip(b).map(|(x, y)| self.check(&x.ty, &y.ty)))
            }
            (false, true) if b.len() == 1 => Tri::all(a.iter().map(|x| self.check(&x.ty, &b[0].ty))),
            (true, true) if a.len() == 1 && b.len() == 1 => self.check(&a[0].ty, &b[0].ty),
            (true, false) => Tri::No,
            _ => Tri::Unknown,
        }
    }

    fn functions(&self, a: &FnTy, b: &FnTy) -> Tri {
        let ret = self.check(&a.ret, &b.ret);
        let params = match (&a.params, &b.params) {
            (_, None) => Tri::Yes,
            (None, Some(_)) => Tri::Unknown,
            (Some(pa), Some(pb)) => {
                if pa.iter().any(|p| p.rest || p.optional) || pb.iter().any(|p| p.rest || p.optional) {
                    Tri::Unknown
                } else if pa.len() != pb.len() {
                    Tri::No
                } else {
                    let f = self.flipped();
                    Tri::all(pa.iter().zip(pb).map(|(x, y)| f.check(&y.ty, &x.ty)))
                }
            }
        };
        ret.and(params)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// TypeScript (strict mode)

fn has_named(t: &Ty) -> bool {
    match t {
        Ty::Named { .. } => true,
        Ty::Union(v) | Ty::Inter(v) => v.iter().any(has_named),
        Ty::Array { elem, .. } => has_named(elem),
        Ty::Tuple(v) => v.iter().any(|e| has_named(&e.ty)),
        Ty::Fn(f) => has_named(&f.ret) || f.params.as_ref().is_some_and(|ps| ps.iter().any(|p| has_named(&p.ty))),
        Ty::Object(o) => o.members.values().any(|m| has_named(&m.ty)),
        _ => false,
    }
}

/// Count AST nodes in `t`, short-circuiting immediately once the total exceeds `limit`.
pub fn ty_nodes_bounded(t: &Ty, limit: usize) -> usize {
    fn visit(t: &Ty, limit: usize, count: &mut usize) {
        if *count > limit {
            return;
        }
        *count = count.saturating_add(1);
        if *count > limit {
            return;
        }
        match t {
            Ty::Named { args, .. } => {
                for a in args {
                    visit(a, limit, count);
                    if *count > limit {
                        return;
                    }
                }
            }
            Ty::Union(v) | Ty::Inter(v) => {
                for x in v {
                    visit(x, limit, count);
                    if *count > limit {
                        return;
                    }
                }
            }
            Ty::Array { elem, .. } => visit(elem, limit, count),
            Ty::Tuple(v) => {
                for e in v {
                    visit(&e.ty, limit, count);
                    if *count > limit {
                        return;
                    }
                }
            }
            Ty::Fn(f) => {
                visit(&f.ret, limit, count);
                if let Some(ps) = &f.params {
                    for p in ps {
                        visit(&p.ty, limit, count);
                        if *count > limit {
                            return;
                        }
                    }
                }
            }
            Ty::Object(o) => {
                for m in o.members.values() {
                    visit(&m.ty, limit, count);
                    if *count > limit {
                        return;
                    }
                }
                for c in o.calls.iter().chain(o.ctors.iter()) {
                    visit(&c.ret, limit, count);
                    if let Some(ps) = &c.params {
                        for p in ps {
                            visit(&p.ty, limit, count);
                            if *count > limit {
                                return;
                            }
                        }
                    }
                }
                for idx in &o.index {
                    visit(&idx.key, limit, count);
                    visit(&idx.value, limit, count);
                }
            }
            _ => {}
        }
    }
    let mut count = 0usize;
    visit(t, limit, &mut count);
    count
}

fn args_within_limit(args: &[Ty], limit: usize) -> bool {
    let mut total = 0usize;
    for a in args {
        let rem = limit.saturating_sub(total);
        let n = ty_nodes_bounded(a, rem);
        total = total.saturating_add(n);
        if total > limit {
            return false;
        }
    }
    true
}

/// Structural view of a declaration with type arguments substituted, bounded by `remaining` AST nodes.
fn substitute_bounded(t: &Ty, map: &[(String, Ty)], remaining: &mut usize) -> Option<Ty> {
    use crate::ty::{FnTy, ObjMember, ObjTy, TupleElem};
    if *remaining == 0 {
        return None;
    }
    *remaining -= 1;
    match t {
        Ty::Param(p) => match map.iter().find(|(n, _)| n == p) {
            Some((_, v)) => {
                let sz = ty_nodes_bounded(v, *remaining);
                if sz > *remaining {
                    *remaining = 0;
                    return None;
                }
                *remaining -= sz;
                Some(v.clone())
            }
            None => Some(t.clone()),
        },
        Ty::Named { path, args } => {
            let mut out = Vec::with_capacity(args.len());
            for a in args {
                out.push(substitute_bounded(a, map, remaining)?);
            }
            Some(Ty::Named {
                path: path.clone(),
                args: out,
            })
        }
        Ty::Union(v) => {
            let mut out = Vec::with_capacity(v.len());
            for x in v {
                out.push(substitute_bounded(x, map, remaining)?);
            }
            Some(Ty::union(out))
        }
        Ty::Inter(v) => {
            let mut out = Vec::with_capacity(v.len());
            for x in v {
                out.push(substitute_bounded(x, map, remaining)?);
            }
            Some(Ty::inter(out))
        }
        Ty::Array { elem, readonly } => Some(Ty::Array {
            elem: Box::new(substitute_bounded(elem, map, remaining)?),
            readonly: *readonly,
        }),
        Ty::Tuple(v) => {
            let mut out = Vec::with_capacity(v.len());
            for e in v {
                out.push(TupleElem {
                    ty: substitute_bounded(&e.ty, map, remaining)?,
                    optional: e.optional,
                    rest: e.rest,
                });
            }
            Some(Ty::Tuple(out))
        }
        Ty::Fn(f) => {
            let params = match &f.params {
                None => None,
                Some(ps) => {
                    let mut out = Vec::with_capacity(ps.len());
                    for p in ps {
                        out.push(crate::ty::FnParam {
                            name: p.name.clone(),
                            ty: substitute_bounded(&p.ty, map, remaining)?,
                            optional: p.optional,
                            rest: p.rest,
                        });
                    }
                    Some(out)
                }
            };
            let ret = substitute_bounded(&f.ret, map, remaining)?;
            Some(Ty::Fn(Box::new(FnTy {
                type_params: f.type_params.clone(),
                params,
                ret,
                construct: f.construct,
            })))
        }
        Ty::Object(o) => {
            let mut members = std::collections::BTreeMap::new();
            for (k, m) in &o.members {
                members.insert(
                    k.clone(),
                    ObjMember {
                        ty: substitute_bounded(&m.ty, map, remaining)?,
                        optional: m.optional,
                        readonly: m.readonly,
                        method: m.method,
                    },
                );
            }
            Some(Ty::Object(Box::new(ObjTy {
                members,
                calls: o.calls.clone(),
                ctors: o.ctors.clone(),
                index: o.index.clone(),
            })))
        }
        other => Some(other.clone()),
    }
}

/// Expand a named TypeScript declaration into its structure, bounded by [`MAX_EXPAND_NODES`].
pub fn expand(world: &Surface, path: &str, args: &[Ty]) -> Option<Ty> {
    use crate::model::{Class, ClassKind, MemberKind};
    use crate::ty::{ObjMember, ObjTy};
    if !args_within_limit(args, MAX_TYPE_ARG_NODES) {
        return None;
    }
    let item = world.decls.get(path)?;
    let bind = |params: &[crate::model::TypeParam]| -> Vec<(String, Ty)> {
        params
            .iter()
            .enumerate()
            .map(|(i, p)| (p.name.clone(), args.get(i).cloned().unwrap_or(Ty::Any)))
            .collect()
    };
    let mut remaining = MAX_EXPAND_NODES;
    match &item.kind {
        ItemKind::TypeAlias { type_params, ty } => substitute_bounded(ty, &bind(type_params), &mut remaining),
        ItemKind::Class(
            c @ Class {
                kind: ClassKind::Class | ClassKind::Interface,
                ..
            },
        ) => {
            if c.external_base || c.open {
                return None; // members from unknown bases, or index signatures: not expanded
            }
            let mut o = ObjTy::default();
            for (name, m) in &c.members {
                if name.starts_with("static ") || name == "()" {
                    continue;
                }
                let member = match &m.kind {
                    MemberKind::Attribute {
                        ty, readonly, optional, ..
                    } => ObjMember {
                        ty: ty.clone().unwrap_or(Ty::Any),
                        optional: *optional,
                        readonly: *readonly,
                        method: false,
                    },
                    MemberKind::Method { callable, optional, .. } => ObjMember {
                        ty: match callable.sigs.as_slice() {
                            [one] => Ty::Fn(Box::new(crate::ty::FnTy {
                                type_params: Vec::new(),
                                params: Some(
                                    one.params
                                        .iter()
                                        .map(|p| crate::ty::FnParam {
                                            name: p.name.clone(),
                                            ty: p.ty.clone().unwrap_or(Ty::Any),
                                            optional: p.optional,
                                            rest: p.kind == crate::model::ParamKind::VarPos,
                                        })
                                        .collect(),
                                ),
                                ret: one.ret.clone().unwrap_or(Ty::Any),
                                construct: false,
                            })),
                            _ => Ty::Opaque(format!("overloaded method {name}")),
                        },
                        optional: *optional,
                        readonly: false,
                        method: true,
                    },
                    _ => continue,
                };
                o.members.insert(name.clone(), member);
            }
            substitute_bounded(&Ty::Object(Box::new(o)), &bind(&c.type_params), &mut remaining)
        }
        _ => None,
    }
}

impl Checker<'_> {
    fn widen_ts(l: &Lit) -> Ty {
        match l {
            Lit::Str(_) => Ty::Prim(Prim::Str),
            Lit::Num(_) => Ty::Prim(Prim::Num),
            Lit::Bool(_) => Ty::Prim(Prim::Bool),
            Lit::BigInt(_) => Ty::Prim(Prim::BigInt),
            Lit::Bytes(_) => Ty::Opaque("bytes".into()),
            Lit::Enum(p, _) => Ty::named(p.clone()),
        }
    }

    fn is_object_like(t: &Ty) -> bool {
        matches!(
            t,
            Ty::Object(_) | Ty::Array { .. } | Ty::Tuple(_) | Ty::Fn(_) | Ty::Named { .. } | Ty::Prim(Prim::Object)
        )
    }

    fn check_ts(&self, sub: &Ty, sup: &Ty) -> Tri {
        match (sub, sup) {
            (Ty::Lit(a), Ty::Lit(b)) => {
                if a == b {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            (Ty::Lit(l), _) => self.check(&Self::widen_ts(l), sup),
            (Ty::Prim(Prim::Undefined), Ty::Prim(Prim::Void)) => Tri::Yes,
            (Ty::Prim(a), Ty::Prim(b)) => {
                if a == b {
                    Tri::Yes
                } else {
                    Tri::No
                }
            }
            (Ty::Prim(_), Ty::Lit(_)) => Tri::No,
            (Ty::Prim(Prim::Null | Prim::Undefined | Prim::Void), _) => Tri::No,
            (_, Ty::Prim(Prim::Object)) => {
                if Self::is_object_like(sub) {
                    Tri::Yes
                } else {
                    Tri::Unknown
                }
            }
            (Ty::Prim(_), Ty::Array { .. } | Ty::Tuple(_) | Ty::Fn(_)) => Tri::No,
            (Ty::Array { .. } | Ty::Tuple(_) | Ty::Fn(_) | Ty::Object(_), Ty::Prim(_) | Ty::Lit(_)) => Tri::No,
            (Ty::Array { elem: a, readonly: ra }, Ty::Array { elem: b, readonly: rb }) => {
                if *ra && !*rb {
                    return Tri::No;
                }
                self.check(a, b)
            }
            (Ty::Tuple(elems), Ty::Array { elem, .. }) => Tri::all(elems.iter().map(|e| self.check(&e.ty, elem))),
            (Ty::Array { .. }, Ty::Tuple(_)) => Tri::No,
            (Ty::Tuple(a), Ty::Tuple(b)) => self.tuples(a, b),
            (Ty::Fn(a), Ty::Fn(b)) => self.functions_ts(a, b, false),
            (Ty::Object(a), Ty::Object(b)) => self.objects(a, b),
            (Ty::Named { path: a, args: aa }, Ty::Named { path: b, args: ba }) => self.named_ts(a, aa, b, ba),
            (Ty::Named { path, args }, _) => {
                let depth = self.shared.named_depth.get();
                if depth >= MAX_NAMED_DEPTH || !args_within_limit(args, MAX_TYPE_ARG_NODES) {
                    return Tri::Unknown;
                }
                match expand(self.sub_w, path, args) {
                    Some(x) => {
                        self.shared.named_depth.set(depth + 1);
                        let r = self.check(&x, sup);
                        self.shared.named_depth.set(depth);
                        r
                    }
                    None => Tri::Unknown,
                }
            }
            (_, Ty::Named { path, args }) => {
                let depth = self.shared.named_depth.get();
                if depth >= MAX_NAMED_DEPTH || !args_within_limit(args, MAX_TYPE_ARG_NODES) {
                    return Tri::Unknown;
                }
                match expand(self.sup_w, path, args) {
                    Some(x) => {
                        self.shared.named_depth.set(depth + 1);
                        let r = self.check(sub, &x);
                        self.shared.named_depth.set(depth);
                        r
                    }
                    None => Tri::Unknown,
                }
            }
            _ => Tri::Unknown,
        }
    }

    fn named_ts(&self, a: &str, aa: &[Ty], b: &str, ba: &[Ty]) -> Tri {
        // Enforce all structural, depth, and budget caps BEFORE formatting cache keys or calling `expand()`.
        let depth = self.shared.named_depth.get();
        if depth >= MAX_NAMED_DEPTH {
            return Tri::Unknown;
        }
        if !args_within_limit(aa, MAX_TYPE_ARG_NODES) || !args_within_limit(ba, MAX_TYPE_ARG_NODES) {
            return Tri::Unknown;
        }
        let dir = self.sub_w as *const Surface as usize;
        let key = (dir, format!("{a}{aa:?}"), format!("{b}{ba:?}"));
        if self.shared.in_progress.borrow().contains(&key) {
            return Tri::Yes; // coinductive: assume related while comparing recursive structures
        }
        if let Some(t) = self.shared.memo.borrow().get(&key) {
            return *t;
        }
        let ea = expand(self.sub_w, a, aa);
        let eb = expand(self.sup_w, b, ba);
        if a == b {
            let same_args = aa.len() == ba.len() && aa.iter().zip(ba).all(|(x, y)| x == y);
            // Same declaration path: identical structures (and arguments) short-circuit, and so do exported
            // declarations, whose own changes are reported where they are declared.
            if same_args && (ea == eb || self.trusted.is_some_and(|t| t.contains(a))) {
                return Tri::Yes;
            }
            if ea.is_none() && eb.is_none() {
                if aa.is_empty() || ba.is_empty() {
                    return Tri::Yes;
                }
                if a == "global#Promise"
                    || a == "global#PromiseLike"
                    || a == "global#Iterable"
                    || a == "global#ReadonlySet"
                {
                    return Tri::all(aa.iter().zip(ba).map(|(x, y)| self.check(x, y)));
                }
                let eq = Tri::all(aa.iter().zip(ba).map(|(x, y)| self.equiv(x, y)));
                return if eq == Tri::Yes { Tri::Yes } else { Tri::Unknown };
            }
        }
        match (ea, eb) {
            (Some(x), Some(y)) => {
                self.shared.in_progress.borrow_mut().insert(key.clone());
                self.shared.named_depth.set(depth + 1);
                let r = self.check(&x, &y);
                self.shared.named_depth.set(depth);
                self.shared.in_progress.borrow_mut().remove(&key);
                self.shared.memo.borrow_mut().insert(key, r);
                r
            }
            _ => Tri::Unknown,
        }
    }

    fn objects(&self, a: &crate::ty::ObjTy, b: &crate::ty::ObjTy) -> Tri {
        if !b.index.is_empty() || !b.calls.is_empty() || !b.ctors.is_empty() {
            if a == b {
                return Tri::Yes;
            }
            return Tri::Unknown;
        }
        let mut r = Tri::Yes;
        for (name, sm) in &b.members {
            match a.members.get(name) {
                None => {
                    if !sm.optional {
                        if !a.index.is_empty() {
                            r = r.and(Tri::Unknown);
                        } else {
                            return Tri::No;
                        }
                    }
                }
                Some(bm) => {
                    if bm.optional && !sm.optional {
                        return Tri::No;
                    }
                    let t = if sm.method || bm.method {
                        // Method declarations compare bivariantly (the strictFunctionTypes method exception).
                        let fwd = self.check(&bm.ty, &sm.ty);
                        if fwd == Tri::Yes {
                            Tri::Yes
                        } else {
                            fwd.or(self.flipped().check(&sm.ty, &bm.ty))
                        }
                    } else {
                        let sup_ty = if sm.optional {
                            Ty::union(vec![sm.ty.clone(), Ty::Prim(Prim::Undefined)])
                        } else {
                            sm.ty.clone()
                        };
                        self.check(&bm.ty, &sup_ty)
                    };
                    r = r.and(t);
                    if r == Tri::No {
                        return Tri::No;
                    }
                }
            }
        }
        r
    }

    fn functions_ts(&self, a: &FnTy, b: &FnTy, _method: bool) -> Tri {
        if a.construct != b.construct {
            return Tri::No;
        }
        let ret = if matches!(b.ret, Ty::Prim(Prim::Void)) {
            Tri::Yes
        } else {
            self.check(&a.ret, &b.ret)
        };
        let (Some(pa), Some(pb)) = (&a.params, &b.params) else {
            return ret.and(Tri::Unknown);
        };
        // The sub function may take fewer parameters; it must not require more than the super provides.
        let a_required = pa.iter().filter(|p| !p.optional && !p.rest).count();
        let b_max = if pb.iter().any(|p| p.rest) {
            usize::MAX
        } else {
            pb.len()
        };
        if a_required > b_max {
            return Tri::No;
        }
        let f = self.flipped();
        let mut r = ret;
        for (x, y) in pa.iter().zip(pb.iter()) {
            if x.rest || y.rest {
                r = r.and(Tri::Unknown);
                break;
            }
            r = r.and(f.check(&y.ty, &x.ty));
            if r == Tri::No {
                return Tri::No;
            }
        }
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ty::TupleElem;

    fn n(p: &str) -> Ty {
        Ty::named(format!("builtins.{p}"))
    }
    fn g(p: &str, args: Vec<Ty>) -> Ty {
        Ty::Named { path: p.into(), args }
    }

    #[test]
    fn python_basics() {
        let s = Surface::new(Lang::Python);
        let c = Checker::new(&s, &s, Lang::Python);
        assert_eq!(c.check(&n("int"), &n("float")), Tri::Yes, "numeric promotion");
        assert_eq!(c.check(&n("float"), &n("int")), Tri::No);
        assert_eq!(c.check(&n("bool"), &n("int")), Tri::Yes);
        assert_eq!(c.check(&n("str"), &Ty::union(vec![n("str"), n("bytes")])), Tri::Yes);
        assert_eq!(c.check(&Ty::union(vec![n("str"), n("bytes")]), &n("str")), Tri::No);
        assert_eq!(
            c.check(&Ty::union(vec![n("str"), Ty::Prim(Prim::None)]), &n("str")),
            Tri::No
        );
        assert_eq!(c.check(&Ty::Top, &n("int")), Tri::No);
        assert_eq!(c.check(&n("int"), &Ty::Top), Tri::Yes);
        assert_eq!(c.check(&Ty::Any, &n("int")), Tri::Yes);
        assert_eq!(c.check(&Ty::Lit(Lit::Str("a".into())), &n("str")), Tri::Yes);
        assert_eq!(c.check(&n("str"), &Ty::Lit(Lit::Str("a".into()))), Tri::No);
        assert_eq!(c.check(&n("int"), &Ty::named("somelib.Thing")), Tri::Unknown);
    }

    #[test]
    fn python_generics_and_variance() {
        let s = Surface::new(Lang::Python);
        let c = Checker::new(&s, &s, Lang::Python);
        let list = |t| g("builtins.list", vec![t]);
        let seq = |t| g("collections.abc.Sequence", vec![t]);
        assert_eq!(c.check(&list(n("bool")), &list(n("int"))), Tri::No, "list is invariant");
        assert_eq!(
            c.check(&seq(n("bool")), &seq(n("int"))),
            Tri::Yes,
            "Sequence is covariant"
        );
        assert_eq!(
            c.check(&list(n("int")), &g("collections.abc.Sequence", vec![])),
            Tri::Yes
        );
        assert_eq!(
            c.check(&list(n("bool")), &seq(n("int"))),
            Tri::Yes,
            "list[bool] is a Sequence[int]"
        );
        assert_eq!(c.check(&list(n("str")), &seq(n("int"))), Tri::No);
        let d = g("builtins.dict", vec![n("str"), n("int")]);
        assert_eq!(c.check(&d, &g("collections.abc.Iterable", vec![n("str")])), Tri::Yes);
        assert_eq!(
            c.check(&d, &g("collections.abc.Mapping", vec![n("str"), n("float")])),
            Tri::Yes
        );
        assert_eq!(c.check(&n("str"), &seq(n("str"))), Tri::Yes);
        assert_eq!(
            c.check(&list(n("int")), &g("collections.abc.Iterable", vec![])),
            Tri::Yes
        );
        assert_eq!(c.check(&n("dict"), &n("list")), Tri::No);
        assert_eq!(
            c.check(&g("mylib.Box", vec![n("int")]), &g("mylib.Box", vec![n("str")])),
            Tri::Unknown
        );
        let tup = Ty::Tuple(vec![
            TupleElem {
                ty: n("int"),
                optional: false,
                rest: false,
            },
            TupleElem {
                ty: n("str"),
                optional: false,
                rest: false,
            },
        ]);
        let tup_rest = Ty::Tuple(vec![TupleElem {
            ty: n("int"),
            optional: false,
            rest: true,
        }]);
        assert_eq!(c.check(&tup, &tup_rest), Tri::No);
        assert_eq!(c.check(&tup_rest, &tup), Tri::No);
    }
}
