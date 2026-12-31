//! Lowering Python annotations to the shared type algebra, with names resolved in their module's scope.

use std::collections::{BTreeSet, HashMap, HashSet};

use super::super::syntax::Expr;
use super::{Acc, BindDef, Ctx};
use crate::ty::{FnParam, FnTy, Lit, Prim, TupleElem, Ty};

/// Maximum recursion depth for lowering a single Python annotation before truncating with a SHA-256 fingerprint.
const MAX_LOWER_DEPTH: usize = 24;
/// Maximum type AST nodes constructed while lowering a single Python annotation.
const MAX_LOWER_NODES: usize = 4_096;
/// Maximum forward-reference string parse depth when collecting or hashing annotation expressions.
const MAX_STR_FWD_DEPTH: usize = 8;
/// Safety-net step cap for one annotation/SCC fingerprinting operation before falling back to `<truncated:unbounded>`.
const MAX_FINGERPRINT_STEPS: usize = 200_000;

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

enum AliasDef {
    TypeParam(String),
    Expr { module: String, expr: Expr },
}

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
        let mut hit_node_cap = false;
        self.lower_bounded(module, e, params, depth, &mut remaining, &mut hit_node_cap)
    }

    fn lower_bounded(
        &self,
        module: &str,
        e: &Expr,
        params: &[String],
        depth: usize,
        remaining: &mut usize,
        hit_node_cap: &mut bool,
    ) -> Ty {
        if depth > MAX_LOWER_DEPTH {
            return match self.expr_fingerprint(module, e, params) {
                Some(digest) => Ty::Opaque(format!("<truncated:depth:{digest}>")),
                None => Ty::Opaque("<truncated:unbounded>".into()),
            };
        }
        if *remaining == 0 {
            *hit_node_cap = true;
            return match self.expr_fingerprint(module, e, params) {
                Some(digest) => Ty::Opaque(format!("<truncated:nodes:{digest}>")),
                None => Ty::Opaque("<truncated:unbounded>".into()),
            };
        }
        *remaining -= 1;
        let d = depth + 1;
        match e {
            Expr::None => Ty::Prim(Prim::None),
            Expr::Str(s) => {
                // Forward reference: parse the string as an expression.
                match super::super::parse::parse_expression(s) {
                    Some(inner) => self.lower_bounded(module, &inner, params, d, remaining, hit_node_cap),
                    None => Ty::Opaque(s.clone()),
                }
            }
            Expr::BinOp(a, "|", b) => Ty::union(vec![
                self.lower_bounded(module, a, params, d, remaining, hit_node_cap),
                self.lower_bounded(module, b, params, d, remaining, hit_node_cap),
            ]),
            Expr::Name(n) if params.iter().any(|p| p == n) => Ty::Param(n.clone()),
            Expr::Name(_) | Expr::Attr(_, _) => self.lower_ref(module, e, &[], params, d, remaining, hit_node_cap),
            Expr::Subscript(base, args) => self.lower_ref(module, base, args, params, d, remaining, hit_node_cap),
            Expr::Other(t) => Ty::Opaque(t.clone()),
            other => Ty::Opaque(format!("{other:?}")),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn lower_ref(
        &self,
        module: &str,
        base: &Expr,
        args: &[Expr],
        params: &[String],
        d: usize,
        remaining: &mut usize,
        hit_node_cap: &mut bool,
    ) -> Ty {
        let Some(raw) = self.resolve_expr(module, base) else {
            return Ty::Opaque(format!("{base:?}"));
        };
        let path = normalise_path(&raw);
        let lower_all = |xs: &[Expr], rem: &mut usize, hit: &mut bool| -> Vec<Ty> {
            xs.iter()
                .map(|x| self.lower_bounded(module, x, params, d, rem, hit))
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
                    self.lower_bounded(module, a, params, d, remaining, hit_node_cap),
                    Ty::Prim(Prim::None),
                ]),
                None => Ty::Any,
            },
            "typing.Union" => Ty::union(lower_all(args, remaining, hit_node_cap)),
            "typing.Annotated" | "typing.Final" | "typing.ClassVar" | "typing.Required" | "typing.NotRequired"
            | "typing.ReadOnly" => match args.first() {
                Some(a) => self.lower_bounded(module, a, params, d, remaining, hit_node_cap),
                None => Ty::Any,
            },
            "typing.Literal" => Ty::union(
                args.iter()
                    .map(|a| self.literal(module, a, remaining, hit_node_cap))
                    .collect(),
            ),
            "collections.abc.Callable" => match args {
                [Expr::List(ps), ret] => Ty::Fn(Box::new(FnTy {
                    type_params: Vec::new(),
                    params: Some(
                        ps.iter()
                            .enumerate()
                            .map(|(i, p)| FnParam {
                                name: format!("p{i}"),
                                ty: self.lower_bounded(module, p, params, d, remaining, hit_node_cap),
                                optional: false,
                                rest: false,
                            })
                            .collect(),
                    ),
                    ret: self.lower_bounded(module, ret, params, d, remaining, hit_node_cap),
                    construct: false,
                })),
                [Expr::Ellipsis, ret] => Ty::Fn(Box::new(FnTy {
                    type_params: Vec::new(),
                    params: None,
                    ret: self.lower_bounded(module, ret, params, d, remaining, hit_node_cap),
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
                    ty: self.lower_bounded(module, one, params, d, remaining, hit_node_cap),
                    optional: false,
                    rest: true,
                }]),
                _ => Ty::Tuple(
                    args.iter()
                        .map(|a| TupleElem {
                            ty: self.lower_bounded(module, a, params, d, remaining, hit_node_cap),
                            optional: false,
                            rest: false,
                        })
                        .collect(),
                ),
            },
            _ => {
                // Type variables and in-distribution aliases.
                if let Some(t) = self.lower_alias(&raw, params, d, remaining, hit_node_cap) {
                    return t;
                }
                Ty::Named {
                    path,
                    args: lower_all(args, remaining, hit_node_cap),
                }
            }
        }
    }

    fn literal(&self, module: &str, e: &Expr, remaining: &mut usize, hit_node_cap: &mut bool) -> Ty {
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
            Expr::Subscript(..) => self.lower_bounded(module, e, &[], 1, remaining, hit_node_cap),
            other => Ty::Opaque(format!("{other:?}")),
        }
    }

    fn lookup_alias_def(&self, canonical: &str) -> Option<AliasDef> {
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
                Some(AliasDef::TypeParam(name.to_string()))
            }
            BindDef::TypeAlias { value } => Some(AliasDef::Expr {
                module: m.to_string(),
                expr: value,
            }),
            BindDef::Value {
                value: Some(v),
                annotation,
            } => {
                let explicit = annotation
                    .as_ref()
                    .and_then(Expr::dotted)
                    .is_some_and(|a| a.ends_with("TypeAlias"));
                let typelike = matches!(v, Expr::Subscript(..) | Expr::BinOp(_, "|", _));
                (explicit || typelike).then(|| AliasDef::Expr {
                    module: m.to_string(),
                    expr: v,
                })
            }
            _ => None,
        }
    }

    /// Expand `X = TypeVar(...)` to a type parameter and module-level aliases to what they alias.
    ///
    /// Re-entering an alias currently being expanded lowers to a nominal `Ty::Named` reference so
    /// recursive aliases do not truncate and body changes remain visible at the first level.
    /// Memoisation is keyed by `(canonical, params, depth)` and charges its exact node cost against
    /// `remaining`, guaranteeing that every annotation's lowering is strictly independent of other
    /// declarations in the package.
    fn lower_alias(
        &self,
        canonical: &str,
        params: &[String],
        d: usize,
        remaining: &mut usize,
        hit_node_cap: &mut bool,
    ) -> Option<Ty> {
        if self.alias_in_progress.borrow().contains(canonical) {
            return Some(Ty::named(canonical));
        }
        let was_empty = self.alias_in_progress.borrow().is_empty();
        if was_empty {
            let key = (canonical.to_string(), params.to_vec(), d);
            if let Some((cached, cost)) = self.alias_cache.borrow().get(&key)
                && *remaining >= *cost
            {
                *remaining -= *cost;
                return Some(cached.clone());
            }
        }

        let def = self.lookup_alias_def(canonical)?;
        let (m, target_expr) = match def {
            AliasDef::TypeParam(name) => return Some(Ty::Param(name)),
            AliasDef::Expr { module, expr } => (module, expr),
        };

        let start_rem = *remaining;
        let mut sub_hit_node_cap = false;
        self.alias_in_progress.borrow_mut().insert(canonical.to_string());
        let ty = self.lower_bounded(&m, &target_expr, params, d, remaining, &mut sub_hit_node_cap);
        self.alias_in_progress.borrow_mut().remove(canonical);
        *hit_node_cap |= sub_hit_node_cap;

        if was_empty && !sub_hit_node_cap {
            let cost = start_rem - *remaining;
            let key = (canonical.to_string(), params.to_vec(), d);
            self.alias_cache.borrow_mut().insert(key, (ty.clone(), cost));
        }
        Some(ty)
    }

    // -----------------------------------------------------------------------
    // Linear-Time Tarjan SCC Memoised FIPS 180-4 SHA-256 Fingerprinting
    // -----------------------------------------------------------------------

    /// Cycle-safe, SCC-memoised FIPS 180-4 SHA-256 content fingerprint of an unexpanded annotation
    /// expression in `module`'s scope. Returns `None` if `MAX_FINGERPRINT_STEPS` is exceeded.
    fn expr_fingerprint(&self, module: &str, e: &Expr, params: &[String]) -> Option<String> {
        let mut steps = 0usize;
        let mut direct_refs = BTreeSet::new();
        self.collect_direct_alias_refs(module, e, params, 0, &mut direct_refs, &mut steps)
            .ok()?;
        for alias in direct_refs {
            self.ensure_alias_fingerprints(&alias, params, &mut steps).ok()?;
        }
        let empty_scc = BTreeSet::new();
        self.hash_expr_with_scc(module, e, params, &empty_scc, 0, &mut steps)
            .ok()
    }

    fn collect_direct_alias_refs(
        &self,
        module: &str,
        e: &Expr,
        params: &[String],
        str_depth: usize,
        out: &mut BTreeSet<String>,
        steps: &mut usize,
    ) -> Result<(), ()> {
        *steps = steps.saturating_add(1);
        if *steps > MAX_FINGERPRINT_STEPS {
            return Err(());
        }
        match e {
            Expr::None
            | Expr::Bool(_)
            | Expr::Int(_)
            | Expr::Float(_)
            | Expr::Bytes(_)
            | Expr::Ellipsis
            | Expr::Other(_) => {}
            Expr::Str(s) => {
                if str_depth < MAX_STR_FWD_DEPTH
                    && let Some(inner) = super::super::parse::parse_expression(s)
                {
                    self.collect_direct_alias_refs(module, &inner, params, str_depth + 1, out, steps)?;
                }
            }
            Expr::Neg(inner) | Expr::Not(inner) => {
                self.collect_direct_alias_refs(module, inner, params, str_depth, out, steps)?;
            }
            Expr::BinOp(a, _, b) => {
                self.collect_direct_alias_refs(module, a, params, str_depth, out, steps)?;
                self.collect_direct_alias_refs(module, b, params, str_depth, out, steps)?;
            }
            Expr::Name(n) if params.iter().any(|p| p == n) => {}
            Expr::Name(_) | Expr::Attr(_, _) => {
                if let Some(raw) = self.resolve_expr(module, e)
                    && self.lookup_alias_def(&raw).is_some()
                {
                    out.insert(raw);
                }
            }
            Expr::Subscript(base, args) => {
                if let Some(raw) = self.resolve_expr(module, base)
                    && self.lookup_alias_def(&raw).is_some()
                {
                    out.insert(raw);
                }
                for a in args {
                    self.collect_direct_alias_refs(module, a, params, str_depth, out, steps)?;
                }
            }
            Expr::List(xs) | Expr::Tuple(xs) | Expr::BoolOp(_, xs) => {
                for x in xs {
                    self.collect_direct_alias_refs(module, x, params, str_depth, out, steps)?;
                }
            }
            Expr::Call(f, args, kwargs) => {
                self.collect_direct_alias_refs(module, f, params, str_depth, out, steps)?;
                for a in args {
                    self.collect_direct_alias_refs(module, a, params, str_depth, out, steps)?;
                }
                for (_, v) in kwargs {
                    self.collect_direct_alias_refs(module, v, params, str_depth, out, steps)?;
                }
            }
            Expr::Compare(lhs, ops) => {
                self.collect_direct_alias_refs(module, lhs, params, str_depth, out, steps)?;
                for (_, rhs) in ops {
                    self.collect_direct_alias_refs(module, rhs, params, str_depth, out, steps)?;
                }
            }
        }
        Ok(())
    }

    /// Run iterative Tarjan's SCC algorithm over the reachable uncached alias subgraph starting at `root`,
    /// fingerprinting each strongly connected component once in canonical member order and memoising
    /// every member's digest in `self.alias_fingerprints`.
    fn ensure_alias_fingerprints(&self, root: &str, params: &[String], steps: &mut usize) -> Result<(), ()> {
        let params_vec = params.to_vec();
        if self
            .alias_fingerprints
            .borrow()
            .contains_key(&(root.to_string(), params_vec.clone()))
        {
            return Ok(());
        }
        if self.lookup_alias_def(root).is_none() {
            return Ok(());
        }

        let mut index_map: HashMap<String, usize> = HashMap::new();
        let mut lowlink: HashMap<String, usize> = HashMap::new();
        let mut on_stack: HashSet<String> = HashSet::new();
        let mut tarjan_stack: Vec<String> = Vec::new();
        let mut next_index: usize = 0;
        let mut defs: HashMap<String, AliasDef> = HashMap::new();
        let mut adj: HashMap<String, Vec<String>> = HashMap::new();
        let mut call_stack: Vec<(String, usize)> = Vec::new();

        let discover = |u: String,
                        steps: &mut usize,
                        next_index: &mut usize,
                        index_map: &mut HashMap<String, usize>,
                        lowlink: &mut HashMap<String, usize>,
                        tarjan_stack: &mut Vec<String>,
                        on_stack: &mut HashSet<String>,
                        defs: &mut HashMap<String, AliasDef>,
                        adj: &mut HashMap<String, Vec<String>>,
                        call_stack: &mut Vec<(String, usize)>|
         -> Result<(), ()> {
            *steps = steps.saturating_add(1);
            if *steps > MAX_FINGERPRINT_STEPS {
                return Err(());
            }
            let idx = *next_index;
            *next_index += 1;
            index_map.insert(u.clone(), idx);
            lowlink.insert(u.clone(), idx);
            tarjan_stack.push(u.clone());
            on_stack.insert(u.clone());

            let mut nbrs = Vec::new();
            if let Some(def) = self.lookup_alias_def(&u) {
                if let AliasDef::Expr { ref module, ref expr } = def {
                    let mut raw_refs = BTreeSet::new();
                    self.collect_direct_alias_refs(module, expr, params, 0, &mut raw_refs, steps)?;
                    let cache = self.alias_fingerprints.borrow();
                    for r in raw_refs {
                        if !cache.contains_key(&(r.clone(), params_vec.clone())) {
                            nbrs.push(r);
                        }
                    }
                }
                defs.insert(u.clone(), def);
            }
            adj.insert(u.clone(), nbrs);
            call_stack.push((u, 0));
            Ok(())
        };

        discover(
            root.to_string(),
            steps,
            &mut next_index,
            &mut index_map,
            &mut lowlink,
            &mut tarjan_stack,
            &mut on_stack,
            &mut defs,
            &mut adj,
            &mut call_stack,
        )?;

        while let Some((u, ni)) = call_stack.pop() {
            let nbr_count = adj.get(&u).map_or(0, Vec::len);
            if ni < nbr_count {
                let w = adj[&u][ni].clone();
                call_stack.push((u.clone(), ni + 1));
                if !index_map.contains_key(&w) {
                    discover(
                        w,
                        steps,
                        &mut next_index,
                        &mut index_map,
                        &mut lowlink,
                        &mut tarjan_stack,
                        &mut on_stack,
                        &mut defs,
                        &mut adj,
                        &mut call_stack,
                    )?;
                } else if on_stack.contains(&w) {
                    let w_idx = index_map[&w];
                    if let Some(u_low) = lowlink.get_mut(&u) {
                        *u_low = (*u_low).min(w_idx);
                    }
                }
            } else {
                // Finished exploring all outgoing edges of `u`.
                let u_low = lowlink[&u];
                if u_low == index_map[&u] {
                    // `u` is the root of a finalized SCC; pop its members.
                    let mut scc = Vec::new();
                    while let Some(member) = tarjan_stack.pop() {
                        on_stack.remove(&member);
                        let done = member == u;
                        scc.push(member);
                        if done {
                            break;
                        }
                    }
                    self.finalize_scc(&mut scc, &defs, &adj, params, steps)?;
                }
                if let Some((parent, _)) = call_stack.last()
                    && let Some(p_low) = lowlink.get_mut(parent)
                {
                    *p_low = (*p_low).min(u_low);
                }
            }
        }
        Ok(())
    }

    fn finalize_scc(
        &self,
        scc: &mut [String],
        defs: &HashMap<String, AliasDef>,
        adj: &HashMap<String, Vec<String>>,
        params: &[String],
        steps: &mut usize,
    ) -> Result<(), ()> {
        scc.sort();
        let params_vec = params.to_vec();
        if scc.len() == 1 {
            let u = &scc[0];
            let has_self_loop = adj.get(u).is_some_and(|ns| ns.iter().any(|w| w == u));
            if !has_self_loop {
                let digest = match defs.get(u) {
                    Some(AliasDef::TypeParam(name)) => crate::snapshot::sha256_hex(format!("PARAM:{name}").as_bytes()),
                    Some(AliasDef::Expr { module, expr }) => {
                        let empty = BTreeSet::new();
                        let body_fp = self.hash_expr_with_scc(module, expr, params, &empty, 0, steps)?;
                        crate::snapshot::sha256_hex(format!("ALIAS:{body_fp}").as_bytes())
                    }
                    None => crate::snapshot::sha256_hex(format!("MISSING:{u}").as_bytes()),
                };
                self.alias_fingerprints
                    .borrow_mut()
                    .insert((u.clone(), params_vec), digest);
                return Ok(());
            }
        }

        // Cyclic SCC (either |SCC| > 1 or self-recursive singleton): hash all members in canonical order.
        let scc_set: BTreeSet<&str> = scc.iter().map(String::as_str).collect();
        let mut scc_payload = String::from("SCC:");
        for (idx, u) in scc.iter().enumerate() {
            if idx > 0 {
                scc_payload.push(';');
            }
            let member_hash = match defs.get(u) {
                Some(AliasDef::TypeParam(name)) => format!("PARAM:{name}"),
                Some(AliasDef::Expr { module, expr }) => {
                    self.hash_expr_with_scc(module, expr, params, &scc_set, 0, steps)?
                }
                None => format!("MISSING:{u}"),
            };
            scc_payload.push_str(u);
            scc_payload.push('=');
            scc_payload.push_str(&member_hash);
        }
        let scc_digest = crate::snapshot::sha256_hex(scc_payload.as_bytes());
        let mut cache = self.alias_fingerprints.borrow_mut();
        for u in scc.iter() {
            let member_digest = crate::snapshot::sha256_hex(format!("SCC_MEMBER:{u}:{scc_digest}").as_bytes());
            cache.insert((u.clone(), params_vec.clone()), member_digest);
        }
        Ok(())
    }

    fn hash_expr_with_scc(
        &self,
        module: &str,
        e: &Expr,
        params: &[String],
        scc_set: &BTreeSet<&str>,
        str_depth: usize,
        steps: &mut usize,
    ) -> Result<String, ()> {
        *steps = steps.saturating_add(1);
        if *steps > MAX_FINGERPRINT_STEPS {
            return Err(());
        }
        let repr = match e {
            Expr::None => "None".to_string(),
            Expr::Bool(b) => format!("Bool({b})"),
            Expr::Int(n) => format!("Int({n})"),
            Expr::Float(f) => format!("Float({f})"),
            Expr::Bytes(b) => format!("Bytes({b:?})"),
            Expr::Ellipsis => "Ellipsis".to_string(),
            Expr::Str(s) => {
                if str_depth < MAX_STR_FWD_DEPTH
                    && let Some(inner) = super::super::parse::parse_expression(s)
                {
                    let sub = self.hash_expr_with_scc(module, &inner, params, scc_set, str_depth + 1, steps)?;
                    format!("Fwd({sub})")
                } else {
                    format!("Str({s:?})")
                }
            }
            Expr::Neg(inner) => {
                let sub = self.hash_expr_with_scc(module, inner, params, scc_set, str_depth, steps)?;
                format!("Neg({sub})")
            }
            Expr::Not(inner) => {
                let sub = self.hash_expr_with_scc(module, inner, params, scc_set, str_depth, steps)?;
                format!("Not({sub})")
            }
            Expr::BinOp(a, op, b) => {
                let fa = self.hash_expr_with_scc(module, a, params, scc_set, str_depth, steps)?;
                let fb = self.hash_expr_with_scc(module, b, params, scc_set, str_depth, steps)?;
                format!("Bin({op},{fa},{fb})")
            }
            Expr::Name(n) if params.iter().any(|p| p == n) => format!("Param({n})"),
            Expr::Name(_) | Expr::Attr(_, _) => self.ref_fingerprint_with_scc(module, e, params, scc_set),
            Expr::Subscript(base, args) => {
                let fb = self.ref_fingerprint_with_scc(module, base, params, scc_set);
                let mut fargs = Vec::with_capacity(args.len());
                for a in args {
                    fargs.push(self.hash_expr_with_scc(module, a, params, scc_set, str_depth, steps)?);
                }
                format!("Sub({fb},[{}])", fargs.join(","))
            }
            Expr::List(xs) => {
                let mut items = Vec::with_capacity(xs.len());
                for x in xs {
                    items.push(self.hash_expr_with_scc(module, x, params, scc_set, str_depth, steps)?);
                }
                format!("List([{}])", items.join(","))
            }
            Expr::Tuple(xs) => {
                let mut items = Vec::with_capacity(xs.len());
                for x in xs {
                    items.push(self.hash_expr_with_scc(module, x, params, scc_set, str_depth, steps)?);
                }
                format!("Tuple([{}])", items.join(","))
            }
            Expr::BoolOp(op, xs) => {
                let mut items = Vec::with_capacity(xs.len());
                for x in xs {
                    items.push(self.hash_expr_with_scc(module, x, params, scc_set, str_depth, steps)?);
                }
                format!("BoolOp({op},[{}])", items.join(","))
            }
            Expr::Call(f, args, kwargs) => {
                let ff = self.hash_expr_with_scc(module, f, params, scc_set, str_depth, steps)?;
                let mut fargs = Vec::with_capacity(args.len());
                for a in args {
                    fargs.push(self.hash_expr_with_scc(module, a, params, scc_set, str_depth, steps)?);
                }
                let mut fkw = Vec::with_capacity(kwargs.len());
                for (k, v) in kwargs {
                    let fv = self.hash_expr_with_scc(module, v, params, scc_set, str_depth, steps)?;
                    fkw.push(format!("{k:?}={fv}"));
                }
                format!("Call({ff},[{}],[{}])", fargs.join(","), fkw.join(","))
            }
            Expr::Compare(lhs, ops) => {
                let fl = self.hash_expr_with_scc(module, lhs, params, scc_set, str_depth, steps)?;
                let mut fops = Vec::with_capacity(ops.len());
                for (op, rhs) in ops {
                    let fr = self.hash_expr_with_scc(module, rhs, params, scc_set, str_depth, steps)?;
                    fops.push(format!("{op}:{fr}"));
                }
                format!("Cmp({fl},[{}])", fops.join(","))
            }
            Expr::Other(t) => format!("Other({t:?})"),
        };
        Ok(crate::snapshot::sha256_hex(repr.as_bytes()))
    }

    fn ref_fingerprint_with_scc(
        &self,
        module: &str,
        base: &Expr,
        params: &[String],
        scc_set: &BTreeSet<&str>,
    ) -> String {
        let Some(raw) = self.resolve_expr(module, base) else {
            return format!("Unresolved({base:?})");
        };
        if scc_set.contains(raw.as_str()) {
            return format!("SccRef({raw})");
        }
        if let Some(afp) = self.alias_fingerprints.borrow().get(&(raw.clone(), params.to_vec())) {
            return format!("Alias({afp})");
        }
        format!("Ref({})", normalise_path(&raw))
    }
}
