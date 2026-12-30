//! Call-set comparison: does every call that binds against OLD's signature still bind against NEW's?
//!
//! For a fixed number `p` of positional arguments, the keyword-argument sets a Python signature accepts form an
//! interval `[R_p, A_p]` in the subset lattice: every required parameter not filled positionally must be passed by
//! keyword (`R_p`), and only keyword-passable parameters not filled positionally may be (`A_p`, or "anything but
//! the names already filled positionally" when the signature has `**kwargs`). OLD's calls are included in NEW's if
//! and only if, for every `p` OLD accepts, NEW accepts `p` and `R'_p ⊆ R_p` and `A_p ⊆ A'_p`. Positional counts
//! beyond the longer positional list all behave alike, so checking `0..=max(n_old, n_new) + 1` is exhaustive.
//! Every failed inclusion yields a concrete witness call, which the binder (CPython's `inspect.Signature.bind`
//! semantics) then explains.

use std::collections::BTreeSet;

use crate::model::{ParamKind, Signature};

/// A keyword name that no signature declares, used to witness `**kwargs` removal.
pub const EXTRA_KEYWORD: &str = "any_other_keyword";

/// A call shape: a number of positional arguments and a set of keyword names (in a stable order).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallShape {
    /// Positional argument count.
    pub positional: usize,
    /// Keyword argument names.
    pub keywords: Vec<String>,
}

impl CallShape {
    /// Render as Python call syntax, e.g. `f(<1>, <2>, key=<key>)`.
    pub fn render(&self, callee: &str, positional_names: &[String]) -> String {
        let mut args: Vec<String> = (0..self.positional)
            .map(|i| match positional_names.get(i) {
                Some(n) => format!("<{n}>"),
                None => format!("<arg{}>", i + 1),
            })
            .collect();
        for k in &self.keywords {
            if k.starts_with(EXTRA_KEYWORD) {
                args.push(format!("{k}=<value>"));
            } else {
                args.push(format!("{k}=<{k}>"));
            }
        }
        format!("{callee}({})", args.join(", "))
    }
}

/// Why a call does not bind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindError {
    /// More positional arguments than positional parameters, and no `*args`.
    TooManyPositional {
        /// Arguments given.
        given: usize,
        /// Positional parameters available.
        max: usize,
    },
    /// A keyword names no parameter and there is no `**kwargs`.
    UnexpectedKeyword(String),
    /// A keyword names a positional-only parameter and there is no `**kwargs`.
    PositionalOnlyAsKeyword(String),
    /// A keyword names a parameter already filled positionally.
    MultipleValues(String),
    /// A required parameter received no value.
    MissingRequired(String),
}

struct View<'a> {
    sig: &'a Signature,
    positional: Vec<usize>,
    varpos: bool,
    varkw: bool,
}

impl<'a> View<'a> {
    fn new(sig: &'a Signature) -> Self {
        View {
            sig,
            positional: sig
                .params
                .iter()
                .enumerate()
                .filter(|(_, p)| p.kind.positional())
                .map(|(i, _)| i)
                .collect(),
            varpos: sig.params.iter().any(|p| p.kind == ParamKind::VarPos),
            varkw: sig.params.iter().any(|p| p.kind == ParamKind::VarKw),
        }
    }

    fn n(&self) -> usize {
        self.positional.len()
    }

    fn valid_p(&self, p: usize) -> bool {
        if p > self.n() && !self.varpos {
            return false;
        }
        // Positional-only parameters cannot be passed by keyword: a required one beyond `p` cannot be supplied.
        !self.positional.iter().skip(p).any(|&i| {
            let prm = &self.sig.params[i];
            prm.kind == ParamKind::PosOnly && !prm.optional
        })
    }

    /// Required keyword names for `p` positional arguments.
    fn required(&self, p: usize) -> BTreeSet<String> {
        let mut r = BTreeSet::new();
        for &i in self.positional.iter().skip(p) {
            let prm = &self.sig.params[i];
            if prm.kind == ParamKind::PosOrKw && !prm.optional {
                r.insert(prm.name.clone());
            }
        }
        for prm in &self.sig.params {
            if prm.kind == ParamKind::KwOnly && !prm.optional {
                r.insert(prm.name.clone());
            }
        }
        r
    }

    /// Explicitly keyword-passable names not filled positionally.
    fn allowed(&self, p: usize) -> BTreeSet<String> {
        let mut a = BTreeSet::new();
        for &i in self.positional.iter().skip(p) {
            let prm = &self.sig.params[i];
            if prm.kind == ParamKind::PosOrKw {
                a.insert(prm.name.clone());
            }
        }
        for prm in &self.sig.params {
            if prm.kind == ParamKind::KwOnly {
                a.insert(prm.name.clone());
            }
        }
        a
    }

    /// With `**kwargs`: names that may NOT be passed by keyword (positional-or-keyword parameters already filled).
    fn excluded(&self, p: usize) -> BTreeSet<String> {
        self.positional
            .iter()
            .take(p)
            .map(|&i| &self.sig.params[i])
            .filter(|prm| prm.kind == ParamKind::PosOrKw)
            .map(|prm| prm.name.clone())
            .collect()
    }
}

/// Bind a call shape against a signature with CPython's rules.
pub fn bind(sig: &Signature, call: &CallShape) -> Result<(), BindError> {
    let v = View::new(sig);
    if call.positional > v.n() && !v.varpos {
        return Err(BindError::TooManyPositional {
            given: call.positional,
            max: v.n(),
        });
    }
    let mut bound: BTreeSet<usize> = v.positional.iter().take(call.positional).copied().collect();
    for k in &call.keywords {
        match sig
            .params
            .iter()
            .position(|p| &p.name == k && p.kind != ParamKind::VarPos && p.kind != ParamKind::VarKw)
        {
            Some(i) => {
                let prm = &sig.params[i];
                if prm.kind == ParamKind::PosOnly {
                    if !v.varkw {
                        return Err(BindError::PositionalOnlyAsKeyword(k.clone()));
                    }
                } else if !bound.insert(i) {
                    return Err(BindError::MultipleValues(k.clone()));
                }
            }
            None => {
                if !v.varkw {
                    return Err(BindError::UnexpectedKeyword(k.clone()));
                }
            }
        }
    }
    for (i, prm) in sig.params.iter().enumerate() {
        if matches!(prm.kind, ParamKind::VarPos | ParamKind::VarKw) || prm.optional || bound.contains(&i) {
            continue;
        }
        return Err(BindError::MissingRequired(prm.name.clone()));
    }
    Ok(())
}

/// A call that binds against OLD but not NEW, with NEW's reason.
#[derive(Clone, Debug)]
pub struct Failure {
    /// The witness call.
    pub call: CallShape,
    /// Why NEW rejects it.
    pub error: BindError,
}

/// A keyword name declared by neither signature (`any_other_keyword`, with underscores appended if taken).
pub fn fresh_keyword(old: &Signature, new: &Signature) -> String {
    let mut k = EXTRA_KEYWORD.to_string();
    while old.params.iter().chain(&new.params).any(|p| p.name == k) {
        k.push('_');
    }
    k
}

/// Decide inclusion exactly. Returns every distinct failing witness (empty = every OLD call binds against NEW).
pub fn missing_calls(old: &Signature, new: &Signature) -> Vec<Failure> {
    let o = View::new(old);
    let n = View::new(new);
    let mut out: Vec<Failure> = Vec::new();
    let mut push = |call: CallShape| {
        if let Err(error) = bind(new, &call) {
            debug_assert!(bind(old, &call).is_ok(), "witness must bind against OLD");
            if !out.iter().any(|f| f.error == error) {
                out.push(Failure { call, error });
            }
        }
    };
    let pmax = o.n().max(n.n()) + 1;
    for p in (0..=pmax).rev() {
        if !o.valid_p(p) {
            continue;
        }
        let r_old = o.required(p);
        let base: Vec<String> = r_old.iter().cloned().collect();
        let shape = |extra: Option<&str>| {
            let mut k = base.clone();
            if let Some(x) = extra
                && !r_old.contains(x)
            {
                k.push(x.to_string());
            }
            CallShape {
                positional: p,
                keywords: k,
            }
        };
        if !n.valid_p(p) || !n.required(p).is_subset(&r_old) {
            push(shape(None));
        }
        let a_old = o.allowed(p);
        match (o.varkw, n.varkw) {
            (false, false) => {
                let a_new = n.allowed(p);
                for x in a_old.difference(&a_new) {
                    push(shape(Some(x)));
                }
            }
            (false, true) => {
                let x_new = n.excluded(p);
                for x in a_old.intersection(&x_new) {
                    push(shape(Some(x)));
                }
            }
            (true, false) => {
                // OLD accepts arbitrary keywords; NEW does not.
                let a_new = n.allowed(p);
                for x in a_old.difference(&a_new) {
                    push(shape(Some(x)));
                }
                // A keyword that neither signature declares: OLD's `**kwargs` takes it, NEW rejects it.
                let fresh = fresh_keyword(old, new);
                push(shape(Some(&fresh)));
            }
            (true, true) => {
                let x_old = o.excluded(p);
                let x_new = n.excluded(p);
                for x in x_new.difference(&x_old) {
                    push(shape(Some(x)));
                }
            }
        }
    }
    out
}

/// Positional parameters whose position changed while keeping their name: values passed by position now land in a
/// different parameter even though the call still binds. Returns `(name, old index, new index)`.
pub fn moved_positionals(old: &Signature, new: &Signature) -> Vec<(String, usize, usize)> {
    let o: Vec<&str> = old
        .params
        .iter()
        .filter(|p| p.kind.positional())
        .map(|p| p.name.as_str())
        .collect();
    let n: Vec<&str> = new
        .params
        .iter()
        .filter(|p| p.kind.positional())
        .map(|p| p.name.as_str())
        .collect();
    let mut out = Vec::new();
    for (i, name) in o.iter().enumerate() {
        if let Some(j) = n.iter().position(|m| m == name)
            && j != i
            && i < n.len()
        {
            out.push(((*name).to_string(), i, j));
        }
    }
    out
}

/// Positional parameters of OLD that became keyword-only in NEW while their position is now taken by a different
/// positional parameter: `(name, index, new occupant)`. Positional calls still bind, to the wrong parameter.
pub fn displaced_positionals(old: &Signature, new: &Signature) -> Vec<(String, usize, String)> {
    let o: Vec<&str> = old
        .params
        .iter()
        .filter(|p| p.kind.positional())
        .map(|p| p.name.as_str())
        .collect();
    let n: Vec<&str> = new
        .params
        .iter()
        .filter(|p| p.kind.positional())
        .map(|p| p.name.as_str())
        .collect();
    let mut out = Vec::new();
    for (i, name) in o.iter().enumerate() {
        let now_kw_only = new
            .params
            .iter()
            .any(|p| p.name == *name && p.kind == ParamKind::KwOnly);
        if now_kw_only && let Some(occupant) = n.get(i) {
            out.push(((*name).to_string(), i, (*occupant).to_string()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Param;

    #[test]
    fn positional_turned_keyword_only_with_its_slot_reused_is_displaced() {
        let d = displaced_positionals(&sig("s, registry, fc="), &sig("s, resolver=, fc=, *, registry="));
        assert_eq!(d, vec![("registry".to_string(), 1, "resolver".to_string())]);
        assert!(displaced_positionals(&sig("s, registry"), &sig("s, *, registry")).is_empty());
    }

    /// Parse a tiny signature notation: `a, b=, /, c, *args, d, e=, **kw`.
    pub(crate) fn sig(spec: &str) -> Signature {
        let mut params = Vec::new();
        let mut kind = ParamKind::PosOrKw;
        let items: Vec<&str> = spec.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        if items.contains(&"/") {
            kind = ParamKind::PosOnly;
        }
        for it in items {
            match it {
                "/" => kind = ParamKind::PosOrKw,
                "*" => kind = ParamKind::KwOnly,
                s if s.starts_with("**") => params.push(Param {
                    name: s[2..].into(),
                    kind: ParamKind::VarKw,
                    optional: true,
                    ty: None,
                }),
                s if s.starts_with('*') => {
                    params.push(Param {
                        name: s[1..].into(),
                        kind: ParamKind::VarPos,
                        optional: true,
                        ty: None,
                    });
                    kind = ParamKind::KwOnly;
                }
                s => {
                    let (name, opt) = match s.strip_suffix('=') {
                        Some(n) => (n, true),
                        None => (s, false),
                    };
                    params.push(Param {
                        name: name.into(),
                        kind,
                        optional: opt,
                        ty: None,
                    });
                }
            }
        }
        Signature {
            params,
            ..Signature::default()
        }
    }

    fn errors(old: &str, new: &str) -> Vec<BindError> {
        missing_calls(&sig(old), &sig(new))
            .into_iter()
            .map(|f| f.error)
            .collect()
    }

    #[test]
    fn identical_and_widened_signatures_include() {
        assert!(errors("a, b=", "a, b=").is_empty());
        assert!(errors("a, b=", "a, b=, c=").is_empty());
        assert!(errors("a", "a, *args, **kw").is_empty());
        assert!(
            errors("a, /", "a").is_empty(),
            "positional-only -> positional-or-keyword is widening"
        );
        assert!(
            errors("a, *, b", "a, b").is_empty(),
            "keyword-only -> positional-or-keyword is widening"
        );
    }

    #[test]
    fn removed_and_renamed_parameters_fail() {
        assert_eq!(
            errors("a, b=", "a"),
            vec![
                BindError::TooManyPositional { given: 2, max: 1 },
                BindError::UnexpectedKeyword("b".into())
            ]
        );
        assert!(errors("a, b", "a, c").contains(&BindError::UnexpectedKeyword("b".into())));
        // A removed parameter still absorbed by **kwargs is not a failure for keyword callers.
        assert_eq!(errors("a, *, b=", "a, **kw"), Vec::<BindError>::new());
    }

    #[test]
    fn required_defaults_and_kinds() {
        assert_eq!(errors("a", "a, b"), vec![BindError::MissingRequired("b".into())]);
        assert_eq!(errors("a, b=", "a, b"), vec![BindError::MissingRequired("b".into())]);
        assert!(errors("a, b=", "a, *, b=").contains(&BindError::TooManyPositional { given: 2, max: 1 }));
        assert_eq!(
            errors("a", "a, /"),
            vec![BindError::PositionalOnlyAsKeyword("a".into())]
        );
        assert_eq!(
            errors("*args", "a="),
            vec![BindError::TooManyPositional { given: 2, max: 1 }]
        );
        assert_eq!(
            errors("**kw", "a="),
            vec![BindError::UnexpectedKeyword(EXTRA_KEYWORD.into())]
        );
        // The probe keyword must not collide with a real parameter.
        assert_eq!(
            errors("**kw", "*, any_other_keyword="),
            vec![BindError::UnexpectedKeyword(format!("{EXTRA_KEYWORD}_"))]
        );
    }

    #[test]
    fn swapped_parameters_fail_for_mixed_calls_and_are_flagged_as_moved() {
        assert!(errors("a, b", "b, a").contains(&BindError::MultipleValues("b".into())));
        let moved = moved_positionals(&sig("a, b"), &sig("b, a"));
        assert_eq!(moved, vec![("a".into(), 0, 1), ("b".into(), 1, 0)]);
        // Positional-only swaps bind for every call and are only a meaning change.
        assert!(errors("a, b, /", "b, a, /").is_empty());
    }

    #[test]
    fn witness_rendering() {
        let f = missing_calls(&sig("a, b="), &sig("a"));
        assert_eq!(f[0].call.render("pkg.f", &["a".into(), "b".into()]), "pkg.f(<a>, <b>)");
    }
}

/// Where each argument of a call lands: `positional[i]` and `keywords[k]` give a parameter index into
/// `sig.params` (`*args` / `**kwargs` included).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// Parameter index for each positional argument.
    pub positional: Vec<usize>,
    /// Parameter index for each keyword argument, in call order.
    pub keywords: Vec<usize>,
}

/// Bind and report where every argument goes (same rules as [`bind`]).
pub fn bind_mapping(sig: &Signature, call: &CallShape) -> Result<Mapping, BindError> {
    bind(sig, call)?;
    let v = View::new(sig);
    let varpos = sig.params.iter().position(|p| p.kind == ParamKind::VarPos);
    let varkw = sig.params.iter().position(|p| p.kind == ParamKind::VarKw);
    let positional = (0..call.positional)
        .map(|i| v.positional.get(i).copied().or(varpos).unwrap_or(0))
        .collect();
    let keywords = call
        .keywords
        .iter()
        .map(|k| {
            sig.params
                .iter()
                .position(|p| &p.name == k && p.kind.keyword())
                .or(varkw)
                .unwrap_or(0)
        })
        .collect();
    Ok(Mapping { positional, keywords })
}

/// The extreme call shapes of a signature: for every valid positional count, the minimal keyword set and the
/// maximal explicit one. Together with [`missing_calls`] these are what typed overload checks evaluate.
pub fn extreme_shapes(sig: &Signature) -> Vec<CallShape> {
    let v = View::new(sig);
    let mut out = Vec::new();
    for p in 0..=v.n() + usize::from(v.varpos) {
        if !v.valid_p(p) {
            continue;
        }
        let r: Vec<String> = v.required(p).into_iter().collect();
        let a: Vec<String> = v.allowed(p).into_iter().collect();
        let min = CallShape {
            positional: p,
            keywords: r,
        };
        let max = CallShape {
            positional: p,
            keywords: a,
        };
        if !out.contains(&min) {
            out.push(min);
        }
        if !out.contains(&max) {
            out.push(max);
        }
    }
    out
}
