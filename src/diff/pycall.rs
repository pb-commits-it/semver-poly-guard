//! Python call compatibility findings, built on the exact call-set comparison in [`crate::calls`].

use crate::calls::{self, BindError, EXTRA_KEYWORD};
use crate::finding::{Consumer, Finding, Severity};
use crate::model::{Callable, Loc, ParamKind, Signature};

/// What is being called, for messages and witnesses.
pub struct Callee<'a> {
    /// Symbol reported (`pkg.mod.func`, `pkg.Class.method`, `pkg.Class` for constructors).
    pub symbol: &'a str,
    /// Expression shown in witnesses (`pkg.func`, `obj.method`, `pkg.Class`).
    pub display: &'a str,
    /// Consumer surface.
    pub consumer: Consumer,
    /// OLD declaration.
    pub old: Option<Loc>,
    /// NEW declaration.
    pub new: Option<Loc>,
}

fn positional_names(s: &Signature) -> Vec<String> {
    s.params
        .iter()
        .filter(|p| p.kind.positional())
        .map(|p| p.name.clone())
        .collect()
}

fn param<'s>(s: &'s Signature, name: &str) -> Option<&'s crate::model::Param> {
    s.params
        .iter()
        .find(|p| p.name == name && !matches!(p.kind, ParamKind::VarPos | ParamKind::VarKw))
}

/// Explain a failing witness: rule id and message.
fn explain(old: &Signature, new: &Signature, err: &BindError) -> (&'static str, String) {
    match err {
        BindError::MissingRequired(r) => match param(old, r) {
            Some(op) if op.optional => (
                "PY-PARAM-DEFAULT-REMOVED",
                format!("parameter `{r}` no longer has a default value"),
            ),
            Some(_) => {
                // OLD required it too: something before it now takes the positional slot.
                let inserted: Vec<&str> = new
                    .params
                    .iter()
                    .filter(|p| {
                        !p.optional
                            && param(old, &p.name).is_none()
                            && p.kind != ParamKind::VarPos
                            && p.kind != ParamKind::VarKw
                    })
                    .map(|p| p.name.as_str())
                    .collect();
                if let Some(x) = inserted.first() {
                    (
                        "PY-PARAM-REQUIRED-ADDED",
                        format!("new required parameter `{x}` shifts the positional parameters"),
                    )
                } else {
                    (
                        "PY-PARAM-REORDERED",
                        format!("positional parameters were reordered; `{r}` no longer receives its argument"),
                    )
                }
            }
            None => ("PY-PARAM-REQUIRED-ADDED", format!("new required parameter `{r}`")),
        },
        BindError::UnexpectedKeyword(k) if k.starts_with(EXTRA_KEYWORD) && param(old, k).is_none() => (
            "PY-VARKW-REMOVED",
            "no longer accepts arbitrary keyword arguments (`**kwargs` removed)".to_string(),
        ),
        BindError::UnexpectedKeyword(k) => {
            // Renamed: same positional slot, new name that OLD did not have.
            let op = positional_names(old);
            let np = positional_names(new);
            if let Some(i) = op.iter().position(|n| n == k)
                && let Some(nn) = np.get(i)
                && param(old, nn).is_none()
            {
                (
                    "PY-PARAM-RENAMED",
                    format!("parameter `{k}` was renamed to `{nn}`; keyword callers break"),
                )
            } else {
                ("PY-PARAM-REMOVED", format!("parameter `{k}` was removed"))
            }
        }
        BindError::PositionalOnlyAsKeyword(k) => (
            "PY-PARAM-KIND-CHANGED",
            format!("parameter `{k}` is now positional-only and can no longer be passed by keyword"),
        ),
        BindError::TooManyPositional { given, max } => {
            let old_pos = positional_names(old);
            if *given > old_pos.len() {
                (
                    "PY-VARARGS-REMOVED",
                    "no longer accepts extra positional arguments (`*args` removed)".to_string(),
                )
            } else {
                let new_pos = positional_names(new);
                let name = &old_pos[given - 1];
                match param(new, name) {
                    Some(np) if np.kind == ParamKind::KwOnly => (
                        "PY-PARAM-KIND-CHANGED",
                        format!("parameter `{name}` is now keyword-only and can no longer be passed by position"),
                    ),
                    _ => match old_pos.iter().find(|n| !new_pos.contains(n)) {
                        Some(gone) => ("PY-PARAM-REMOVED", format!("parameter `{gone}` was removed")),
                        None => (
                            "PY-PARAM-REMOVED",
                            format!(
                                "accepts at most {max} positional argument(s); OLD accepted {}",
                                old_pos.len()
                            ),
                        ),
                    },
                }
            }
        }
        BindError::MultipleValues(k) => (
            "PY-PARAM-REORDERED",
            format!("positional parameters were reordered: `{k}` is now filled by position as well as by keyword"),
        ),
    }
}

/// Compare one OLD/NEW callable pair (runtime: the implementation signatures).
pub fn compare(c: &Callee<'_>, old: &Callable, new: &Callable) -> Vec<Finding> {
    let mut out: Vec<Finding> = Vec::new();
    let (Some(os), Some(ns)) = (old.sigs.last(), new.sigs.last()) else {
        return out;
    };
    let opaque = old.opaque_decorator.as_ref().or(new.opaque_decorator.as_ref());
    let mk = |rule: &'static str, severity: Severity, message: String, witness: Option<String>| {
        let (severity, message) = match (severity, opaque) {
            (Severity::Breaking | Severity::Semantic, Some(d)) => (
                Severity::Review,
                format!("{message} (decorated with `{d}`, whose effect on the signature is unknown)"),
            ),
            (s, _) => (s, message),
        };
        Finding {
            rule,
            severity,
            consumer: c.consumer,
            symbol: c.symbol.to_string(),
            message,
            witness,
            old: c.old.clone(),
            new: c.new.clone(),
            aliases: Vec::new(),
        }
    };
    if old.is_async != new.is_async {
        let what = if new.is_async {
            "is now `async`: calls return a coroutine instead of the result"
        } else {
            "is no longer `async`: `await` on its result fails"
        };
        out.push(mk(
            "PY-ASYNC-CHANGED",
            Severity::Breaking,
            format!("`{}` {what}", c.display),
            None,
        ));
    }
    let names = positional_names(os);
    let mut seen: Vec<(&'static str, String)> = Vec::new();
    for f in calls::missing_calls(os, ns) {
        let (rule, msg) = explain(os, ns, &f.error);
        if seen.iter().any(|(r, m)| *r == rule && *m == msg) {
            continue;
        }
        seen.push((rule, msg.clone()));
        out.push(mk(
            rule,
            Severity::Breaking,
            msg,
            Some(f.call.render(c.display, &names)),
        ));
    }
    if !seen.iter().any(|(r, _)| *r == "PY-PARAM-REORDERED") {
        let moved = calls::moved_positionals(os, ns);
        if !moved.is_empty() {
            let desc: Vec<String> = moved
                .iter()
                .map(|(n, i, j)| format!("`{n}` {} -> {}", i + 1, j + 1))
                .collect();
            let call = calls::CallShape {
                positional: moved.iter().map(|(_, i, _)| i + 1).max().unwrap_or(1),
                keywords: Vec::new(),
            };
            out.push(mk(
                "PY-PARAM-REORDERED",
                Severity::Semantic,
                format!(
                    "positional parameters moved ({}); positional calls still bind but pass values to different parameters",
                    desc.join(", ")
                ),
                Some(call.render(c.display, &names)),
            ));
        }
        let displaced = calls::displaced_positionals(os, ns);
        if !displaced.is_empty() {
            let desc: Vec<String> = displaced
                .iter()
                .map(|(n, i, o)| {
                    format!(
                        "position {} filled `{n}` and now fills `{o}`; `{n}` is keyword-only",
                        i + 1
                    )
                })
                .collect();
            let call = calls::CallShape {
                positional: displaced.iter().map(|(_, i, _)| i + 1).max().unwrap_or(1),
                keywords: Vec::new(),
            };
            out.push(mk(
                "PY-PARAM-REORDERED",
                Severity::Semantic,
                format!(
                    "{}; positional calls still bind but pass values to a different parameter",
                    desc.join(", ")
                ),
                Some(call.render(c.display, &names)),
            ));
        }
    }
    out
}
