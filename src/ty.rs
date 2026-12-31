//! The shared type algebra both languages lower into.

use std::collections::BTreeMap;
use std::fmt;

use crate::model::TypeParam;

/// Primitive types (TypeScript primitives, plus Python's `None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub enum Prim {
    /// TS `string`.
    Str,
    /// TS `number`.
    Num,
    /// TS `boolean`.
    Bool,
    /// TS `bigint`.
    BigInt,
    /// TS `symbol`.
    Symbol,
    /// TS `unique symbol`.
    UniqueSymbol,
    /// TS `null`.
    Null,
    /// TS `undefined`.
    Undefined,
    /// TS `void`.
    Void,
    /// TS `object` (non-primitive).
    Object,
    /// Python `None`.
    None,
}

impl Prim {
    fn as_str(self) -> &'static str {
        match self {
            Prim::Str => "string",
            Prim::Num => "number",
            Prim::Bool => "boolean",
            Prim::BigInt => "bigint",
            Prim::Symbol => "symbol",
            Prim::UniqueSymbol => "unique symbol",
            Prim::Null => "null",
            Prim::Undefined => "undefined",
            Prim::Void => "void",
            Prim::Object => "object",
            Prim::None => "None",
        }
    }
}

/// Literal types.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub enum Lit {
    /// String literal (both languages).
    Str(String),
    /// Numeric literal, normalised text (TS number, Python int).
    Num(String),
    /// Boolean literal.
    Bool(bool),
    /// TS bigint literal (`1n`).
    BigInt(String),
    /// Python bytes literal.
    Bytes(String),
    /// Enum member literal (`Literal[Color.RED]`, TS enum member type): enum path and member name.
    Enum(String, String),
}

/// A function or constructor type.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FnTy {
    /// Generic parameters.
    pub type_params: Vec<TypeParam>,
    /// Parameters; `None` means "any parameters" (Python `Callable[..., R]`).
    pub params: Option<Vec<FnParam>>,
    /// Return type.
    pub ret: Ty,
    /// A construct signature (`new (...) => T`).
    pub construct: bool,
}

/// A parameter of a function type.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct FnParam {
    /// Name (informational only for TS function types).
    pub name: String,
    /// Type.
    pub ty: Ty,
    /// Optional.
    pub optional: bool,
    /// Rest parameter.
    pub rest: bool,
}

/// A member of an object type.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ObjMember {
    /// Type of the property, or the method's function type.
    pub ty: Ty,
    /// Optional (`?`).
    pub optional: bool,
    /// `readonly`.
    pub readonly: bool,
    /// Declared with method syntax (bivariant parameters under `strictFunctionTypes`).
    pub method: bool,
}

/// An index signature `[key: K]: V`.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct IndexSig {
    /// Key type.
    pub key: Ty,
    /// Value type.
    pub value: Ty,
    /// `readonly`.
    pub readonly: bool,
}

/// An object type: properties, call and construct signatures, index signatures.
#[derive(Clone, Debug, PartialEq, Default, serde::Serialize, serde::Deserialize)]
pub struct ObjTy {
    /// Named members.
    pub members: BTreeMap<String, ObjMember>,
    /// Call signatures.
    pub calls: Vec<FnTy>,
    /// Construct signatures.
    pub ctors: Vec<FnTy>,
    /// Index signatures.
    pub index: Vec<IndexSig>,
}

/// A tuple element.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TupleElem {
    /// Element type.
    pub ty: Ty,
    /// Optional element (`[a?: T]`).
    pub optional: bool,
    /// Rest element (`...T[]`, Python `*tuple[T, ...]`/`tuple[T, ...]`).
    pub rest: bool,
}

/// A type.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Ty {
    /// Gradual type: compatible in both directions (`Any`, TS `any`).
    Any,
    /// Top type: Python `object`, TS `unknown`.
    Top,
    /// Bottom type: `Never`, `NoReturn`, TS `never`.
    Never,
    /// A construct the analysis does not model; carries normalised source text.
    Opaque(String),
    /// A primitive.
    Prim(Prim),
    /// A literal.
    Lit(Lit),
    /// A nominal reference with type arguments (classes, interfaces, aliases), by canonical path.
    Named {
        /// Canonical path.
        path: String,
        /// Type arguments.
        args: Vec<Ty>,
    },
    /// Union.
    Union(Vec<Ty>),
    /// Intersection.
    Inter(Vec<Ty>),
    /// Function type.
    Fn(Box<FnTy>),
    /// Tuple.
    Tuple(Vec<TupleElem>),
    /// Array (`T[]`, `readonly T[]`).
    Array {
        /// Element type.
        elem: Box<Ty>,
        /// `readonly T[]` / `ReadonlyArray<T>`.
        readonly: bool,
    },
    /// Object type literal.
    Object(Box<ObjTy>),
    /// Reference to a type parameter, by position-normalised name.
    Param(String),
}

impl Ty {
    /// A nominal type without arguments.
    pub fn named(path: impl Into<String>) -> Ty {
        Ty::Named {
            path: path.into(),
            args: Vec::new(),
        }
    }

    /// Build a union, flattening nested unions, removing duplicates and collapsing singletons.
    pub fn union(items: Vec<Ty>) -> Ty {
        let mut out: Vec<Ty> = Vec::new();
        for t in items {
            match t {
                Ty::Union(inner) => {
                    for i in inner {
                        if !out.contains(&i) {
                            out.push(i);
                        }
                    }
                }
                Ty::Never => {}
                other => {
                    if !out.contains(&other) {
                        out.push(other);
                    }
                }
            }
        }
        match out.len() {
            0 => Ty::Never,
            1 => out.pop().unwrap_or(Ty::Never),
            _ => Ty::Union(out),
        }
    }

    /// Build an intersection, flattening and collapsing singletons.
    pub fn inter(items: Vec<Ty>) -> Ty {
        let mut out: Vec<Ty> = Vec::new();
        for t in items {
            match t {
                Ty::Inter(inner) => {
                    for i in inner {
                        if !out.contains(&i) {
                            out.push(i);
                        }
                    }
                }
                other => {
                    if !out.contains(&other) {
                        out.push(other);
                    }
                }
            }
        }
        match out.len() {
            1 => out.pop().unwrap_or(Ty::Top),
            _ => Ty::Inter(out),
        }
    }

    /// True when the type contains an unsupported construct anywhere.
    pub fn has_opaque(&self) -> bool {
        match self {
            Ty::Opaque(_) => true,
            Ty::Named { args, .. } => args.iter().any(Ty::has_opaque),
            Ty::Union(v) | Ty::Inter(v) => v.iter().any(Ty::has_opaque),
            Ty::Fn(f) => f.has_opaque(),
            Ty::Tuple(v) => v.iter().any(|e| e.ty.has_opaque()),
            Ty::Array { elem, .. } => elem.has_opaque(),
            Ty::Object(o) => {
                o.members.values().any(|m| m.ty.has_opaque())
                    || o.calls.iter().any(FnTy::has_opaque)
                    || o.ctors.iter().any(FnTy::has_opaque)
                    || o.index.iter().any(|i| i.key.has_opaque() || i.value.has_opaque())
            }
            _ => false,
        }
    }

    /// True when the type contains a truncated annotation marker (`<truncated:...>`) anywhere.
    pub fn has_truncated(&self) -> bool {
        match self {
            Ty::Opaque(s) => s.starts_with("<truncated:"),
            Ty::Named { args, .. } => args.iter().any(Ty::has_truncated),
            Ty::Union(v) | Ty::Inter(v) => v.iter().any(Ty::has_truncated),
            Ty::Fn(f) => f.has_truncated(),
            Ty::Tuple(v) => v.iter().any(|e| e.ty.has_truncated()),
            Ty::Array { elem, .. } => elem.has_truncated(),
            Ty::Object(o) => {
                o.members.values().any(|m| m.ty.has_truncated())
                    || o.calls.iter().any(FnTy::has_truncated)
                    || o.ctors.iter().any(FnTy::has_truncated)
                    || o.index.iter().any(|i| i.key.has_truncated() || i.value.has_truncated())
            }
            _ => false,
        }
    }

    /// True when the type contains a fallback unbounded truncation marker (`<truncated:unbounded>`),
    /// which must never compare equal across two sides.
    pub fn has_unbounded_truncated(&self) -> bool {
        match self {
            Ty::Opaque(s) => s == "<truncated:unbounded>",
            Ty::Named { args, .. } => args.iter().any(Ty::has_unbounded_truncated),
            Ty::Union(v) | Ty::Inter(v) => v.iter().any(Ty::has_unbounded_truncated),
            Ty::Fn(f) => f.has_unbounded_truncated(),
            Ty::Tuple(v) => v.iter().any(|e| e.ty.has_unbounded_truncated()),
            Ty::Array { elem, .. } => elem.has_unbounded_truncated(),
            Ty::Object(o) => {
                o.members.values().any(|m| m.ty.has_unbounded_truncated())
                    || o.calls.iter().any(FnTy::has_unbounded_truncated)
                    || o.ctors.iter().any(FnTy::has_unbounded_truncated)
                    || o.index
                        .iter()
                        .any(|i| i.key.has_unbounded_truncated() || i.value.has_unbounded_truncated())
            }
            _ => false,
        }
    }

    /// True when every `Ty::Opaque` leaf (if any) in this type is a SHA-256 content-fingerprinted truncation marker.
    pub fn only_truncated_opaque(&self) -> bool {
        match self {
            Ty::Opaque(s) => s.starts_with("<truncated:depth:") || s.starts_with("<truncated:nodes:"),
            Ty::Named { args, .. } => args.iter().all(Ty::only_truncated_opaque),
            Ty::Union(v) | Ty::Inter(v) => v.iter().all(Ty::only_truncated_opaque),
            Ty::Fn(f) => f.only_truncated_opaque(),
            Ty::Tuple(v) => v.iter().all(|e| e.ty.only_truncated_opaque()),
            Ty::Array { elem, .. } => elem.only_truncated_opaque(),
            Ty::Object(o) => {
                o.members.values().all(|m| m.ty.only_truncated_opaque())
                    && o.calls.iter().all(FnTy::only_truncated_opaque)
                    && o.ctors.iter().all(FnTy::only_truncated_opaque)
                    && o.index
                        .iter()
                        .all(|i| i.key.only_truncated_opaque() && i.value.only_truncated_opaque())
            }
            _ => true,
        }
    }
}

impl FnTy {
    fn has_opaque(&self) -> bool {
        self.ret.has_opaque()
            || self
                .params
                .as_ref()
                .is_some_and(|ps| ps.iter().any(|p| p.ty.has_opaque()))
    }

    fn has_truncated(&self) -> bool {
        self.ret.has_truncated()
            || self
                .params
                .as_ref()
                .is_some_and(|ps| ps.iter().any(|p| p.ty.has_truncated()))
    }

    fn has_unbounded_truncated(&self) -> bool {
        self.ret.has_unbounded_truncated()
            || self
                .params
                .as_ref()
                .is_some_and(|ps| ps.iter().any(|p| p.ty.has_unbounded_truncated()))
    }

    fn only_truncated_opaque(&self) -> bool {
        self.ret.only_truncated_opaque()
            && self
                .params
                .as_ref()
                .is_none_or(|ps| ps.iter().all(|p| p.ty.only_truncated_opaque()))
    }
}

fn short(path: &str) -> &str {
    // TypeScript declarations are `file#Name`; Python builtins are `builtins.name`.
    match path.split_once('#') {
        Some((_, name)) => name,
        None => path.strip_prefix("builtins.").unwrap_or(path),
    }
}

fn write_list(f: &mut fmt::Formatter<'_>, items: &[Ty], sep: &str, py: bool) -> fmt::Result {
    for (i, t) in items.iter().enumerate() {
        if i > 0 {
            f.write_str(sep)?;
        }
        t.fmt_lang(f, py)?;
    }
    Ok(())
}

impl Ty {
    fn fmt_lang(&self, f: &mut fmt::Formatter<'_>, py: bool) -> fmt::Result {
        match self {
            Ty::Any => f.write_str("Any"),
            Ty::Top => f.write_str(if py { "object" } else { "unknown" }),
            Ty::Never => f.write_str(if py { "Never" } else { "never" }),
            Ty::Opaque(s) => f.write_str(s),
            Ty::Prim(p) => f.write_str(p.as_str()),
            Ty::Lit(l) => match l {
                Lit::Str(s) => write!(f, "{s:?}"),
                Lit::Num(n) | Lit::BigInt(n) => f.write_str(n),
                Lit::Bool(b) => write!(f, "{b}"),
                Lit::Bytes(b) => write!(f, "b{b:?}"),
                Lit::Enum(e, m) => write!(f, "{}.{m}", short(e)),
            },
            Ty::Named { path, args } => {
                f.write_str(short(path))?;
                if !args.is_empty() {
                    f.write_str("[")?;
                    write_list(f, args, ", ", py)?;
                    f.write_str("]")?;
                }
                Ok(())
            }
            Ty::Union(v) => write_list(f, v, " | ", py),
            Ty::Inter(v) => write_list(f, v, " & ", py),
            Ty::Fn(func) => {
                if func.construct {
                    f.write_str("new ")?;
                }
                f.write_str("(")?;
                match &func.params {
                    None => f.write_str("...")?,
                    Some(ps) => {
                        for (i, p) in ps.iter().enumerate() {
                            if i > 0 {
                                f.write_str(", ")?;
                            }
                            if p.rest {
                                f.write_str("...")?;
                            }
                            write!(f, "{}{}: ", p.name, if p.optional { "?" } else { "" })?;
                            p.ty.fmt_lang(f, py)?;
                        }
                    }
                }
                f.write_str(") => ")?;
                func.ret.fmt_lang(f, py)
            }
            Ty::Tuple(v) => {
                f.write_str("[")?;
                for (i, e) in v.iter().enumerate() {
                    if i > 0 {
                        f.write_str(", ")?;
                    }
                    if e.rest {
                        f.write_str("...")?;
                    }
                    e.ty.fmt_lang(f, py)?;
                    if e.optional {
                        f.write_str("?")?;
                    }
                }
                f.write_str("]")
            }
            Ty::Array { elem, readonly } => {
                if *readonly {
                    f.write_str("readonly ")?;
                }
                match **elem {
                    Ty::Union(_) | Ty::Inter(_) | Ty::Fn(_) => {
                        f.write_str("(")?;
                        elem.fmt_lang(f, py)?;
                        f.write_str(")[]")
                    }
                    _ => {
                        elem.fmt_lang(f, py)?;
                        f.write_str("[]")
                    }
                }
            }
            Ty::Object(o) => {
                f.write_str("{ ")?;
                let mut first = true;
                for (name, m) in &o.members {
                    if !first {
                        f.write_str("; ")?;
                    }
                    first = false;
                    if m.readonly {
                        f.write_str("readonly ")?;
                    }
                    write!(f, "{name}{}: ", if m.optional { "?" } else { "" })?;
                    m.ty.fmt_lang(f, py)?;
                }
                if !first {
                    f.write_str(" ")?;
                }
                f.write_str("}")
            }
            Ty::Param(p) => f.write_str(p),
        }
    }
}

impl fmt::Display for Ty {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.fmt_lang(f, false)
    }
}

/// Display a type with Python spellings (`object`, `Never`).
pub struct Py<'a>(pub &'a Ty);

impl fmt::Display for Py<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt_lang(f, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn union_flattens_and_dedups() {
        let u = Ty::union(vec![
            Ty::named("builtins.int"),
            Ty::union(vec![Ty::named("builtins.int"), Ty::Prim(Prim::None)]),
        ]);
        assert_eq!(u.to_string(), "int | None");
        assert_eq!(Ty::union(vec![Ty::named("builtins.str")]).to_string(), "str");
        assert_eq!(Ty::union(vec![]), Ty::Never);
    }

    #[test]
    fn display_is_readable() {
        let t = Ty::Named {
            path: "builtins.dict".into(),
            args: vec![Ty::named("builtins.str"), Ty::Any],
        };
        assert_eq!(t.to_string(), "dict[str, Any]");
        let a = Ty::Array {
            elem: Box::new(Ty::union(vec![Ty::Prim(Prim::Str), Ty::Prim(Prim::Num)])),
            readonly: true,
        };
        assert_eq!(a.to_string(), "readonly (string | number)[]");
    }
}
