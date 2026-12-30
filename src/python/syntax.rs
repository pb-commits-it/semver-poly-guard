//! A small, parser-independent syntax model for the parts of Python the analysis needs.
//!
//! The adapter in [`super::parse`] is the only code that touches the third-party parser; everything else works on
//! these types, so a parser upgrade is confined to one file.

/// A parsed file.
#[derive(Clone, Debug, Default)]
pub struct PyFile {
    /// Top-level statements.
    pub stmts: Vec<Stmt>,
    /// Syntax errors reported by the parser (the statement list is still a best-effort recovery).
    pub errors: Vec<String>,
}

/// A statement with its position.
#[derive(Clone, Debug)]
pub struct Stmt {
    /// What it is.
    pub kind: StmtKind,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub col: u32,
}

/// Assignment target.
#[derive(Clone, Debug, PartialEq)]
pub enum Target {
    /// `name = ...`
    Name(String),
    /// `obj.attr = ...` (only recorded for `self.x` in methods).
    Attr(String, String),
    /// Anything else (subscripts, starred).
    Other,
}

/// Statement kinds the analysis distinguishes.
#[derive(Clone, Debug)]
pub enum StmtKind {
    /// `def` / `async def`.
    Def(Box<Def>),
    /// `class`.
    Class(Box<ClassDef>),
    /// `a = b = value`, `a, b = value`, `a: T = value`, `a: T`.
    Assign {
        /// Targets (tuple targets are flattened).
        targets: Vec<Target>,
        /// Assigned value.
        value: Option<Expr>,
        /// Annotation (annotated assignment).
        annotation: Option<Expr>,
    },
    /// `name op= value`.
    AugAssign {
        /// Target name (only simple names are recorded).
        target: String,
        /// Operator symbol, e.g. `+`.
        op: String,
        /// Value.
        value: Expr,
    },
    /// `import a.b as c`.
    Import {
        /// `(dotted name, alias)`.
        names: Vec<(String, Option<String>)>,
    },
    /// `from .m import a as b, *`.
    ImportFrom {
        /// Module (without leading dots).
        module: Option<String>,
        /// Number of leading dots.
        level: u32,
        /// `(name, alias)`; `*` for star imports.
        names: Vec<(String, Option<String>)>,
    },
    /// `if` / `elif` / `else` (elif chains are nested in `orelse`).
    If {
        /// Condition.
        test: Expr,
        /// Then branch.
        body: Vec<Stmt>,
        /// Else branch.
        orelse: Vec<Stmt>,
    },
    /// `try` statement.
    Try {
        /// Try body.
        body: Vec<Stmt>,
        /// Handlers: caught exception expression and body.
        handlers: Vec<(Option<Expr>, Vec<Stmt>)>,
        /// `else` body.
        orelse: Vec<Stmt>,
        /// `finally` body.
        finalbody: Vec<Stmt>,
    },
    /// A block whose body runs unconditionally once (`with`).
    With(Vec<Stmt>),
    /// A block whose body may run zero or more times (`for`, `while`, `match` arms); bindings are conditional.
    Loop(Vec<Stmt>),
    /// `type X[T] = ...` (PEP 695).
    TypeAlias {
        /// Alias name.
        name: String,
        /// Generic parameters.
        type_params: Vec<TypeParamSyn>,
        /// Aliased expression.
        value: Expr,
    },
    /// Expression statement (e.g. `__all__.extend([...])`).
    Expr(Expr),
    /// `del a, b`.
    Del(Vec<String>),
    /// `raise ...`.
    Raise,
    /// Anything else.
    Other,
}

/// A function definition.
#[derive(Clone, Debug)]
pub struct Def {
    /// Name.
    pub name: String,
    /// `async def`.
    pub is_async: bool,
    /// Decorator expressions, outermost first.
    pub decorators: Vec<Expr>,
    /// Parameters.
    pub params: Params,
    /// Return annotation.
    pub returns: Option<Expr>,
    /// PEP 695 type parameters.
    pub type_params: Vec<TypeParamSyn>,
    /// `self.<attr> = ...` assignments found anywhere in the body: `(attr, annotation, line, col)`.
    pub self_attrs: Vec<(String, Option<Expr>, u32, u32)>,
}

/// Parameter lists.
#[derive(Clone, Debug, Default)]
pub struct Params {
    /// Before `/`.
    pub posonly: Vec<ParamSyn>,
    /// Positional-or-keyword.
    pub args: Vec<ParamSyn>,
    /// `*args`.
    pub vararg: Option<ParamSyn>,
    /// After `*` / `*args`.
    pub kwonly: Vec<ParamSyn>,
    /// `**kwargs`.
    pub kwarg: Option<ParamSyn>,
}

/// One parameter.
#[derive(Clone, Debug)]
pub struct ParamSyn {
    /// Name.
    pub name: String,
    /// Annotation.
    pub annotation: Option<Expr>,
    /// Has a default.
    pub has_default: bool,
}

/// A PEP 695 type parameter.
#[derive(Clone, Debug)]
pub struct TypeParamSyn {
    /// Name.
    pub name: String,
    /// Bound or constraints.
    pub bound: Option<Expr>,
    /// Has a default (PEP 696).
    pub has_default: bool,
}

/// A class definition.
#[derive(Clone, Debug)]
pub struct ClassDef {
    /// Name.
    pub name: String,
    /// Positional bases.
    pub bases: Vec<Expr>,
    /// Keyword arguments (`metaclass=`, `total=`).
    pub keywords: Vec<(String, Expr)>,
    /// Decorators.
    pub decorators: Vec<Expr>,
    /// Body.
    pub body: Vec<Stmt>,
    /// PEP 695 type parameters.
    pub type_params: Vec<TypeParamSyn>,
}

/// Expressions, reduced to what annotations and `__all__` need.
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// `name`
    Name(String),
    /// `value.attr`
    Attr(Box<Expr>, String),
    /// `value[a, b]` (a tuple slice is flattened into the vector).
    Subscript(Box<Expr>, Vec<Expr>),
    /// Binary operator (`|`, `+`, ...).
    BinOp(Box<Expr>, &'static str, Box<Expr>),
    /// String literal (implicit concatenation joined).
    Str(String),
    /// Bytes literal (lossy text).
    Bytes(String),
    /// Integer literal text.
    Int(String),
    /// Float/complex literal text.
    Float(String),
    /// `True` / `False`.
    Bool(bool),
    /// `None`.
    None,
    /// `...`
    Ellipsis,
    /// `[a, b]`
    List(Vec<Expr>),
    /// `(a, b)`
    Tuple(Vec<Expr>),
    /// `func(args, key=value)`
    Call(Box<Expr>, Vec<Expr>, Vec<(Option<String>, Expr)>),
    /// `a < b <= c`: first operand and `(op, operand)` pairs.
    Compare(Box<Expr>, Vec<(&'static str, Expr)>),
    /// `not x`
    Not(Box<Expr>),
    /// `-x`
    Neg(Box<Expr>),
    /// `a and b` / `a or b`.
    BoolOp(&'static str, Vec<Expr>),
    /// Unsupported expression, kept as normalised source text.
    Other(String),
}

impl Expr {
    /// Dotted name for `a.b.c` expressions.
    pub fn dotted(&self) -> Option<String> {
        match self {
            Expr::Name(n) => Some(n.clone()),
            Expr::Attr(v, a) => v.dotted().map(|d| format!("{d}.{a}")),
            _ => None,
        }
    }
}
