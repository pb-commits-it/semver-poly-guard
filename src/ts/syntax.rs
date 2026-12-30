//! A parser-independent syntax model of TypeScript declaration files.

/// A parsed declaration file (or the body of a namespace / ambient module).
#[derive(Clone, Debug, Default)]
pub struct TsFile {
    /// Declarations in source order.
    pub decls: Vec<Decl>,
    /// Import bindings.
    pub imports: Vec<Import>,
    /// Export statements.
    pub exports: Vec<Export>,
    /// `export = <name>`.
    pub export_assign: Option<String>,
    /// The file is a module (has an import or export); otherwise its declarations are global.
    pub is_module: bool,
    /// `declare module "spec" { ... }` blocks.
    pub ambient_modules: Vec<(String, TsFile)>,
    /// `/// <reference path="..." />` targets.
    pub references: Vec<String>,
    /// Parser diagnostics.
    pub errors: Vec<String>,
}

/// A declared name.
#[derive(Clone, Debug)]
pub struct Decl {
    /// Name (`default` for anonymous default exports).
    pub name: String,
    /// Declared with `export`.
    pub exported: bool,
    /// `export default`.
    pub default: bool,
    /// What it declares.
    pub kind: DeclKind,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub col: u32,
}

/// Declaration kinds.
#[derive(Clone, Debug)]
pub enum DeclKind {
    /// One function signature (overloads are separate declarations of the same name).
    Function(FnSig),
    /// A class.
    Class(ClassSyn),
    /// An interface (declarations of the same name merge).
    Interface(IfaceSyn),
    /// A type alias.
    TypeAlias {
        /// Generic parameters.
        tparams: Vec<TParam>,
        /// Aliased type.
        ty: TType,
    },
    /// An enum.
    Enum {
        /// Members with their initialiser text.
        members: Vec<(String, Option<String>)>,
        /// `const enum`.
        is_const: bool,
    },
    /// `const` / `let` / `var`.
    Var {
        /// Annotation.
        ty: Option<TType>,
        /// `const`.
        is_const: bool,
    },
    /// `namespace N { ... }`.
    Namespace(Box<TsFile>),
}

/// A generic type parameter.
#[derive(Clone, Debug)]
pub struct TParam {
    /// Name.
    pub name: String,
    /// `extends` constraint.
    pub constraint: Option<TType>,
    /// Has a default.
    pub has_default: bool,
}

/// A parameter.
#[derive(Clone, Debug)]
pub struct PSyn {
    /// Name (or `arg<N>` for destructuring patterns).
    pub name: String,
    /// `?` or has an initialiser.
    pub optional: bool,
    /// `...rest`.
    pub rest: bool,
    /// Annotation.
    pub ty: Option<TType>,
}

/// A call or construct signature.
#[derive(Clone, Debug)]
pub struct FnSig {
    /// Generic parameters.
    pub tparams: Vec<TParam>,
    /// Parameters.
    pub params: Vec<PSyn>,
    /// Return annotation.
    pub ret: Option<TType>,
    /// 1-based line.
    pub line: u32,
}

/// A class or interface member.
#[derive(Clone, Debug)]
pub enum MemberSyn {
    /// A method signature (one per overload).
    Method {
        /// Name.
        name: String,
        /// `static`.
        is_static: bool,
        /// `?`.
        optional: bool,
        /// `private` / `#private` (not public API).
        private: bool,
        /// Signature.
        sig: FnSig,
    },
    /// A property, getter or setter.
    Prop {
        /// Name.
        name: String,
        /// `static`.
        is_static: bool,
        /// `?`.
        optional: bool,
        /// `readonly` (or a getter without a setter).
        readonly: bool,
        /// `private` / `#private`.
        private: bool,
        /// Annotation.
        ty: Option<TType>,
        /// Getter (`get x()`).
        getter: bool,
        /// Setter (`set x(v)`).
        setter: bool,
    },
    /// A constructor signature (classes).
    Ctor {
        /// Signature.
        sig: FnSig,
        /// `private` / `protected` constructor.
        restricted: bool,
    },
    /// An index signature.
    Index {
        /// `readonly`.
        readonly: bool,
        /// Key type.
        key: TType,
        /// Value type.
        value: TType,
    },
    /// A call signature (interfaces).
    Call(FnSig),
    /// A construct signature (interfaces).
    New(FnSig),
}

/// A class declaration.
#[derive(Clone, Debug)]
pub struct ClassSyn {
    /// Generic parameters.
    pub tparams: Vec<TParam>,
    /// `extends` clause.
    pub extends: Option<TType>,
    /// `implements` clauses.
    pub implements: Vec<TType>,
    /// `abstract class`.
    pub is_abstract: bool,
    /// Members.
    pub members: Vec<(MemberSyn, u32, u32)>,
}

/// An interface declaration.
#[derive(Clone, Debug)]
pub struct IfaceSyn {
    /// Generic parameters.
    pub tparams: Vec<TParam>,
    /// `extends` clauses.
    pub extends: Vec<TType>,
    /// Members with line and column.
    pub members: Vec<(MemberSyn, u32, u32)>,
}

/// A literal type.
#[derive(Clone, Debug, PartialEq)]
pub enum LitSyn {
    /// `"a"`.
    Str(String),
    /// `1`.
    Num(String),
    /// `true`.
    Bool(bool),
    /// `1n`.
    BigInt(String),
}

/// A tuple element.
#[derive(Clone, Debug)]
pub struct TupleSyn {
    /// Element type.
    pub ty: TType,
    /// `?`.
    pub optional: bool,
    /// `...`.
    pub rest: bool,
}

/// TypeScript types.
#[derive(Clone, Debug)]
pub enum TType {
    /// `string`, `number`, `any`, ...
    Keyword(&'static str),
    /// `A.B<C>`.
    Ref {
        /// Qualified name parts.
        name: Vec<String>,
        /// Type arguments.
        args: Vec<TType>,
    },
    /// `A | B`.
    Union(Vec<TType>),
    /// `A & B`.
    Inter(Vec<TType>),
    /// Literal type.
    Lit(LitSyn),
    /// `T[]`.
    Array(Box<TType>),
    /// `readonly T[]`.
    ReadonlyArray(Box<TType>),
    /// `[A, B?, ...C[]]`.
    Tuple(Vec<TupleSyn>),
    /// `(a: A) => R` / `new (a: A) => R`.
    Fn {
        /// Signature.
        sig: Box<FnSig>,
        /// Construct signature.
        ctor: bool,
    },
    /// `{ a: A; m(): R }`.
    Object(Vec<(MemberSyn, u32, u32)>),
    /// Anything not modelled (conditional, mapped, template literal, `keyof`, `typeof`, indexed access, ...),
    /// with its source text.
    Opaque(String),
}

/// What an import binds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Imported {
    /// `import { x } from` (`x` is the imported name).
    Named(String),
    /// `import x from`.
    Default,
    /// `import * as x from`.
    Namespace,
    /// `import x = require("...")`.
    Require,
}

/// An import binding.
#[derive(Clone, Debug)]
pub struct Import {
    /// Local name.
    pub local: String,
    /// Module specifier.
    pub spec: String,
    /// What is imported.
    pub imported: Imported,
}

/// What an export statement refers to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportWhat {
    /// `export { local as exported }`.
    Local(String),
    /// `export { name as exported } from "spec"` (`name` may be `default`).
    From {
        /// Specifier.
        spec: String,
        /// Imported name.
        name: String,
    },
    /// `export * as exported from "spec"`.
    StarAs {
        /// Specifier.
        spec: String,
    },
    /// `export * from "spec"`.
    Star {
        /// Specifier.
        spec: String,
    },
}

/// An export statement entry.
#[derive(Clone, Debug)]
pub struct Export {
    /// Exported name (`*` for plain star exports).
    pub exported: String,
    /// Target.
    pub what: ExportWhat,
    /// 1-based line.
    pub line: u32,
}
