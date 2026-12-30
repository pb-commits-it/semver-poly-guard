//! Language-neutral model of a package's public API surface.
//!
//! Both the Python and the TypeScript extractors lower into these types, and the diff engine only ever sees
//! this model. Paths are dotted for Python (`pkg.sub.Name`) and `module#Name` style for TypeScript.

use std::collections::BTreeMap;

use crate::ty::Ty;

/// Source language of a surface.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub enum Lang {
    /// Python sources, stubs and wheels.
    Python,
    /// TypeScript declaration files.
    TypeScript,
}

impl Lang {
    /// Short lowercase name used in output.
    pub fn as_str(self) -> &'static str {
        match self {
            Lang::Python => "python",
            Lang::TypeScript => "typescript",
        }
    }
}

/// A location inside the analysed package (path relative to the package root, 1-based line and column).
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
pub struct Loc {
    /// POSIX path relative to the input root.
    pub file: String,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub col: u32,
}

/// The extracted public API of one version of a package.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Surface {
    /// Language.
    pub lang: Lang,
    /// Distribution name, when known.
    pub package: Option<String>,
    /// Version string from metadata, when known.
    pub version: Option<String>,
    /// Public modules (Python dotted module path, TypeScript entry subpath such as `.` or `./utils`).
    pub modules: BTreeMap<String, Module>,
    /// Every declaration the extractor saw (public or not), keyed by canonical path, for type resolution.
    pub decls: BTreeMap<String, Item>,
    /// Wheel facts, for `.whl` inputs.
    pub wheel: Option<crate::wheel::WheelFacts>,
    /// Non-fatal problems found while extracting (unparsable files, unresolved re-exports, ...).
    pub notes: Vec<String>,
    /// Some part of the surface could not be determined; a clean comparison cannot be certified.
    pub incomplete: bool,
    /// In-distribution modules that some module imports unconditionally at import time (Python).
    #[serde(default)]
    pub imported_modules: std::collections::BTreeSet<String>,
    /// TypeScript: value/type/namespace meanings of each export, per entry.
    #[serde(default)]
    pub meanings: crate::ts::extract::MeaningMap,
}

impl Surface {
    /// An empty surface.
    pub fn new(lang: Lang) -> Self {
        Surface {
            lang,
            package: None,
            version: None,
            modules: BTreeMap::new(),
            decls: BTreeMap::new(),
            wheel: None,
            notes: Vec::new(),
            incomplete: false,
            imported_modules: std::collections::BTreeSet::new(),
            meanings: BTreeMap::new(),
        }
    }
}

/// One public module or entry point.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Module {
    /// Module path.
    pub path: String,
    /// File the module was read from.
    pub file: String,
    /// Public names and what they refer to.
    pub exports: BTreeMap<String, Item>,
    /// The module defines a module-level `__getattr__` (Python), so missing names may still resolve at runtime.
    pub dynamic_getattr: bool,
    /// The export list could not be fully determined (for example a star import from outside the package).
    pub open: bool,
    /// Configurations in which importing the module raises (a module-level `raise` that is reached).
    #[serde(default = "never")]
    pub raises: Avail,
    /// Python: names listed in a statically known `__all__`.
    #[serde(default)]
    pub all: Option<std::collections::BTreeSet<String>>,
}

fn never() -> Avail {
    Avail::NEVER
}

impl Default for Avail {
    fn default() -> Self {
        Avail::NEVER
    }
}

/// A declaration: what kind of thing it is and where it was declared.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Item {
    /// Kind and details.
    pub kind: ItemKind,
    /// Declaration site.
    pub loc: Loc,
    /// Canonical path of the declaration (where it is defined, not where it is re-exported).
    pub canonical: String,
    /// How the name got into the module that exports it.
    pub origin: Origin,
    /// In which interpreter configurations the name is bound (Python; always [`Avail::ALWAYS`] for TypeScript).
    pub avail: Avail,
}

/// How a public name entered a module.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Origin {
    /// Defined in the module (def, class, assignment, alias, declaration).
    Defined,
    /// Imported from another module of the same distribution (a re-export).
    InternalImport,
    /// Imported from outside the distribution without an explicit re-export marker.
    ExternalImport,
    /// Imported from outside the distribution and explicitly re-exported (`as` alias form or `__all__`).
    ExternalReexport,
    /// Listed in `__all__` but never bound.
    AllOnly,
}

/// Configuration availability as two bit masks over [`crate::python::conds`]'s grid.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Avail {
    /// Configurations where the name is bound on every path.
    pub certain: u32,
    /// Configurations where the name may be bound.
    pub possible: u32,
}

impl Avail {
    /// Bound everywhere.
    pub const ALWAYS: Avail = Avail {
        certain: crate::python::conds::ALL,
        possible: crate::python::conds::ALL,
    };
    /// Never bound.
    pub const NEVER: Avail = Avail {
        certain: 0,
        possible: 0,
    };
}

/// What a public name refers to.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum ItemKind {
    /// A function (possibly overloaded).
    Function(Callable),
    /// A class, interface, protocol, TypedDict or enum.
    Class(Class),
    /// A module-level variable or constant.
    Variable {
        /// Declared or inferred type.
        ty: Option<Ty>,
        /// `Final`, `const` or otherwise not reassignable by users.
        readonly: bool,
    },
    /// A type alias.
    TypeAlias {
        /// Generic parameters.
        type_params: Vec<TypeParam>,
        /// Aliased type.
        ty: Ty,
    },
    /// A (sub)module or namespace reference.
    Module(String),
    /// A TypeScript namespace with its own members.
    Namespace(BTreeMap<String, Item>),
    /// Something imported from outside the package; only its presence is tracked.
    External(String),
}

impl ItemKind {
    /// Short human name of the kind ("function", "class", ...).
    pub fn describe(&self) -> &'static str {
        match self {
            ItemKind::Function(_) => "function",
            ItemKind::Class(c) => c.kind.describe(),
            ItemKind::Variable { .. } => "variable",
            ItemKind::TypeAlias { .. } => "type alias",
            ItemKind::Module(_) => "module",
            ItemKind::Namespace(_) => "namespace",
            ItemKind::External(_) => "imported name",
        }
    }
}

/// A generic type parameter.
#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TypeParam {
    /// Name as written.
    pub name: String,
    /// Upper bound / constraint.
    pub bound: Option<Ty>,
    /// Has a default (so callers may omit it).
    pub has_default: bool,
}

/// A callable: one implementation signature, or a set of overloads.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Callable {
    /// Signatures visible to callers. Overloads, when present, replace the implementation signature.
    pub sigs: Vec<Signature>,
    /// `async def`.
    pub is_async: bool,
    /// Decorated with something whose effect on the signature is unknown.
    pub opaque_decorator: Option<String>,
}

/// Parameter passing kind. TypeScript parameters are always positional-only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ParamKind {
    /// Positional only (`/` in Python, every TypeScript parameter).
    PosOnly,
    /// Positional or keyword (Python default).
    PosOrKw,
    /// `*args` / `...rest`.
    VarPos,
    /// Keyword only (after `*` in Python).
    KwOnly,
    /// `**kwargs`.
    VarKw,
}

impl ParamKind {
    /// Can be passed by position.
    pub fn positional(self) -> bool {
        matches!(self, ParamKind::PosOnly | ParamKind::PosOrKw)
    }
    /// Can be passed by keyword.
    pub fn keyword(self) -> bool {
        matches!(self, ParamKind::PosOrKw | ParamKind::KwOnly)
    }
    /// Human description.
    pub fn describe(self) -> &'static str {
        match self {
            ParamKind::PosOnly => "positional-only",
            ParamKind::PosOrKw => "positional-or-keyword",
            ParamKind::VarPos => "variadic positional",
            ParamKind::KwOnly => "keyword-only",
            ParamKind::VarKw => "variadic keyword",
        }
    }
}

/// One parameter.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Param {
    /// Name.
    pub name: String,
    /// Passing kind.
    pub kind: ParamKind,
    /// Has a default value (Python) or is optional (TypeScript `?`).
    pub optional: bool,
    /// Annotation.
    pub ty: Option<Ty>,
}

/// One call signature.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct Signature {
    /// Generic parameters.
    pub type_params: Vec<TypeParam>,
    /// Parameters, in declaration order (Python `self`/`cls` already removed for methods).
    pub params: Vec<Param>,
    /// Return annotation.
    pub ret: Option<Ty>,
    /// Declaration site.
    pub loc: Loc,
}

/// Flavour of a class-like declaration.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ClassKind {
    /// Ordinary class.
    Class,
    /// TypeScript interface or object type literal.
    Interface,
    /// `typing.Protocol`.
    Protocol,
    /// `typing.TypedDict`.
    TypedDict,
    /// Enumeration.
    Enum,
}

impl ClassKind {
    /// Human name.
    pub fn describe(self) -> &'static str {
        match self {
            ClassKind::Class => "class",
            ClassKind::Interface => "interface",
            ClassKind::Protocol => "protocol",
            ClassKind::TypedDict => "TypedDict",
            ClassKind::Enum => "enum",
        }
    }
}

/// A class-like declaration.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Class {
    /// Flavour.
    pub kind: ClassKind,
    /// Generic parameters.
    pub type_params: Vec<TypeParam>,
    /// Base classes / extended interfaces, as types.
    pub bases: Vec<Ty>,
    /// Members by name.
    pub members: BTreeMap<String, Member>,
    /// Constructor signature(s), when declared.
    pub ctor: Option<Callable>,
    /// Abstract class (TypeScript `abstract class`, Python ABC with abstract methods).
    pub is_abstract: bool,
    /// TypedDict `total=` flag.
    pub total: bool,
    /// Has index signatures or a `__getattr__`, so unknown members may still resolve.
    pub open: bool,
    /// Ancestors in method-resolution order (canonical paths, the class itself excluded).
    pub mro: Vec<String>,
    /// Python: some ancestor is defined outside the distribution, so members it provides are unknown.
    pub external_base: bool,
    /// Canonical path of the class that declares the constructor (empty when not tracked).
    #[serde(default)]
    pub ctor_owner: String,
}

impl Class {
    /// An empty class of the given kind.
    pub fn new(kind: ClassKind) -> Self {
        Class {
            kind,
            type_params: Vec::new(),
            bases: Vec::new(),
            members: BTreeMap::new(),
            ctor: None,
            is_abstract: false,
            total: true,
            open: false,
            mro: Vec::new(),
            external_base: false,
            ctor_owner: String::new(),
        }
    }
}

/// How a method binds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum MethodKind {
    /// Instance method.
    Instance,
    /// `@classmethod`.
    Class,
    /// `@staticmethod` / TypeScript `static`.
    Static,
}

/// A class member.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct Member {
    /// What it is.
    pub kind: MemberKind,
    /// Declaration site.
    pub loc: Loc,
    /// Canonical path of the class that declares it (empty when not tracked).
    #[serde(default)]
    pub owner: String,
}

/// Member details.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub enum MemberKind {
    /// A method.
    Method {
        /// Signatures.
        callable: Callable,
        /// Binding.
        binding: MethodKind,
        /// Optional method (TypeScript `m?()`).
        optional: bool,
    },
    /// A data attribute / property / TypedDict key / interface property.
    Attribute {
        /// Declared type.
        ty: Option<Ty>,
        /// Read-only (`readonly`, `@property` without setter, `Final`).
        readonly: bool,
        /// Optional (TypeScript `?`, TypedDict `NotRequired`).
        optional: bool,
        /// Static / class-level (TypeScript `static`, Python `ClassVar`).
        is_static: bool,
        /// Python: a `@property` (or other descriptor) rather than a plain data attribute.
        property: bool,
        /// Python: declared by annotation only, never bound at class level or in the constructor.
        declared_only: bool,
    },
    /// An enum member with its literal value, when static.
    EnumMember {
        /// Value as written.
        value: Option<String>,
    },
    /// A nested class.
    Class(Box<Class>),
}

impl MemberKind {
    /// Human name of the member kind.
    pub fn describe(&self) -> &'static str {
        match self {
            MemberKind::Method { .. } => "method",
            MemberKind::Attribute { .. } => "attribute",
            MemberKind::EnumMember { .. } => "enum member",
            MemberKind::Class(_) => "nested class",
        }
    }
}
