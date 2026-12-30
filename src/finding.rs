//! Findings and the rule catalogue.

use serde::Serialize;

use crate::model::Loc;

/// How sure the analysis is, and what kind of change it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// A consumer that worked against OLD definitely fails against NEW (a witness exists).
    Breaking,
    /// Every OLD use still binds, but some use now means something different (e.g. a positional reorder).
    Semantic,
    /// A plausible break the analysis cannot decide.
    Review,
    /// New public API (needs at least a minor release).
    Additive,
}

impl Severity {
    /// Upper-case label for text output.
    pub fn label(self) -> &'static str {
        match self {
            Severity::Breaking => "BREAKING",
            Severity::Semantic => "SEMANTIC",
            Severity::Review => "REVIEW",
            Severity::Additive => "ADDITIVE",
        }
    }
}

/// The consumer surface a finding concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, serde::Deserialize)]
pub enum Consumer {
    /// Python imports and calls at runtime.
    #[serde(rename = "py-runtime")]
    PyRuntime,
    /// Python type checking.
    #[serde(rename = "py-typing")]
    PyTyping,
    /// Python extension-module loading on a matched platform.
    #[serde(rename = "py-binary")]
    PyBinary,
    /// Python artifact selection by installers.
    #[serde(rename = "py-packaging")]
    PyPackaging,
    /// TypeScript type checking.
    #[serde(rename = "ts-types")]
    TsTypes,
}

impl Consumer {
    /// Short name.
    pub fn as_str(self) -> &'static str {
        match self {
            Consumer::PyRuntime => "py-runtime",
            Consumer::PyTyping => "py-typing",
            Consumer::PyBinary => "py-binary",
            Consumer::PyPackaging => "py-packaging",
            Consumer::TsTypes => "ts-types",
        }
    }
}

/// One finding.
#[derive(Clone, Debug, Serialize)]
pub struct Finding {
    /// Stable rule id.
    pub rule: &'static str,
    /// Severity.
    pub severity: Severity,
    /// Consumer surface.
    pub consumer: Consumer,
    /// Fully qualified symbol (`pkg.mod.Name`, `pkg.Class.method`).
    pub symbol: String,
    /// One-sentence explanation.
    pub message: String,
    /// A concrete use that worked against OLD and fails (or changes meaning) against NEW.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub witness: Option<String>,
    /// Declaration in OLD.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<Loc>,
    /// Declaration in NEW.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<Loc>,
    /// Other public names of the same declaration (re-exports), each with the same suffix as `symbol`.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub aliases: Vec<String>,
}

/// A rule in the catalogue.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct Rule {
    /// Stable id.
    pub id: &'static str,
    /// Short title.
    pub title: &'static str,
    /// What the rule detects and why it breaks consumers.
    pub help: &'static str,
}

/// Every rule the tool can report.
pub const RULES: &[Rule] = &[
    Rule {
        id: "PY-REMOVED-MODULE",
        title: "Public module removed",
        help: "A public module or package (no underscore-prefixed path component) that OLD shipped is missing in NEW. \
               `import pkg.mod` and `from pkg.mod import x` fail with ModuleNotFoundError.",
    },
    Rule {
        id: "PY-REMOVED-EXPORT",
        title: "Public name removed from a module",
        help: "A public name that OLD's module bound (definition, in-distribution import or `__all__` entry) is no \
               longer bound in NEW. `from pkg import name` fails with ImportError. Names that were only imported from \
               outside the distribution, names bound only on some code paths, and modules with a module-level \
               `__getattr__` produce review findings instead.",
    },
    Rule {
        id: "PY-PARAM-REMOVED",
        title: "Parameter removed",
        help: "A parameter OLD accepted (by position or by keyword) is gone, so a call that bound against OLD raises \
               TypeError against NEW. Decided by exact call-set inclusion; the witness is a failing call.",
    },
    Rule {
        id: "PY-PARAM-RENAMED",
        title: "Parameter renamed",
        help: "A positional-or-keyword parameter kept its position but changed its name: positional callers still \
               work, keyword callers get TypeError.",
    },
    Rule {
        id: "PY-PARAM-REQUIRED-ADDED",
        title: "Required parameter added",
        help: "NEW requires an argument OLD did not, so existing calls that omit it raise TypeError.",
    },
    Rule {
        id: "PY-PARAM-DEFAULT-REMOVED",
        title: "Parameter default removed",
        help: "A parameter that had a default in OLD is required in NEW; calls that omitted it break.",
    },
    Rule {
        id: "PY-PARAM-KIND-CHANGED",
        title: "Parameter passing kind narrowed",
        help: "A parameter became keyword-only (positional callers break) or positional-only (keyword callers break).",
    },
    Rule {
        id: "PY-VARARGS-REMOVED",
        title: "`*args` removed",
        help: "OLD accepted extra positional arguments through `*args`; NEW does not.",
    },
    Rule {
        id: "PY-VARKW-REMOVED",
        title: "`**kwargs` removed",
        help: "OLD accepted arbitrary keyword arguments through `**kwargs`; NEW does not.",
    },
    Rule {
        id: "PY-PARAM-REORDERED",
        title: "Positional parameters reordered",
        help: "Parameters changed position. When some OLD call now fails (for example a value now arrives both by \
               position and by keyword) the finding is breaking. When every OLD call still binds but positional \
               arguments land in different parameters, the finding is semantic: the call works and means something \
               else.",
    },
    Rule {
        id: "PY-ASYNC-CHANGED",
        title: "Function became, or stopped being, a coroutine function",
        help: "`def` <-> `async def`: callers either receive a coroutine instead of a result or `await` a non-awaitable.",
    },
    Rule {
        id: "PY-KIND-CHANGED",
        title: "Kind of a public name changed",
        help: "A public function became a non-callable (module, constant), or similar. Changes to a variable are \
               review findings because a callable object may have been assigned.",
    },
    Rule {
        id: "PY-REMOVED-MEMBER",
        title: "Class member removed",
        help: "A public method, property or attribute of a public class (including members it inherited from \
               classes in the distribution) is gone. Attribute access raises AttributeError. Classes that inherit \
               from outside the distribution or define `__getattr__` produce review findings, as do attributes OLD \
               only declared by annotation. Inherited members are reported once, at the public class that declares \
               them.",
    },
    Rule {
        id: "PY-ENUM-MEMBER-REMOVED",
        title: "Enum member removed",
        help: "`Enum.MEMBER` raises AttributeError and `Enum['MEMBER']` raises KeyError.",
    },
    Rule {
        id: "PY-BASE-REMOVED",
        title: "Base class removed",
        help: "A class no longer derives from an ancestor it had in OLD (by MRO), so `isinstance`, `issubclass` and \
               `except Base:` checks against that ancestor stop matching, and the ancestor's members disappear.",
    },
    Rule {
        id: "PY-ATTR-NOW-READONLY",
        title: "Attribute can no longer be assigned",
        help: "A writable attribute or settable property became a read-only property; assignments raise AttributeError.",
    },
    Rule {
        id: "PY-PARAM-TYPE-NARROWED",
        title: "Parameter type narrowed",
        help: "Typing surface. A value of the OLD parameter type is no longer assignable to the NEW parameter type \
               (parameters are inputs, so they must stay contravariant: NEW must accept everything OLD accepted).",
    },
    Rule {
        id: "PY-RETURN-TYPE-WIDENED",
        title: "Return type widened",
        help: "Typing surface. A value of the NEW return type is no longer assignable to the OLD return type \
               (returns are outputs and must stay covariant). For overloads, the return of the overload NEW \
               selects for an OLD call is compared.",
    },
    Rule {
        id: "PY-OVERLOAD-NOT-ACCEPTED",
        title: "Overloaded call no longer accepted",
        help: "Typing surface. A call shape with argument types that an OLD overload accepted selects no NEW \
               overload, even after the typing spec's union expansion of arguments.",
    },
    Rule {
        id: "PY-ATTR-TYPE-CHANGED",
        title: "Attribute or variable type changed incompatibly",
        help: "Typing surface. Reading the attribute gives a type not assignable to OLD's (covariant), or, for \
               writable attributes, OLD values can no longer be assigned (writable attributes are invariant).",
    },
    Rule {
        id: "PY-TYPEDDICT-KEY-REQUIRED-ADDED",
        title: "Required TypedDict key added",
        help: "Typing surface. Dictionaries built for OLD lack the new key and no longer type-check.",
    },
    Rule {
        id: "PY-TYPEDDICT-KEY-NOW-REQUIRED",
        title: "TypedDict key became required",
        help: "Typing surface. Dictionaries that omitted the key no longer type-check.",
    },
    Rule {
        id: "PY-TYPEDDICT-KEY-NOW-OPTIONAL",
        title: "TypedDict key became optional",
        help: "Typing surface. Code that reads `d[key]` without a check no longer type-checks.",
    },
    Rule {
        id: "PY-PROTOCOL-MEMBER-ADDED",
        title: "Protocol member added",
        help: "Typing surface. Classes that structurally implemented the OLD protocol no longer match it.",
    },
    Rule {
        id: "PY-MODULE-RAISES-ON-IMPORT",
        title: "Module raises when imported",
        help: "NEW's module reaches a module-level `raise` that OLD's did not: always (breaking), or only on some \
               paths such as a missing optional dependency (review). Its names are not reported one by one.",
    },
    Rule {
        id: "WHL-EXT-MODULE-MISSING",
        title: "Extension module missing from the wheel",
        help: "Binary surface, matched wheels. A compiled module OLD's wheel contained is in NEW's wheel neither as an \
               extension nor as Python source. Breaking when the module is public or NEW's own code imports it \
               unconditionally; review for other private modules.",
    },
    Rule {
        id: "WHL-EXT-INIT-MISSING",
        title: "Extension module lost its init symbol",
        help: "Binary surface. The module's `PyInit_<name>` (PEP 489 `PyInitU_` for non-ASCII names) is no longer \
               exported, so CPython cannot import it.",
    },
    Rule {
        id: "WHL-SHARED-EXPORT-REMOVED",
        title: "Bundled shared library exports fewer symbols",
        help: "Binary surface, review. Only code that links against the bundled library directly is affected; \
               export tables say nothing general about ABI compatibility.",
    },
    Rule {
        id: "WHL-REQUIRES-PYTHON-TIGHTENED",
        title: "Requires-Python excludes interpreters that were supported",
        help: "Packaging surface. With release directories: some interpreter that a NEW wheel's tags match is \
               excluded by NEW's Requires-Python, and no other NEW artifact installs there, although OLD's wheels did \
               (breaking). With single wheels the whole release is unknown, so it is review.",
    },
    Rule {
        id: "WHL-PLATFORM-DROPPED",
        title: "Platform no longer has an installable artifact",
        help: "Packaging surface, release directories. An environment (CPython version x OS/arch/libc level) that one \
               of OLD's wheels installed on has no installable NEW artifact at all.",
    },
    Rule {
        id: "WHL-NOW-SOURCE-ONLY",
        title: "Environment now needs a source build",
        help: "Packaging surface, review. OLD served the environment with a wheel; NEW only with an sdist, whose build \
               may or may not succeed there.",
    },
    Rule {
        id: "TS-REMOVED-ENTRY",
        title: "Entry point removed",
        help: "A `package.json` subpath (or the package root) that resolved to declarations in OLD, under the \
               node16 (import or require) or bundler scenario, no longer does. `import ... from \"pkg/sub\"` fails.",
    },
    Rule {
        id: "TS-REMOVED-EXPORT",
        title: "Export removed",
        help: "A name exported from an entry point (directly, through `export {..} from`, `export *`, a namespace, or \
               `export =`) is gone. Review when NEW re-exports another package with `export *`.",
    },
    Rule {
        id: "TS-MEANING-REMOVED",
        title: "Export lost a meaning",
        help: "The name is still exported but is no longer a value (a class became an interface: `new X()` fails), \
               a type, or a namespace.",
    },
    Rule {
        id: "TS-KIND-CHANGED",
        title: "Kind of an export changed",
        help: "A declaration changed kind (class to interface, enum to type alias, method to property).",
    },
    Rule {
        id: "TS-PARAM-REQUIRED-ADDED",
        title: "Call needs more arguments",
        help: "Some argument count OLD accepted (in any overload) is below the minimum of every NEW overload: a new \
               required parameter, or an optional one that became required. Constructors included.",
    },
    Rule {
        id: "TS-PARAM-REMOVED",
        title: "Call accepts fewer arguments",
        help: "Some argument count OLD accepted is above the maximum of every NEW overload (a removed parameter or \
               overload). TypeScript rejects excess arguments.",
    },
    Rule {
        id: "TS-TYPEPARAM-REQUIRED-ADDED",
        title: "Generic needs more type arguments",
        help: "A type parameter without a default was added; explicit instantiations like `Pair<A, B>` no longer compile.",
    },
    Rule {
        id: "TS-TYPEPARAM-REMOVED",
        title: "Generic accepts fewer type arguments",
        help: "A type parameter was removed; explicit instantiations with the old count no longer compile.",
    },
    Rule {
        id: "TS-ABSTRACT-ADDED",
        title: "Class became abstract",
        help: "`new X()` no longer compiles.",
    },
    Rule {
        id: "TS-MEMBER-REMOVED",
        title: "Class or interface member removed",
        help: "A public property or method is gone. Review when NEW has an index signature or inherits members that \
               may still provide it.",
    },
    Rule {
        id: "TS-READONLY-ADDED",
        title: "Property became readonly",
        help: "Assignments to the property no longer compile.",
    },
    Rule {
        id: "TS-ENUM-MEMBER-REMOVED",
        title: "Enum member removed",
        help: "`Enum.Member` no longer compiles.",
    },
    Rule {
        id: "TS-ENUM-VALUE-CHANGED",
        title: "Enum member value changed",
        help: "Semantic: code still compiles, but stored or compared raw values (and inlined `const enum` values) \
               change meaning.",
    },
    Rule {
        id: "TS-PARAM-TYPE-NARROWED",
        title: "Parameter type narrowed",
        help: "A call with OLD's parameter types selects no NEW overload by types (TypeScript picks the first overload \
               whose parameters accept every argument; unions are not split). Parameters are contravariant.",
    },
    Rule {
        id: "TS-RETURN-TYPE-WIDENED",
        title: "Return type widened",
        help: "The overload NEW selects returns a type not assignable to OLD's return type (returns are covariant; \
               an OLD `void` return accepts anything).",
    },
    Rule {
        id: "TS-VALUE-TYPE-CHANGED",
        title: "Exported value's type changed",
        help: "Reading an exported `const`/`let` gives a type not assignable to OLD's.",
    },
    Rule {
        id: "TS-PROP-TYPE-CHANGED",
        title: "Property type changed incompatibly",
        help: "Reading the property gives a type not assignable to OLD's (read), or OLD values can no longer be \
               written or used in object literals (write/construct; interfaces and mutable class properties).",
    },
    Rule {
        id: "TS-PROP-OPTIONAL-CHANGED",
        title: "Property optionality changed",
        help: "Required to optional: reads now give a possibly-undefined value (strictNullChecks). Optional to \
               required (interfaces): object literals that omitted it no longer type-check.",
    },
    Rule {
        id: "TS-PROP-REQUIRED-ADDED",
        title: "Required member added to an interface or object type",
        help: "Object literals and classes built against OLD lack the member and no longer type-check (construct \
               and implement operations).",
    },
    Rule {
        id: "TS-ALIAS-TYPE-CHANGED",
        title: "Type alias changed incompatibly",
        help: "Consumers both read values of an exported alias and build their own: a NEW alias not assignable to \
               OLD breaks readers; OLD values not assignable to NEW break code that constructs or annotates them. \
               The finding names the operation.",
    },
    Rule {
        id: "TS-ADDED",
        title: "API added",
        help: "A new entry point or export. Additive changes need at least a minor release.",
    },
    Rule {
        id: "PY-ADDED",
        title: "Public API added",
        help: "A public module or name exists in NEW but not in OLD. Additive changes need at least a minor release.",
    },
];

/// Look up a rule by id.
pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}
