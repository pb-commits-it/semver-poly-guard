//! TypeScript package surface: `package.json` entry resolution per compiler scenario, and the declaration graph
//! behind each entry (re-exports, star exports, namespaces, `export =`, declaration merging, ambient modules).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use serde_json::Value;

use super::parse;
use super::syntax::*;
use crate::model::*;
use crate::ty::Ty;
use crate::vfs::Tree;

/// A resolution scenario of the supported compilers (`typescript` 5.0.4 and 5.9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scenario {
    /// `moduleResolution: node10` (`node`): `exports` ignored; `typesVersions`, `types`/`typings`, `main`.
    Node10,
    /// `moduleResolution: node16`, ESM importer (`import` conditions).
    Node16Import,
    /// `moduleResolution: node16`, CommonJS importer (`require` conditions).
    Node16Require,
    /// `moduleResolution: bundler`.
    Bundler,
}

impl Scenario {
    /// All scenarios.
    pub const ALL: [Scenario; 4] = [
        Scenario::Node10,
        Scenario::Node16Import,
        Scenario::Node16Require,
        Scenario::Bundler,
    ];
    /// Scenarios that read `exports`.
    pub const EXPORTS: [Scenario; 3] = [Scenario::Node16Import, Scenario::Node16Require, Scenario::Bundler];

    /// Short name.
    pub fn as_str(self) -> &'static str {
        match self {
            Scenario::Node10 => "node10",
            Scenario::Node16Import => "node16-import",
            Scenario::Node16Require => "node16-require",
            Scenario::Bundler => "bundler",
        }
    }

    fn conditions(self) -> &'static [&'static str] {
        match self {
            Scenario::Node10 => &["types", "require", "node"],
            Scenario::Node16Import => &["types", "import", "node"],
            Scenario::Node16Require => &["types", "require", "node"],
            Scenario::Bundler => &["types", "import"],
        }
    }
}

/// Is `types@<range>` satisfied by both supported compiler versions? (`None` = range not understood.)
fn versioned_types_condition(key: &str) -> Option<bool> {
    let range = key.strip_prefix("types@")?;
    let ok = |v: (u32, u32)| -> Option<bool> {
        let r = range.trim();
        if r == "*" {
            return Some(true);
        }
        let (op, ver) = if let Some(x) = r.strip_prefix(">=") {
            (">=", x)
        } else if let Some(x) = r.strip_prefix('>') {
            (">", x)
        } else if let Some(x) = r.strip_prefix("<=") {
            ("<=", x)
        } else {
            let x = r.strip_prefix('<')?;
            ("<", x)
        };
        let mut it = ver.trim().split('.');
        let target = (
            it.next()?.parse::<u32>().ok()?,
            it.next().unwrap_or("0").parse::<u32>().ok()?,
        );
        Some(match op {
            ">=" => v >= target,
            ">" => v > target,
            "<=" => v <= target,
            _ => v < target,
        })
    };
    let a = ok((5, 0))?;
    let b = ok((5, 9))?;
    (a == b).then_some(a)
}

/// Outcome of resolving one exports target.
enum Target {
    Path(String),
    Excluded,
    NoMatch,
    Unsupported(String),
}

fn resolve_target(v: &Value, scenario: Scenario, star: Option<&str>, depth: usize) -> Target {
    if depth > 16 {
        return Target::Unsupported("exports nesting too deep".into());
    }
    match v {
        Value::String(s) => Target::Path(match star {
            Some(m) => s.replace('*', m),
            None => s.clone(),
        }),
        Value::Null => Target::Excluded,
        Value::Array(items) => {
            for i in items {
                match resolve_target(i, scenario, star, depth + 1) {
                    Target::NoMatch => continue,
                    other => return other,
                }
            }
            Target::NoMatch
        }
        Value::Object(map) => {
            for (k, val) in map {
                let matched = k == "default"
                    || scenario.conditions().contains(&k.as_str())
                    || match versioned_types_condition(k) {
                        Some(b) => b,
                        None if k.starts_with("types@") => {
                            return Target::Unsupported(format!("condition `{k}` is not understood"));
                        }
                        None => false,
                    };
                if matched {
                    match resolve_target(val, scenario, star, depth + 1) {
                        Target::NoMatch => continue,
                        other => return other,
                    }
                }
            }
            Target::NoMatch
        }
        _ => Target::Unsupported("unexpected value in exports".into()),
    }
}

/// Map a runtime target path to the declaration file the compiler would read.
fn declaration_for(target: &str, files: &BTreeSet<String>) -> Option<String> {
    let t = target.trim_start_matches("./");
    let t = crate::vfs::normalise(t, 4096).ok()?;
    let candidates: Vec<String> = if t.ends_with(".d.ts") || t.ends_with(".d.mts") || t.ends_with(".d.cts") {
        vec![t.clone()]
    } else if let Some(s) = t.strip_suffix(".mjs") {
        vec![format!("{s}.d.mts"), format!("{s}.d.ts")]
    } else if let Some(s) = t.strip_suffix(".cjs") {
        vec![format!("{s}.d.cts"), format!("{s}.d.ts")]
    } else if let Some(s) = t.strip_suffix(".js") {
        vec![format!("{s}.d.ts")]
    } else if let Some(s) = t.strip_suffix(".ts") {
        vec![format!("{s}.d.ts")]
    } else {
        vec![
            format!("{t}.d.ts"),
            format!("{t}.d.mts"),
            format!("{t}.d.cts"),
            format!("{t}/index.d.ts"),
        ]
    };
    candidates.into_iter().find(|c| files.contains(c))
}

/// The root declaration file as `moduleResolution: node10` finds it: `typesVersions`, `types`/`typings`, `main`
/// with extension substitution, then `index.d.ts`.
fn legacy_root(
    pkg: &Value,
    files: &BTreeSet<String>,
    notes: &mut Vec<String>,
    incomplete: &mut bool,
) -> Option<String> {
    let mut root = pkg
        .get("types")
        .or_else(|| pkg.get("typings"))
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| pkg.get("main").and_then(Value::as_str).map(str::to_string))
        .unwrap_or_else(|| "index.d.ts".to_string());
    if let Some(tv) = pkg.get("typesVersions").and_then(Value::as_object) {
        let mut applied = false;
        for (range, mapping) in tv {
            let both = versioned_types_condition(&format!("types@{range}"));
            match both {
                Some(true) => {
                    if let Some(star) = mapping
                        .get("*")
                        .and_then(Value::as_array)
                        .and_then(|a| a.first())
                        .and_then(Value::as_str)
                    {
                        let base = root.trim_start_matches("./").to_string();
                        root = star.replace('*', &base);
                        applied = true;
                    }
                    break;
                }
                Some(false) => continue,
                None => {
                    notes.push(format!("typesVersions range `{range}` is not understood"));
                    *incomplete = true;
                    break;
                }
            }
        }
        let _ = applied;
    }
    let found = declaration_for(&root, files);
    if found.is_none() && pkg.get("exports").is_none() {
        notes.push(format!("no declaration file for the package root (`{root}`)"));
    }
    found
}

/// The `exports` key Node.js selects for a subpath: an exact key, else the matching pattern with the longest prefix
/// before `*` (then the longest key), as in `PATTERN_KEY_COMPARE`.
fn best_export_key<'a>(keys: &'a [String], subpath: &str) -> Option<&'a str> {
    if let Some(k) = keys.iter().find(|k| !k.contains('*') && k.as_str() == subpath) {
        return Some(k);
    }
    keys.iter()
        .filter_map(|k| {
            let (pre, suf) = k.split_once('*')?;
            (subpath.len() >= k.len() && subpath.starts_with(pre) && subpath.ends_with(suf)).then_some((
                pre.len(),
                k.len(),
                k,
            ))
        })
        .max_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)))
        .map(|(_, _, k)| k.as_str())
}

/// One resolved entry point.
#[derive(Clone, Debug)]
pub struct Entry {
    /// Subpath (`.`, `./utils`).
    pub subpath: String,
    /// Scenarios in which it resolves to `file`.
    pub scenarios: Vec<Scenario>,
    /// Declaration file.
    pub file: String,
}

/// Resolve every entry point of a package for every scenario.
pub fn entries(pkg: &Value, files: &BTreeSet<String>, notes: &mut Vec<String>, incomplete: &mut bool) -> Vec<Entry> {
    let mut found: BTreeMap<(String, String), Vec<Scenario>> = BTreeMap::new();
    let mut add = |sub: String, file: String, sc: Scenario| {
        found.entry((sub, file)).or_default().push(sc);
    };
    if let Some(exports) = pkg.get("exports") {
        // Sugar: a string, array or condition object stands for ".".
        let is_subpath_map = matches!(exports, Value::Object(m) if m.keys().all(|k| k.starts_with('.')));
        let map: Vec<(String, &Value)> = if is_subpath_map {
            exports
                .as_object()
                .map(|m| m.iter().map(|(k, v)| (k.clone(), v)).collect())
                .unwrap_or_default()
        } else {
            vec![(".".to_string(), exports)]
        };
        let keys: Vec<String> = map.iter().map(|(k, _)| k.clone()).collect();
        for (key, val) in map {
            for sc in Scenario::EXPORTS {
                if let Some((prefix, suffix)) = key.split_once('*') {
                    // Subpath pattern: enumerate declaration files that match.
                    let mut hits = 0;
                    for f in files {
                        let stem = f
                            .strip_suffix(".d.ts")
                            .or_else(|| f.strip_suffix(".d.mts"))
                            .or_else(|| f.strip_suffix(".d.cts"));
                        let Some(stem) = stem else { continue };
                        let probe = format!("./{stem}.js");
                        let _ = probe;
                        // Try every possible star value by matching the target pattern against the file.
                        if let Target::Path(pattern) = resolve_target(val, sc, Some("\u{0}"), 0) {
                            let pat = pattern.trim_start_matches("./");
                            if let Some((tp, ts)) = pat.split_once('\u{0}') {
                                for cand in [f.as_str()] {
                                    for (rt_ext, d_ext) in [
                                        (".js", ".d.ts"),
                                        (".mjs", ".d.mts"),
                                        (".cjs", ".d.cts"),
                                        (".d.ts", ".d.ts"),
                                        ("", ".d.ts"),
                                    ] {
                                        let ts2 = ts.strip_suffix(rt_ext).unwrap_or(ts);
                                        if ts.ends_with(rt_ext)
                                            && let Some(m) = cand
                                                .strip_prefix(tp)
                                                .and_then(|r| r.strip_suffix(&format!("{ts2}{d_ext}")))
                                            && !m.is_empty()
                                            // The subpath must select this key: exact keys and more specific
                                            // patterns (including `null` exclusions) take precedence.
                                            && best_export_key(&keys, &format!("{prefix}{m}{suffix}")) == Some(key.as_str())
                                        {
                                            if hits < 500 {
                                                add(format!("{prefix}{m}{suffix}"), cand.to_string(), sc);
                                            }
                                            hits += 1;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if hits > 500 {
                        notes.push(format!(
                            "exports pattern `{key}` matches more than 500 files; only 500 compared"
                        ));
                        *incomplete = true;
                    }
                    continue;
                }
                match resolve_target(val, sc, None, 0) {
                    Target::Path(p) => match declaration_for(&p, files) {
                        Some(file) => add(key.clone(), file, sc),
                        None => notes.push(format!("{key} ({}): target `{p}` has no declaration file", sc.as_str())),
                    },
                    Target::Unsupported(why) => {
                        notes.push(format!("{key} ({}): {why}", sc.as_str()));
                        *incomplete = true;
                    }
                    Target::Excluded | Target::NoMatch => {}
                }
            }
        }
    }
    // node10 ignores `exports`; without `exports`, every scenario resolves the root this way.
    let legacy_scenarios: Vec<Scenario> = if pkg.get("exports").is_some() {
        vec![Scenario::Node10]
    } else {
        Scenario::ALL.to_vec()
    };
    if let Some(file) = legacy_root(pkg, files, notes, incomplete) {
        for sc in legacy_scenarios {
            add(".".into(), file.clone(), sc);
        }
    }
    found
        .into_iter()
        .map(|((subpath, file), scenarios)| Entry {
            subpath,
            scenarios,
            file,
        })
        .collect()
}

// ---------------------------------------------------------------------------------------------------------------
// Declaration graph

/// Render a syntax type as text (types are compared structurally in the typed slice; here they are carried as
/// normalised text).
pub fn type_text(t: &TType) -> String {
    match t {
        TType::Keyword(k) => (*k).to_string(),
        TType::Ref { name, args } => {
            if args.is_empty() {
                name.join(".")
            } else {
                format!(
                    "{}<{}>",
                    name.join("."),
                    args.iter().map(type_text).collect::<Vec<_>>().join(", ")
                )
            }
        }
        TType::Union(v) => v.iter().map(type_text).collect::<Vec<_>>().join(" | "),
        TType::Inter(v) => v.iter().map(type_text).collect::<Vec<_>>().join(" & "),
        TType::Lit(LitSyn::Str(s)) => format!("{s:?}"),
        TType::Lit(LitSyn::Num(n)) | TType::Lit(LitSyn::BigInt(n)) => n.clone(),
        TType::Lit(LitSyn::Bool(b)) => b.to_string(),
        TType::Array(e) => format!("{}[]", type_text(e)),
        TType::ReadonlyArray(e) => format!("readonly {}[]", type_text(e)),
        TType::Tuple(v) => format!(
            "[{}]",
            v.iter()
                .map(|e| format!(
                    "{}{}{}",
                    if e.rest { "..." } else { "" },
                    type_text(&e.ty),
                    if e.optional { "?" } else { "" }
                ))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        TType::Fn { sig, ctor } => format!(
            "{}({}) => {}",
            if *ctor { "new " } else { "" },
            sig.params
                .iter()
                .map(|p| format!(
                    "{}{}{}: {}",
                    if p.rest { "..." } else { "" },
                    p.name,
                    if p.optional && !p.rest { "?" } else { "" },
                    p.ty.as_ref().map_or("any".into(), type_text)
                ))
                .collect::<Vec<_>>()
                .join(", "),
            sig.ret.as_ref().map_or("any".into(), type_text)
        ),
        TType::Object(_) => "{ ... }".to_string(),
        TType::Opaque(s) => s.clone(),
    }
}

/// Type lowering callback: a syntax type and the type-parameter names in scope.
pub type Lower<'a> = &'a dyn Fn(&TType, &[String]) -> Ty;

fn tparams(v: &[TParam], lw: Lower<'_>, outer: &[String]) -> Vec<TypeParam> {
    let mut scope = outer.to_vec();
    scope.extend(v.iter().map(|p| p.name.clone()));
    v.iter()
        .map(|p| TypeParam {
            name: p.name.clone(),
            bound: p.constraint.as_ref().map(|c| lw(c, &scope)),
            has_default: p.has_default,
        })
        .collect()
}

/// Lower a signature.
pub fn signature(s: &FnSig, file: &str, lw: Lower<'_>, outer: &[String]) -> Signature {
    let mut scope = outer.to_vec();
    scope.extend(s.tparams.iter().map(|p| p.name.clone()));
    let low = |t: &Option<TType>| t.as_ref().map(|t| lw(t, &scope));
    Signature {
        type_params: tparams(&s.tparams, lw, outer),
        params: s
            .params
            .iter()
            .map(|p| Param {
                name: p.name.clone(),
                kind: if p.rest { ParamKind::VarPos } else { ParamKind::PosOnly },
                optional: p.optional || p.rest,
                ty: low(&p.ty),
            })
            .collect(),
        ret: low(&s.ret),
        loc: Loc {
            file: file.to_string(),
            line: s.line,
            col: 1,
        },
    }
}

fn members(list: &[(MemberSyn, u32, u32)], file: &str, class: &mut Class, lw: Lower<'_>, outer: &[String]) {
    let loc = |l: u32, c: u32| Loc {
        file: file.to_string(),
        line: l,
        col: c,
    };
    let mut methods: BTreeMap<String, (Vec<Signature>, bool, bool, Loc)> = BTreeMap::new();
    for (m, l, c) in list {
        match m {
            MemberSyn::Method {
                name,
                is_static,
                optional,
                private,
                sig,
            } => {
                if *private {
                    continue;
                }
                let key = if *is_static {
                    format!("static {name}")
                } else {
                    name.clone()
                };
                let e = methods
                    .entry(key)
                    .or_insert((Vec::new(), *is_static, *optional, loc(*l, *c)));
                e.0.push(signature(sig, file, lw, outer));
            }
            MemberSyn::Prop {
                name,
                is_static,
                optional,
                readonly,
                private,
                ty,
                getter,
                setter,
            } => {
                if *private {
                    continue;
                }
                let key = if *is_static {
                    format!("static {name}")
                } else {
                    name.clone()
                };
                // A getter alone is read-only; a setter next to it makes it writable.
                let entry = class.members.entry(key).or_insert(Member {
                    kind: MemberKind::Attribute {
                        ty: ty.as_ref().map(|t| lw(t, outer)),
                        readonly: *readonly,
                        optional: *optional,
                        is_static: *is_static,
                        property: *getter || *setter,
                        declared_only: false,
                    },
                    loc: loc(*l, *c),
                    owner: String::new(),
                });
                if *setter && let MemberKind::Attribute { readonly: ro, .. } = &mut entry.kind {
                    *ro = false;
                }
            }
            MemberSyn::Ctor { sig, restricted } => {
                if *restricted {
                    class.open = true;
                    continue;
                }
                class
                    .ctor
                    .get_or_insert_with(Callable::default)
                    .sigs
                    .push(signature(sig, file, lw, outer));
            }
            MemberSyn::Index { .. } => class.open = true,
            MemberSyn::Call(sig) => {
                let e = methods
                    .entry("()".into())
                    .or_insert((Vec::new(), false, false, loc(*l, *c)));
                e.0.push(signature(sig, file, lw, outer));
            }
            MemberSyn::New(sig) => {
                class
                    .ctor
                    .get_or_insert_with(Callable::default)
                    .sigs
                    .push(signature(sig, file, lw, outer));
            }
        }
    }
    for (name, (sigs, is_static, optional, l)) in methods {
        class.members.insert(
            name,
            Member {
                kind: MemberKind::Method {
                    callable: Callable {
                        sigs,
                        is_async: false,
                        opaque_decorator: None,
                    },
                    binding: if is_static {
                        MethodKind::Static
                    } else {
                        MethodKind::Instance
                    },
                    optional,
                },
                loc: l,
                owner: String::new(),
            },
        );
    }
}

/// The declaration meanings a name has.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Meanings {
    /// Usable as a value (`f()`, `new C()`, `E.X`, `x`).
    pub value: bool,
    /// Usable as a type.
    pub ty: bool,
    /// Usable as a namespace (`N.x`).
    pub ns: bool,
}

/// A merged declaration: an item plus the meanings of its name and, for namespaces, its members.
#[derive(Clone, Debug)]
pub struct Merged {
    /// The item.
    pub item: Item,
    /// Meanings.
    pub meanings: Meanings,
    /// Namespace members (namespaces, and functions/classes/enums merged with a namespace).
    pub ns: BTreeMap<String, Merged>,
}

struct Graph<'t> {
    tree: &'t Tree,
    files: BTreeSet<String>,
    package: Option<String>,
    parsed: RefCell<BTreeMap<String, Rc<TsFile>>>,
    exports_cache: RefCell<BTreeMap<String, Rc<BTreeMap<String, Merged>>>>,
    in_progress: RefCell<BTreeSet<String>>,
    notes: RefCell<Vec<String>>,
    incomplete: RefCell<bool>,
    open: RefCell<BTreeSet<String>>,
    ambient: RefCell<BTreeMap<String, (String, Rc<TsFile>)>>,
    decls: RefCell<BTreeMap<String, Item>>,
}

impl Graph<'_> {
    fn file(&self, path: &str) -> Rc<TsFile> {
        if let Some(f) = self.parsed.borrow().get(path) {
            return f.clone();
        }
        let f = match self.tree.files.get(path).map(|b| std::str::from_utf8(b)) {
            Some(Ok(src)) => parse::parse(src, path),
            Some(Err(_)) => TsFile {
                errors: vec!["not valid UTF-8".into()],
                ..TsFile::default()
            },
            None => TsFile::default(),
        };
        if !f.errors.is_empty() {
            *self.incomplete.borrow_mut() = true;
            self.notes.borrow_mut().push(format!("{path}: {}", f.errors.join("; ")));
        }
        let rc = Rc::new(f);
        for (spec, body) in &rc.ambient_modules {
            self.ambient
                .borrow_mut()
                .entry(spec.clone())
                .or_insert_with(|| (path.to_string(), Rc::new(body.clone())));
        }
        self.parsed.borrow_mut().insert(path.to_string(), rc.clone());
        rc
    }

    /// Resolve a module specifier written in `from_file`.
    fn resolve_spec(&self, from_file: &str, spec: &str) -> Option<String> {
        if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
            let dir = from_file.rsplit_once('/').map_or("", |(d, _)| d);
            let joined = if dir.is_empty() {
                spec.to_string()
            } else {
                format!("{dir}/{spec}")
            };
            // Normalise `..` by hand (vfs::normalise rejects it).
            let mut parts: Vec<&str> = Vec::new();
            for p in joined.split('/') {
                match p {
                    "" | "." => {}
                    ".." => {
                        parts.pop()?;
                    }
                    other => parts.push(other),
                }
            }
            return declaration_for(&parts.join("/"), &self.files);
        }
        // Self-reference by package name.
        if let Some(name) = &self.package
            && (spec == name || spec.starts_with(&format!("{name}/")))
        {
            let sub = spec.strip_prefix(name.as_str()).unwrap_or("");
            return declaration_for(format!(".{sub}").trim_start_matches("./"), &self.files)
                .or_else(|| declaration_for("index.d.ts", &self.files).filter(|_| sub.is_empty()));
        }
        None
    }

    fn exports_of(&self, path: &str, depth: usize) -> Rc<BTreeMap<String, Merged>> {
        if let Some(e) = self.exports_cache.borrow().get(path) {
            return e.clone();
        }
        if depth > 64 || self.in_progress.borrow().contains(path) {
            return Rc::new(BTreeMap::new());
        }
        self.in_progress.borrow_mut().insert(path.to_string());
        let f = self.file(path);
        for r in &f.references {
            // Triple-slash paths are always relative to the referencing file.
            let rel = if r.starts_with('.') {
                r.clone()
            } else {
                format!("./{r}")
            };
            if let Some(target) = self.resolve_spec(path, &rel) {
                let _ = self.exports_of(&target, depth + 1);
            }
        }
        let out = self.module_exports(path, &f, depth);
        self.in_progress.borrow_mut().remove(path);
        let rc = Rc::new(out);
        self.exports_cache.borrow_mut().insert(path.to_string(), rc.clone());
        rc
    }

    /// Merge the local declarations of a file or namespace body.
    fn locals(&self, file: &str, f: &TsFile, prefix: &str) -> BTreeMap<String, (Merged, bool)> {
        self.locals_in(file, f, prefix, &[])
    }

    fn locals_in(
        &self,
        file: &str,
        f: &TsFile,
        prefix: &str,
        outer_levels: &[BTreeMap<String, String>],
    ) -> BTreeMap<String, (Merged, bool)> {
        let mut levels = outer_levels.to_vec();
        levels.push(
            f.decls
                .iter()
                .map(|d| (d.name.clone(), format!("{file}#{prefix}{}", d.name)))
                .collect(),
        );
        let lw_fn = |t: &TType, tps: &[String]| self.lower(file, &levels, t, tps, 0);
        let lw: Lower<'_> = &lw_fn;
        let outer: &[String] = &[];
        let mut out: BTreeMap<String, (Merged, bool)> = BTreeMap::new();
        let mut pending: Vec<(String, String, String)> = Vec::new();
        for d in &f.decls {
            let canonical = format!("{file}#{prefix}{}", d.name);
            let loc = Loc {
                file: file.to_string(),
                line: d.line,
                col: d.col,
            };
            let entry = out.entry(d.name.clone()).or_insert_with(|| {
                (
                    Merged {
                        item: Item {
                            kind: ItemKind::External(String::new()),
                            loc: loc.clone(),
                            canonical: canonical.clone(),
                            origin: Origin::Defined,
                            avail: Avail::ALWAYS,
                        },
                        meanings: Meanings::default(),
                        ns: BTreeMap::new(),
                    },
                    false,
                )
            });
            entry.1 |= d.exported;
            let m = &mut entry.0;
            match &d.kind {
                DeclKind::Function(sig) => {
                    m.meanings.value = true;
                    match &mut m.item.kind {
                        ItemKind::Function(c) => c.sigs.push(signature(sig, file, lw, outer)),
                        _ => {
                            m.item.kind = ItemKind::Function(Callable {
                                sigs: vec![signature(sig, file, lw, outer)],
                                is_async: false,
                                opaque_decorator: None,
                            });
                            m.item.loc = loc;
                        }
                    }
                }
                DeclKind::Class(cs) => {
                    m.meanings.value = true;
                    m.meanings.ty = true;
                    let mut c = match std::mem::replace(&mut m.item.kind, ItemKind::External(String::new())) {
                        ItemKind::Class(existing) => existing,
                        _ => Class::new(ClassKind::Class),
                    };
                    c.kind = ClassKind::Class;
                    c.is_abstract = cs.is_abstract;
                    c.type_params = tparams(&cs.tparams, lw, outer);
                    let class_scope: Vec<String> = cs.tparams.iter().map(|p| p.name.clone()).collect();
                    // Only `extends` contributes members; `implements` clauses are checked by the compiler against
                    // members the class declares itself.
                    c.bases = cs.extends.iter().map(|t| lw(t, &class_scope)).collect();
                    members(&cs.members, file, &mut c, lw, &class_scope);
                    if c.ctor.is_none() && cs.extends.is_none() {
                        c.ctor = Some(Callable {
                            sigs: vec![Signature {
                                loc: loc.clone(),
                                ..Signature::default()
                            }],
                            ..Callable::default()
                        });
                    }
                    if cs.extends.is_some() && c.ctor.is_none() {
                        // Inherited constructor: filled in from the base by `inherit`, if it is known.
                    }
                    m.item.kind = ItemKind::Class(c);
                    m.item.loc = loc;
                }
                DeclKind::Interface(is) => {
                    m.meanings.ty = true;
                    let mut c = match std::mem::replace(&mut m.item.kind, ItemKind::External(String::new())) {
                        ItemKind::Class(existing) => existing,
                        _ => Class::new(ClassKind::Interface),
                    };
                    if c.type_params.is_empty() {
                        c.type_params = tparams(&is.tparams, lw, outer);
                    }
                    let iface_scope: Vec<String> = is.tparams.iter().map(|p| p.name.clone()).collect();
                    c.bases.extend(is.extends.iter().map(|t| lw(t, &iface_scope)));
                    members(&is.members, file, &mut c, lw, &iface_scope);
                    m.item.kind = ItemKind::Class(c);
                }
                DeclKind::TypeAlias { tparams: tp, ty } => {
                    m.meanings.ty = true;
                    let alias_scope: Vec<String> = tp.iter().map(|p| p.name.clone()).collect();
                    m.item.kind = ItemKind::TypeAlias {
                        type_params: tparams(tp, lw, outer),
                        ty: lw(ty, &alias_scope),
                    };
                    m.item.loc = loc;
                }
                DeclKind::Enum { members: ms, .. } => {
                    m.meanings.value = true;
                    m.meanings.ty = true;
                    let mut c = match std::mem::replace(&mut m.item.kind, ItemKind::External(String::new())) {
                        ItemKind::Class(existing) if existing.kind == ClassKind::Enum => existing,
                        _ => Class::new(ClassKind::Enum),
                    };
                    for (n, v) in ms {
                        c.members.insert(
                            n.clone(),
                            Member {
                                kind: MemberKind::EnumMember { value: v.clone() },
                                loc: loc.clone(),
                                owner: String::new(),
                            },
                        );
                    }
                    m.item.kind = ItemKind::Class(c);
                    m.item.loc = loc;
                }
                DeclKind::Var { ty, is_const } => {
                    m.meanings.value = true;
                    m.item.kind = ItemKind::Variable {
                        ty: ty.as_ref().map(|t| lw(t, outer)),
                        readonly: *is_const,
                    };
                    m.item.loc = loc;
                }
                DeclKind::Namespace(body) => {
                    m.meanings.ns = true;
                    if body
                        .decls
                        .iter()
                        .any(|d| !matches!(d.kind, DeclKind::Interface(_) | DeclKind::TypeAlias { .. }))
                    {
                        m.meanings.value = true;
                    }
                    // Merged namespace blocks (`declare namespace ts { } declare namespace ts { }`) share one scope.
                    let inner_prefix = format!("{prefix}{}.", d.name);
                    let mut scope_levels = levels.clone();
                    scope_levels.push(
                        f.decls
                            .iter()
                            .filter(|x| x.name == d.name)
                            .filter_map(|x| match &x.kind {
                                DeclKind::Namespace(b) => Some(b),
                                _ => None,
                            })
                            .flat_map(|b| b.decls.iter())
                            .map(|x| (x.name.clone(), format!("{file}#{inner_prefix}{}", x.name)))
                            .collect(),
                    );
                    let all_inner = self.locals_in(file, body, &inner_prefix, &scope_levels);
                    let mut inner: BTreeMap<String, Merged> = all_inner
                        .iter()
                        .filter(|(_, (_, exported))| *exported)
                        .map(|(k, (m, _))| (k.clone(), m.clone()))
                        .collect();
                    // `export { a, b as c }` inside the namespace: names declared in it, imported by the file,
                    // or declared next to the namespace (resolved after the loop).
                    for e in &body.exports {
                        if let ExportWhat::Local(local) = &e.what {
                            if let Some((m, _)) = all_inner.get(local) {
                                inner.insert(e.exported.clone(), m.clone());
                            } else if let Some(imp) = self.file(file).imports.iter().find(|i| &i.local == local) {
                                inner.insert(
                                    e.exported.clone(),
                                    self.import_target(file, &imp.spec, &imp.imported, local, 1),
                                );
                            } else {
                                pending.push((d.name.clone(), e.exported.clone(), local.clone()));
                            }
                        }
                    }
                    for (k, v) in inner {
                        m.ns.insert(k, v);
                    }
                    if matches!(m.item.kind, ItemKind::External(ref s) if s.is_empty()) {
                        m.item.kind = ItemKind::Namespace(BTreeMap::new());
                        m.item.loc = loc;
                    }
                }
            }
        }
        for (ns, exported, local) in pending {
            if let Some((m, _)) = out.get(&local).cloned()
                && let Some((nsm, _)) = out.get_mut(&ns)
            {
                nsm.ns.insert(exported, m);
            }
        }
        for (m, _) in out.values() {
            if matches!(m.item.kind, ItemKind::Class(_) | ItemKind::TypeAlias { .. }) {
                self.decls
                    .borrow_mut()
                    .entry(m.item.canonical.clone())
                    .or_insert_with(|| m.item.clone());
            }
        }
        out
    }

    /// Look up what a local name in `file` refers to (a local declaration or an import).
    fn local_target(
        &self,
        path: &str,
        f: &TsFile,
        locals: &BTreeMap<String, (Merged, bool)>,
        name: &str,
        depth: usize,
    ) -> Option<Merged> {
        if let Some((m, _)) = locals.get(name) {
            return Some(m.clone());
        }
        let imp = f.imports.iter().find(|i| i.local == name)?;
        Some(self.import_target(path, &imp.spec, &imp.imported, name, depth))
    }

    fn import_target(&self, path: &str, spec: &str, imported: &Imported, local: &str, depth: usize) -> Merged {
        let external = |what: String| Merged {
            item: Item {
                kind: ItemKind::External(what.clone()),
                loc: Loc::default(),
                canonical: what,
                origin: Origin::ExternalReexport,
                avail: Avail::ALWAYS,
            },
            meanings: Meanings {
                value: true,
                ty: true,
                ns: true,
            },
            ns: BTreeMap::new(),
        };
        if self.resolve_spec(path, spec).is_none()
            && let Some(ex) = self.ambient_exports(spec, depth)
        {
            return match imported {
                Imported::Named(n) => ex.get(n).cloned().unwrap_or_else(|| external(format!("{spec}#{n}"))),
                Imported::Default => ex
                    .get("default")
                    .or_else(|| ex.get("export="))
                    .cloned()
                    .unwrap_or_else(|| external(format!("{spec}#default"))),
                Imported::Namespace | Imported::Require => Merged {
                    item: Item {
                        kind: ItemKind::Namespace(BTreeMap::new()),
                        loc: Loc::default(),
                        canonical: format!("module:{spec}"),
                        origin: Origin::InternalImport,
                        avail: Avail::ALWAYS,
                    },
                    meanings: Meanings {
                        value: true,
                        ty: false,
                        ns: true,
                    },
                    ns: ex,
                },
            };
        }
        match self.resolve_spec(path, spec) {
            None => external(format!(
                "{spec}#{}",
                match imported {
                    Imported::Named(n) => n.clone(),
                    _ => local.to_string(),
                }
            )),
            Some(target) => {
                let ex = self.exports_of(&target, depth + 1);
                match imported {
                    Imported::Named(n) => ex.get(n).cloned().unwrap_or_else(|| external(format!("{target}#{n}"))),
                    Imported::Default => ex
                        .get("default")
                        .or_else(|| ex.get("export="))
                        .cloned()
                        .unwrap_or_else(|| external(format!("{target}#default"))),
                    Imported::Namespace | Imported::Require => Merged {
                        item: Item {
                            kind: ItemKind::Namespace(BTreeMap::new()),
                            loc: Loc::default(),
                            canonical: target.clone(),
                            origin: Origin::InternalImport,
                            avail: Avail::ALWAYS,
                        },
                        meanings: Meanings {
                            value: true,
                            ty: false,
                            ns: true,
                        },
                        ns: (*ex).clone(),
                    },
                }
            }
        }
    }

    /// Exports of an ambient module (`declare module "x" { ... }`) seen anywhere in the package.
    fn ambient_exports(&self, spec: &str, depth: usize) -> Option<BTreeMap<String, Merged>> {
        if depth > 32 {
            return None;
        }
        let (file, body) = self.ambient.borrow().get(spec).cloned()?;
        let mut b = (*body).clone();
        if b.exports.is_empty() && b.export_assign.is_none() {
            for d in &mut b.decls {
                d.exported = true;
            }
        }
        b.is_module = true;
        Some(self.module_exports(&file, &b, depth + 1))
    }

    fn module_exports(&self, path: &str, f: &TsFile, depth: usize) -> BTreeMap<String, Merged> {
        if depth > 48 {
            return BTreeMap::new();
        }
        let locals = self.locals(path, f, "");
        let mut out: BTreeMap<String, Merged> = BTreeMap::new();
        if !f.is_module {
            // A global script: nothing is exported by import; ambient modules are handled separately.
            return out;
        }
        for (name, (m, exported)) in &locals {
            if *exported {
                out.insert(name.clone(), m.clone());
            }
        }
        if let Some(target) = &f.export_assign
            && let Some(m) = self.local_target(path, f, &locals, target, depth)
        {
            for (k, v) in &m.ns {
                out.entry(k.clone()).or_insert_with(|| v.clone());
            }
            out.insert("export=".into(), m);
        }
        let mut stars: Vec<String> = Vec::new();
        for e in &f.exports {
            match &e.what {
                ExportWhat::Local(local) => {
                    if let Some(mut m) = self.local_target(path, f, &locals, local, depth) {
                        if !locals.contains_key(local) && m.item.origin == Origin::Defined {
                            m.item.origin = Origin::InternalImport;
                        }
                        out.insert(e.exported.clone(), m);
                    }
                }
                ExportWhat::From { spec, name } => {
                    let imported = if name == "default" {
                        Imported::Default
                    } else {
                        Imported::Named(name.clone())
                    };
                    let mut m = self.import_target(path, spec, &imported, name, depth);
                    if m.item.origin == Origin::Defined {
                        m.item.origin = Origin::InternalImport;
                    }
                    out.insert(e.exported.clone(), m);
                }
                ExportWhat::StarAs { spec } => {
                    let m = self.import_target(path, spec, &Imported::Namespace, &e.exported, depth);
                    out.insert(e.exported.clone(), m);
                }
                ExportWhat::Star { spec } => stars.push(spec.clone()),
            }
        }
        for spec in stars {
            match self.resolve_spec(path, &spec) {
                Some(target) => {
                    let ex = self.exports_of(&target, depth + 1);
                    for (k, v) in ex.iter() {
                        if k != "default" && k != "export=" {
                            out.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                }
                None => match self.ambient_exports(&spec, depth) {
                    Some(ex) => {
                        for (k, v) in ex {
                            if k != "default" && k != "export=" {
                                out.entry(k).or_insert(v);
                            }
                        }
                    }
                    None => {
                        // Removals from this entry become review findings (`open`); a note, not a gap.
                        self.open.borrow_mut().insert(path.to_string());
                        self.notes.borrow_mut().push(format!(
                            "{path}: `export * from \"{spec}\"` re-exports names from another package"
                        ));
                    }
                },
            }
        }
        out
    }
}

/// Global types of the standard library that are compared nominally.
const GLOBALS: &[&str] = &[
    "Promise",
    "PromiseLike",
    "Map",
    "ReadonlyMap",
    "Set",
    "ReadonlySet",
    "WeakMap",
    "WeakSet",
    "Date",
    "RegExp",
    "Error",
    "TypeError",
    "RangeError",
    "Function",
    "Object",
    "String",
    "Number",
    "Boolean",
    "Symbol",
    "BigInt",
    "Record",
    "Partial",
    "Required",
    "Readonly",
    "Pick",
    "Omit",
    "Exclude",
    "Extract",
    "NonNullable",
    "ReturnType",
    "Parameters",
    "InstanceType",
    "Awaited",
    "Iterable",
    "Iterator",
    "AsyncIterable",
    "AsyncIterator",
    "IterableIterator",
    "Generator",
    "AsyncGenerator",
    "ArrayBuffer",
    "Uint8Array",
    "DataView",
    "JSON",
    "Math",
    "PropertyKey",
    "ArrayLike",
    "ThisType",
    "Uppercase",
    "Lowercase",
    "Capitalize",
    "Uncapitalize",
];

impl Graph<'_> {
    fn resolve_ref(&self, file: &str, levels: &[BTreeMap<String, String>], name: &[String]) -> String {
        let join = |c: &str, rest: &[String]| {
            if rest.is_empty() {
                c.to_string()
            } else {
                format!("{c}.{}", rest.join("."))
            }
        };
        let Some(head) = name.first() else {
            return "ext#".into();
        };
        for lvl in levels.iter().rev() {
            if let Some(c) = lvl.get(head) {
                return join(c, &name[1..]);
            }
        }
        let f = self.file(file);
        if let Some(imp) = f.imports.iter().find(|i| &i.local == head) {
            let mut cur = self.import_target(file, &imp.spec, &imp.imported, head, 1);
            for (i, part) in name[1..].iter().enumerate() {
                match cur.ns.get(part) {
                    Some(n) => cur = n.clone(),
                    None => return join(&cur.item.canonical, &name[1 + i..]),
                }
            }
            return cur.item.canonical;
        }
        if GLOBALS.contains(&head.as_str()) {
            return format!("global#{}", name.join("."));
        }
        format!("ext#{}", name.join("."))
    }

    fn fn_ty(
        &self,
        file: &str,
        levels: &[BTreeMap<String, String>],
        sig: &FnSig,
        construct: bool,
        tps: &[String],
        depth: usize,
    ) -> crate::ty::FnTy {
        let mut inner = tps.to_vec();
        inner.extend(sig.tparams.iter().map(|p| p.name.clone()));
        let lw = |x: &TType| self.lower(file, levels, x, &inner, depth + 1);
        crate::ty::FnTy {
            type_params: Vec::new(),
            params: Some(
                sig.params
                    .iter()
                    .map(|p| crate::ty::FnParam {
                        name: p.name.clone(),
                        ty: p.ty.as_ref().map_or(Ty::Any, lw),
                        optional: p.optional,
                        rest: p.rest,
                    })
                    .collect(),
            ),
            ret: sig.ret.as_ref().map_or(Ty::Any, lw),
            construct,
        }
    }

    fn lower(&self, file: &str, levels: &[BTreeMap<String, String>], t: &TType, tps: &[String], depth: usize) -> Ty {
        use crate::ty::{Lit, Prim, TupleElem};
        if depth > 32 {
            return Ty::Opaque(type_text(t));
        }
        let lw = |x: &TType| self.lower(file, levels, x, tps, depth + 1);
        match t {
            TType::Keyword(k) => match *k {
                "string" => Ty::Prim(Prim::Str),
                "number" => Ty::Prim(Prim::Num),
                "boolean" => Ty::Prim(Prim::Bool),
                "bigint" => Ty::Prim(Prim::BigInt),
                "symbol" => Ty::Prim(Prim::Symbol),
                "null" => Ty::Prim(Prim::Null),
                "undefined" => Ty::Prim(Prim::Undefined),
                "void" => Ty::Prim(Prim::Void),
                "object" => Ty::Prim(Prim::Object),
                "any" => Ty::Any,
                "unknown" => Ty::Top,
                "never" => Ty::Never,
                other => Ty::Opaque(other.to_string()),
            },
            TType::Ref { name, args } => {
                if name.len() == 1 && tps.contains(&name[0]) {
                    return Ty::Param(name[0].clone());
                }
                let args: Vec<Ty> = args.iter().map(lw).collect();
                if name.len() == 1
                    && (name[0] == "Array" || name[0] == "ReadonlyArray")
                    && levels.iter().all(|l| !l.contains_key(&name[0]))
                {
                    return Ty::Array {
                        elem: Box::new(args.first().cloned().unwrap_or(Ty::Any)),
                        readonly: name[0] == "ReadonlyArray",
                    };
                }
                Ty::Named {
                    path: self.resolve_ref(file, levels, name),
                    args,
                }
            }
            TType::Union(v) => Ty::union(v.iter().map(lw).collect()),
            TType::Inter(v) => Ty::inter(v.iter().map(lw).collect()),
            TType::Lit(l) => Ty::Lit(match l {
                LitSyn::Str(s) => Lit::Str(s.clone()),
                LitSyn::Num(n) => Lit::Num(n.clone()),
                LitSyn::Bool(b) => Lit::Bool(*b),
                LitSyn::BigInt(b) => Lit::BigInt(b.clone()),
            }),
            TType::Array(e) => Ty::Array {
                elem: Box::new(lw(e)),
                readonly: false,
            },
            TType::ReadonlyArray(e) => Ty::Array {
                elem: Box::new(lw(e)),
                readonly: true,
            },
            TType::Tuple(v) => Ty::Tuple(
                v.iter()
                    .map(|e| TupleElem {
                        ty: lw(&e.ty),
                        optional: e.optional,
                        rest: e.rest,
                    })
                    .collect(),
            ),
            TType::Fn { sig, ctor } => Ty::Fn(Box::new(self.fn_ty(file, levels, sig, *ctor, tps, depth))),
            TType::Object(members) => Ty::Object(Box::new(self.object(file, levels, members, tps, depth + 1))),
            TType::Opaque(s) => Ty::Opaque(s.clone()),
        }
    }

    fn object(
        &self,
        file: &str,
        levels: &[BTreeMap<String, String>],
        members: &[(MemberSyn, u32, u32)],
        tps: &[String],
        depth: usize,
    ) -> crate::ty::ObjTy {
        use crate::ty::{IndexSig, ObjMember, ObjTy};
        let mut o = ObjTy::default();
        for (m, _, _) in members {
            match m {
                MemberSyn::Prop {
                    name,
                    optional,
                    readonly,
                    ty,
                    private: false,
                    ..
                } => {
                    o.members.insert(
                        name.clone(),
                        ObjMember {
                            ty: ty
                                .as_ref()
                                .map_or(Ty::Any, |t| self.lower(file, levels, t, tps, depth + 1)),
                            optional: *optional,
                            readonly: *readonly,
                            method: false,
                        },
                    );
                }
                MemberSyn::Method {
                    name,
                    optional,
                    sig,
                    private: false,
                    ..
                } => {
                    let f = Ty::Fn(Box::new(self.fn_ty(file, levels, sig, false, tps, depth)));
                    // Overloaded methods are kept opaque in structural comparisons.
                    o.members
                        .entry(name.clone())
                        .and_modify(|e| e.ty = Ty::Opaque(format!("overloaded method {name}")))
                        .or_insert(ObjMember {
                            ty: f,
                            optional: *optional,
                            readonly: false,
                            method: true,
                        });
                }
                MemberSyn::Call(sig) => o.calls.push(self.fn_ty(file, levels, sig, false, tps, depth)),
                MemberSyn::New(sig) => o.ctors.push(self.fn_ty(file, levels, sig, true, tps, depth)),
                MemberSyn::Index { readonly, key, value } => o.index.push(IndexSig {
                    key: self.lower(file, levels, key, tps, depth + 1),
                    value: self.lower(file, levels, value, tps, depth + 1),
                    readonly: *readonly,
                }),
                _ => {}
            }
        }
        o
    }
}

fn to_module(
    path: &str,
    file: &str,
    exports: &BTreeMap<String, Merged>,
    open: bool,
    meanings: &mut BTreeMap<String, Meanings>,
) -> Module {
    let mut m = Module {
        path: path.to_string(),
        file: file.to_string(),
        exports: BTreeMap::new(),
        dynamic_getattr: false,
        open,
        raises: Avail::NEVER,
        all: None,
    };
    fn add(
        prefix: &str,
        exports: &BTreeMap<String, Merged>,
        m: &mut Module,
        meanings: &mut BTreeMap<String, Meanings>,
        depth: usize,
    ) {
        if depth > 16 {
            return;
        }
        for (k, v) in exports {
            let name = format!("{prefix}{k}");
            m.exports.insert(name.clone(), v.item.clone());
            meanings.insert(name.clone(), v.meanings);
            // Namespace members are exported as `Name.member`.
            // `export =` namespace members are already top-level exports of the module.
            if k != "export=" {
                add(&format!("{name}."), &v.ns, m, meanings, depth + 1);
            }
        }
    }
    add("", exports, &mut m, meanings, 0);
    m
}

/// Merge members (and constructors) inherited from declarations known in the package; a base that is not known
/// marks the class as having external bases, which makes member removals review findings.
fn inherit(s: &mut Surface) {
    fn resolve(c: &mut Class, decls: &BTreeMap<String, Item>, depth: usize) {
        let mut unresolved = false;
        for b in c.bases.clone() {
            match (&b, depth < 16) {
                (Ty::Named { path, .. }, true) => match decls.get(path).map(|i| &i.kind) {
                    Some(ItemKind::Class(bc)) => {
                        let mut bc = bc.clone();
                        resolve(&mut bc, decls, depth + 1);
                        for (k, m) in bc.members {
                            c.members.entry(k).or_insert(m);
                        }
                        if c.ctor.is_none() {
                            c.ctor = bc.ctor.clone();
                        }
                        unresolved |= bc.external_base;
                    }
                    _ => unresolved = true,
                },
                _ => unresolved = true,
            }
        }
        c.external_base = unresolved;
    }
    let decls = s.decls.clone();
    for item in s.decls.values_mut() {
        if let ItemKind::Class(c) = &mut item.kind {
            resolve(c, &decls, 0);
        }
    }
    for m in s.modules.values_mut() {
        for item in m.exports.values_mut() {
            if let ItemKind::Class(c) = &mut item.kind {
                resolve(c, &decls, 0);
            }
        }
    }
}

/// Meanings of each export of each entry, for the diff.
pub type MeaningMap = BTreeMap<String, BTreeMap<String, Meanings>>;

/// Extract the surface of a TypeScript package tree.
pub fn extract(tree: &Tree) -> (Surface, MeaningMap) {
    let mut s = Surface::new(Lang::TypeScript);
    let mut meanings: MeaningMap = BTreeMap::new();
    let Some(pkg_bytes) = tree.files.get("package.json") else {
        s.notes.push("no package.json at the package root".into());
        s.incomplete = true;
        return (s, meanings);
    };
    let pkg: Value = match serde_json::from_slice(pkg_bytes) {
        Ok(v) => v,
        Err(e) => {
            s.notes.push(format!("package.json is not valid JSON: {e}"));
            s.incomplete = true;
            return (s, meanings);
        }
    };
    s.package = pkg.get("name").and_then(Value::as_str).map(str::to_string);
    s.version = pkg.get("version").and_then(Value::as_str).map(str::to_string);
    let files: BTreeSet<String> = tree.files.keys().cloned().collect();
    let mut notes = Vec::new();
    let mut incomplete = false;
    let entries = entries(&pkg, &files, &mut notes, &mut incomplete);
    if entries.is_empty() {
        // Nothing resolvable: a comparison of two such packages cannot certify anything.
        notes.push("no entry point resolves to a declaration file".to_string());
        incomplete = true;
    }
    let g = Graph {
        tree,
        files,
        package: s.package.clone(),
        parsed: RefCell::new(BTreeMap::new()),
        exports_cache: RefCell::new(BTreeMap::new()),
        in_progress: RefCell::new(BTreeSet::new()),
        notes: RefCell::new(Vec::new()),
        incomplete: RefCell::new(false),
        open: RefCell::new(BTreeSet::new()),
        ambient: RefCell::new(BTreeMap::new()),
        decls: RefCell::new(BTreeMap::new()),
    };
    // Group scenarios that resolve a subpath to the same file.
    for e in &entries {
        let key = if Scenario::EXPORTS.iter().all(|s| e.scenarios.contains(s)) {
            e.subpath.clone()
        } else {
            format!(
                "{} [{}]",
                e.subpath,
                e.scenarios.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")
            )
        };
        let ex = g.exports_of(&e.file, 0);
        let open = g.open.borrow().contains(&e.file);
        let mut mm = BTreeMap::new();
        s.modules
            .insert(key.clone(), to_module(&key, &e.file, &ex, open, &mut mm));
        meanings.insert(key.clone(), mm);
    }
    // Ambient modules (`declare module "x"`) reachable from the parsed files are entries too.
    let ambient: Vec<(String, (String, Rc<TsFile>))> =
        g.ambient.borrow().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    for (spec, (file, body)) in ambient {
        if spec == "<global>" {
            continue;
        }
        let mut body2 = (*body).clone();
        if body2.exports.is_empty() && body2.export_assign.is_none() {
            for d in &mut body2.decls {
                d.exported = true;
            }
        }
        body2.is_module = true;
        let ex = g.module_exports(&file, &body2, 1);
        let key = format!("module \"{spec}\"");
        let mut mm = BTreeMap::new();
        s.modules
            .insert(key.clone(), to_module(&key, &file, &ex, false, &mut mm));
        meanings.insert(key.clone(), mm);
    }
    s.decls = g.decls.borrow().clone();
    inherit(&mut s);
    s.notes.extend(notes);
    s.notes.extend(g.notes.into_inner());
    s.incomplete = incomplete || g.incomplete.into_inner();
    (s, meanings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(files: &[(&str, &str)]) -> Tree {
        let mut t = Tree::default();
        for (p, c) in files {
            t.files.insert((*p).to_string(), c.as_bytes().to_vec());
        }
        t
    }

    #[test]
    fn exports_map_with_conditions_and_patterns() {
        let pkg = r#"{"name":"lib","version":"1.0.0","exports":{
            ".": {"import": {"types": "./dist/index.d.mts", "default": "./dist/index.mjs"}, "require": "./dist/index.cjs"},
            "./utils/*": "./dist/utils/*.js",
            "./internal/*": null
        }}"#;
        let t = tree(&[
            ("package.json", pkg),
            ("dist/index.d.mts", "export declare const esm: number;"),
            ("dist/index.d.cts", "export declare const cjs: number;"),
            ("dist/utils/a.d.ts", "export declare function a(): void;"),
            ("dist/utils/b.d.ts", "export declare function b(): void;"),
        ]);
        let (s, _) = extract(&t);
        let keys: Vec<&String> = s.modules.keys().collect();
        assert!(
            keys.iter()
                .any(|k| k.starts_with(". [") && k.contains("node16-require")),
            "{keys:?}"
        );
        assert!(
            s.modules.contains_key("./utils/a") && s.modules.contains_key("./utils/b"),
            "{keys:?}"
        );
        let esm = s.modules.iter().find(|(k, _)| k.contains("node16-import")).unwrap().1;
        assert!(esm.exports.contains_key("esm"));
    }

    #[test]
    fn conditions_follow_the_authored_order() {
        // `types` before `default`: TypeScript takes `types` (a sorted map would try `default` first).
        let pkg =
            r#"{"name":"lib","version":"1.0.0","exports":{".":{"types":"./types.d.ts","default":"./runtime.js"}}}"#;
        let t = tree(&[
            ("package.json", pkg),
            ("types.d.ts", "export declare const fromTypes: number;"),
            ("runtime.d.ts", "export declare const fromRuntime: number;"),
        ]);
        let (s, _) = extract(&t);
        let root = s
            .modules
            .iter()
            .find(|(k, _)| k.starts_with('.') && k.len() <= 2 || k.starts_with(". ["))
            .unwrap()
            .1;
        assert!(
            root.exports.contains_key("fromTypes"),
            "{:?}",
            root.exports.keys().collect::<Vec<_>>()
        );
        assert!(!root.exports.contains_key("fromRuntime"));
    }

    #[test]
    fn more_specific_patterns_and_null_exclusions_win() {
        let pkg = r#"{"name":"lib","version":"1.0.0","exports":{"./*":"./dist/*.js","./private/*":null}}"#;
        let t = tree(&[
            ("package.json", pkg),
            ("dist/a.d.ts", "export declare const a: number;"),
            ("dist/private/x.d.ts", "export declare const x: number;"),
        ]);
        let (s, _) = extract(&t);
        let keys: Vec<&String> = s.modules.keys().collect();
        assert!(s.modules.contains_key("./a"), "{keys:?}");
        assert!(!keys.iter().any(|k| k.contains("private")), "{keys:?}");
        let keys = vec!["./*".to_string(), "./private/*".to_string(), "./exact".to_string()];
        assert_eq!(best_export_key(&keys, "./private/x"), Some("./private/*"));
        assert_eq!(best_export_key(&keys, "./exact"), Some("./exact"));
        assert_eq!(best_export_key(&keys, "./other"), Some("./*"));
    }

    #[test]
    fn reexports_star_and_merging() {
        let t = tree(&[
            ("package.json", r#"{"name":"lib","types":"index.d.ts"}"#),
            (
                "index.d.ts",
                "export * from './a';\nexport { b as renamed } from './b';\nexport * as ns from './b';\nimport { c } from './c';\nexport { c };\nexport * from 'other-pkg';",
            ),
            (
                "a.d.ts",
                "export interface I { x: number }\nexport interface I { y: string }\nexport declare function f(a: string): void;\nexport declare function f(a: number, b: number): void;",
            ),
            ("b.d.ts", "export declare const b: number;"),
            ("c.d.ts", "export declare class c { m(): void }"),
        ]);
        let (s, meanings) = extract(&t);
        let root = &s.modules["."];
        assert!(root.open, "star export from another package");
        match &root.exports["I"].kind {
            ItemKind::Class(c) => assert!(c.members.contains_key("x") && c.members.contains_key("y")),
            other => panic!("{other:?}"),
        }
        match &root.exports["f"].kind {
            ItemKind::Function(c) => assert_eq!(c.sigs.len(), 2),
            other => panic!("{other:?}"),
        }
        assert!(root.exports.contains_key("renamed"));
        assert!(matches!(root.exports["ns"].kind, ItemKind::Namespace(_)));
        assert!(
            root.exports.contains_key("ns.b"),
            "namespace members are exported as dotted names"
        );
        assert!(meanings["."]["c"].value && meanings["."]["c"].ty);
        assert!(!meanings["."]["I"].value);
    }

    #[test]
    fn ambient_modules_and_references() {
        let t = tree(&[
            ("package.json", r#"{"name":"@types/thing","types":"index.d.ts"}"#),
            (
                "index.d.ts",
                "/// <reference path=\"fs.d.ts\" />\ndeclare const version: string;",
            ),
            (
                "fs.d.ts",
                "declare module \"fs\" { export function readFile(p: string): void; }",
            ),
        ]);
        let (s, _) = extract(&t);
        assert!(
            s.modules["module \"fs\""].exports.contains_key("readFile"),
            "{:?}",
            s.modules.keys()
        );
    }
}
