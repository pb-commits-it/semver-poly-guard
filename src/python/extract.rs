//! Python public-surface extraction (runtime and typing surfaces).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

mod classes;
mod types;

use super::conds::{self, Aliases, Truth};
use super::parse;
use super::syntax::*;
use crate::model::*;
use crate::ty::Ty;
use crate::vfs::Tree;

/// Which consumer surface to extract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// What `import` sees at runtime: `.py` sources and extension modules; stubs ignored.
    Runtime,
    /// What a type checker sees: stubs shadow sources.
    Typing,
}

/// Extraction options.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Restrict to these top-level packages/modules.
    pub packages: Option<Vec<String>>,
}

/// Top-level names that are never treated as part of a distribution's API.
const EXCLUDED_TOP: &[&str] = &[
    "tests",
    "test",
    "docs",
    "doc",
    "examples",
    "example",
    "benchmarks",
    "bench",
    "build",
    "dist",
    "setup",
    "conftest",
    "noxfile",
    "tasks",
    "fabfile",
];

#[derive(Clone, Debug, Default)]
struct ModEntry {
    source: Option<String>,
    stub: Option<String>,
    ext: Option<String>,
    is_package: bool,
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c == '_' || c.is_alphabetic() => {}
        _ => return false,
    }
    chars.all(|c| c == '_' || c.is_alphanumeric())
}

/// Map a file path to `(dotted module, kind)`; `None` when not an importable module file.
fn module_of(path: &str) -> Option<(Vec<String>, &'static str, bool)> {
    let mut parts: Vec<&str> = path.split('/').collect();
    let file = parts.pop()?;
    let (stem, kind) = if let Some(s) = file.strip_suffix(".pyi") {
        (s, "stub")
    } else if let Some(s) = file.strip_suffix(".py") {
        (s, "source")
    } else if file.ends_with(".so") || file.ends_with(".pyd") {
        (file.split('.').next().unwrap_or(""), "ext")
    } else {
        return None;
    };
    let mut dirs: Vec<String> = Vec::new();
    for (i, d) in parts.iter().enumerate() {
        // Stub-only distributions: `foo-stubs/` provides `foo`.
        let d = if i == 0 {
            d.strip_suffix("-stubs").unwrap_or(d)
        } else {
            d
        };
        if !is_ident(d) {
            return None;
        }
        dirs.push(d.to_string());
    }
    if stem == "__init__" {
        if dirs.is_empty() {
            return None;
        }
        return Some((dirs, kind, true));
    }
    if !is_ident(stem) {
        return None;
    }
    dirs.push(stem.to_string());
    Some((dirs, kind, false))
}

/// Strip wheel `.data/purelib|platlib/` prefixes and detect `src/` layouts. Returns the import root mapping.
fn import_path(path: &str, src_layout: bool) -> Option<String> {
    let first = path.split('/').next().unwrap_or("");
    if first.ends_with(".dist-info") || first.ends_with(".egg-info") {
        return None;
    }
    if first.ends_with(".data") {
        let rest = &path[first.len() + 1..];
        return rest
            .strip_prefix("purelib/")
            .or_else(|| rest.strip_prefix("platlib/"))
            .map(str::to_string);
    }
    if src_layout {
        return path.strip_prefix("src/").map(str::to_string);
    }
    Some(path.to_string())
}

fn detect_src_layout(tree: &Tree) -> bool {
    let has_project = ["pyproject.toml", "setup.py", "setup.cfg"]
        .iter()
        .any(|f| tree.files.contains_key(*f));
    let src_pkg = tree.files.keys().any(|k| {
        k.strip_prefix("src/").is_some_and(|r| {
            r.matches('/').count() == 1 && (r.ends_with("/__init__.py") || r.ends_with("/__init__.pyi"))
        })
    });
    has_project && src_pkg
}

/// The selected definition of a name.
#[derive(Clone, Debug)]
#[allow(dead_code)] // payloads are read by member and signature extraction
enum BindDef {
    Def(Box<Def>),
    Class(Box<ClassDef>),
    Value {
        value: Option<Expr>,
        annotation: Option<Expr>,
    },
    TypeAlias {
        value: Expr,
    },
    /// `import a.b` (binds `a`, refers to module `a`) or `import a.b as c` (refers to `a.b`).
    Import {
        module: String,
        explicit: bool,
    },
    /// `from m import n [as n]`.
    From {
        module: String,
        name: String,
        explicit: bool,
    },
}

impl BindDef {
    fn rank(&self) -> u8 {
        match self {
            BindDef::Def(_) | BindDef::Class(_) | BindDef::TypeAlias { .. } => 3,
            BindDef::Value {
                annotation: Some(_), ..
            } => 2,
            BindDef::Value { .. } => 1,
            BindDef::Import { .. } | BindDef::From { .. } => 0,
        }
    }
}

#[derive(Clone, Debug)]
struct Acc {
    c: u32,
    p: u32,
    defs: Vec<(BindDef, Loc)>,
}

impl Acc {
    fn best(&self) -> Option<&(BindDef, Loc)> {
        let mut best: Option<&(BindDef, Loc)> = None;
        for d in &self.defs {
            if best.is_none_or(|b| d.0.rank() >= b.0.rank()) {
                best = Some(d);
            }
        }
        best
    }
}

type Block = BTreeMap<String, Acc>;

/// Pseudo-binding that tracks where a module-level `raise` is reached.
const RAISE_MARK: &str = "\0raise";

fn seq(mut a: Block, b: Block) -> Block {
    for (k, v) in b {
        match a.get_mut(&k) {
            Some(x) => {
                x.c |= v.c;
                x.p |= v.p;
                x.defs.extend(v.defs);
            }
            None => {
                a.insert(k, v);
            }
        }
    }
    a
}

/// Join two alternative blocks guarded by a condition with truth `t` (`a` runs when true, `b` when false).
fn join_if(a: Block, b: Block, t: Truth) -> Block {
    let keys: BTreeSet<String> = a.keys().chain(b.keys()).cloned().collect();
    let mut out = Block::new();
    for k in keys {
        let x = a.get(&k);
        let y = b.get(&k);
        let (xc, xp) = x.map_or((0, 0), |v| (v.c, v.p));
        let (yc, yp) = y.map_or((0, 0), |v| (v.c, v.p));
        let c = (xc & t.t) | (yc & t.f) | (xc & yc);
        let p = (xp & !t.f) | (yp & !t.t);
        let mut defs = Vec::new();
        if xp & !t.f != 0
            && let Some(v) = x
        {
            defs.extend(v.defs.iter().cloned());
        }
        if yp & !t.t != 0
            && let Some(v) = y
        {
            defs.extend(v.defs.iter().cloned());
        }
        if p != 0 {
            out.insert(
                k,
                Acc {
                    c,
                    p: p & conds::ALL,
                    defs,
                },
            );
        }
    }
    out
}

fn bind(block: &mut Block, name: &str, def: BindDef, loc: Loc) {
    let acc = block.entry(name.to_string()).or_insert(Acc {
        c: 0,
        p: 0,
        defs: Vec::new(),
    });
    acc.c = conds::ALL;
    acc.p = conds::ALL;
    acc.defs.push((def, loc));
}

/// `__all__` as statically understood.
#[derive(Clone, Debug, Default)]
struct AllInfo {
    names: BTreeSet<String>,
    dynamic: bool,
    present: bool,
}

/// A module's evaluated namespace.
#[derive(Clone, Debug, Default)]
struct Namespace {
    bindings: Block,
    all: AllInfo,
    getattr: bool,
    open: bool,
}

type AliasCacheKey = (String, Vec<String>, usize);
type AliasCacheVal = (Ty, usize);

/// The extraction context for one tree and mode.
struct Ctx<'t> {
    tree: &'t Tree,
    mode: Mode,
    modules: BTreeMap<String, ModEntry>,
    top: BTreeSet<String>,
    cache: RefCell<BTreeMap<String, Rc<Namespace>>>,
    in_progress: RefCell<BTreeSet<String>>,
    notes: RefCell<Vec<String>>,
    incomplete: RefCell<bool>,
    classes: RefCell<BTreeMap<String, Option<Rc<Class>>>>,
    class_in_progress: RefCell<BTreeSet<String>>,
    synthesized: RefCell<BTreeSet<String>>,
    alias_in_progress: RefCell<BTreeSet<String>>,
    alias_cache: RefCell<BTreeMap<AliasCacheKey, AliasCacheVal>>,
    alias_fingerprints: RefCell<BTreeMap<(String, Vec<String>), String>>,
}

impl<'t> Ctx<'t> {
    fn file_for(&self, module: &str) -> Option<&String> {
        let e = self.modules.get(module)?;
        match self.mode {
            Mode::Runtime => e.source.as_ref(),
            Mode::Typing => e.stub.as_ref().or(e.source.as_ref()),
        }
    }

    fn is_internal(&self, module: &str) -> bool {
        let top = module.split('.').next().unwrap_or(module);
        self.top.contains(top)
    }

    fn note(&self, s: String) {
        self.notes.borrow_mut().push(s);
    }

    fn mark_incomplete(&self, s: String) {
        *self.incomplete.borrow_mut() = true;
        self.notes.borrow_mut().push(s);
    }

    fn namespace(&self, module: &str) -> Rc<Namespace> {
        if let Some(ns) = self.cache.borrow().get(module) {
            return ns.clone();
        }
        if self.in_progress.borrow().contains(module) {
            // Import cycle: the partially evaluated module is not available; callers see an empty namespace.
            return Rc::new(Namespace::default());
        }
        self.in_progress.borrow_mut().insert(module.to_string());
        let ns = Rc::new(self.evaluate(module));
        self.in_progress.borrow_mut().remove(module);
        self.cache.borrow_mut().insert(module.to_string(), ns.clone());
        ns
    }

    fn evaluate(&self, module: &str) -> Namespace {
        let mut ns = Namespace::default();
        let Some(file) = self.file_for(module).cloned() else {
            // Extension-only or namespace package: contents unknown (extension) or empty (namespace).
            if self.modules.get(module).is_some_and(|e| e.ext.is_some()) {
                ns.open = true;
            }
            return ns;
        };
        let bytes = &self.tree.files[&file];
        let Ok(src) = std::str::from_utf8(bytes) else {
            self.mark_incomplete(format!("{file}: not valid UTF-8, not analysed"));
            ns.open = true;
            return ns;
        };
        let stub = file.ends_with(".pyi");
        let parsed = parse::parse(src, stub);
        let had_errors = !parsed.errors.is_empty();
        if had_errors {
            self.mark_incomplete(format!("{file}: syntax errors: {}", parsed.errors.join("; ")));
        }
        let is_package = self.modules.get(module).is_some_and(|e| e.is_package);
        let package = if is_package {
            module.to_string()
        } else {
            module.rsplit_once('.').map(|(p, _)| p.to_string()).unwrap_or_default()
        };
        let mut aliases = Aliases::default();
        collect_aliases(&parsed.stmts, &mut aliases);
        let mut w = Walker {
            cx: self,
            module,
            package: &package,
            file: &file,
            aliases: &aliases,
            all: AllInfo::default(),
            getattr: false,
            open: false,
        };
        ns.bindings = w.block(&parsed.stmts);
        ns.all = w.all;
        ns.getattr = w.getattr;
        // A file the parser had to recover from may be missing names: removals there are not definite.
        ns.open = w.open || had_errors;
        if ns.all.dynamic {
            // Only `from m import *` lists depend on it; names are still compared one by one.
            self.note(format!(
                "{file}: __all__ is computed dynamically; star-import names may be missing"
            ));
        }
        ns
    }
}

fn collect_aliases(stmts: &[Stmt], al: &mut Aliases) {
    for s in stmts {
        match &s.kind {
            StmtKind::Import { names } => {
                for (n, a) in names {
                    let local = a
                        .clone()
                        .unwrap_or_else(|| n.split('.').next().unwrap_or(n).to_string());
                    match n.as_str() {
                        "sys" => al.sys.push(local),
                        "os" => al.os.push(local),
                        "typing" | "typing_extensions" => al.typing.push(local),
                        _ => {}
                    }
                }
            }
            StmtKind::ImportFrom {
                module: Some(m),
                level: 0,
                names,
            } => {
                for (n, a) in names {
                    let local = a.clone().unwrap_or_else(|| n.clone());
                    match (m.as_str(), n.as_str()) {
                        ("typing" | "typing_extensions", "TYPE_CHECKING") => al.type_checking.push(local),
                        ("sys", "version_info") => al.version_info.push(local),
                        ("sys", "platform") => al.platform.push(local),
                        _ => {}
                    }
                }
            }
            StmtKind::If { body, orelse, .. } => {
                collect_aliases(body, al);
                collect_aliases(orelse, al);
            }
            StmtKind::Try {
                body,
                handlers,
                orelse,
                finalbody,
            } => {
                collect_aliases(body, al);
                for (_, h) in handlers {
                    collect_aliases(h, al);
                }
                collect_aliases(orelse, al);
                collect_aliases(finalbody, al);
            }
            _ => {}
        }
    }
    if al.type_checking.is_empty() {
        al.type_checking.push("TYPE_CHECKING".into());
    }
}

struct Walker<'a, 't> {
    cx: &'a Ctx<'t>,
    module: &'a str,
    package: &'a str,
    file: &'a str,
    aliases: &'a Aliases,
    all: AllInfo,
    getattr: bool,
    open: bool,
}

impl Walker<'_, '_> {
    fn loc(&self, s: &Stmt) -> Loc {
        Loc {
            file: self.file.to_string(),
            line: s.line,
            col: s.col,
        }
    }

    fn resolve_from(&self, module: Option<&str>, level: u32) -> Option<String> {
        if level == 0 {
            return module.map(str::to_string);
        }
        let mut base: Vec<&str> = if self.package.is_empty() {
            Vec::new()
        } else {
            self.package.split('.').collect()
        };
        for _ in 1..level {
            base.pop()?;
        }
        let mut out = base.join(".");
        if let Some(m) = module {
            if !out.is_empty() {
                out.push('.');
            }
            out.push_str(m);
        }
        if out.is_empty() { None } else { Some(out) }
    }

    fn block(&mut self, stmts: &[Stmt]) -> Block {
        let mut acc = Block::new();
        for s in stmts {
            let b = self.stmt(s);
            acc = seq(acc, b);
            if let StmtKind::Del(names) = &s.kind {
                for n in names {
                    if let Some(a) = acc.get_mut(n) {
                        a.c = 0;
                    }
                }
            }
        }
        acc
    }

    fn stmt(&mut self, s: &Stmt) -> Block {
        let mut b = Block::new();
        let loc = self.loc(s);
        match &s.kind {
            StmtKind::Def(d) => {
                if d.name == "__getattr__" {
                    self.getattr = true;
                }
                bind(&mut b, &d.name, BindDef::Def(d.clone()), loc);
            }
            StmtKind::Class(c) => bind(&mut b, &c.name, BindDef::Class(c.clone()), loc),
            StmtKind::Assign {
                targets,
                value,
                annotation,
            } => {
                let is_all = targets.len() == 1 && targets[0] == Target::Name("__all__".into());
                if is_all {
                    if let Some(v) = value {
                        self.all.present = true;
                        self.all.names.clear();
                        self.add_all(v);
                    }
                    return b;
                }
                // Annotation-only declarations bind nothing at runtime.
                if value.is_none() && self.cx.mode == Mode::Runtime {
                    return b;
                }
                for t in targets {
                    if let Target::Name(n) = t {
                        bind(
                            &mut b,
                            n,
                            BindDef::Value {
                                value: value.clone(),
                                annotation: annotation.clone(),
                            },
                            loc.clone(),
                        );
                    }
                }
            }
            StmtKind::AugAssign { target, op, value } if target == "__all__" => {
                if op == "+" {
                    self.add_all(value);
                } else {
                    self.all.dynamic = true;
                }
            }
            StmtKind::AugAssign { .. } => {}
            StmtKind::Expr(e) => self.all_call(e),
            StmtKind::TypeAlias { name, value, .. } => {
                bind(&mut b, name, BindDef::TypeAlias { value: value.clone() }, loc);
            }
            StmtKind::Import { names } => {
                for (n, a) in names {
                    match a {
                        Some(alias) => bind(
                            &mut b,
                            alias,
                            BindDef::Import {
                                module: n.clone(),
                                explicit: alias == n.rsplit('.').next().unwrap_or(n) && !n.contains('.'),
                            },
                            loc.clone(),
                        ),
                        None => {
                            let first = n.split('.').next().unwrap_or(n).to_string();
                            bind(
                                &mut b,
                                &first,
                                BindDef::Import {
                                    module: first.clone(),
                                    explicit: false,
                                },
                                loc.clone(),
                            );
                        }
                    }
                }
            }
            StmtKind::ImportFrom { module, level, names } => {
                let Some(target) = self.resolve_from(module.as_deref(), *level) else {
                    self.cx.note(format!(
                        "{}:{}: relative import beyond the top-level package",
                        self.file, s.line
                    ));
                    return b;
                };
                for (n, a) in names {
                    if n == "*" {
                        self.star(&target, &loc, &mut b);
                        continue;
                    }
                    let local = a.clone().unwrap_or_else(|| n.clone());
                    // `from . import x` in a package re-exports in stubs; `x as x` is explicit everywhere.
                    let explicit = a.as_deref() == Some(n.as_str()) || (*level > 0 && module.is_none());
                    bind(
                        &mut b,
                        &local,
                        BindDef::From {
                            module: target.clone(),
                            name: n.clone(),
                            explicit,
                        },
                        loc.clone(),
                    );
                }
            }
            StmtKind::If { test, body, orelse } => {
                let t = conds::eval(test, self.aliases, self.cx.mode == Mode::Typing);
                let x = self.block(body);
                let y = self.block(orelse);
                return join_if(x, y, t);
            }
            StmtKind::Try {
                body,
                handlers,
                orelse,
                finalbody,
            } => {
                let body_b = seq(self.block(body), self.block(orelse));
                let mut handler_c: Option<BTreeMap<String, u32>> = None;
                let mut all_handlers = Block::new();
                for (_, h) in handlers {
                    let hb = self.block(h);
                    let raises = matches!(h.last().map(|s| &s.kind), Some(StmtKind::Raise));
                    let cmap: BTreeMap<String, u32> = if raises {
                        // A handler that re-raises does not complete; it constrains nothing.
                        body_b.keys().map(|k| (k.clone(), conds::ALL)).collect()
                    } else {
                        hb.iter().map(|(k, v)| (k.clone(), v.c)).collect()
                    };
                    handler_c = Some(match handler_c {
                        None => cmap,
                        Some(prev) => prev
                            .into_iter()
                            .filter_map(|(k, v)| cmap.get(&k).map(|w| (k, v & w)))
                            .collect(),
                    });
                    all_handlers = seq(all_handlers, hb);
                }
                let fin = self.block(finalbody);
                let mut out = seq(body_b.clone(), all_handlers);
                for (k, v) in out.iter_mut() {
                    let bc = body_b.get(k).map_or(0, |a| a.c);
                    let hc = match &handler_c {
                        None => conds::ALL,
                        Some(m) => m.get(k).copied().unwrap_or(0),
                    };
                    v.c = bc & hc;
                }
                return seq(out, fin);
            }
            StmtKind::With(body) => return self.block(body),
            StmtKind::Loop(body) => {
                let mut x = self.block(body);
                for v in x.values_mut() {
                    v.c = 0;
                }
                return x;
            }
            StmtKind::Raise => bind(
                &mut b,
                RAISE_MARK,
                BindDef::Value {
                    value: None,
                    annotation: None,
                },
                loc,
            ),
            StmtKind::Del(_) | StmtKind::Other => {}
        }
        b
    }

    fn star(&mut self, target: &str, loc: &Loc, b: &mut Block) {
        if !self.cx.is_internal(target) {
            // Names removed from this module become review findings (`open`), so this is a note, not a gap.
            self.open = true;
            self.cx.note(format!(
                "{}:{}: `from {target} import *` imports names from outside the distribution",
                loc.file, loc.line
            ));
            return;
        }
        if target == self.module {
            return;
        }
        let ns = self.cx.namespace(target);
        if ns.open {
            self.open = true;
        }
        let names: Vec<String> = if ns.all.present {
            ns.all.names.iter().cloned().collect()
        } else {
            ns.bindings
                .keys()
                .filter(|k| !k.starts_with('_') && k.as_str() != RAISE_MARK)
                .cloned()
                .collect()
        };
        for n in names {
            let (c, p) = ns.bindings.get(&n).map_or((conds::ALL, conds::ALL), |a| (a.c, a.p));
            let acc = b.entry(n.clone()).or_insert(Acc {
                c: 0,
                p: 0,
                defs: Vec::new(),
            });
            acc.c |= c;
            acc.p |= p;
            acc.defs.push((
                BindDef::From {
                    module: target.to_string(),
                    name: n,
                    explicit: true,
                },
                loc.clone(),
            ));
        }
    }

    fn add_all(&mut self, v: &Expr) {
        match v {
            Expr::List(items) | Expr::Tuple(items) => {
                for i in items {
                    match i {
                        Expr::Str(s) => {
                            self.all.names.insert(s.clone());
                        }
                        _ => self.all.dynamic = true,
                    }
                }
            }
            Expr::BinOp(a, "+", b) => {
                self.add_all(a);
                self.add_all(b);
            }
            Expr::Attr(base, attr) if attr == "__all__" => {
                if let Some(m) = self.module_ref(base) {
                    let ns = self.cx.namespace(&m);
                    if ns.all.present && !ns.all.dynamic {
                        self.all.names.extend(ns.all.names.iter().cloned());
                        return;
                    }
                }
                self.all.dynamic = true;
            }
            _ => self.all.dynamic = true,
        }
    }

    fn all_call(&mut self, e: &Expr) {
        if let Expr::Call(func, args, _) = e
            && let Expr::Attr(base, method) = &**func
            && matches!(&**base, Expr::Name(n) if n == "__all__")
        {
            match (method.as_str(), args.as_slice()) {
                ("append", [Expr::Str(s)]) => {
                    self.all.names.insert(s.clone());
                }
                ("extend", [arg]) => self.add_all(arg),
                ("remove", [Expr::Str(s)]) => {
                    self.all.names.remove(s);
                }
                _ => self.all.dynamic = true,
            }
        }
    }

    /// Resolve a name used as a module reference (`sub.__all__` after `from . import sub`).
    fn module_ref(&self, e: &Expr) -> Option<String> {
        let name = match e {
            Expr::Name(n) => n,
            _ => return None,
        };
        let candidate = if self.package.is_empty() {
            name.clone()
        } else {
            format!("{}.{name}", self.package)
        };
        if self.cx.modules.contains_key(&candidate) {
            return Some(candidate);
        }
        self.cx.modules.contains_key(name).then(|| name.clone())
    }
}

/// Build the module table for a tree.
fn discover(tree: &Tree, mode: Mode, opts: &Options) -> BTreeMap<String, ModEntry> {
    let src_layout = detect_src_layout(tree);
    let mut modules: BTreeMap<String, ModEntry> = BTreeMap::new();
    for path in tree.files.keys() {
        let Some(ip) = import_path(path, src_layout) else {
            continue;
        };
        let Some((parts, kind, is_package)) = module_of(&ip) else {
            continue;
        };
        if EXCLUDED_TOP.contains(&parts[0].as_str()) {
            continue;
        }
        if let Some(only) = &opts.packages
            && !only.iter().any(|p| p == &parts[0])
        {
            continue;
        }
        // Register namespace packages for intermediate directories.
        for i in 1..parts.len() {
            let parent = parts[..i].join(".");
            modules.entry(parent).or_default().is_package = true;
        }
        let dotted = parts.join(".");
        let e = modules.entry(dotted).or_default();
        if is_package {
            e.is_package = true;
        }
        let slot = match kind {
            "stub" => &mut e.stub,
            "source" => &mut e.source,
            _ => &mut e.ext,
        };
        // Prefer the first (sorted) file; duplicates with different ABI tags are the same module.
        if slot.is_none() {
            *slot = Some(path.clone());
        }
    }
    if mode == Mode::Runtime {
        // A module that exists only as a stub is not importable.
        modules.retain(|_, e| e.source.is_some() || e.ext.is_some() || e.is_package);
    }
    modules
}

/// Public modules: no underscore-prefixed component, and not a test package (`tests`, `test`, `test_*`, `conftest`),
/// which are importable but not API.
fn is_public_module(path: &str) -> bool {
    path.split('.')
        .all(|p| !p.starts_with('_') && p != "tests" && p != "test" && !p.starts_with("test_") && p != "conftest")
}

/// Extract the public surface of the tree for one mode.
pub fn extract(tree: &Tree, mode: Mode, opts: &Options) -> Surface {
    let modules = discover(tree, mode, opts);
    let top: BTreeSet<String> = modules
        .keys()
        .map(|m| m.split('.').next().unwrap_or(m).to_string())
        .collect();
    let cx = Ctx {
        tree,
        mode,
        modules,
        top,
        cache: RefCell::new(BTreeMap::new()),
        in_progress: RefCell::new(BTreeSet::new()),
        notes: RefCell::new(tree.notes.clone()),
        incomplete: RefCell::new(tree.incomplete),
        classes: RefCell::new(BTreeMap::new()),
        class_in_progress: RefCell::new(BTreeSet::new()),
        synthesized: RefCell::new(BTreeSet::new()),
        alias_in_progress: RefCell::new(BTreeSet::new()),
        alias_cache: RefCell::new(BTreeMap::new()),
        alias_fingerprints: RefCell::new(BTreeMap::new()),
    };
    let mut surface = Surface::new(Lang::Python);
    let public: Vec<String> = cx.modules.keys().filter(|m| is_public_module(m)).cloned().collect();
    for m in public {
        let module = build_module(&cx, &m);
        surface.modules.insert(m, module);
    }
    // Every module is evaluated (not just public ones) so private imports of extension modules are visible.
    for m in cx.modules.keys().cloned().collect::<Vec<_>>() {
        let _ = cx.namespace(&m);
    }
    for (m, ns) in cx.cache.borrow().iter() {
        for acc in ns.bindings.values() {
            if acc.c != conds::ALL {
                continue;
            }
            for (d, _) in &acc.defs {
                match d {
                    BindDef::Import { module, .. } if cx.is_internal(module) => {
                        surface.imported_modules.insert(module.clone());
                    }
                    BindDef::From { module, name, .. } if cx.is_internal(module) => {
                        // `from pkg import _ext` may name a submodule (even one that no longer exists).
                        surface.imported_modules.insert(format!("{module}.{name}"));
                        if module != m {
                            surface.imported_modules.insert(module.clone());
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    for (path, class) in cx.classes.borrow().iter() {
        if let Some(c) = class {
            surface.decls.insert(
                path.clone(),
                Item {
                    kind: ItemKind::Class((**c).clone()),
                    loc: Loc::default(),
                    canonical: path.clone(),
                    origin: Origin::Defined,
                    avail: Avail::ALWAYS,
                },
            );
        }
    }
    surface.notes = cx.notes.into_inner();
    surface.incomplete = cx.incomplete.into_inner();
    surface
}

fn item_kind(cx: &Ctx<'_>, canonical: &str, acc: Option<&Acc>, def: &BindDef, loc: &Loc) -> ItemKind {
    let module = canonical.rsplit_once('.').map_or("", |(m, _)| m);
    match def {
        BindDef::Def(d) => ItemKind::Function(cx.function_callable(module, acc, d, false, &[], loc)),
        BindDef::Class(_) => match cx.class_by_path(canonical) {
            Some(c) => ItemKind::Class((*c).clone()),
            None => ItemKind::Class(Class::new(ClassKind::Class)),
        },
        BindDef::Value { annotation, .. } => {
            let typing = cx.mode == Mode::Typing;
            ItemKind::Variable {
                ty: annotation
                    .as_ref()
                    .filter(|_| typing)
                    .map(|a| cx.lower(module, a, &[], 0)),
                readonly: annotation
                    .as_ref()
                    .and_then(|a| match a {
                        Expr::Subscript(v, _) => v.dotted(),
                        other => other.dotted(),
                    })
                    .is_some_and(|n| n == "Final" || n.ends_with(".Final")),
            }
        }
        BindDef::TypeAlias { value } => ItemKind::TypeAlias {
            type_params: Vec::new(),
            ty: if cx.mode == Mode::Typing {
                cx.lower(module, value, &[], 0)
            } else {
                crate::ty::Ty::Opaque(String::new())
            },
        },
        BindDef::Import { module, .. } => ItemKind::Module(module.clone()),
        BindDef::From { module, name, .. } => ItemKind::External(format!("{module}.{name}")),
    }
}

impl Ctx<'_> {
    /// The callable for a `def`, with overloads (typing surface) and lowered annotations.
    pub(super) fn function_callable(
        &self,
        module: &str,
        acc: Option<&Acc>,
        d: &Def,
        drop_first: bool,
        outer_params: &[String],
        loc: &Loc,
    ) -> Callable {
        let typing = self.mode == Mode::Typing;
        let overloads: Vec<(&Def, Loc)> = if typing {
            acc.map(|a| {
                a.defs
                    .iter()
                    .filter_map(|(bd, l)| match bd {
                        BindDef::Def(od) if od.name == d.name && super::sig::has_decorator(od, "overload") => {
                            Some((&**od, l.clone()))
                        }
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut tparams: Vec<String> = outer_params.to_vec();
        tparams.extend(d.type_params.iter().map(|t| t.name.clone()));
        let lower = |e: &Expr| self.lower(module, e, &tparams, 0);
        super::sig::callable(d, &overloads, drop_first, loc, if typing { Some(&lower) } else { None })
    }
}

/// Canonical path of `module.name`, following in-distribution re-export chains.
fn resolve_canonical(cx: &Ctx<'_>, module: &str, name: &str) -> String {
    resolve(cx, module, name, 0).1
}

/// Follow `from m import n` chains inside the distribution to the defining binding.
fn resolve(cx: &Ctx<'_>, module: &str, name: &str, depth: usize) -> (ItemKind, String, Loc) {
    let fallback = || {
        (
            ItemKind::External(format!("{module}.{name}")),
            format!("{module}.{name}"),
            Loc::default(),
        )
    };
    if depth > 64 || !cx.is_internal(module) {
        return fallback();
    }
    let sub = format!("{module}.{name}");
    let ns = cx.namespace(module);
    match ns.bindings.get(name).and_then(Acc::best) {
        Some((
            BindDef::From {
                module: m2, name: n2, ..
            },
            _,
        )) if m2 == module && n2 == name => {
            if cx.modules.contains_key(&sub) {
                (ItemKind::Module(sub.clone()), sub, Loc::default())
            } else {
                fallback()
            }
        }
        Some((
            BindDef::From {
                module: m2, name: n2, ..
            },
            _,
        )) => {
            let (m2, n2) = (m2.clone(), n2.clone());
            resolve(cx, &m2, &n2, depth + 1)
        }
        Some((BindDef::Import { module: m2, .. }, _)) => (ItemKind::Module(m2.clone()), m2.clone(), Loc::default()),
        Some((d, loc)) => (
            item_kind(cx, &sub, ns.bindings.get(name), d, loc),
            sub.clone(),
            loc.clone(),
        ),
        None if cx.modules.contains_key(&sub) => (ItemKind::Module(sub.clone()), sub, Loc::default()),
        None => fallback(),
    }
}

fn build_module(cx: &Ctx<'_>, m: &str) -> crate::model::Module {
    let ns = cx.namespace(m);
    let file = cx.file_for(m).cloned().unwrap_or_default();
    let mut module = crate::model::Module {
        path: m.to_string(),
        file,
        exports: BTreeMap::new(),
        dynamic_getattr: ns.getattr,
        open: ns.open,
        all: (ns.all.present && !ns.all.dynamic).then(|| ns.all.names.clone()),
        raises: ns.bindings.get(RAISE_MARK).map_or(Avail::NEVER, |a| Avail {
            certain: a.c,
            possible: a.p,
        }),
    };
    let mut names: BTreeSet<String> = ns
        .bindings
        .keys()
        .filter(|k| !k.starts_with('_') && k.as_str() != RAISE_MARK)
        .cloned()
        .collect();
    names.extend(ns.all.names.iter().cloned());
    for name in names {
        let in_all = ns.all.names.contains(&name);
        let Some(acc) = ns.bindings.get(&name) else {
            if cx.modules.contains_key(&format!("{m}.{name}")) {
                continue;
            }
            module.exports.insert(
                name.clone(),
                Item {
                    kind: ItemKind::External(format!("{m}.{name}")),
                    loc: Loc {
                        file: module.file.clone(),
                        line: 0,
                        col: 0,
                    },
                    canonical: format!("{m}.{name}"),
                    origin: Origin::AllOnly,
                    avail: Avail::NEVER,
                },
            );
            continue;
        };
        let Some((def, loc)) = acc.best() else {
            continue;
        };
        let avail = Avail {
            certain: acc.c,
            possible: acc.p,
        };
        let (kind, canonical, origin) = match def {
            BindDef::From {
                module: src,
                name: n,
                explicit,
            } => {
                let origin = if cx.is_internal(src) {
                    Origin::InternalImport
                } else if *explicit || in_all {
                    Origin::ExternalReexport
                } else {
                    Origin::ExternalImport
                };
                let (k, c, _) = resolve(cx, src, n, 0);
                (k, c, origin)
            }
            BindDef::Import {
                module: target,
                explicit,
            } => {
                let origin = if cx.is_internal(target) {
                    Origin::InternalImport
                } else if *explicit || in_all {
                    Origin::ExternalReexport
                } else {
                    Origin::ExternalImport
                };
                (ItemKind::Module(target.clone()), target.clone(), origin)
            }
            d => (
                item_kind(cx, &format!("{m}.{name}"), Some(acc), d, loc),
                format!("{m}.{name}"),
                Origin::Defined,
            ),
        };
        // Submodules are reported through module rules, not as names.
        if let ItemKind::Module(target) = &kind
            && cx.modules.contains_key(target)
            && target.starts_with(&format!("{m}."))
        {
            continue;
        }
        // In stubs (and the typing surface generally), plain imports are private.
        if cx.mode == Mode::Typing && origin == Origin::ExternalImport {
            continue;
        }
        // PEP 484: in a stub, an import is a re-export only in the `import x as x` / `from m import y as y` /
        // `from . import y` forms, or when listed in `__all__`.
        if cx.mode == Mode::Typing
            && module.file.ends_with(".pyi")
            && !in_all
            && matches!(
                def,
                BindDef::From { explicit: false, .. } | BindDef::Import { explicit: false, .. }
            )
        {
            continue;
        }
        module.exports.insert(
            name,
            Item {
                kind,
                loc: loc.clone(),
                canonical,
                origin,
                avail,
            },
        );
    }
    module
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
    fn finds_modules_names_and_origins() {
        let t = tree(&[
            (
                "pkg/__init__.py",
                "from .core import Thing\nfrom os import path\nimport json as json\n__all__ = ['Thing', 'helper']\nfrom ._impl import helper\n",
            ),
            ("pkg/core.py", "class Thing: pass\n_private = 1\nVALUE = 3\n"),
            ("pkg/_impl.py", "def helper(): pass\n"),
            ("pkg/sub/__init__.py", ""),
            ("tests/test_x.py", "def test(): pass\n"),
        ]);
        let s = extract(&t, Mode::Runtime, &Options::default());
        let names: Vec<&String> = s.modules.keys().collect();
        assert_eq!(names, ["pkg", "pkg.core", "pkg.sub"]);
        let m = &s.modules["pkg"];
        assert_eq!(m.exports["Thing"].origin, Origin::InternalImport);
        assert_eq!(m.exports["Thing"].canonical, "pkg.core.Thing");
        assert!(matches!(m.exports["Thing"].kind, ItemKind::Class(_)));
        assert_eq!(m.exports["path"].origin, Origin::ExternalImport);
        assert_eq!(m.exports["json"].origin, Origin::ExternalReexport);
        assert_eq!(m.exports["helper"].canonical, "pkg._impl.helper");
        assert!(!s.modules["pkg.core"].exports.contains_key("_private"));
    }

    #[test]
    fn conditional_bindings_record_certainty() {
        let t = tree(&[(
            "m.py",
            "import sys\nif sys.version_info >= (3, 11):\n    def new(): pass\nelse:\n    def new(): pass\n    def old(): pass\n\
             try:\n    from ._c import fast\nexcept ImportError:\n    def fast(): pass\ntry:\n    import ujson\nexcept ImportError:\n    pass\n",
        )]);
        let s = extract(&t, Mode::Runtime, &Options::default());
        let m = &s.modules["m"];
        assert_eq!(m.exports["new"].avail.certain, conds::ALL);
        assert_eq!(conds::describe(m.exports["old"].avail.certain), "CPython 3.9-3.10");
        assert_eq!(m.exports["fast"].avail.certain, conds::ALL);
        assert_eq!(m.exports["ujson"].avail.certain, 0);
        assert_eq!(m.exports["ujson"].avail.possible, conds::ALL);
    }

    #[test]
    fn star_imports_and_all_forms() {
        let t = tree(&[
            (
                "p/__init__.py",
                "from .a import *\nfrom . import b\n__all__ = a.__all__ + ['extra']\n__all__.append('more')\n",
            ),
            ("p/a.py", "__all__ = ['x']\nx = 1\ny = 2\n"),
            ("p/b.py", ""),
        ]);
        let s = extract(&t, Mode::Runtime, &Options::default());
        let m = &s.modules["p"];
        assert!(m.exports.contains_key("x"));
        assert!(!m.exports.contains_key("y"), "star import honours __all__");
        assert_eq!(m.exports["extra"].origin, Origin::AllOnly);
        assert_eq!(m.exports["more"].origin, Origin::AllOnly);
        assert!(
            !m.exports.contains_key("b"),
            "submodules are module findings, not names"
        );
    }

    #[test]
    fn annotation_only_is_typing_only_and_type_checking_blocks() {
        let t = tree(&[(
            "m.py",
            "from typing import TYPE_CHECKING\nx: int\nif TYPE_CHECKING:\n    from collections import OrderedDict as OrderedDict\n",
        )]);
        let rt = extract(&t, Mode::Runtime, &Options::default());
        assert!(!rt.modules["m"].exports.contains_key("x"));
        assert!(!rt.modules["m"].exports.contains_key("OrderedDict"));
        let ty = extract(&t, Mode::Typing, &Options::default());
        assert!(ty.modules["m"].exports.contains_key("x"));
        assert!(ty.modules["m"].exports.contains_key("OrderedDict"));
    }

    #[test]
    fn wheel_data_dirs_src_layout_and_extensions() {
        let t = tree(&[
            ("pyproject.toml", ""),
            ("src/lib/__init__.py", "X = 1\n"),
            ("src/lib/_speed.cpython-312-x86_64-linux-gnu.so", ""),
            ("lib-1.0.dist-info/METADATA", ""),
        ]);
        let s = extract(&t, Mode::Runtime, &Options::default());
        assert!(s.modules.contains_key("lib"));
        let w = tree(&[("x-1.0.data/purelib/x/__init__.py", "A = 1\n"), ("x/ext.abi3.so", "")]);
        let s = extract(&w, Mode::Runtime, &Options::default());
        assert!(s.modules.contains_key("x"));
        assert!(s.modules["x.ext"].open);
    }
}
