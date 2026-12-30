//! Adapter from the third-party Python parser to [`super::syntax`]. The only module that names parser types.

use ruff_python_ast as ast;
use ruff_python_parser::parse_unchecked_source;
use ruff_text_size::{Ranged, TextSize};

use super::syntax::*;

/// Maximum bracket/indent nesting accepted before the parser is invoked.
pub const MAX_NESTING: usize = 256;

/// Line-start table for offset -> (line, col).
struct Lines {
    starts: Vec<u32>,
}

impl Lines {
    fn new(src: &str) -> Self {
        let mut starts = vec![0u32];
        for (i, b) in src.bytes().enumerate() {
            if b == b'\n' {
                starts.push(u32::try_from(i + 1).unwrap_or(u32::MAX));
            }
        }
        Lines { starts }
    }
    fn pos(&self, off: TextSize) -> (u32, u32) {
        let o = u32::from(off);
        let idx = match self.starts.binary_search(&o) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let col = o - self.starts[idx] + 1;
        (line, col)
    }
}

/// Rough nesting depth of brackets, ignoring string contents. Used to refuse pathological inputs before parsing.
pub fn nesting_depth(src: &str) -> usize {
    let bytes = src.as_bytes();
    let mut depth = 0usize;
    let mut max = 0usize;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            q @ (b'"' | b'\'') => {
                let triple = i + 2 < bytes.len() && bytes[i + 1] == q && bytes[i + 2] == q;
                if triple {
                    i += 3;
                    while i + 2 < bytes.len() && !(bytes[i] == q && bytes[i + 1] == q && bytes[i + 2] == q) {
                        if bytes[i] == b'\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                    i += 2;
                } else {
                    i += 1;
                    while i < bytes.len() && bytes[i] != q && bytes[i] != b'\n' {
                        if bytes[i] == b'\\' {
                            i += 1;
                        }
                        i += 1;
                    }
                }
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                max = max.max(depth);
            }
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    // Indentation depth: count leading whitespace levels conservatively (4 spaces or 1 tab per level, min 1 char).
    let indent = src
        .lines()
        .map(|l| {
            let w: usize = l
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .map(|b| if b == b'\t' { 4 } else { 1 })
                .sum();
            w / 4
        })
        .max()
        .unwrap_or(0);
    max.max(indent)
}

/// Parse Python source (`stub` selects `.pyi` rules). Never panics on malformed input; errors are reported in
/// [`PyFile::errors`].
pub fn parse(src: &str, stub: bool) -> PyFile {
    let depth = nesting_depth(src);
    if depth > MAX_NESTING {
        return PyFile {
            stmts: Vec::new(),
            errors: vec![format!(
                "nesting depth {depth} exceeds limit {MAX_NESTING}; file not parsed"
            )],
        };
    }
    let ty = if stub {
        ast::PySourceType::Stub
    } else {
        ast::PySourceType::Python
    };
    let parsed = parse_unchecked_source(src, ty);
    let cx = Cx {
        src,
        lines: Lines::new(src),
    };
    let errors = parsed
        .errors()
        .iter()
        .take(20)
        .map(|e| {
            let (l, c) = cx.lines.pos(e.location.start());
            format!("{l}:{c}: {}", e.error)
        })
        .collect();
    let stmts = cx.stmts(&parsed.syntax().body);
    PyFile { stmts, errors }
}

/// Parse a string annotation (forward reference) as an expression.
pub fn parse_expression(text: &str) -> Option<Expr> {
    if text.contains('\n') || text.len() > 4096 {
        return None;
    }
    let f = parse(&format!("__annotation__: {text}\n"), true);
    if !f.errors.is_empty() {
        return None;
    }
    match f.stmts.into_iter().next()?.kind {
        StmtKind::Assign { annotation, .. } => annotation,
        _ => None,
    }
}

struct Cx<'a> {
    src: &'a str,
    lines: Lines,
}

impl Cx<'_> {
    fn text<T: Ranged>(&self, node: &T) -> String {
        let r = node.range();
        let s = self.src.get(r.start().to_usize()..r.end().to_usize()).unwrap_or("");
        let mut out = String::with_capacity(s.len());
        let mut last_space = false;
        for ch in s.chars() {
            if ch.is_whitespace() {
                if !last_space {
                    out.push(' ');
                }
                last_space = true;
            } else {
                out.push(ch);
                last_space = false;
            }
        }
        if out.len() > 200 {
            let mut cut = 200;
            while !out.is_char_boundary(cut) {
                cut -= 1;
            }
            out.truncate(cut);
            out.push('…');
        }
        out
    }

    fn stmts(&self, body: &[ast::Stmt]) -> Vec<Stmt> {
        body.iter().map(|s| self.stmt(s)).collect()
    }

    fn stmt(&self, s: &ast::Stmt) -> Stmt {
        let (line, col) = self.lines.pos(s.range().start());
        let kind = match s {
            ast::Stmt::FunctionDef(f) => {
                let (line, col) = self.lines.pos(f.name.range().start());
                return Stmt {
                    kind: StmtKind::Def(Box::new(self.def(f))),
                    line,
                    col,
                };
            }
            ast::Stmt::ClassDef(c) => {
                let (bases, keywords) = match &c.arguments {
                    Some(a) => (
                        a.args.iter().map(|e| self.expr(e)).collect(),
                        a.keywords
                            .iter()
                            .filter_map(|k| k.arg.as_ref().map(|n| (n.as_str().to_string(), self.expr(&k.value))))
                            .collect(),
                    ),
                    None => (Vec::new(), Vec::new()),
                };
                let (line, col) = self.lines.pos(c.name.range().start());
                return Stmt {
                    kind: StmtKind::Class(Box::new(ClassDef {
                        name: c.name.as_str().to_string(),
                        bases,
                        keywords,
                        decorators: c.decorator_list.iter().map(|d| self.expr(&d.expression)).collect(),
                        body: self.stmts(&c.body),
                        type_params: self.type_params(c.type_params.as_deref()),
                    })),
                    line,
                    col,
                };
            }
            ast::Stmt::Assign(a) => {
                let mut targets = Vec::new();
                for t in &a.targets {
                    self.flatten_target(t, &mut targets);
                }
                StmtKind::Assign {
                    targets,
                    value: Some(self.expr(&a.value)),
                    annotation: None,
                }
            }
            ast::Stmt::AnnAssign(a) => {
                let mut targets = Vec::new();
                self.flatten_target(&a.target, &mut targets);
                StmtKind::Assign {
                    targets,
                    value: a.value.as_deref().map(|v| self.expr(v)),
                    annotation: Some(self.expr(&a.annotation)),
                }
            }
            ast::Stmt::AugAssign(a) => match &*a.target {
                ast::Expr::Name(n) => StmtKind::AugAssign {
                    target: n.id.as_str().to_string(),
                    op: op_str(a.op).to_string(),
                    value: self.expr(&a.value),
                },
                _ => StmtKind::Other,
            },
            ast::Stmt::TypeAlias(t) => match &*t.name {
                ast::Expr::Name(n) => StmtKind::TypeAlias {
                    name: n.id.as_str().to_string(),
                    type_params: self.type_params(t.type_params.as_deref()),
                    value: self.expr(&t.value),
                },
                _ => StmtKind::Other,
            },
            ast::Stmt::Import(i) => StmtKind::Import {
                names: i
                    .names
                    .iter()
                    .map(|a| {
                        (
                            a.name.as_str().to_string(),
                            a.asname.as_ref().map(|n| n.as_str().to_string()),
                        )
                    })
                    .collect(),
            },
            ast::Stmt::ImportFrom(i) => StmtKind::ImportFrom {
                module: i.module.as_ref().map(|m| m.as_str().to_string()),
                level: i.level,
                names: i
                    .names
                    .iter()
                    .map(|a| {
                        (
                            a.name.as_str().to_string(),
                            a.asname.as_ref().map(|n| n.as_str().to_string()),
                        )
                    })
                    .collect(),
            },
            ast::Stmt::If(i) => {
                // Build the elif/else chain from the innermost clause outwards.
                let mut orelse: Vec<Stmt> = Vec::new();
                for clause in i.elif_else_clauses.iter().rev() {
                    let body = self.stmts(&clause.body);
                    match &clause.test {
                        None => orelse = body,
                        Some(test) => {
                            let (l, c) = self.lines.pos(clause.range().start());
                            orelse = vec![Stmt {
                                kind: StmtKind::If {
                                    test: self.expr(test),
                                    body,
                                    orelse,
                                },
                                line: l,
                                col: c,
                            }];
                        }
                    }
                }
                StmtKind::If {
                    test: self.expr(&i.test),
                    body: self.stmts(&i.body),
                    orelse,
                }
            }
            ast::Stmt::Try(t) => StmtKind::Try {
                body: self.stmts(&t.body),
                handlers: t
                    .handlers
                    .iter()
                    .map(|h| match h {
                        ast::ExceptHandler::ExceptHandler(h) => {
                            (h.type_.as_deref().map(|e| self.expr(e)), self.stmts(&h.body))
                        }
                    })
                    .collect(),
                orelse: self.stmts(&t.orelse),
                finalbody: self.stmts(&t.finalbody),
            },
            ast::Stmt::With(w) => StmtKind::With(self.stmts(&w.body)),
            ast::Stmt::For(f) => {
                let mut v = self.stmts(&f.body);
                v.extend(self.stmts(&f.orelse));
                StmtKind::Loop(v)
            }
            ast::Stmt::While(w) => {
                let mut v = self.stmts(&w.body);
                v.extend(self.stmts(&w.orelse));
                StmtKind::Loop(v)
            }
            ast::Stmt::Match(m) => StmtKind::Loop(m.cases.iter().flat_map(|c| self.stmts(&c.body)).collect()),
            ast::Stmt::Expr(e) => StmtKind::Expr(self.expr(&e.value)),
            ast::Stmt::Delete(d) => StmtKind::Del(
                d.targets
                    .iter()
                    .filter_map(|t| match t {
                        ast::Expr::Name(n) => Some(n.id.as_str().to_string()),
                        _ => None,
                    })
                    .collect(),
            ),
            ast::Stmt::Raise(_) => StmtKind::Raise,
            _ => StmtKind::Other,
        };
        Stmt { kind, line, col }
    }

    fn flatten_target(&self, t: &ast::Expr, out: &mut Vec<Target>) {
        match t {
            ast::Expr::Name(n) => out.push(Target::Name(n.id.as_str().to_string())),
            ast::Expr::Tuple(tu) => tu.elts.iter().for_each(|e| self.flatten_target(e, out)),
            ast::Expr::List(l) => l.elts.iter().for_each(|e| self.flatten_target(e, out)),
            ast::Expr::Starred(s) => self.flatten_target(&s.value, out),
            ast::Expr::Attribute(a) => match &*a.value {
                ast::Expr::Name(n) => out.push(Target::Attr(n.id.as_str().to_string(), a.attr.as_str().to_string())),
                _ => out.push(Target::Other),
            },
            _ => out.push(Target::Other),
        }
    }

    fn type_params(&self, tp: Option<&ast::TypeParams>) -> Vec<TypeParamSyn> {
        let Some(tp) = tp else { return Vec::new() };
        tp.type_params
            .iter()
            .map(|p| match p {
                ast::TypeParam::TypeVar(v) => TypeParamSyn {
                    name: v.name.as_str().to_string(),
                    bound: v.bound.as_deref().map(|b| self.expr(b)),
                    has_default: v.default.is_some(),
                },
                ast::TypeParam::TypeVarTuple(v) => TypeParamSyn {
                    name: v.name.as_str().to_string(),
                    bound: None,
                    has_default: v.default.is_some(),
                },
                ast::TypeParam::ParamSpec(v) => TypeParamSyn {
                    name: v.name.as_str().to_string(),
                    bound: None,
                    has_default: v.default.is_some(),
                },
            })
            .collect()
    }

    fn param(&self, p: &ast::Parameter, has_default: bool) -> ParamSyn {
        ParamSyn {
            name: p.name.as_str().to_string(),
            annotation: p.annotation.as_deref().map(|a| self.expr(a)),
            has_default,
        }
    }

    fn def(&self, f: &ast::StmtFunctionDef) -> Def {
        let ps = &f.parameters;
        let params = Params {
            posonly: ps
                .posonlyargs
                .iter()
                .map(|p| self.param(&p.parameter, p.default.is_some()))
                .collect(),
            args: ps
                .args
                .iter()
                .map(|p| self.param(&p.parameter, p.default.is_some()))
                .collect(),
            vararg: ps.vararg.as_deref().map(|p| self.param(p, false)),
            kwonly: ps
                .kwonlyargs
                .iter()
                .map(|p| self.param(&p.parameter, p.default.is_some()))
                .collect(),
            kwarg: ps.kwarg.as_deref().map(|p| self.param(p, false)),
        };
        let mut self_attrs = Vec::new();
        let self_name = ps
            .posonlyargs
            .first()
            .or(ps.args.first())
            .map(|p| p.parameter.name.as_str().to_string());
        if let Some(sn) = self_name {
            self.collect_self_attrs(&f.body, &sn, &mut self_attrs);
        }
        Def {
            name: f.name.as_str().to_string(),
            is_async: f.is_async,
            decorators: f.decorator_list.iter().map(|d| self.expr(&d.expression)).collect(),
            params,
            returns: f.returns.as_deref().map(|r| self.expr(r)),
            type_params: self.type_params(f.type_params.as_deref()),
            self_attrs,
        }
    }

    fn collect_self_attrs(&self, body: &[ast::Stmt], sn: &str, out: &mut Vec<(String, Option<Expr>, u32, u32)>) {
        for s in body {
            match s {
                ast::Stmt::Assign(a) => {
                    for t in &a.targets {
                        self.self_target(t, None, sn, out);
                    }
                }
                ast::Stmt::AnnAssign(a) => self.self_target(&a.target, Some(&a.annotation), sn, out),
                ast::Stmt::If(i) => {
                    self.collect_self_attrs(&i.body, sn, out);
                    for c in &i.elif_else_clauses {
                        self.collect_self_attrs(&c.body, sn, out);
                    }
                }
                ast::Stmt::Try(t) => {
                    self.collect_self_attrs(&t.body, sn, out);
                    for h in &t.handlers {
                        let ast::ExceptHandler::ExceptHandler(h) = h;
                        self.collect_self_attrs(&h.body, sn, out);
                    }
                    self.collect_self_attrs(&t.orelse, sn, out);
                    self.collect_self_attrs(&t.finalbody, sn, out);
                }
                ast::Stmt::With(w) => self.collect_self_attrs(&w.body, sn, out),
                ast::Stmt::For(f) => self.collect_self_attrs(&f.body, sn, out),
                ast::Stmt::While(w) => self.collect_self_attrs(&w.body, sn, out),
                _ => {}
            }
        }
    }

    fn self_target(
        &self,
        t: &ast::Expr,
        ann: Option<&ast::Expr>,
        sn: &str,
        out: &mut Vec<(String, Option<Expr>, u32, u32)>,
    ) {
        match t {
            ast::Expr::Attribute(a) => {
                if let ast::Expr::Name(n) = &*a.value
                    && n.id.as_str() == sn
                {
                    let (l, c) = self.lines.pos(a.attr.range().start());
                    out.push((a.attr.as_str().to_string(), ann.map(|e| self.expr(e)), l, c));
                }
            }
            ast::Expr::Tuple(tu) => tu.elts.iter().for_each(|e| self.self_target(e, None, sn, out)),
            _ => {}
        }
    }

    fn expr(&self, e: &ast::Expr) -> Expr {
        match e {
            ast::Expr::Name(n) => Expr::Name(n.id.as_str().to_string()),
            ast::Expr::Attribute(a) => Expr::Attr(Box::new(self.expr(&a.value)), a.attr.as_str().to_string()),
            ast::Expr::Subscript(s) => {
                let args = match &*s.slice {
                    ast::Expr::Tuple(t) => t.elts.iter().map(|x| self.expr(x)).collect(),
                    other => vec![self.expr(other)],
                };
                Expr::Subscript(Box::new(self.expr(&s.value)), args)
            }
            ast::Expr::BinOp(_) => self.binop_chain(e),
            ast::Expr::StringLiteral(s) => Expr::Str(s.value.to_str().to_string()),
            ast::Expr::BytesLiteral(_) => Expr::Bytes(self.text(e)),
            ast::Expr::NumberLiteral(n) => match &n.value {
                ast::Number::Int(i) => Expr::Int(i.to_string()),
                _ => Expr::Float(self.text(e)),
            },
            ast::Expr::BooleanLiteral(b) => Expr::Bool(b.value),
            ast::Expr::NoneLiteral(_) => Expr::None,
            ast::Expr::EllipsisLiteral(_) => Expr::Ellipsis,
            ast::Expr::List(l) => Expr::List(l.elts.iter().map(|x| self.expr(x)).collect()),
            ast::Expr::Tuple(t) => Expr::Tuple(t.elts.iter().map(|x| self.expr(x)).collect()),
            ast::Expr::Call(c) => Expr::Call(
                Box::new(self.expr(&c.func)),
                c.arguments.args.iter().map(|x| self.expr(x)).collect(),
                c.arguments
                    .keywords
                    .iter()
                    .map(|k| (k.arg.as_ref().map(|a| a.as_str().to_string()), self.expr(&k.value)))
                    .collect(),
            ),
            ast::Expr::Compare(c) => {
                let Some((first, rest)) = c.operands.split_first() else {
                    return Expr::Other(self.text(e));
                };
                let ops = c
                    .ops
                    .iter()
                    .zip(rest.iter())
                    .map(|(op, rhs)| (cmp_str(*op), self.expr(rhs)))
                    .collect();
                Expr::Compare(Box::new(self.expr(first)), ops)
            }
            ast::Expr::UnaryOp(u) => match u.op {
                ast::UnaryOp::Not => Expr::Not(Box::new(self.expr(&u.operand))),
                ast::UnaryOp::USub => Expr::Neg(Box::new(self.expr(&u.operand))),
                _ => Expr::Other(self.text(e)),
            },
            ast::Expr::BoolOp(b) => Expr::BoolOp(
                match b.op {
                    ast::BoolOp::And => "and",
                    ast::BoolOp::Or => "or",
                },
                b.values.iter().map(|x| self.expr(x)).collect(),
            ),
            _ => Expr::Other(self.text(e)),
        }
    }

    /// Left-nested binary operator chains (`A | B | C | ...`) are converted iteratively to avoid deep recursion.
    fn binop_chain(&self, e: &ast::Expr) -> Expr {
        let mut rights: Vec<(&'static str, &ast::Expr)> = Vec::new();
        let mut cur = e;
        while let ast::Expr::BinOp(b) = cur {
            rights.push((op_str(b.op), &b.right));
            cur = &b.left;
        }
        let mut acc = self.expr(cur);
        for (op, r) in rights.into_iter().rev() {
            acc = Expr::BinOp(Box::new(acc), op, Box::new(self.expr(r)));
        }
        acc
    }
}

fn op_str(op: ast::Operator) -> &'static str {
    match op {
        ast::Operator::Add => "+",
        ast::Operator::Sub => "-",
        ast::Operator::Mult => "*",
        ast::Operator::MatMult => "@",
        ast::Operator::Div => "/",
        ast::Operator::Mod => "%",
        ast::Operator::Pow => "**",
        ast::Operator::LShift => "<<",
        ast::Operator::RShift => ">>",
        ast::Operator::BitOr => "|",
        ast::Operator::BitXor => "^",
        ast::Operator::BitAnd => "&",
        ast::Operator::FloorDiv => "//",
    }
}

fn cmp_str(op: ast::CmpOp) -> &'static str {
    match op {
        ast::CmpOp::Eq => "==",
        ast::CmpOp::NotEq => "!=",
        ast::CmpOp::Lt => "<",
        ast::CmpOp::LtE => "<=",
        ast::CmpOp::Gt => ">",
        ast::CmpOp::GtE => ">=",
        ast::CmpOp::Is => "is",
        ast::CmpOp::IsNot => "is not",
        ast::CmpOp::In => "in",
        ast::CmpOp::NotIn => "not in",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defs_classes_imports() {
        let f = parse(
            "from .a import b as c\nfrom .z import *\nimport x.y\n__all__ = ['c']\n__all__ += ['d']\n\
             def f(a, /, b=1, *args, c, **kw) -> int: ...\nclass K(Base, metaclass=M):\n    def __init__(self):\n        self.v: int = 1\n",
            false,
        );
        assert!(f.errors.is_empty(), "{:?}", f.errors);
        assert_eq!(f.stmts.len(), 7);
        match &f.stmts[5].kind {
            StmtKind::Def(d) => {
                assert_eq!(d.params.posonly.len(), 1);
                assert!(d.params.args[0].has_default);
                assert!(d.params.vararg.is_some() && d.params.kwarg.is_some());
                assert_eq!(d.params.kwonly[0].name, "c");
            }
            other => panic!("{other:?}"),
        }
        match &f.stmts[6].kind {
            StmtKind::Class(c) => match &c.body[0].kind {
                StmtKind::Def(d) => assert_eq!(d.self_attrs[0].0, "v"),
                other => panic!("{other:?}"),
            },
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn deep_nesting_is_refused_without_parsing() {
        let src = format!("x = {}1{}\n", "(".repeat(5000), ")".repeat(5000));
        let f = parse(&src, false);
        assert!(f.stmts.is_empty());
        assert!(f.errors[0].contains("nesting depth"));
    }

    #[test]
    fn long_union_chain_is_iterative() {
        let src = format!(
            "X = {}\n",
            (0..2000).map(|i| format!("A{i}")).collect::<Vec<_>>().join(" | ")
        );
        let f = parse(&src, false);
        assert_eq!(f.stmts.len(), 1);
    }
}
