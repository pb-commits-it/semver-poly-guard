//! Adapter from the third-party TypeScript parser to [`super::syntax`]. The only module that names parser types.

use oxc_allocator::Allocator;
use oxc_ast::ast;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};

use super::syntax::*;

/// Maximum bracket nesting accepted before the parser is invoked.
pub const MAX_NESTING: usize = 256;

struct Cx<'s> {
    src: &'s str,
    starts: Vec<u32>,
}

impl Cx<'_> {
    fn pos(&self, span: Span) -> (u32, u32) {
        let o = span.start;
        let idx = match self.starts.binary_search(&o) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        (u32::try_from(idx + 1).unwrap_or(u32::MAX), o - self.starts[idx] + 1)
    }

    fn text(&self, span: Span) -> String {
        let s = self.src.get(span.start as usize..span.end as usize).unwrap_or("");
        let mut out = String::with_capacity(s.len().min(200));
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
            if out.len() > 200 {
                out.push('…');
                break;
            }
        }
        out.trim().to_string()
    }
}

fn nesting_depth(src: &str) -> usize {
    let (mut depth, mut max) = (0usize, 0usize);
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                    i += 1;
                }
                i += 1;
            }
            q @ (b'"' | b'\'' | b'`') => {
                i += 1;
                while i < b.len() && b[i] != q {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'(' | b'[' | b'{' | b'<' => {
                depth += 1;
                max = max.max(depth);
            }
            b')' | b']' | b'}' | b'>' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    max
}

/// Parse a declaration file. Never panics on malformed input.
pub fn parse(src: &str, path: &str) -> TsFile {
    let depth = nesting_depth(src);
    if depth > MAX_NESTING {
        return TsFile {
            errors: vec![format!(
                "nesting depth {depth} exceeds limit {MAX_NESTING}; file not parsed"
            )],
            ..TsFile::default()
        };
    }
    let alloc = Allocator::default();
    let st = SourceType::from_path(path).unwrap_or_else(|_| SourceType::d_ts());
    let ret = Parser::new(&alloc, src, st).parse();
    let mut starts = vec![0u32];
    for (i, b) in src.bytes().enumerate() {
        if b == b'\n' {
            starts.push(u32::try_from(i + 1).unwrap_or(u32::MAX));
        }
    }
    let cx = Cx { src, starts };
    let mut f = cx.block(&ret.program.body);
    f.errors = ret.diagnostics.iter().take(20).map(|d| d.to_string()).collect();
    f.references = triple_slash_paths(src);
    f
}

fn triple_slash_paths(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in src.lines() {
        let t = line.trim_start();
        if !t.starts_with("///") {
            if t.is_empty() || t.starts_with("//") || t.starts_with("/*") || t.starts_with('*') {
                continue;
            }
            break;
        }
        if let Some(i) = t.find("path=") {
            let rest = &t[i + 5..];
            let q = rest.chars().next().unwrap_or('"');
            if let Some(end) = rest[1..].find(q) {
                out.push(rest[1..1 + end].to_string());
            }
        }
    }
    out
}

fn ident_of(p: &ast::BindingPattern<'_>, i: usize) -> String {
    match p {
        ast::BindingPattern::BindingIdentifier(id) => id.name.to_string(),
        _ => format!("arg{}", i + 1),
    }
}

fn key_name(k: &ast::PropertyKey<'_>) -> Option<(String, bool)> {
    match k {
        ast::PropertyKey::StaticIdentifier(id) => Some((id.name.to_string(), false)),
        ast::PropertyKey::StringLiteral(s) => Some((s.value.display().to_string(), false)),
        ast::PropertyKey::NumericLiteral(n) => Some((n.value.to_string(), false)),
        ast::PropertyKey::PrivateIdentifier(p) => Some((format!("#{}", p.name), true)),
        _ => None,
    }
}

fn export_name(n: &ast::ModuleExportName<'_>) -> String {
    match n {
        ast::ModuleExportName::IdentifierName(i) => i.name.to_string(),
        ast::ModuleExportName::IdentifierReference(i) => i.name.to_string(),
        ast::ModuleExportName::StringLiteral(s) => s.value.display().to_string(),
    }
}

impl Cx<'_> {
    fn block(&self, body: &[ast::Statement<'_>]) -> TsFile {
        let mut f = TsFile::default();
        for s in body {
            self.stmt(s, &mut f);
        }
        f
    }

    fn push(&self, f: &mut TsFile, name: String, kind: DeclKind, span: Span, exported: bool, default: bool) {
        let (line, col) = self.pos(span);
        f.decls.push(Decl {
            name,
            exported,
            default,
            kind,
            line,
            col,
        });
    }

    fn declaration(&self, d: &ast::Declaration<'_>, f: &mut TsFile, exported: bool) {
        match d {
            ast::Declaration::VariableDeclaration(v) => {
                for decl in &v.declarations {
                    if let ast::BindingPattern::BindingIdentifier(id) = &decl.id {
                        let ty = decl.type_annotation.as_ref().map(|t| self.ty(&t.type_annotation));
                        self.push(
                            f,
                            id.name.to_string(),
                            DeclKind::Var {
                                ty,
                                is_const: matches!(v.kind, ast::VariableDeclarationKind::Const),
                            },
                            id.span,
                            exported,
                            false,
                        );
                    }
                }
            }
            ast::Declaration::FunctionDeclaration(func) => {
                if let Some(id) = &func.id {
                    let sig = self.func_sig(func);
                    self.push(
                        f,
                        id.name.to_string(),
                        DeclKind::Function(sig),
                        id.span,
                        exported,
                        false,
                    );
                }
            }
            ast::Declaration::ClassDeclaration(c) => {
                if let Some(id) = &c.id {
                    let cs = self.class(c);
                    self.push(f, id.name.to_string(), DeclKind::Class(cs), id.span, exported, false);
                }
            }
            ast::Declaration::TSTypeAliasDeclaration(t) => {
                let kind = DeclKind::TypeAlias {
                    tparams: self.tparams(t.type_parameters.as_deref()),
                    ty: self.ty(&t.type_annotation),
                };
                self.push(f, t.id.name.to_string(), kind, t.id.span, exported, false);
            }
            ast::Declaration::TSInterfaceDeclaration(i) => {
                let kind = DeclKind::Interface(IfaceSyn {
                    tparams: self.tparams(i.type_parameters.as_deref()),
                    extends: i
                        .extends
                        .iter()
                        .map(|h| TType::Ref {
                            name: self.type_name(&h.type_name),
                            args: h
                                .type_arguments
                                .as_ref()
                                .map(|a| a.params.iter().map(|p| self.ty(p)).collect())
                                .unwrap_or_default(),
                        })
                        .collect(),
                    members: i.body.body.iter().filter_map(|m| self.signature(m)).collect(),
                });
                self.push(f, i.id.name.to_string(), kind, i.id.span, exported, false);
            }
            ast::Declaration::TSEnumDeclaration(e) => {
                let members = e
                    .body
                    .members
                    .iter()
                    .map(|m| {
                        let name = match &m.id {
                            ast::TSEnumMemberName::Identifier(i) => i.name.to_string(),
                            ast::TSEnumMemberName::String(s) | ast::TSEnumMemberName::ComputedString(s) => {
                                s.value.display().to_string()
                            }
                            ast::TSEnumMemberName::ComputedTemplateString(t) => self.text(t.span),
                        };
                        (name, m.initializer.as_ref().map(|i| self.text(i.span())))
                    })
                    .collect();
                self.push(
                    f,
                    e.id.name.to_string(),
                    DeclKind::Enum {
                        members,
                        is_const: e.r#const,
                    },
                    e.id.span,
                    exported,
                    false,
                );
            }
            ast::Declaration::TSNamespaceDeclaration(n) => {
                let body = self.namespace_body(&n.body);
                self.push(
                    f,
                    n.id.name.to_string(),
                    DeclKind::Namespace(Box::new(body)),
                    n.id.span,
                    exported,
                    false,
                );
            }
            ast::Declaration::TSExternalModuleDeclaration(m) => {
                let body = m.body.as_ref().map(|b| self.block(&b.body)).unwrap_or_default();
                f.ambient_modules.push((m.id.value.display().to_string(), body));
            }
            ast::Declaration::TSGlobalDeclaration(g) => {
                let body = self.block(&g.body.body);
                f.ambient_modules.push(("<global>".to_string(), body));
            }
            ast::Declaration::TSImportEqualsDeclaration(i) => {
                if let ast::TSModuleReference::ExternalModuleReference(r) = &i.module_reference {
                    f.is_module = true;
                    f.imports.push(Import {
                        local: i.id.name.to_string(),
                        spec: r.expression.value.display().to_string(),
                        imported: Imported::Require,
                    });
                }
            }
        }
    }

    fn namespace_body(&self, b: &ast::TSNamespaceDeclarationBody<'_>) -> TsFile {
        match b {
            ast::TSNamespaceDeclarationBody::TSModuleBlock(block) => {
                let mut f = self.block(&block.body);
                // Declaration files are ambient: namespace members are exported implicitly unless the body has
                // export statements (`export { ... }`), which then list what is visible.
                if f.exports.is_empty() {
                    for d in &mut f.decls {
                        d.exported = true;
                    }
                }
                f
            }
            ast::TSNamespaceDeclarationBody::TSNamespaceDeclaration(inner) => {
                // `namespace A.B { }` -> A contains exported namespace B.
                let mut f = TsFile::default();
                let body = self.namespace_body(&inner.body);
                self.push(
                    &mut f,
                    inner.id.name.to_string(),
                    DeclKind::Namespace(Box::new(body)),
                    inner.id.span,
                    true,
                    false,
                );
                f
            }
        }
    }

    fn stmt(&self, s: &ast::Statement<'_>, f: &mut TsFile) {
        match s {
            ast::Statement::ImportDeclaration(i) => {
                f.is_module = true;
                let spec = i.source.value.display().to_string();
                for sp in i.specifiers.iter().flatten() {
                    match sp {
                        ast::ImportDeclarationSpecifier::ImportSpecifier(x) => f.imports.push(Import {
                            local: x.local.name.to_string(),
                            spec: spec.clone(),
                            imported: Imported::Named(export_name(&x.imported)),
                        }),
                        ast::ImportDeclarationSpecifier::ImportDefaultSpecifier(x) => f.imports.push(Import {
                            local: x.local.name.to_string(),
                            spec: spec.clone(),
                            imported: Imported::Default,
                        }),
                        ast::ImportDeclarationSpecifier::ImportNamespaceSpecifier(x) => f.imports.push(Import {
                            local: x.local.name.to_string(),
                            spec: spec.clone(),
                            imported: Imported::Namespace,
                        }),
                    }
                }
            }
            ast::Statement::ExportAllDeclaration(e) => {
                f.is_module = true;
                let spec = e.source.value.display().to_string();
                let line = self.pos(e.span).0;
                match &e.exported {
                    Some(n) => f.exports.push(Export {
                        exported: export_name(n),
                        what: ExportWhat::StarAs { spec },
                        line,
                    }),
                    None => f.exports.push(Export {
                        exported: "*".into(),
                        what: ExportWhat::Star { spec },
                        line,
                    }),
                }
            }
            ast::Statement::ExportDeclaration(e) => {
                f.is_module = true;
                self.declaration(&e.declaration, f, true);
            }
            ast::Statement::ExportNamedDeclaration(e) => {
                f.is_module = true;
                let line = self.pos(e.span).0;
                for sp in &e.specifiers {
                    f.exports.push(Export {
                        exported: export_name(&sp.exported),
                        what: ExportWhat::Local(export_name(&sp.local)),
                        line,
                    });
                }
            }
            ast::Statement::ExportFromDeclaration(e) => {
                f.is_module = true;
                let line = self.pos(e.span).0;
                let spec = e.source.value.display().to_string();
                for sp in &e.specifiers {
                    f.exports.push(Export {
                        exported: export_name(&sp.exported),
                        what: ExportWhat::From {
                            spec: spec.clone(),
                            name: export_name(&sp.local),
                        },
                        line,
                    });
                }
            }
            ast::Statement::ExportDefaultDeclaration(e) => {
                f.is_module = true;
                let line = self.pos(e.span).0;
                match &e.declaration {
                    ast::ExportDefaultDeclarationKind::FunctionDeclaration(func) => {
                        let sig = self.func_sig(func);
                        let name = func.id.as_ref().map_or("default".to_string(), |i| i.name.to_string());
                        self.push(
                            f,
                            name.clone(),
                            DeclKind::Function(sig),
                            e.span,
                            name == "default",
                            name == "default",
                        );
                        if name != "default" {
                            f.exports.push(Export {
                                exported: "default".into(),
                                what: ExportWhat::Local(name),
                                line,
                            });
                        }
                    }
                    ast::ExportDefaultDeclarationKind::ClassDeclaration(c) => {
                        let cs = self.class(c);
                        let name = c.id.as_ref().map_or("default".to_string(), |i| i.name.to_string());
                        self.push(
                            f,
                            name.clone(),
                            DeclKind::Class(cs),
                            e.span,
                            name == "default",
                            name == "default",
                        );
                        if name != "default" {
                            f.exports.push(Export {
                                exported: "default".into(),
                                what: ExportWhat::Local(name),
                                line,
                            });
                        }
                    }
                    ast::ExportDefaultDeclarationKind::TSInterfaceDeclaration(i) => {
                        let name = i.id.name.to_string();
                        self.declaration_iface(i, f);
                        f.exports.push(Export {
                            exported: "default".into(),
                            what: ExportWhat::Local(name),
                            line,
                        });
                    }
                    other => {
                        if let Some(ast::Expression::Identifier(id)) = other.as_expression() {
                            f.exports.push(Export {
                                exported: "default".into(),
                                what: ExportWhat::Local(id.name.to_string()),
                                line,
                            });
                        } else {
                            self.push(
                                f,
                                "default".into(),
                                DeclKind::Var {
                                    ty: Some(TType::Opaque(self.text(e.span))),
                                    is_const: true,
                                },
                                e.span,
                                true,
                                true,
                            );
                        }
                    }
                }
            }
            ast::Statement::TSExportAssignment(e) => {
                f.is_module = true;
                if let ast::Expression::Identifier(id) = &e.expression {
                    f.export_assign = Some(id.name.to_string());
                }
            }
            ast::Statement::TSNamespaceExportDeclaration(_) => {}
            other => {
                if let Some(d) = other.as_declaration() {
                    self.declaration(d, f, false);
                }
            }
        }
    }

    fn declaration_iface(&self, i: &ast::TSInterfaceDeclaration<'_>, f: &mut TsFile) {
        let kind = DeclKind::Interface(IfaceSyn {
            tparams: self.tparams(i.type_parameters.as_deref()),
            extends: Vec::new(),
            members: i.body.body.iter().filter_map(|m| self.signature(m)).collect(),
        });
        self.push(f, i.id.name.to_string(), kind, i.id.span, false, false);
    }

    fn tparams(&self, tp: Option<&ast::TSTypeParameterDeclaration<'_>>) -> Vec<TParam> {
        tp.map(|d| {
            d.params
                .iter()
                .map(|p| TParam {
                    name: p.name.name.to_string(),
                    constraint: p.constraint.as_ref().map(|c| self.ty(c)),
                    has_default: p.default.is_some(),
                })
                .collect()
        })
        .unwrap_or_default()
    }

    fn params(&self, ps: &ast::FormalParameters<'_>) -> Vec<PSyn> {
        let mut out: Vec<PSyn> = ps
            .items
            .iter()
            .enumerate()
            .map(|(i, p)| PSyn {
                name: ident_of(&p.pattern, i),
                optional: p.optional || p.initializer.is_some(),
                rest: false,
                ty: p.type_annotation.as_ref().map(|t| self.ty(&t.type_annotation)),
            })
            .collect();
        if let Some(r) = &ps.rest {
            out.push(PSyn {
                name: ident_of(&r.rest.argument, out.len()),
                optional: true,
                rest: true,
                ty: r.type_annotation.as_ref().map(|t| self.ty(&t.type_annotation)),
            });
        }
        out
    }

    fn func_sig(&self, func: &ast::Function<'_>) -> FnSig {
        FnSig {
            tparams: self.tparams(func.type_parameters.as_deref()),
            params: self.params(&func.params),
            ret: func.return_type.as_ref().map(|t| self.ty(&t.type_annotation)),
            line: self.pos(func.span).0,
        }
    }

    fn class(&self, c: &ast::Class<'_>) -> ClassSyn {
        let mut members = Vec::new();
        for el in &c.body.body {
            let (line, col) = self.pos(el.span());
            let m = match el {
                ast::ClassElement::MethodDefinition(m) => {
                    let private = matches!(m.accessibility, Some(ast::TSAccessibility::Private));
                    match m.kind {
                        ast::MethodDefinitionKind::Constructor => Some(MemberSyn::Ctor {
                            sig: self.func_sig(&m.value),
                            restricted: m
                                .accessibility
                                .is_some_and(|a| !matches!(a, ast::TSAccessibility::Public)),
                        }),
                        ast::MethodDefinitionKind::Method => key_name(&m.key).map(|(name, hash)| MemberSyn::Method {
                            name,
                            is_static: m.r#static,
                            optional: m.optional,
                            private: private || hash,
                            sig: self.func_sig(&m.value),
                        }),
                        ast::MethodDefinitionKind::Get | ast::MethodDefinitionKind::Set => {
                            key_name(&m.key).map(|(name, hash)| {
                                let getter = matches!(m.kind, ast::MethodDefinitionKind::Get);
                                MemberSyn::Prop {
                                    name,
                                    is_static: m.r#static,
                                    optional: false,
                                    readonly: getter,
                                    private: private || hash,
                                    ty: if getter {
                                        m.value.return_type.as_ref().map(|t| self.ty(&t.type_annotation))
                                    } else {
                                        m.value.params.items.first().and_then(|p| {
                                            p.type_annotation.as_ref().map(|t| self.ty(&t.type_annotation))
                                        })
                                    },
                                    getter,
                                    setter: !getter,
                                }
                            })
                        }
                    }
                }
                ast::ClassElement::PropertyDefinition(p) => key_name(&p.key).map(|(name, hash)| MemberSyn::Prop {
                    name,
                    is_static: p.r#static,
                    optional: p.optional,
                    readonly: p.readonly,
                    private: hash || matches!(p.accessibility, Some(ast::TSAccessibility::Private)),
                    ty: p.type_annotation.as_ref().map(|t| self.ty(&t.type_annotation)),
                    getter: false,
                    setter: false,
                }),
                ast::ClassElement::AccessorProperty(p) => key_name(&p.key).map(|(name, hash)| MemberSyn::Prop {
                    name,
                    is_static: p.r#static,
                    optional: false,
                    readonly: false,
                    private: hash || matches!(p.accessibility, Some(ast::TSAccessibility::Private)),
                    ty: p.type_annotation.as_ref().map(|t| self.ty(&t.type_annotation)),
                    getter: false,
                    setter: false,
                }),
                ast::ClassElement::TSIndexSignature(ix) => Some(MemberSyn::Index {
                    readonly: ix.readonly,
                    key: self.ty(&ix.parameter.type_annotation.type_annotation),
                    value: self.ty(&ix.type_annotation.type_annotation),
                }),
                ast::ClassElement::StaticBlock(_) => None,
            };
            if let Some(m) = m {
                members.push((m, line, col));
            }
        }
        ClassSyn {
            tparams: self.tparams(c.type_parameters.as_deref()),
            extends: c.heritage.as_ref().map(|h| TType::Ref {
                name: self.expr_name(&h.expression),
                args: h
                    .type_arguments
                    .as_ref()
                    .map(|a| a.params.iter().map(|p| self.ty(p)).collect())
                    .unwrap_or_default(),
            }),
            implements: c
                .implements
                .iter()
                .map(|i| TType::Ref {
                    name: self.type_name(&i.expression),
                    args: i
                        .type_arguments
                        .as_ref()
                        .map(|a| a.params.iter().map(|p| self.ty(p)).collect())
                        .unwrap_or_default(),
                })
                .collect(),
            is_abstract: c.r#abstract,
            members,
        }
    }

    fn expr_name(&self, e: &ast::Expression<'_>) -> Vec<String> {
        match e {
            ast::Expression::Identifier(i) => vec![i.name.to_string()],
            ast::Expression::StaticMemberExpression(m) => {
                let mut v = self.expr_name(&m.object);
                v.push(m.property.name.to_string());
                v
            }
            other => vec![self.text(other.span())],
        }
    }

    fn type_name(&self, n: &ast::TSTypeName<'_>) -> Vec<String> {
        match n {
            ast::TSTypeName::IdentifierReference(i) => vec![i.name.to_string()],
            ast::TSTypeName::QualifiedName(q) => {
                let mut v = self.type_name(&q.left);
                v.push(q.right.name.to_string());
                v
            }
            ast::TSTypeName::ThisExpression(_) => vec!["this".into()],
        }
    }

    fn signature(&self, m: &ast::TSSignature<'_>) -> Option<(MemberSyn, u32, u32)> {
        let (line, col) = self.pos(m.span());
        let out = match m {
            ast::TSSignature::TSPropertySignature(p) => key_name(&p.key).map(|(name, _)| MemberSyn::Prop {
                name,
                is_static: false,
                optional: p.optional,
                readonly: p.readonly,
                private: false,
                ty: p.type_annotation.as_ref().map(|t| self.ty(&t.type_annotation)),
                getter: false,
                setter: false,
            }),
            ast::TSSignature::TSMethodSignature(ms) => key_name(&ms.key).map(|(name, _)| {
                let sig = FnSig {
                    tparams: self.tparams(ms.type_parameters.as_deref()),
                    params: self.params(&ms.params),
                    ret: ms.return_type.as_ref().map(|t| self.ty(&t.type_annotation)),
                    line,
                };
                match ms.kind {
                    ast::TSMethodSignatureKind::Method => MemberSyn::Method {
                        name,
                        is_static: false,
                        optional: ms.optional,
                        private: false,
                        sig,
                    },
                    ast::TSMethodSignatureKind::Get => MemberSyn::Prop {
                        name,
                        is_static: false,
                        optional: ms.optional,
                        readonly: true,
                        private: false,
                        ty: sig.ret,
                        getter: true,
                        setter: false,
                    },
                    ast::TSMethodSignatureKind::Set => MemberSyn::Prop {
                        name,
                        is_static: false,
                        optional: ms.optional,
                        readonly: false,
                        private: false,
                        ty: sig.params.first().and_then(|p| p.ty.clone()),
                        getter: false,
                        setter: true,
                    },
                }
            }),
            ast::TSSignature::TSCallSignatureDeclaration(c) => Some(MemberSyn::Call(FnSig {
                tparams: self.tparams(c.type_parameters.as_deref()),
                params: self.params(&c.params),
                ret: c.return_type.as_ref().map(|t| self.ty(&t.type_annotation)),
                line,
            })),
            ast::TSSignature::TSConstructSignatureDeclaration(c) => Some(MemberSyn::New(FnSig {
                tparams: self.tparams(c.type_parameters.as_deref()),
                params: self.params(&c.params),
                ret: c.return_type.as_ref().map(|t| self.ty(&t.type_annotation)),
                line,
            })),
            ast::TSSignature::TSIndexSignature(ix) => Some(MemberSyn::Index {
                readonly: ix.readonly,
                key: self.ty(&ix.parameter.type_annotation.type_annotation),
                value: self.ty(&ix.type_annotation.type_annotation),
            }),
        };
        out.map(|o| (o, line, col))
    }

    fn ty(&self, t: &ast::TSType<'_>) -> TType {
        match t {
            ast::TSType::TSAnyKeyword(_) => TType::Keyword("any"),
            ast::TSType::TSBigIntKeyword(_) => TType::Keyword("bigint"),
            ast::TSType::TSBooleanKeyword(_) => TType::Keyword("boolean"),
            ast::TSType::TSNeverKeyword(_) => TType::Keyword("never"),
            ast::TSType::TSNullKeyword(_) => TType::Keyword("null"),
            ast::TSType::TSNumberKeyword(_) => TType::Keyword("number"),
            ast::TSType::TSObjectKeyword(_) => TType::Keyword("object"),
            ast::TSType::TSStringKeyword(_) => TType::Keyword("string"),
            ast::TSType::TSSymbolKeyword(_) => TType::Keyword("symbol"),
            ast::TSType::TSUndefinedKeyword(_) => TType::Keyword("undefined"),
            ast::TSType::TSUnknownKeyword(_) => TType::Keyword("unknown"),
            ast::TSType::TSVoidKeyword(_) => TType::Keyword("void"),
            ast::TSType::TSArrayType(a) => TType::Array(Box::new(self.ty(&a.element_type))),
            ast::TSType::TSUnionType(u) => TType::Union(u.types.iter().map(|x| self.ty(x)).collect()),
            ast::TSType::TSIntersectionType(u) => TType::Inter(u.types.iter().map(|x| self.ty(x)).collect()),
            ast::TSType::TSParenthesizedType(p) => self.ty(&p.type_annotation),
            ast::TSType::TSTypeReference(r) => TType::Ref {
                name: self.type_name(&r.type_name),
                args: r
                    .type_arguments
                    .as_ref()
                    .map(|a| a.params.iter().map(|p| self.ty(p)).collect())
                    .unwrap_or_default(),
            },
            ast::TSType::TSLiteralType(l) => match &l.literal {
                ast::TSLiteral::StringLiteral(s) => TType::Lit(LitSyn::Str(s.value.display().to_string())),
                ast::TSLiteral::NumericLiteral(n) => TType::Lit(LitSyn::Num(n.value.to_string())),
                ast::TSLiteral::BooleanLiteral(b) => TType::Lit(LitSyn::Bool(b.value)),
                ast::TSLiteral::BigIntLiteral(b) => TType::Lit(LitSyn::BigInt(self.text(b.span))),
                _ => TType::Opaque(self.text(l.span)),
            },
            ast::TSType::TSTupleType(tu) => TType::Tuple(
                tu.element_types
                    .iter()
                    .map(|e| match e {
                        ast::TSTupleElement::TSOptionalType(o) => TupleSyn {
                            ty: self.ty(&o.type_annotation),
                            optional: true,
                            rest: false,
                        },
                        ast::TSTupleElement::TSRestType(r) => TupleSyn {
                            ty: self.ty(&r.type_annotation),
                            optional: false,
                            rest: true,
                        },
                        ast::TSTupleElement::TSNamedTupleMember(n) => TupleSyn {
                            ty: self.tuple_elem(&n.element_type),
                            optional: n.optional,
                            rest: false,
                        },
                        other => TupleSyn {
                            ty: other
                                .as_ts_type()
                                .map(|t| self.ty(t))
                                .unwrap_or(TType::Opaque(self.text(other.span()))),
                            optional: false,
                            rest: false,
                        },
                    })
                    .collect(),
            ),
            ast::TSType::TSFunctionType(fun) => TType::Fn {
                sig: Box::new(FnSig {
                    tparams: self.tparams(fun.type_parameters.as_deref()),
                    params: self.params(&fun.params),
                    ret: Some(self.ty(&fun.return_type.type_annotation)),
                    line: self.pos(fun.span).0,
                }),
                ctor: false,
            },
            ast::TSType::TSConstructorType(fun) => TType::Fn {
                sig: Box::new(FnSig {
                    tparams: self.tparams(fun.type_parameters.as_deref()),
                    params: self.params(&fun.params),
                    ret: Some(self.ty(&fun.return_type.type_annotation)),
                    line: self.pos(fun.span).0,
                }),
                ctor: true,
            },
            ast::TSType::TSTypeLiteral(l) => {
                TType::Object(l.members.iter().filter_map(|m| self.signature(m)).collect())
            }
            ast::TSType::TSTypeOperatorType(op) => match (op.operator, &op.type_annotation) {
                (ast::TSTypeOperatorOperator::Readonly, ast::TSType::TSArrayType(a)) => {
                    TType::ReadonlyArray(Box::new(self.ty(&a.element_type)))
                }
                (ast::TSTypeOperatorOperator::Readonly, inner) => self.ty(inner),
                _ => TType::Opaque(self.text(op.span)),
            },
            ast::TSType::TSTypePredicate(_) => TType::Keyword("boolean"),
            other => TType::Opaque(self.text(other.span())),
        }
    }

    fn tuple_elem(&self, e: &ast::TSTupleElement<'_>) -> TType {
        match e {
            ast::TSTupleElement::TSOptionalType(o) => self.ty(&o.type_annotation),
            ast::TSTupleElement::TSRestType(r) => self.ty(&r.type_annotation),
            other => other
                .as_ts_type()
                .map(|t| self.ty(t))
                .unwrap_or(TType::Opaque(self.text(other.span()))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_declaration_file_shapes() {
        let src = r#"/// <reference path="./globals.d.ts" />
import { A } from "./a";
import type * as B from "./b";
export declare function f(a: string, b?: number, ...rest: boolean[]): A;
export declare function f(a: number): void;
export interface Opts<T = string> { readonly name: string; size?: number; run(x: T): void; [k: string]: unknown }
export declare class K<T> extends Base<T> implements I { constructor(x: number); private secret; static make(): K<string>; get v(): number; }
export type U = "a" | "b" | readonly string[];
export declare enum E { X = 1, Y }
export { A as Alias };
export * from "./star";
export * as ns from "./ns";
declare const local: number;
export default local;
declare namespace N { const inner: string; }
declare module "ambient" { export function g(): void; }
"#;
        let f = parse(src, "index.d.ts");
        assert!(f.errors.is_empty(), "{:?}", f.errors);
        assert!(f.is_module);
        assert_eq!(f.references, vec!["./globals.d.ts".to_string()]);
        assert_eq!(f.imports.len(), 2);
        let names: Vec<&str> = f.decls.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(names, ["f", "f", "Opts", "K", "U", "E", "local", "N"]);
        assert_eq!(f.exports.len(), 4);
        assert_eq!(f.ambient_modules[0].0, "ambient");
        match &f.decls[0].kind {
            DeclKind::Function(s) => {
                assert_eq!(s.params.len(), 3);
                assert!(s.params[1].optional && s.params[2].rest);
            }
            other => panic!("{other:?}"),
        }
        match &f.decls[3].kind {
            DeclKind::Class(c) => {
                assert!(c.extends.is_some());
                assert!(
                    c.members
                        .iter()
                        .any(|(m, _, _)| matches!(m, MemberSyn::Prop { name, private: true, .. } if name == "secret"))
                );
            }
            other => panic!("{other:?}"),
        }
        match &f.decls[7].kind {
            DeclKind::Namespace(n) => assert!(n.decls[0].exported, "ambient namespace members are exported"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn deep_nesting_is_refused() {
        let src = format!("export type T = {}string{};", "Array<".repeat(400), ">".repeat(400));
        let f = parse(&src, "x.d.ts");
        assert!(f.errors[0].contains("nesting"));
    }
}
