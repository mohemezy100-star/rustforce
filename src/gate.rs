use crate::{config::CompressionConfig, finding, report::{Finding, Severity}};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use syn::{spanned::Spanned, visit::{self, Visit}, Meta};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Budget {
    pub parsed: bool, pub parse_error: Option<String>, pub code_lines: usize,
    pub items: usize, pub unsafe_items: usize, pub functions: Vec<FnMetric>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FnMetric {
    pub name: String, pub line: usize, pub lines: usize,
    pub cyclomatic: u32, pub nesting: usize, pub wrapper: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateReport {
    pub file: String, pub before_lines: Option<usize>, pub after_lines: usize,
    pub ceiling: usize, pub ratio: Option<f64>, pub findings: Vec<Finding>, pub passed: bool,
}

#[derive(Default)]
struct Metrics {
    items: usize, unsafe_items: usize, functions: Vec<FnMetric>, stack: Vec<Frame>,
    findings: Vec<(String, String, usize)>, trait_impl: bool,
}
struct Frame { name: String, start: usize, end: usize, cyclo: u32, depth: usize, max_depth: usize, wrapper: bool }

fn cfg_test(attrs: &[syn::Attribute]) -> bool {
    fn required_test(meta: &Meta) -> bool {
        match meta {
            Meta::Path(p) => p.is_ident("test"),
            Meta::List(l) if l.path.is_ident("all") => l.parse_args_with(
                syn::punctuated::Punctuated::<Meta, syn::Token![,]>::parse_terminated)
                .map(|items| items.iter().any(required_test)).unwrap_or(false),
            _ => false,
        }
    }
    attrs.iter().any(|a| a.path().is_ident("test") || (a.path().is_ident("cfg")
        && a.parse_args::<Meta>().map(|m| required_test(&m)).unwrap_or(false)))
}
fn is_unit(sig: &syn::Signature) -> bool {
    matches!(&sig.output, syn::ReturnType::Default)
        || matches!(&sig.output, syn::ReturnType::Type(_, t) if matches!(&**t, syn::Type::Tuple(x) if x.elems.is_empty()))
}
fn wrapper(block: &syn::Block, sig: &syn::Signature) -> bool {
    if block.stmts.len() != 1 { return false; }
    let syn::Stmt::Expr(syn::Expr::Call(call), None) = &block.stmts[0] else { return false; };
    let params: Vec<_> = sig.inputs.iter().filter_map(|arg| match arg {
        syn::FnArg::Typed(p) => match &*p.pat { syn::Pat::Ident(x) => Some(x.ident.to_string()), _ => None },
        syn::FnArg::Receiver(_) => None,
    }).collect();
    !params.is_empty() && call.args.len() == params.len() && call.args.iter().zip(params.iter())
        .all(|(arg, name)| matches!(arg, syn::Expr::Path(p) if p.path.is_ident(name.as_str())))
}
fn has_unsafe(tokens: proc_macro2::TokenStream) -> bool {
    tokens.into_iter().any(|t| match t {
        proc_macro2::TokenTree::Ident(i) => i == "unsafe",
        proc_macro2::TokenTree::Group(g) => has_unsafe(g.stream()),
        _ => false,
    })
}
impl Metrics {
    fn push(&mut self, name: String, span: proc_macro2::Span, is_wrapper: bool) {
        self.stack.push(Frame { name, start: span.start().line, end: span.end().line,
            cyclo: 1, depth: 0, max_depth: 0, wrapper: is_wrapper });
    }
    fn scan_block(&mut self, block: &syn::Block, unit: bool) {
        if let Some(syn::Stmt::Expr(syn::Expr::Return(_), _)) = block.stmts.last() {
            self.findings.push(("RF553".into(), "tail return; use the expression".into(),
                block.stmts.last().map(|s| s.span().start().line).unwrap_or(0)));
        }
        if let Some(syn::Stmt::Expr(syn::Expr::If(i), _)) = block.stmts.last() {
            let returns = |b: &syn::Block| matches!(b.stmts.as_slice(),
                [syn::Stmt::Expr(syn::Expr::Return(r), _)] if r.expr.is_some());
            if let Some((_, e)) = &i.else_branch {
                if let syn::Expr::Block(b) = &**e {
                    if returns(&i.then_branch) && returns(&b.block) {
                        self.findings.push(("RF550".into(), "if/else returns; use an expression".into(), i.span().start().line));
                    }
                }
            }
        }
        if unit {
            if let Some(syn::Stmt::Local(local)) = block.stmts.last() {
                if let syn::Pat::Ident(id) = &local.pat {
                    if !id.ident.to_string().starts_with('_') && local.init.is_some() {
                        self.findings.push(("RF551".into(), format!("unused tail binding {}", id.ident), local.span().start().line));
                    }
                }
            }
        }
    }
}
impl<'ast> Visit<'ast> for Metrics {
    fn visit_item_fn(&mut self, i: &'ast syn::ItemFn) {
        if cfg_test(&i.attrs) { return; }
        self.unsafe_items += if matches!(&i.sig.safety, syn::Safety::Unsafe(_)) { 1 } else { 0 };
        self.items += 1;
        self.push(i.sig.ident.to_string(), i.span(), wrapper(&i.block, &i.sig));
        self.scan_block(&i.block, is_unit(&i.sig));
        visit::visit_item_fn(self, i);
        if let Some(f) = self.stack.pop() {
            self.functions.push(FnMetric { name: f.name, line: f.start,
                lines: f.end.saturating_sub(f.start) + 1, cyclomatic: f.cyclo,
                nesting: f.max_depth.saturating_sub(1), wrapper: f.wrapper });
        }
    }
    fn visit_impl_item_fn(&mut self, i: &'ast syn::ImplItemFn) {
        if cfg_test(&i.attrs) { return; }
        self.unsafe_items += if matches!(&i.sig.safety, syn::Safety::Unsafe(_)) { 1 } else { 0 };
        self.items += 1;
        self.push(i.sig.ident.to_string(), i.span(), !self.trait_impl && wrapper(&i.block, &i.sig));
        self.scan_block(&i.block, is_unit(&i.sig));
        visit::visit_impl_item_fn(self, i);
        if let Some(f) = self.stack.pop() {
            self.functions.push(FnMetric { name: f.name, line: f.start,
                lines: f.end.saturating_sub(f.start) + 1, cyclomatic: f.cyclo,
                nesting: f.max_depth.saturating_sub(1), wrapper: f.wrapper });
        }
    }
    fn visit_trait_item_fn(&mut self, i: &'ast syn::TraitItemFn) {
        self.unsafe_items += if matches!(&i.sig.safety, syn::Safety::Unsafe(_)) { 1 } else { 0 };
        visit::visit_trait_item_fn(self, i);
    }
    fn visit_item_impl(&mut self, i: &'ast syn::ItemImpl) {
        self.unsafe_items += if i.unsafety.is_some() { 1 } else { 0 };
        self.items += 1;
        let old = self.trait_impl; self.trait_impl = i.trait_.is_some();
        visit::visit_item_impl(self, i); self.trait_impl = old;
    }
    fn visit_item_trait(&mut self, i: &'ast syn::ItemTrait) {
        self.unsafe_items += if i.unsafety.is_some() { 1 } else { 0 };
        self.items += 1; visit::visit_item_trait(self, i);
    }
    fn visit_item_foreign_mod(&mut self, i: &'ast syn::ItemForeignMod) {
        self.unsafe_items += if i.unsafety.is_some() { 1 } else { 0 };
        visit::visit_item_foreign_mod(self, i);
    }
    fn visit_expr_unsafe(&mut self, i: &'ast syn::ExprUnsafe) {
        self.unsafe_items += 1; visit::visit_expr_unsafe(self, i);
    }
    fn visit_macro(&mut self, i: &'ast syn::Macro) {
        if has_unsafe(i.tokens.clone()) { self.unsafe_items += 1; }
    }
    fn visit_item_struct(&mut self, _: &'ast syn::ItemStruct) { self.items += 1; }
    fn visit_item_enum(&mut self, _: &'ast syn::ItemEnum) { self.items += 1; }
    fn visit_item_const(&mut self, _: &'ast syn::ItemConst) { self.items += 1; }
    fn visit_item_static(&mut self, _: &'ast syn::ItemStatic) { self.items += 1; }
    fn visit_item_type(&mut self, _: &'ast syn::ItemType) { self.items += 1; }
    fn visit_item_macro(&mut self, i: &'ast syn::ItemMacro) {
        self.items += 1; visit::visit_item_macro(self, i);
    }
    fn visit_item_mod(&mut self, i: &'ast syn::ItemMod) {
        if cfg_test(&i.attrs) { return; }
        self.items += 1; visit::visit_item_mod(self, i);
    }
    fn visit_block(&mut self, b: &'ast syn::Block) {
        if let Some(f) = self.stack.last_mut() { f.depth += 1; f.max_depth = f.max_depth.max(f.depth); }
        visit::visit_block(self, b);
        if let Some(f) = self.stack.last_mut() { f.depth -= 1; }
    }
    fn visit_expr(&mut self, e: &'ast syn::Expr) {
        let inc = match e {
            syn::Expr::If(_) | syn::Expr::While(_) | syn::Expr::ForLoop(_) | syn::Expr::Loop(_) | syn::Expr::Try(_) => 1,
            syn::Expr::Match(m) => m.arms.len().saturating_sub(1) as u32,
            syn::Expr::Binary(b) if matches!(&b.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) => 1,
            syn::Expr::MethodCall(m) if m.method == "clone" && matches!(&*m.receiver,
                syn::Expr::Call(_) | syn::Expr::MethodCall(_) | syn::Expr::Lit(_) | syn::Expr::Array(_) | syn::Expr::Struct(_)) => {
                    self.findings.push(("RF552".into(), "clone on a temporary".into(), m.span().start().line)); 0
                }
            _ => 0,
        };
        if let Some(f) = self.stack.last_mut() { f.cyclo += inc; }
        visit::visit_expr(self, e);
    }
}

pub fn analyze(source: &str) -> Budget {
    let code_lines = source.lines().filter(|l| { let s = l.trim(); !s.is_empty() && !s.starts_with("//") }).count();
    match syn::parse_file(source) {
        Ok(file) => {
            let mut m = Metrics::default(); m.visit_file(&file);
            Budget { parsed: true, parse_error: None, code_lines, items: m.items,
                unsafe_items: m.unsafe_items, functions: m.functions }
        }
        Err(e) => Budget { parsed: false, parse_error: Some(e.to_string()), code_lines, ..Default::default() },
    }
}
fn extras(source: &str) -> Vec<(String, String, usize)> {
    let Ok(file) = syn::parse_file(source) else { return Vec::new(); };
    let mut m = Metrics::default(); m.visit_file(&file); m.findings
}
fn structural(file: &str, b: &Budget, cfg: &CompressionConfig, max_unsafe: usize,
    extra: &[(String, String, usize)]) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(e) = &b.parse_error { out.push(finding!("RF505", Error, format!("Rust parse failed: {e}")).at(file, None)); }
    if b.unsafe_items > max_unsafe { out.push(finding!("RF520", Error,
        format!("{} unsafe construct(s), maximum {max_unsafe}", b.unsafe_items)).at(file, None)); }
    for f in &b.functions {
        if f.lines > cfg.max_fn_lines { out.push(finding!("RF510", Error,
            format!("{} is {} lines (max {})", f.name, f.lines, cfg.max_fn_lines)).at(file, Some(f.line))); }
        if f.cyclomatic > cfg.max_cyclomatic { out.push(finding!("RF511", Error,
            format!("{} cyclomatic complexity {} (max {})", f.name, f.cyclomatic, cfg.max_cyclomatic)).at(file, Some(f.line))); }
        if f.nesting > cfg.max_nesting { out.push(finding!("RF512", Error,
            format!("{} nesting {} (max {})", f.name, f.nesting, cfg.max_nesting)).at(file, Some(f.line))); }
        if f.wrapper { out.push(finding!("RF513", Error, format!("{} is a pass-through wrapper", f.name)).at(file, Some(f.line))); }
    }
    for (rule, message, line) in extra {
        let severity = if rule == "RF552" { Severity::Warning } else { Severity::Error };
        out.push(Finding::new(rule, severity, message).at(file, Some(*line)));
    }
    out
}
pub fn check(file: &str, before: Option<&str>, after: &str, cfg: &CompressionConfig, max_unsafe: usize) -> GateReport {
    let b = analyze(after); let old = before.map(analyze);
    let base = old.as_ref().map_or(0, |x| x.code_lines);
    let added = b.items.saturating_sub(old.as_ref().map_or(0, |x| x.items));
    let ceiling = match old.as_ref() {
        Some(_) => ((base as f64 * (1.0 - cfg.min_compression_ratio)).ceil() as usize)
            .max(cfg.min_lines_for_ratio) + added * cfg.max_lines_per_item,
        None => (b.items.max(1) * cfg.max_lines_per_item).max(cfg.min_lines_for_ratio),
    };
    let mut findings = structural(file, &b, cfg, max_unsafe, &extras(after));
    if cfg.enforce && b.parsed && b.code_lines > ceiling {
        let rule = if before.is_some() { "RF500" } else { "RF501" };
        findings.push(finding!(rule, Error, format!("{} code lines exceed budget {ceiling}", b.code_lines))
            .at(file, None).ev(format!("remove at least {} lines", b.code_lines - ceiling)));
    }
    let passed = !findings.iter().any(|f| f.severity == Severity::Error);
    GateReport { file: file.into(), before_lines: old.map(|x| x.code_lines), after_lines: b.code_lines,
        ceiling, ratio: before.map(|_| b.code_lines as f64 / base.max(1) as f64), findings, passed }
}

pub fn scan_project(root: &Path, cfg: &CompressionConfig, max_unsafe: usize, ignore: &[String]) -> anyhow::Result<Vec<Finding>> {
    let mut out = Vec::new();
    for path in crate::inspect::source_files(root, ignore)? {
        if crate::util::is_test_path(&path) { continue; }
        let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy().into_owned();
        match crate::security::safe_read(root, Some(root), &path) {
            Ok(text) => {
                out.extend(structural(&rel, &analyze(&text), cfg, max_unsafe, &extras(&text)));
                out.extend(crate::security::scan_text(&rel, &text));
            }
            Err(e) => out.push(finding!("RF113", Error, format!("cannot read {rel}: {e}"))),
        }
    }
    Ok(out)
}
pub fn scan_files(root: &Path, paths: &[PathBuf], cfg: &CompressionConfig, max_unsafe: usize, ignore: &[String]) -> anyhow::Result<Vec<Finding>> {
    let mut out = Vec::new();
    for path in paths {
        if !path.extension().is_some_and(|x| x == "rs") { continue; }
        let rel = if path.is_absolute() { path.strip_prefix(root).unwrap_or(path).to_path_buf() } else { path.clone() };
        let name = rel.to_string_lossy().replace('\\', "/");
        if ignore.iter().any(|p| name == p.trim_matches('/') || name.starts_with(&format!("{}/", p.trim_matches('/'))))
            || crate::util::is_test_path(&rel) { continue; }
        match crate::security::safe_read(root, None, path) {
            Ok(text) => {
                out.extend(structural(&name, &analyze(&text), cfg, max_unsafe, &extras(&text)));
                out.extend(crate::security::scan_text(&name, &text));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
                out.push(finding!("RF116", Error, format!("scan target does not exist: {}", path.display()))),
            Err(e) => out.push(finding!("RF113", Error, format!("cannot scan {}: {e}", path.display()))),
        }
    }
    Ok(out)
}
pub fn scan_git_index(root: &Path, paths: &[PathBuf], cfg: &CompressionConfig, max_unsafe: usize, ignore: &[String]) -> anyhow::Result<Vec<Finding>> {
    let mut out = Vec::new();
    for path in paths {
        let rel = if path.is_absolute() {
            match path.strip_prefix(root) {
                Ok(p) => p.to_path_buf(),
                Err(_) => { out.push(finding!("RF115", Error, format!("index path outside root: {}", path.display()))); continue; }
            }
        } else { path.clone() };
        if rel.components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
            out.push(finding!("RF115", Error, format!("invalid index path: {}", path.display()))); continue;
        }
        if crate::util::is_test_path(&rel) { continue; }
        let name = rel.to_string_lossy().replace('\\', "/");
        if ignore.iter().any(|p| name == p.trim_matches('/') || name.starts_with(&format!("{}/", p.trim_matches('/')))) {
            continue;
        }
        let output = std::process::Command::new("git").args(["show", &format!(":{name}")]).current_dir(root).output();
        let output = match output {
            Ok(o) if o.status.success() => o,
            Ok(o) => { out.push(finding!("RF114", Error, format!("git index read failed for {name} ({})", o.status))); continue; }
            Err(e) => { out.push(finding!("RF114", Error, format!("git could not start: {e}"))); continue; }
        };
        match String::from_utf8(output.stdout) {
            Ok(text) => {
                out.extend(structural(&name, &analyze(&text), cfg, max_unsafe, &extras(&text)));
                out.extend(crate::security::scan_text(&name, &text));
            }
            Err(_) => out.push(finding!("RF114", Error, format!("non-UTF8 index blob: {name}"))),
        }
    }
    Ok(out)
}
pub fn contract(file: &str, before: Option<&str>, cfg: &CompressionConfig) -> String {
    let target = before.map(analyze).map(|b|
        ((b.code_lines as f64 * (1.0 - cfg.min_compression_ratio)).ceil() as usize).max(cfg.min_lines_for_ratio))
        .map_or_else(|| format!("<= {} lines per new item", cfg.max_lines_per_item), |n| format!("<= {n} code lines"));
    format!("RUST-FORCE {file}: {target}; fn <= {} lines; cyclomatic <= {}; nesting <= {}; no pass-through wrappers, tail returns or unsafe constructs.",
        cfg.max_fn_lines, cfg.max_cyclomatic, cfg.max_nesting)
}
