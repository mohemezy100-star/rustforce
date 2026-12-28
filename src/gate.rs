use crate::config::CompressionConfig;
use crate::finding;
use crate::report::{Finding, Severity};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use syn::spanned::Spanned;
use syn::visit::{self, Visit};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FnMetric {
    pub name: String, pub line: usize, pub lines: usize,
    pub cyclomatic: u32, pub nesting: usize, pub args: usize, pub wrapper: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Budget {
    pub parsed: bool, pub code_lines: usize, pub items: usize, pub fns: Vec<FnMetric>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateReport {
    pub file: String, pub before_lines: Option<usize>, pub after_lines: usize,
    pub ceiling: usize, pub ratio: Option<f64>,
    pub findings: Vec<Finding>, pub passed: bool,
}

struct Frame { name: String, line: usize, end: usize, cyclo: u32, depth: usize,
               max_depth: usize, args: usize, wrapper: bool }

struct M { items: usize, fns: Vec<FnMetric>, stack: Vec<Frame>,
           red: Vec<(String, String, usize)>, trait_depth: usize }

fn params_of(sig: &syn::Signature) -> Vec<String> {
    sig.inputs.iter().filter_map(|a| match a {
        syn::FnArg::Typed(p) => match &*p.pat {
            syn::Pat::Ident(id) => Some(id.ident.to_string()), _ => None,
        },
        _ => None,
    }).collect()
}

fn is_wrapper(block: &syn::Block, params: &[String]) -> bool {
    if block.stmts.len() != 1 || params.is_empty() { return false; }
    let syn::Stmt::Expr(syn::Expr::Call(c), None) = &block.stmts[0] else { return false; };
    c.args.len() == params.len() && c.args.iter().zip(params).all(|(a, p)|
        matches!(a, syn::Expr::Path(path) if path.path.is_ident(p.as_str())))
}

fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|a| a.path().is_ident("cfg")
        && a.meta.require_list()
            .map(|l| l.tokens.to_string().contains("test")).unwrap_or(false))
}

fn tail_return(block: &syn::Block) -> Option<usize> {
    let syn::Stmt::Expr(syn::Expr::Return(_), _) = block.stmts.last()? else { return None };
    Some(block.stmts.last()?.span().start().line)
}

fn verbose_if(block: &syn::Block) -> Option<usize> {
    let syn::Stmt::Expr(syn::Expr::If(ifx), _) = block.stmts.last()? else { return None };
    let syn::Expr::Block(eb) = &**ifx.else_branch.as_ref()?.1 else { return None };
    let is_ret = |b: &syn::Block| matches!(b.stmts.as_slice(),
        [syn::Stmt::Expr(syn::Expr::Return(r), _)] if r.expr.is_some());
    (is_ret(&ifx.then_branch) && is_ret(&eb.block))
        .then(|| ifx.span().start().line)
}

fn tail_let(block: &syn::Block) -> Option<(String, usize)> {
    let syn::Stmt::Local(l) = block.stmts.last()? else { return None };
    let syn::Pat::Ident(id) = &l.pat else { return None };
    let name = id.ident.to_string();
    (!name.starts_with('_') && l.init.is_some()).then(|| (name, l.span().start().line))
}

fn clone_on_temp(e: &syn::Expr) -> Option<usize> {
    let syn::Expr::MethodCall(m) = e else { return None };
    (m.method == "clone" && matches!(&*m.receiver,
        syn::Expr::Lit(_) | syn::Expr::Macro(_) | syn::Expr::Call(_)
        | syn::Expr::Array(_) | syn::Expr::Tuple(_) | syn::Expr::Struct(_)
        | syn::Expr::MethodCall(_)))
        .then(|| m.span().start().line)
}

impl M {
    fn push(&mut self, name: String, line: usize, end: usize, args: usize, wrapper: bool) {
        self.stack.push(Frame { name, line, end, cyclo: 1, depth: 0, max_depth: 0, args, wrapper });
    }
    fn pop(&mut self) {
        if let Some(f) = self.stack.pop() {
            self.fns.push(FnMetric {
                name: f.name, line: f.line, lines: f.end.saturating_sub(f.line) + 1,
                cyclomatic: f.cyclo, nesting: f.max_depth.saturating_sub(1),
                args: f.args, wrapper: f.wrapper,
            });
        }
    }
    fn scan_block(&mut self, b: &syn::Block) {
        if let Some(l) = tail_return(b) {
            self.red.push(("RF553".into(), "`return` in tail position".into(), l));
        }
        if let Some(l) = verbose_if(b) {
            self.red.push(("RF550".into(), "`if c { return a } else { return b }`".into(), l));
        }
        if let Some((n, l)) = tail_let(b) {
            self.red.push(("RF551".into(), format!("dead `let {n}` in `()` block"), l));
        }
    }
}

impl<'a> Visit<'a> for M {
    fn visit_item_fn(&mut self, i: &'a syn::ItemFn) {
        if is_cfg_test(&i.attrs) { return; }
        self.items += 1;
        let sp = i.span();
        let params = params_of(&i.sig);
        self.push(i.sig.ident.to_string(), sp.start().line, sp.end().line,
                  i.sig.inputs.len(), is_wrapper(&i.block, &params));
        self.scan_block(&i.block);
        visit::visit_item_fn(self, i);
        self.pop();
    }
    fn visit_impl_item_fn(&mut self, i: &'a syn::ImplItemFn) {
        if is_cfg_test(&i.attrs) { return; }
        self.items += 1;
        let sp = i.span();
        let params = params_of(&i.sig);
        self.push(i.sig.ident.to_string(), sp.start().line, sp.end().line,
                  i.sig.inputs.len(), self.trait_depth == 0 && is_wrapper(&i.block, &params));
        self.scan_block(&i.block);
        visit::visit_impl_item_fn(self, i);
        self.pop();
    }
    fn visit_item_impl(&mut self, i: &'a syn::ItemImpl) {
        self.items += 1;
        let tr = i.trait_.is_some();
        if tr { self.trait_depth += 1; }
        visit::visit_item_impl(self, i);
        if tr { self.trait_depth -= 1; }
    }
    fn visit_item_struct(&mut self, _: &'a syn::ItemStruct) { self.items += 1; }
    fn visit_item_enum(&mut self, _: &'a syn::ItemEnum) { self.items += 1; }
    fn visit_item_trait(&mut self, _: &'a syn::ItemTrait) { self.items += 1; }
    fn visit_item_const(&mut self, _: &'a syn::ItemConst) { self.items += 1; }
    fn visit_item_static(&mut self, _: &'a syn::ItemStatic) { self.items += 1; }
    fn visit_item_type(&mut self, _: &'a syn::ItemType) { self.items += 1; }
    fn visit_item_macro(&mut self, _: &'a syn::ItemMacro) { self.items += 1; }
    fn visit_item_mod(&mut self, i: &'a syn::ItemMod) {
        if is_cfg_test(&i.attrs) { return; }
        self.items += 1;
        visit::visit_item_mod(self, i);
    }
    fn visit_block(&mut self, b: &'a syn::Block) {
        if let Some(t) = self.stack.last_mut() {
            t.depth += 1;
            t.max_depth = t.max_depth.max(t.depth);
        }
        visit::visit_block(self, b);
        if let Some(t) = self.stack.last_mut() { t.depth -= 1; }
    }
    fn visit_expr(&mut self, e: &'a syn::Expr) {
        let inc = match e {
            syn::Expr::If(_) | syn::Expr::While(_) | syn::Expr::ForLoop(_)
            | syn::Expr::Loop(_) | syn::Expr::Try(_) => 1,
            syn::Expr::Match(m) => m.arms.len().saturating_sub(1) as u32,
            syn::Expr::Binary(b) if matches!(&b.op, syn::BinOp::And(_) | syn::BinOp::Or(_)) => 1,
            _ => 0,
        };
        if inc > 0 { if let Some(t) = self.stack.last_mut() { t.cyclo += inc; } }
        if let Some(l) = clone_on_temp(e) {
            self.red.push(("RF552".into(), "`.clone()` on temporary".into(), l));
        }
        visit::visit_expr(self, e);
    }
}

pub fn analyze(src: &str) -> (Budget, Vec<(String, String, usize)>) {
    let code_lines = src.lines()
        .filter(|l| { let t = l.trim(); !t.is_empty() && !t.starts_with("//") })
        .count();
    match syn::parse_file(src) {
        Ok(file) => {
            let mut v = M { items: 0, fns: vec![], stack: vec![], red: vec![], trait_depth: 0 };
            v.visit_file(&file);
            (Budget { parsed: true, code_lines, items: v.items, fns: v.fns }, v.red)
        }
        Err(_) => (Budget { parsed: false, code_lines, items: 0, fns: vec![] }, vec![]),
    }
}

pub fn measure(src: &str) -> Budget { analyze(src).0 }

pub(crate) fn structural(file: &str, b: &Budget, red: &[(String, String, usize)],
                         cfg: &CompressionConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    for m in &b.fns {
        if m.lines > cfg.max_fn_lines {
            out.push(finding!("RF510", Error, format!("`{}` is {} lines (max {})", m.name, m.lines, cfg.max_fn_lines)).at(file, Some(m.line)));
        }
        if m.cyclomatic > cfg.max_cyclomatic {
            out.push(finding!("RF511", Error, format!("`{}` cyclomatic {} (max {})", m.name, m.cyclomatic, cfg.max_cyclomatic)).at(file, Some(m.line)));
        }
        if m.nesting > cfg.max_nesting {
            out.push(finding!("RF512", Error, format!("`{}` nesting {} (max {})", m.name, m.nesting, cfg.max_nesting)).at(file, Some(m.line)));
        }
        if m.wrapper {
            out.push(finding!("RF513", Error, format!("`{}` is a pass-through wrapper", m.name)).at(file, Some(m.line)));
        }
    }
    for (rule, msg, line) in red {
        let sev = if rule == "RF552" { Severity::Warning } else { Severity::Error };
        out.push(Finding::new(rule, sev, msg.clone()).at(file, Some(*line)));
    }
    out
}

pub fn check(file: &str, before: Option<&str>, after: &str, cfg: &CompressionConfig) -> GateReport {
    let (b1, red) = analyze(after);
    let b0 = before.map(|s| analyze(s).0);
    let base = b0.as_ref().map(|b| b.code_lines).unwrap_or(0);
    let added = b1.items.saturating_sub(b0.as_ref().map(|b| b.items).unwrap_or(0));
    let ceiling = match &b0 {
        Some(_) => ((base as f64 * (1.0 - cfg.min_compression_ratio)).ceil() as usize)
            .max(cfg.min_lines_for_ratio) + added * cfg.max_lines_per_item,
        None => (b1.items.max(1) * cfg.max_lines_per_item).max(cfg.min_lines_for_ratio),
    };

    let mut findings = structural(file, &b1, &red, cfg);
    if cfg.enforce && b1.parsed && b1.code_lines > ceiling {
        let rule = if b0.is_some() { "RF500" } else { "RF501" };
        let msg = match &b0 {
            Some(_) => format!(
                "candidate is {} code lines; budget is {ceiling} (baseline {base}, target <= {:.0}%, +{added} item(s) x {} lines)",
                b1.code_lines, (1.0 - cfg.min_compression_ratio) * 100.0, cfg.max_lines_per_item),
            None => format!(
                "new file is {} code lines; budget is {ceiling} ({} item(s) x {} lines)",
                b1.code_lines, b1.items.max(1), cfg.max_lines_per_item),
        };
        findings.push(finding!(rule, Error, msg).at(file, None)
            .ev(format!("compress by at least {} line(s)", b1.code_lines - ceiling)));
    }

    let passed = !findings.iter().any(|f| f.severity == Severity::Error);
    GateReport {
        file: file.into(),
        before_lines: b0.as_ref().map(|b| b.code_lines),
        after_lines: b1.code_lines,
        ceiling,
        ratio: b0.is_some().then(|| b1.code_lines as f64 / base.max(1) as f64),
        findings,
        passed,
    }
}

pub fn scan_project(root: &Path, cfg: &CompressionConfig) -> crate::error::Result<Vec<Finding>> {
    if !cfg.enforce { return Ok(vec![]); }
    let mut out = Vec::new();
    for f in crate::inspect::source_files(root) {
        if crate::util::is_test_path(&f) { continue; }
        let Ok(t) = std::fs::read_to_string(&f) else { continue; };
        let rel = f.strip_prefix(root).unwrap_or(&f).to_string_lossy().to_string();
        let (b, red) = analyze(&t);
        out.extend(structural(&rel, &b, &red, cfg));
    }
    Ok(out)
}

/// Scan an explicit list of files. Used by `rust-force scan <paths>` and the
/// pre-commit hook. Keeps `structural` `pub(crate)` by living in the same crate.
pub fn scan_files(root: &Path, files: &[PathBuf], cfg: &CompressionConfig) -> crate::error::Result<Vec<Finding>> {
    if !cfg.enforce { return Ok(vec![]); }
    let mut out = Vec::new();
    for f in files.iter().filter(|f| f.is_file()) {
        let Ok(t) = std::fs::read_to_string(f) else { continue };
        let rel = f.strip_prefix(root).unwrap_or(f).to_string_lossy().to_string();
        let (b, red) = analyze(&t);
        out.extend(structural(&rel, &b, &red, cfg));
    }
    Ok(out)
}

pub fn contract(file: &str, before: Option<&str>, cfg: &CompressionConfig) -> String {
    let target = match before.map(measure) {
        Some(b) => format!(
            "<= {} code lines (current {}, must shrink by >= {:.0}%)",
            ((b.code_lines as f64) * (1.0 - cfg.min_compression_ratio)).ceil() as usize,
            b.code_lines, cfg.min_compression_ratio * 100.0),
        None => format!("<= {} code lines per item", cfg.max_lines_per_item),
    };
    format!(
        "RUST-FORCE COMPRESSION GATE — you are about to write `{file}`.\n\
         BUDGET: {target}. Each new item costs at most {} lines.\n\
         RULES: fn <= {} lines | cyclomatic <= {} | nesting <= {} | no wrappers | \
         no tail `return` | no dead `let` in `()` blocks | no `.clone()` on temporaries.\n\
         The write is BLOCKED if it exceeds budget.",
        cfg.max_lines_per_item, cfg.max_fn_lines, cfg.max_cyclomatic, cfg.max_nesting)
}
