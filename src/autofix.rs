use crate::{config, gate, security, report::Severity};
use std::{collections::HashMap, path::Path};
use syn::{spanned::Spanned, visit::{self, Visit}};

#[derive(Debug, Clone)]
pub struct FixResult {
    pub file: String, pub applied: Vec<String>, pub skipped: Vec<String>,
    pub revalidated: bool, pub post_findings: usize,
}
#[derive(Default)]
struct TailReturns(Vec<usize>);
impl<'ast> Visit<'ast> for TailReturns {
    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        if let Some(syn::Stmt::Expr(syn::Expr::Return(_), _)) = item.block.stmts.last() {
            self.0.push(item.block.stmts.last().map(|s| s.span().start().line).unwrap_or(0));
        }
        visit::visit_item_fn(self, item);
    }
    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if let Some(syn::Stmt::Expr(syn::Expr::Return(_), _)) = item.block.stmts.last() {
            self.0.push(item.block.stmts.last().map(|s| s.span().start().line).unwrap_or(0));
        }
        visit::visit_impl_item_fn(self, item);
    }
}
pub fn fix_tail_returns(source: &str) -> (String, Vec<String>) {
    let Ok(file) = syn::parse_file(source) else { return (source.to_owned(), Vec::new()); };
    let mut visitor = TailReturns::default(); visitor.visit_file(&file);
    let targets = visitor.0;
    let mut applied = Vec::new();
    let mut output = Vec::new();
    for (i, line) in source.lines().enumerate() {
        let n = i + 1;
        let trimmed = line.trim_start();
        if targets.contains(&n) {
            if let Some(expr) = trimmed.strip_prefix("return ").and_then(|s| s.strip_suffix(';')) {
                let indent = &line[..line.len() - trimmed.len()];
                output.push(format!("{indent}{expr}"));
                applied.push(format!("line {n}: removed tail return"));
                continue;
            }
        }
        output.push(line.to_owned());
    }
    let mut text = output.join("\n");
    if source.ends_with('\n') { text.push('\n'); }
    (text, applied)
}
fn errors(source: &str, file: &str, cfg: &config::Config) -> HashMap<String, usize> {
    let findings = gate::check(file, None, source, &cfg.compression, cfg.enforcement.max_unsafe_blocks).findings;
    let mut counts = HashMap::new();
    for f in findings.into_iter().filter(|f| f.severity == Severity::Error) {
        *counts.entry(format!("{}:{}", f.rule, f.message)).or_insert(0) += 1;
    }
    counts
}
pub fn fix_file(root: &Path, path: &Path) -> anyhow::Result<FixResult> {
    let source = security::safe_read(root, None, path)?;
    let (candidate, applied) = fix_tail_returns(&source);
    let file = path.strip_prefix(root).unwrap_or(path).to_string_lossy().into_owned();
    if applied.is_empty() {
        return Ok(FixResult { file, applied, skipped: Vec::new(), revalidated: true, post_findings: 0 });
    }
    let cfg = config::load(root)?;
    let before = errors(&source, &file, &cfg);
    let report = gate::check(&file, Some(&source), &candidate, &cfg.compression, cfg.enforcement.max_unsafe_blocks);
    let mut after = HashMap::new();
    for f in report.findings.iter().filter(|f| f.severity == Severity::Error) {
        *after.entry(format!("{}:{}", f.rule, f.message)).or_insert(0usize) += 1;
    }
    let new_count: usize = after.iter().map(|(k, n)| n.saturating_sub(*before.get(k).unwrap_or(&0))).sum();
    if new_count > 0 {
        return Ok(FixResult { file, applied: Vec::new(), skipped: vec![format!("aborted: {new_count} new errors")],
            revalidated: false, post_findings: new_count });
    }
    security::safe_write_if_unchanged(root, None, path, &source, candidate.as_bytes())?;
    Ok(FixResult { file, applied, skipped: Vec::new(), revalidated: true, post_findings: report.findings.len() })
}
