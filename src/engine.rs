use crate::{config, finding, gate, security};
use crate::hooks::Outcome;
use crate::report::{Finding, Severity};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn s<'a>(i: &'a Value, ks: &[&str]) -> Option<&'a str> {
    ks.iter().find_map(|k| i.get(*k).and_then(Value::as_str))
}

fn p(i: &Value) -> Option<PathBuf> {
    s(i, &["filePath", "file_path", "path"]).map(PathBuf::from)
}

fn fmt<'a>(it: impl Iterator<Item = &'a Finding>, sep: &str) -> String {
    it.take(6).map(|f| format!("{}: {}", f.rule, f.message))
        .collect::<Vec<_>>().join(sep)
}

/// Edit + MultiEdit → unified candidate reconstruction.
/// Single Edit is just a MultiEdit with one element; `input` itself is the item.
fn edit_candidate(input: &Value, before: &str) -> Option<String> {
    let edits: Vec<&Value> = match input.get("edits").and_then(Value::as_array) {
        Some(a) => a.iter().collect(),
        None => vec![input],
    };
    let mut out = before.to_string();
    for e in edits {
        let old = s(e, &["old_string", "oldString", "search"])?;
        let new = s(e, &["new_string", "newString", "replace"]).unwrap_or("");
        if !out.contains(old) { return None; }
        out = out.replacen(old, new, 1);
    }
    Some(out)
}

pub fn tool_hook(agent: &str, root: &Path, tool: &str, input: &Value, prefix: &str) -> Outcome {
    let mut fs = Vec::new();

    if let Some(c) = s(input, &["command"])        { fs.extend(security::scan_command(c)); }
    if let Some(fp) = p(input)                     { fs.extend(security::check_file_target(root, &fp)); }
    for k in ["content", "new_string", "newString"] {
        if let Some(c) = s(input, &[k]) { fs.extend(security::scan_text(k, c)); }
    }
    if let Some(edits) = input.get("edits").and_then(Value::as_array) {
        for c in edits.iter().filter_map(|e| s(e, &["new_string", "newString"])) {
            fs.extend(security::scan_text("edit", c));
        }
    }
    if tool.eq_ignore_ascii_case("apply_patch") || input.get("patch").is_some() {
        scan_patch(root, input, &mut fs);
    }

    let cfg = config::load(root).unwrap_or_default();
    let mut ctx = None;
    if let Some(fp) = p(input) {
        let before = std::fs::read_to_string(&fp).ok();
        if let Some(cand) = s(input, &["content"]).map(str::to_string)
            .or_else(|| before.as_deref().and_then(|b| edit_candidate(input, b)))
        {
            let rel = fp.strip_prefix(root).unwrap_or(&fp).to_string_lossy().to_string();
            let g = gate::check(&rel, before.as_deref(), &cand, &cfg.compression);
            fs.extend(g.findings);
            ctx = Some(gate::contract(&rel, before.as_deref(), &cfg.compression));
        }
    }

    let errs: Vec<_> = fs.iter().filter(|f| f.severity == Severity::Error).collect();
    if !errs.is_empty() {
        let head = if prefix.is_empty() { format!("blocked {agent}/{tool}") }
                   else { format!("{prefix} {tool}") };
        let tail = ctx.as_ref().map(|c| format!("\n{c}")).unwrap_or_default();
        return Outcome::block(format!("{head}\n{}{tail}", fmt(errs.into_iter(), "\n")));
    }

    if prefix.is_empty() {
        let warns: Vec<_> = fs.iter().filter(|f| f.severity == Severity::Warning).collect();
        if !warns.is_empty() {
            return Outcome::warn(format!("warning: {}", fmt(warns.into_iter(), "; "))).ctx(ctx);
        }
    }
    Outcome::allow().ctx(ctx)
}

fn scan_patch(root: &Path, input: &Value, fs: &mut Vec<Finding>) {
    let Some(p) = s(input, &["patch", "input"]) else { return };
    fs.extend(security::scan_text("patch", p));
    for l in p.lines() {
        for pre in ["*** Add File: ", "*** Update File: ", "*** Delete File: "] {
            if let Some(path) = l.strip_prefix(pre).map(str::trim) {
                if !Path::new(path).starts_with(root) {
                    fs.push(finding!("RF111", Error, format!("patch traversal: {path}")));
                }
            }
        }
    }
}
