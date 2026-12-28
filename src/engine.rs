use crate::{config, finding, gate, report::{Finding, Severity}, security};
use crate::hooks::Outcome;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn string<'a>(v: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str))
}
fn file_path(v: &Value) -> Option<PathBuf> {
    string(v, &["file_path", "filePath", "path"]).map(PathBuf::from)
}
fn file_tool(tool: &str) -> bool {
    matches!(tool.to_ascii_lowercase().as_str(),
        "write" | "edit" | "multiedit" | "notebookedit" | "writefile" | "editfile")
}
fn summary<'a>(findings: impl Iterator<Item = &'a Finding>) -> String {
    findings.take(8).map(|f| format!("{}: {}", f.rule, f.message)).collect::<Vec<_>>().join("\n")
}

fn patch_targets(root: &Path, patch: &str, findings: &mut Vec<Finding>) {
    let mut count = 0;
    for line in patch.lines() {
        let targets: Vec<String> = if let Some(v) = line.strip_prefix("diff --git ") {
            let parts: Vec<_> = v.split_whitespace().collect();
            if parts.len() != 2 || !parts[0].starts_with("a/") || !parts[1].starts_with("b/")
                || parts.iter().any(|p| p.starts_with('"')) {
                findings.push(finding!("RF902", Error, "unrecognized or quoted git diff target"));
                continue;
            }
            parts.into_iter().map(|p| p.get(2..).unwrap_or("").to_owned()).collect()
        } else if let Some(v) = line.strip_prefix("*** Add File: ")
            .or_else(|| line.strip_prefix("*** Update File: "))
            .or_else(|| line.strip_prefix("*** Delete File: "))
            .or_else(|| line.strip_prefix("rename from "))
            .or_else(|| line.strip_prefix("rename to ")) {
            vec![v.trim().to_owned()]
        } else if let Some(v) = line.strip_prefix("--- ").or_else(|| line.strip_prefix("+++ ")) {
            let p = v.split('\t').next().unwrap_or(v).trim();
            if p == "/dev/null" { Vec::new() } else {
                vec![p.strip_prefix("a/").or_else(|| p.strip_prefix("b/")).unwrap_or(p).to_owned()]
            }
        } else { Vec::new() };
        for target in targets {
            count += 1;
            if target.is_empty() || target.contains('"') {
                findings.push(finding!("RF902", Error, "patch target cannot be parsed"));
            } else if let Some(f) = security::check_patch_path(root, &target) {
                findings.push(f);
            }
        }
    }
    if count == 0 { findings.push(finding!("RF902", Error, "patch contains no verifiable file targets")); }
}

pub fn patch_paths(patch: &str) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for line in patch.lines() {
        let raw = line.strip_prefix("*** Add File: ")
            .or_else(|| line.strip_prefix("*** Update File: "))
            .or_else(|| line.strip_prefix("rename to "))
            .or_else(|| line.strip_prefix("+++ b/"));
        if let Some(raw) = raw {
            let path = PathBuf::from(raw.trim());
            if !paths.contains(&path) { paths.push(path); }
        }
    }
    paths
}

fn apply_edits(input: &Value, before: &str) -> Option<String> {
    let edits: Vec<&Value> = input.get("edits").and_then(Value::as_array)
        .map(|v| v.iter().collect()).unwrap_or_else(|| vec![input]);
    let mut text = before.to_owned();
    for edit in edits {
        let old = string(edit, &["old_string", "oldString", "search"])?;
        let new = string(edit, &["new_string", "newString", "replace"]).unwrap_or("");
        if old.is_empty() { return None; }
        let count = text.match_indices(old).count();
        let all = edit.get("replace_all").or_else(|| edit.get("replaceAll"))
            .and_then(Value::as_bool).unwrap_or(false);
        if count == 0 || (!all && count != 1) { return None; }
        text = if all { text.replace(old, new) } else { text.replacen(old, new, 1) };
    }
    Some(text)
}

fn scan_input(root: &Path, cwd: Option<&Path>, tool: &str, input: &Value) -> (Vec<Finding>, Option<PathBuf>) {
    let mut findings = Vec::new();
    let is_patch = tool.eq_ignore_ascii_case("apply_patch");
    if !is_patch {
        if let Some(command) = string(input, &["command"]) {
            findings.extend(security::shell_and_text(command));
        }
    }
    for key in ["content", "new_string", "newString", "new_content"] {
        if let Some(text) = string(input, &[key]) { findings.extend(security::scan_text(key, text)); }
    }
    let path = file_path(input);
    if let Some(path) = &path { findings.extend(security::check_file_target(root, cwd, path)); }
    let patch = if is_patch { string(input, &["patch", "input", "command"]) }
        else { string(input, &["patch", "input"]) };
    if is_patch || patch.is_some() {
        if let Some(patch) = patch {
            findings.extend(security::scan_text("patch", patch));
            patch_targets(root, patch, &mut findings);
        } else { findings.push(finding!("RF902", Error, "patch payload missing")); }
    }
    if file_tool(tool) && path.is_none() {
        findings.push(finding!("RF903", Error, format!("{tool} has no verifiable file path")));
    }
    (findings, path)
}

fn verify_candidate(root: &Path, cwd: Option<&Path>, tool: &str, input: &Value,
    path: Option<PathBuf>, cfg: &config::Config, findings: &mut Vec<Finding>) -> Option<String> {
    let path = path.filter(|p| p.extension().is_some_and(|x| x == "rs"))?;
    let before = match security::safe_read(root, cwd, &path) {
        Ok(s) => Some(s),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            findings.push(finding!("RF113", Error, format!("cannot read {}: {e}", path.display())));
            return None;
        }
    };
    let candidate = string(input, &["content", "new_content"]).map(str::to_owned)
        .or_else(|| before.as_deref().and_then(|s| apply_edits(input, s)));
    match candidate {
        Some(after) => {
            let name = path.to_string_lossy().into_owned();
            let report = gate::check(&name, before.as_deref(), &after,
                &cfg.compression, cfg.enforcement.max_unsafe_blocks);
            findings.extend(report.findings);
            Some(gate::contract(&name, before.as_deref(), &cfg.compression))
        }
        None if file_tool(tool) => {
            findings.push(finding!("RF901", Error,
                "write/edit cannot be reconstructed exactly; refusing unchecked content"));
            None
        }
        None => None,
    }
}

pub fn tool_hook(agent: &str, root: &Path, tool: &str, input: &Value, prefix: &str) -> Outcome {
    let cwd = string(input, &["cwd"]).map(PathBuf::from).or_else(|| std::env::current_dir().ok());
    tool_hook_at(agent, root, cwd.as_deref(), tool, input, prefix)
}

pub fn tool_hook_at(agent: &str, root: &Path, cwd: Option<&Path>, tool: &str, input: &Value, prefix: &str) -> Outcome {
    let cfg = match config::load(root) {
        Ok(c) => c,
        Err(e) => return Outcome::block(format!("RF900: configuration rejected: {e}")),
    };
    let (mut findings, path) = scan_input(root, cwd, tool, input);
    let context = verify_candidate(root, cwd, tool, input, path, &cfg, &mut findings);
    let errors = summary(findings.iter().filter(|f| f.severity == Severity::Error));
    if !errors.is_empty() {
        let head = if prefix.is_empty() { format!("blocked {agent}/{tool}") } else { format!("{prefix} {tool}") };
        return Outcome::block(format!("{head}\n{errors}"));
    }
    let warnings = summary(findings.iter().filter(|f| f.severity == Severity::Warning));
    if !warnings.is_empty() { return Outcome::warn(warnings).ctx(context); }
    Outcome::allow().ctx(context)
}
