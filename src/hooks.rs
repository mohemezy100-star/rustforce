use crate::{engine, gate, report::Finding};
use serde_json::Value;
use std::{io::Read, path::{Path, PathBuf}};

#[derive(Debug, Clone)]
pub struct Outcome { pub code: i32, pub reason: Option<String>, pub context: Option<String> }
impl Outcome {
    pub fn allow() -> Self { Self { code: 0, reason: None, context: None } }
    pub fn block(reason: impl Into<String>) -> Self { Self { code: 2, reason: Some(reason.into()), context: None } }
    pub fn warn(reason: impl Into<String>) -> Self { Self { code: 0, reason: Some(reason.into()), context: None } }
    pub fn ctx(mut self, context: Option<String>) -> Self { self.context = context; self }
}

pub fn handle_stdin(agent: &str, event: Option<&str>, root: &Path) -> Outcome {
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        return Outcome::block(format!("RF904: hook input read failed: {e}"));
    }
    match serde_json::from_str::<Value>(&input) {
        Ok(payload) => evaluate(agent, event, root, &payload),
        Err(e) => Outcome::block(format!("RF904: invalid hook JSON: {e}")),
    }
}

pub fn evaluate(agent: &str, event_hint: Option<&str>, root: &Path, payload: &Value) -> Outcome {
    let event = payload.get("hook_event_name").and_then(Value::as_str)
        .or(event_hint).unwrap_or("PreToolUse");
    let input = payload.get("tool_input").unwrap_or(&Value::Null);
    let cwd = payload.get("cwd").and_then(Value::as_str).map(Path::new);
    if event == "PostToolUse" { return verify_post(root, cwd, input); }
    if event != "PreToolUse" { return Outcome::allow(); }
    let Some(tool) = payload.get("tool_name").and_then(Value::as_str) else {
        return Outcome::block("RF904: missing tool_name");
    };
    if !input.is_object() {
        return Outcome::block("RF904: tool_input must be an object");
    }
    engine::tool_hook_at(agent, root, cwd, tool, input, "")
}

fn verify_post(root: &Path, cwd: Option<&Path>, input: &Value) -> Outcome {
    let mut paths = input.get("file_path").or_else(|| input.get("filePath"))
        .and_then(Value::as_str).map(PathBuf::from).into_iter().collect::<Vec<_>>();
    if paths.is_empty() {
        if let Some(patch) = input.get("patch").or_else(|| input.get("input"))
            .or_else(|| input.get("command")).and_then(Value::as_str) {
            paths = crate::engine::patch_paths(patch);
        }
    }
    if paths.is_empty() { return Outcome::allow(); }
    let cfg = match crate::config::load(root) {
        Ok(c) => c,
        Err(e) => return Outcome::warn(format!("PostToolUse config error: {e}")),
    };
    let base = cwd.unwrap_or(root);
    let paths: Vec<PathBuf> = paths.into_iter()
        .map(|p| if p.is_absolute() { p } else { base.join(p) }).collect();
    let findings = match gate::scan_files(root, &paths, &cfg.compression,
        cfg.enforcement.max_unsafe_blocks, &cfg.enforcement.ignore_paths) {
        Ok(v) => v,
        Err(e) => return Outcome::warn(format!("PostToolUse scan failed: {e}")),
    };
    let issues: Vec<&Finding> = findings.iter()
        .filter(|f| f.severity != crate::report::Severity::Info).collect();
    if issues.is_empty() { return Outcome::allow(); }
    Outcome::warn(issues.iter().take(8)
        .map(|f| format!("{}: {}", f.rule, f.message))
        .collect::<Vec<_>>().join("\n"))
}
