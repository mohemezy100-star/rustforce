use crate::{config, finding, gate, security};
use crate::hooks::Outcome;
use crate::report::{Finding, Severity};
use serde_json::Value;
use std::path::{Path, PathBuf};

fn s<'a>(input: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter().find_map(|key| input.get(*key).and_then(Value::as_str))
}

fn p(input: &Value) -> Option<PathBuf> {
    s(input, &["filePath", "file_path", "path"]).map(PathBuf::from)
}

fn fmt<'a>(findings: impl Iterator<Item = &'a Finding>, separator: &str) -> String {
    findings.take(6).map(|finding| format!("{}: {}", finding.rule, finding.message))
        .collect::<Vec<_>>().join(separator)
}

/// Edit + MultiEdit → unified candidate reconstruction.
fn edit_candidate(input: &Value, before: &str) -> Option<String> {
    let edits: Vec<&Value> = input.get("edits").and_then(Value::as_array)
        .map(|items| items.iter().collect()).unwrap_or_else(|| vec![input]);
    let mut output = before.to_owned();
    for edit in edits {
        let old = s(edit, &["old_string", "oldString", "search"])?;
        let new = s(edit, &["new_string", "newString", "replace"]).unwrap_or("");
        if !output.contains(old) { return None; }
        output = output.replacen(old, new, 1);
    }
    Some(output)
}

fn scan_security(root: &Path, tool: &str, input: &Value) -> Vec<Finding> {
    let mut findings = Vec::new();
    if let Some(command) = s(input, &["command"]) {
        findings.extend(security::scan_command(command));
    }
    if let Some(file) = p(input) {
        findings.extend(security::check_file_target(root, &file));
    }
    for key in ["content", "new_string", "newString"] {
        if let Some(content) = s(input, &[key]) {
            findings.extend(security::scan_text(key, content));
        }
    }
    if let Some(edits) = input.get("edits").and_then(Value::as_array) {
        for content in edits.iter().filter_map(|edit| s(edit, &["new_string", "newString"])) {
            findings.extend(security::scan_text("edit", content));
        }
    }
    if tool.eq_ignore_ascii_case("apply_patch") || input.get("patch").is_some() {
        scan_patch(root, input, &mut findings);
    }
    findings
}

fn gate_candidate(root: &Path, input: &Value, config: &crate::config::Config)
    -> (Vec<Finding>, Option<String>)
{
    let Some(file) = p(input) else { return (Vec::new(), None) };
    let before = std::fs::read_to_string(&file).ok();
    let candidate = s(input, &["content"]).map(str::to_owned)
        .or_else(|| before.as_deref().and_then(|text| edit_candidate(input, text)));
    let Some(candidate) = candidate else { return (Vec::new(), None) };
    let relative = file.strip_prefix(root).unwrap_or(&file).to_string_lossy().into_owned();
    let report = gate::check(&relative, before.as_deref(), &candidate, &config.compression);
    let context = gate::contract(&relative, before.as_deref(), &config.compression);
    (report.findings, Some(context))
}

fn outcome(
    agent: &str,
    tool: &str,
    prefix: &str,
    findings: Vec<Finding>,
    context: Option<String>,
) -> Outcome {
    let errors: Vec<_> = findings.iter().filter(|finding| finding.severity == Severity::Error).collect();
    if !errors.is_empty() {
        let header = if prefix.is_empty() { format!("blocked {agent}/{tool}") }
                     else { format!("{prefix} {tool}") };
        let tail = context.as_ref().map(|value| format!("\n{value}")).unwrap_or_default();
        return Outcome::block(format!("{header}\n{}{tail}", fmt(errors.into_iter(), "\n")));
    }
    if prefix.is_empty() {
        let warnings = findings.iter().filter(|finding| finding.severity == Severity::Warning);
        let warning = fmt(warnings, "; ");
        if !warning.is_empty() {
            return Outcome::warn(format!("warning: {warning}")).ctx(context);
        }
    }
    Outcome::allow().ctx(context)
}

pub fn tool_hook(agent: &str, root: &Path, tool: &str, input: &Value, prefix: &str) -> Outcome {
    let mut findings = scan_security(root, tool, input);
    let config = config::load(root).unwrap_or_default();
    let (gate_findings, context) = gate_candidate(root, input, &config);
    findings.extend(gate_findings);
    outcome(agent, tool, prefix, findings, context)
}

fn scan_patch(root: &Path, input: &Value, findings: &mut Vec<Finding>) {
    let Some(patch) = s(input, &["patch", "input"]) else { return };
    findings.extend(security::scan_text("patch", patch));
    for line in patch.lines() {
        for prefix in ["*** Add File: ", "*** Update File: ", "*** Delete File: "] {
            if let Some(path) = line.strip_prefix(prefix).map(str::trim) {
                if !Path::new(path).starts_with(root) {
                    findings.push(finding!("RF111", Error, format!("patch traversal: {path}")));
                }
            }
        }
    }
}
