use crate::{finding, report::{Finding, Severity}};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub enum Agent { Claude, Qoder, Codex, OpenCode }

impl Agent {
    pub fn parse(name: &str) -> anyhow::Result<Self> {
        match name.to_ascii_lowercase().as_str() {
            "claude" | "claude-code" => Ok(Self::Claude),
            "qoder" | "qoder-ide" | "qoder-cli" => Ok(Self::Qoder),
            "codex" | "codex-cli" => Ok(Self::Codex),
            "opencode" | "open-code" => Ok(Self::OpenCode),
            _ => anyhow::bail!("unsupported agent: {name}"),
        }
    }

    pub fn context(self, event: &str, text: &str) -> Value {
        match self {
            Self::Claude | Self::Qoder => json!({
                "hookSpecificOutput": { "hookEventName": event, "additionalContext": text }
            }),
            Self::Codex => json!({ "systemMessage": text }),
            Self::OpenCode => Value::Null,
        }
    }

    pub fn denial(self, event: &str, reason: &str) -> Option<Value> {
        match self {
            Self::Claude | Self::Qoder | Self::Codex => Some(json!({
                "hookSpecificOutput": {
                    "hookEventName": event,
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason
                }
            })),
            Self::OpenCode => None,
        }
    }
}

fn missing(rule: &str, name: &str, strict: bool, e: std::io::Error) -> Finding {
    Finding::new(rule, if strict { Severity::Error } else { Severity::Warning },
        format!("{name} unavailable: {e}"))
}

pub fn run_audit(root: &Path, strict: bool) -> Vec<Finding> {
    let output = match std::process::Command::new("cargo").args(["audit", "--json"]).current_dir(root).output() {
        Ok(o) => o, Err(e) => return vec![missing("RF200", "cargo-audit", strict, e)],
    };
    let parsed: Value = match serde_json::from_slice(&output.stdout) {
        Ok(v) => v, Err(e) => return vec![finding!("RF200", Error, format!("cargo-audit JSON invalid: {e}"))],
    };
    let Some(items) = parsed.get("vulnerabilities").and_then(|v| v.get("list")).and_then(Value::as_array) else {
        return vec![finding!("RF200", Error, "cargo-audit JSON missing vulnerabilities.list")];
    };
    let mut out: Vec<Finding> = items.iter().map(|v| {
        let id = v.pointer("/advisory/id").and_then(Value::as_str).unwrap_or("unknown");
        let title = v.pointer("/advisory/title").and_then(Value::as_str).unwrap_or("untitled");
        finding!("RF200", Error, format!("{id}: {title}"))
    }).collect();
    if !output.status.success() && out.is_empty() {
        out.push(finding!("RF200", Error, format!("cargo-audit exited {}", output.status)));
    }
    out
}

pub fn run_deny(root: &Path, strict: bool) -> Vec<Finding> {
    let output = match std::process::Command::new("cargo").args(["deny", "check"]).current_dir(root).output() {
        Ok(o) => o, Err(e) => return vec![missing("RF201", "cargo-deny", strict, e)],
    };
    if output.status.success() { return Vec::new(); }
    let text = format!("{}\n{}", String::from_utf8_lossy(&output.stderr), String::from_utf8_lossy(&output.stdout));
    let mut out: Vec<Finding> = text.lines().filter(|l| l.contains("error[") || l.starts_with("error"))
        .take(15).map(|l| finding!("RF201", Error, l.to_owned())).collect();
    if out.is_empty() { out.push(finding!("RF201", Error, format!("cargo-deny failed: {}", output.status))); }
    out
}

pub fn run_freshness(root: &Path, strict: bool) -> Vec<Finding> {
    let output = match std::process::Command::new("cargo").args(["outdated", "--depth", "1", "--exit-code", "1", "--color", "never"])
        .current_dir(root).output() {
        Ok(o) => o, Err(e) => return vec![missing("RF210", "cargo-outdated", strict, e)],
    };
    match output.status.code() {
        Some(0) => Vec::new(),
        Some(1) => vec![finding!("RF210", Warning, "outdated direct dependencies detected")],
        _ => vec![finding!("RF210", Error, format!("cargo-outdated failed: {}", output.status))],
    }
}

pub fn run_enforcement(root: &Path, cfg: &crate::config::EnforcementConfig) -> Vec<Finding> {
    let mut out = Vec::new();
    if cfg.run_audit { out.extend(run_audit(root, cfg.strict_tool_missing)); }
    if cfg.run_deny { out.extend(run_deny(root, cfg.strict_tool_missing)); }
    out.extend(run_freshness(root, cfg.strict_tool_missing));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pre_tool_denial_uses_each_native_contract() {
        for agent in [Agent::Claude, Agent::Qoder, Agent::Codex] {
            let output = agent.denial("PreToolUse", "policy denial").unwrap();
            assert_eq!(output["hookSpecificOutput"]["permissionDecision"], "deny");
            assert_eq!(output["hookSpecificOutput"]["hookEventName"], "PreToolUse");
        }
        assert!(Agent::OpenCode.denial("PreToolUse", "policy denial").is_none());
    }

    #[test]
    fn codex_context_uses_system_message() {
        assert_eq!(Agent::Codex.context("PostToolUse", "checked")["systemMessage"], "checked");
    }
}
