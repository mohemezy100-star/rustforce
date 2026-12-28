use serde_json::{json, Value};

pub enum Agent { Claude, Codex, OpenCode }

impl Agent {
    /// Case-insensitive. Qoder shares Claude's PreToolUse schema.
    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "claude" | "claude-code" | "claude_code"
            | "qoder" | "qoder-ide" | "qoder-cli" => Some(Self::Claude),
            "codex" | "codex-cli" | "codex_cli"     => Some(Self::Codex),
            "opencode" | "open-code" | "open_code"  => Some(Self::OpenCode),
            _ => None,
        }
    }

    /// Never fails. Unlisted agents default to Claude's schema.
    pub fn for_name(s: &str) -> Self { Self::from_str(s).unwrap_or(Self::Claude) }

    pub fn ctx(self, c: &str) -> Value {
        match self {
            Self::Claude | Self::OpenCode => json!({
                "hookSpecificOutput": { "hookEventName": "PreToolUse", "additionalContext": c }
            }),
            Self::Codex => json!({ "systemMessage": c }),
        }
    }
}
