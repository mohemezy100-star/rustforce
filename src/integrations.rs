use serde_json::{json, Value};

pub enum Agent { Claude, Codex, OpenCode }

impl Agent {
    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "claude" => Some(Self::Claude),
            "codex" => Some(Self::Codex),
            "opencode" => Some(Self::OpenCode),
            _ => None,
        }
    }
    pub fn ctx(self, c: &str) -> Value {
        match self {
            Self::Claude | Self::OpenCode => json!({
                "hookSpecificOutput": {"hookEventName": "PreToolUse", "additionalContext": c}
            }),
            Self::Codex => json!({"systemMessage": c}),
        }
    }
}