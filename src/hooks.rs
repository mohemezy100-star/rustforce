use crate::engine::tool_hook;
use anyhow::{Context, Result};
use serde_json::Value;
use std::io::Read;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Outcome { pub code: i32, pub reason: Option<String>, pub context: Option<String> }

impl Outcome {
    pub fn allow() -> Self { Self { code: 0, reason: None, context: None } }
    pub fn block(r: impl Into<String>) -> Self { Self { code: 2, reason: Some(r.into()), context: None } }
    pub fn warn(r: impl Into<String>) -> Self { Self { code: 0, reason: Some(r.into()), context: None } }
    pub fn ctx(mut self, c: Option<String>) -> Self { self.context = c; self }
}

pub fn handle_stdin(a: &str, e: Option<&str>, root: &Path) -> Result<Outcome> {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s)?;
    Ok(evaluate(a, e, root, &serde_json::from_str(&s).context("bad payload")?))
}

pub fn evaluate(a: &str, e: Option<&str>, root: &Path, p: &Value) -> Outcome {
    tool_hook(a, root, p["tool_name"].as_str().unwrap_or("?"),
              p.get("tool_input").unwrap_or(&Value::Null), e.unwrap_or(""))
}
