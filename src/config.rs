use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Config { pub enforcement: EnforcementConfig, pub compression: CompressionConfig }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnforcementConfig {
    pub max_unsafe_blocks: usize, pub stale_after_months: i64,
    pub run_audit: bool, pub run_deny: bool, pub auto_fix: bool,
    pub ignore_paths: Vec<String>,
}

impl Default for EnforcementConfig {
    fn default() -> Self {
        Self { max_unsafe_blocks: 0, stale_after_months: 24,
               run_audit: true, run_deny: true, auto_fix: true, ignore_paths: vec![] }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct CompressionConfig {
    pub enforce: bool,
    pub min_compression_ratio: f64,
    pub max_fn_lines: usize,
    pub max_cyclomatic: u32,
    pub max_nesting: usize,
    pub max_lines_per_item: usize,
    pub min_lines_for_ratio: usize,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self { enforce: true, min_compression_ratio: 0.25, max_fn_lines: 50,
               max_cyclomatic: 10, max_nesting: 4, max_lines_per_item: 25,
               min_lines_for_ratio: 40 }
    }
}

pub fn load(root: &Path) -> crate::error::Result<Config> {
    let p = root.join(".rust-force.json");
    Ok(if p.is_file() {
        serde_json::from_str(&std::fs::read_to_string(p)?)?
    } else {
        Config::default()
    })
}
