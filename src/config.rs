use serde::{Deserialize, Serialize};
use std::{io::ErrorKind, path::Path};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub enforcement: EnforcementConfig,
    pub compression: CompressionConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnforcementConfig {
    pub max_unsafe_blocks: usize,
    pub run_audit: bool,
    pub run_deny: bool,
    pub auto_fix: bool,
    pub strict_tool_missing: bool,
    pub ignore_paths: Vec<String>,
}
impl Default for EnforcementConfig {
    fn default() -> Self {
        Self { max_unsafe_blocks: 0, run_audit: true, run_deny: true, auto_fix: false,
            strict_tool_missing: false, ignore_paths: Vec::new() }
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
            max_cyclomatic: 10, max_nesting: 4, max_lines_per_item: 25, min_lines_for_ratio: 40 }
    }
}

pub fn load(root: &Path) -> anyhow::Result<Config> {
    let path = root.join(".rust-force.json");
    let cfg = match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => anyhow::bail!("configuration symlink rejected"),
        Ok(meta) if meta.is_file() => serde_json::from_slice::<Config>(&std::fs::read(&path)?)
            .map_err(|e| anyhow::anyhow!("invalid .rust-force.json: {e}"))?,
        Ok(_) => anyhow::bail!(".rust-force.json must be a regular file"),
        Err(e) if e.kind() == ErrorKind::NotFound => Config::default(),
        Err(e) => return Err(e.into()),
    };
    let c = &cfg.compression;
    anyhow::ensure!((0.0..1.0).contains(&c.min_compression_ratio),
        "min_compression_ratio must be in [0, 1)");
    anyhow::ensure!(c.max_fn_lines > 0 && c.max_cyclomatic > 0 && c.max_lines_per_item > 0,
        "compression thresholds must be positive");
    Ok(cfg)
}
