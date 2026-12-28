use anyhow::Result;
use std::path::PathBuf;

pub fn find() -> Result<PathBuf> {
    std::env::current_dir()?.ancestors()
        .find(|p| p.join("Cargo.toml").is_file())
        .map(Into::into)
        .ok_or_else(|| anyhow::anyhow!("Cargo.toml not found"))
}
