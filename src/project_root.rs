use std::path::PathBuf;

pub fn find() -> anyhow::Result<PathBuf> {
    if let Ok(meta) = cargo_metadata::MetadataCommand::new().exec() {
        return Ok(meta.workspace_root.into_std_path_buf());
    }
    std::env::current_dir()?.ancestors().find(|p| p.join("Cargo.toml").is_file())
        .map(PathBuf::from).ok_or_else(|| anyhow::anyhow!("Cargo.toml not found"))
}
