use anyhow::{Context as _, Result};
use cargo_metadata::{Metadata, MetadataCommand};
use std::path::Path;

pub struct CratesClient { metadata: Metadata }

impl CratesClient {
    pub fn new(mp: Option<&Path>) -> Result<Self> {
        let mut c = MetadataCommand::new();
        if let Some(p) = mp { c.manifest_path(p.to_path_buf()); }
        Ok(Self { metadata: c.exec().context("metadata failed")? })
    }
    pub fn workspace_root(&self) -> &Path {
        self.metadata.workspace_root.as_std_path()
    }
    pub fn members(&self) -> impl Iterator<Item = &str> {
        self.metadata.workspace_members.iter().map(|id| id.repr.as_str())
    }
}
