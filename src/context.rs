use crate::config::{self, Config};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct Context { pub root: PathBuf, pub config: Config }

impl Context {
    pub fn load(root: &Path) -> anyhow::Result<Self> {
        Ok(Self { root: root.into(), config: config::load(root)? })
    }
}
