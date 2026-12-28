pub type Result<T> = anyhow::Result<T>;

#[derive(Debug, thiserror::Error)]
pub enum ForceError {
    #[error("{0}")]
    Message(String),
}
