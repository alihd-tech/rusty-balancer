use crate::model::RuntimeSnapshot;
use std::{io, path::{Path, PathBuf}};
use tokio::io::AsyncWriteExt;

#[derive(Debug)]
pub enum StoreError { Io(io::Error), Decode(serde_json::Error), InvalidPath }
impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self { Self::Io(e) => write!(f, "state store I/O: {e}"), Self::Decode(e) => write!(f, "state store decode: {e}"), Self::InvalidPath => write!(f, "state path must name a file") }
    }
}
impl std::error::Error for StoreError {}
impl From<io::Error> for StoreError { fn from(e: io::Error) -> Self { Self::Io(e) } }
impl From<serde_json::Error> for StoreError { fn from(e: serde_json::Error) -> Self { Self::Decode(e) } }

pub trait StateStore: Send + Sync {
    fn load<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output=Result<RuntimeSnapshot, StoreError>> + Send + 'a>>;
    fn save<'a>(&'a self, snapshot: &'a RuntimeSnapshot) -> std::pin::Pin<Box<dyn std::future::Future<Output=Result<(), StoreError>> + Send + 'a>>;
}

#[derive(Clone, Debug)]
pub struct FileStateStore { path: PathBuf }
impl FileStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if path.file_name().is_none() { return Err(StoreError::InvalidPath); }
        Ok(Self { path })
    }
    pub fn path(&self) -> &Path { &self.path }
}
impl StateStore for FileStateStore {
    fn load<'a>(&'a self) -> std::pin::Pin<Box<dyn std::future::Future<Output=Result<RuntimeSnapshot, StoreError>> + Send + 'a>> {
        Box::pin(async move {
            match tokio::fs::read(&self.path).await {
                Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(RuntimeSnapshot::default()),
                Err(e) => Err(StoreError::Io(e)),
            }
        })
    }
    fn save<'a>(&'a self, snapshot: &'a RuntimeSnapshot) -> std::pin::Pin<Box<dyn std::future::Future<Output=Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move {
            let parent = self.path.parent().ok_or(StoreError::InvalidPath)?;
            tokio::fs::create_dir_all(parent).await?;
            let bytes = serde_json::to_vec_pretty(snapshot)?;
            let temp = self.path.with_extension(format!("tmp-{}-{}", std::process::id(), snapshot.generation));
            let mut file = tokio::fs::OpenOptions::new().create(true).truncate(true).write(true).open(&temp).await?;
            file.write_all(&bytes).await?;
            file.sync_all().await?;
            drop(file);
            tokio::fs::rename(&temp, &self.path).await?;
            if let Ok(dir) = std::fs::File::open(parent) { let _ = dir.sync_all(); }
            Ok(())
        })
    }
}
