use crate::model::RuntimeSnapshot;
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::{Path, PathBuf},
    pin::Pin,
};
use tokio::io::AsyncWriteExt;

const CURRENT_SCHEMA_VERSION: u32 = 1;

#[derive(Serialize, Deserialize)]
struct PersistedSnapshot {
    schema_version: u32,
    snapshot: RuntimeSnapshot,
}

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    Decode(serde_json::Error),
    InvalidPath,
    WriterAlreadyLocked,
    UnsupportedPlatform,
    GenerationExhausted,
    UnsupportedSchemaVersion { found: u32, supported: u32 },
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => write!(f, "state store I/O: {error}"),
            Self::Decode(error) => write!(f, "state store decode: {error}"),
            Self::InvalidPath => write!(f, "state path must name a file"),
            Self::WriterAlreadyLocked => write!(f, "runtime state store already has an active writer"),
            Self::UnsupportedPlatform => write!(f, "exclusive state-store locking is unsupported on this platform"),
            Self::GenerationExhausted => write!(f, "runtime snapshot generation exhausted"),
            Self::UnsupportedSchemaVersion { found, supported } => write!(
                f,
                "unsupported runtime snapshot schema version {found}; this binary supports up to {supported}"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<io::Error> for StoreError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for StoreError {
    fn from(error: serde_json::Error) -> Self {
        Self::Decode(error)
    }
}

pub trait StateStoreWriterLock: Send {}

impl StateStoreWriterLock for StateStoreLock {}

pub trait StateStore: Send + Sync {
    /// Acquire a process-lifetime exclusive writer lease when the backend
    /// supports one. In-memory and externally serialized stores may use the
    /// default no-op implementation.
    fn acquire_writer_lock(&self) -> Result<Option<Box<dyn StateStoreWriterLock>>, StoreError> {
        Ok(None)
    }

    fn load<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<RuntimeSnapshot, StoreError>> + Send + 'a>>;

    fn save<'a>(
        &'a self,
        snapshot: &'a RuntimeSnapshot,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), StoreError>> + Send + 'a>>;
}

/// Process-lifetime exclusive writer lease for a file-backed runtime store.
///
/// The lock file is intentionally persistent. Kernel advisory locking is
/// released automatically on process exit or crash, so stale lock files never
/// need unsafe PID-based cleanup.
pub struct StateStoreLock {
    file: std::fs::File,
}

impl Drop for StateStoreLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            // SAFETY: the descriptor remains owned by this guard for the call.
            unsafe {
                libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct FileStateStore {
    path: PathBuf,
}

impl FileStateStore {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, StoreError> {
        let path = path.into();
        if path.file_name().is_none() {
            return Err(StoreError::InvalidPath);
        }

        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Acquire a non-blocking, process-lifetime exclusive writer lease.
    /// A second runtime process cannot share this state file, even if it has
    /// its own in-process reconciliation mutex.
    pub fn acquire_writer_lock(&self) -> Result<StateStoreLock, StoreError> {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

            let parent = self
                .path
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            std::fs::create_dir_all(parent)?;
            let lock_path = PathBuf::from(format!("{}.lock", self.path.to_string_lossy()));
            let mut options = std::fs::OpenOptions::new();
            options.read(true).write(true).create(true);
            options
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
            let file = options.open(&lock_path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.uid() != unsafe { libc::geteuid() }
                || metadata.permissions().mode() & 0o077 != 0
            {
                return Err(StoreError::InvalidPath);
            }

            // SAFETY: flock operates on the live descriptor owned by file.
            let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if result != 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::WouldBlock {
                    return Err(StoreError::WriterAlreadyLocked);
                }
                return Err(StoreError::Io(error));
            }
            Ok(StateStoreLock { file })
        }
        #[cfg(not(unix))]
        {
            Err(StoreError::UnsupportedPlatform)
        }
    }
}

impl StateStore for FileStateStore {
    fn acquire_writer_lock(&self) -> Result<Option<Box<dyn StateStoreWriterLock>>, StoreError> {
        Ok(Some(Box::new(FileStateStore::acquire_writer_lock(self)?)))
    }

    fn load<'a>(
        &'a self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<RuntimeSnapshot, StoreError>> + Send + 'a>>
    {
        Box::pin(async move {
            match tokio::fs::read(&self.path).await {
                Ok(bytes) => {
                    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
                    let is_versioned = value.get("schema_version").is_some();

                    if is_versioned {
                        let persisted: PersistedSnapshot = serde_json::from_value(value)?;
                        match persisted.schema_version {
                            0 => {
                                // Version zero used the same snapshot payload but had no
                                // envelope. Rewrite it atomically in the current format.
                                self.save(&persisted.snapshot).await?;
                                Ok(persisted.snapshot)
                            }
                            CURRENT_SCHEMA_VERSION => Ok(persisted.snapshot),
                            found => Err(StoreError::UnsupportedSchemaVersion {
                                found,
                                supported: CURRENT_SCHEMA_VERSION,
                            }),
                        }
                    } else {
                        // Backward compatibility: snapshots written before schema
                        // envelopes were introduced are upgraded on first load.
                        let snapshot: RuntimeSnapshot = serde_json::from_value(value)?;
                        self.save(&snapshot).await?;
                        Ok(snapshot)
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    Ok(RuntimeSnapshot::default())
                }
                Err(error) => Err(StoreError::Io(error)),
            }
        })
    }

    fn save<'a>(
        &'a self,
        snapshot: &'a RuntimeSnapshot,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), StoreError>> + Send + 'a>> {
        Box::pin(async move {
            let parent = self
                .path
                .parent()
                .filter(|path| !path.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            tokio::fs::create_dir_all(parent).await?;

            let file_name = self
                .path
                .file_name()
                .ok_or(StoreError::InvalidPath)?
                .to_string_lossy();
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let temporary_path =
                parent.join(format!(".{file_name}.{}.{}.tmp", std::process::id(), nonce));

            let result = async {
                let persisted = PersistedSnapshot {
                    schema_version: CURRENT_SCHEMA_VERSION,
                    snapshot: snapshot.clone(),
                };
                let bytes = serde_json::to_vec_pretty(&persisted)?;
                let mut options = std::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let file = options.open(&temporary_path)?;
                let mut file = tokio::fs::File::from_std(file);
                file.write_all(&bytes).await?;
                file.sync_all().await?;
                drop(file);

                tokio::fs::rename(&temporary_path, &self.path).await?;
                std::fs::File::open(parent)?.sync_all()?;
                Ok::<(), StoreError>(())
            }
            .await;

            if result.is_err() {
                let _ = tokio::fs::remove_file(&temporary_path).await;
            }

            result
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ResourceId;
    use std::collections::BTreeMap;

    #[tokio::test]
    async fn saves_and_restores_snapshot_atomically() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("rusty-state-store-{}-{nonce}", std::process::id()));
        let path = directory.join("state.json");
        let store = FileStateStore::new(&path).unwrap();
        let mut snapshot = RuntimeSnapshot {
            generation: 7,
            ..RuntimeSnapshot::default()
        };
        snapshot.desired.insert(
            ResourceId("service:web".into()),
            crate::model::DesiredResource {
                id: ResourceId("service:web".into()),
                kind: crate::model::ResourceKind::Service,
                revision: 7,
                spec: serde_json::json!({"command": "web"}),
            },
        );
        snapshot.observed = BTreeMap::new();

        store.save(&snapshot).await.unwrap();
        assert_eq!(store.load().await.unwrap(), snapshot);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    #[tokio::test]
    async fn upgrades_legacy_unversioned_snapshot_on_load() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "rusty-legacy-state-store-{}-{nonce}",
            std::process::id()
        ));
        tokio::fs::create_dir_all(&directory).await.unwrap();
        let path = directory.join("state.json");
        tokio::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "generation": 4,
                "desired": {
                    "service:web": {
                        "id": "service:web",
                        "kind": "service",
                        "revision": 4,
                        "spec": {"command": "web"}
                    }
                },
                "observed": {},
                "operations": {
                    "operations": [{
                        "id": "operation-4",
                        "revision": 4,
                        "phase": "committed",
                        "started_unix_ms": 4000,
                        "detail": null
                    }]
                }
            }))
            .unwrap(),
        )
        .await
        .unwrap();

        let store = FileStateStore::new(&path).unwrap();
        let snapshot = store.load().await.unwrap();

        assert_eq!(snapshot.generation, 4);
        assert_eq!(snapshot.desired.len(), 1);
        assert_eq!(snapshot.operations.operations.len(), 1);
        assert_eq!(snapshot.operations.operations[0].id, "operation-4");

        let persisted: serde_json::Value =
            serde_json::from_slice(&tokio::fs::read(&path).await.unwrap()).unwrap();
        assert_eq!(persisted["schema_version"], CURRENT_SCHEMA_VERSION);
        assert_eq!(persisted["snapshot"]["generation"], 4);

        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    #[tokio::test]
    async fn rejects_a_snapshot_from_a_newer_schema() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "rusty-future-state-store-{}-{nonce}",
            std::process::id()
        ));
        tokio::fs::create_dir_all(&directory).await.unwrap();
        let path = directory.join("state.json");
        tokio::fs::write(
            &path,
            serde_json::to_vec(&serde_json::json!({
                "schema_version": CURRENT_SCHEMA_VERSION + 1,
                "snapshot": {
                    "generation": 0,
                    "desired": {},
                    "observed": {},
                    "operations": {"operations": []}
                }
            }))
            .unwrap(),
        )
        .await
        .unwrap();

        let original = tokio::fs::read(&path).await.unwrap();
        let store = FileStateStore::new(&path).unwrap();
        let error = store.load().await.unwrap_err();

        assert!(matches!(
            error,
            StoreError::UnsupportedSchemaVersion {
                found,
                supported: CURRENT_SCHEMA_VERSION
            } if found == CURRENT_SCHEMA_VERSION + 1
        ));
        assert_eq!(tokio::fs::read(&path).await.unwrap(), original);

        tokio::fs::remove_dir_all(directory).await.unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn writer_lock_is_exclusive_and_released_after_owner_exit() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "rusty-state-writer-lock-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let store = FileStateStore::new(directory.join("runtime.json")).unwrap();

        let first = store.acquire_writer_lock().unwrap();
        assert!(matches!(
            store.acquire_writer_lock(),
            Err(StoreError::WriterAlreadyLocked)
        ));
        drop(first);

        let second = store.acquire_writer_lock().unwrap();
        drop(second);
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[tokio::test]
    async fn missing_state_file_loads_empty_snapshot() {
        let path = std::env::temp_dir().join(format!(
            "rusty-missing-state-{}-{}.json",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let store = FileStateStore::new(path).unwrap();

        assert_eq!(store.load().await.unwrap(), RuntimeSnapshot::default());
    }
}
