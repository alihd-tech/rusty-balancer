#![cfg(unix)]

use rusty_runtime::{
    fingerprint, handler::OperationContext, AuthorizationError, AuthorizationGrant,
    AuthorizationRequest, DesiredResource, ExecutionAuthorizer, ExecutionPlan, FileStateStore,
    HandlerError, HandlerFuture, HostCapabilitySnapshot, HostExecutionContext, HostIdentity,
    HostInspector, NamespaceIdentity, NetworkSpec, ObservedResource, OperationPhase,
    ResourceHandlerCapabilities, ResourceHandlerRegistry, ResourceId, ResourceKind,
    ResourceSpecType, RuntimeBootstrapError, RuntimeLifecycle, RuntimePhase, StateStore,
    StoreError, TargetIdentity, TargetScope, TargetValidation, TypedDesiredResource,
    TypedResourceHandler,
};
use serde_json::json;
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Write},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt},
        process::ExitStatusExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FIXTURE_DIR: &str = "RUSTY_CRASH_TEST_DIR";
const FIXTURE_APPLY_EFFECT: &str = "RUSTY_CRASH_TEST_APPLY_EFFECT";

struct TestDirectory(PathBuf);

impl TestDirectory {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "rusty-process-recovery-{}-{nonce}",
            std::process::id()
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }
}

impl Drop for TestDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct FixtureInspector;

impl HostInspector for FixtureInspector {
    fn inspect(&self) -> io::Result<HostIdentity> {
        Ok(HostIdentity {
            platform: "linux".into(),
            kernel_release: "fixture".into(),
        })
    }

    fn inspect_capabilities(&self, identity: &HostIdentity) -> HostCapabilitySnapshot {
        let mut snapshot = HostCapabilitySnapshot::unknown(identity);
        snapshot.execution_context_fingerprint =
            Some(self.inspect_execution_context().unwrap().fingerprint());
        snapshot
    }

    fn inspect_execution_context(&self) -> io::Result<HostExecutionContext> {
        Ok(HostExecutionContext {
            platform: "linux".into(),
            kernel_release: "fixture".into(),
            boot_id: Some("01234567-89ab-cdef-0123-456789abcdef".into()),
            namespaces: ["mnt", "net", "pid"]
                .into_iter()
                .enumerate()
                .map(|(i, kind)| NamespaceIdentity {
                    kind: kind.into(),
                    inode: i as u64 + 1,
                })
                .collect(),
            cgroup_membership: None,
            observed_at_unix_ms: 1,
        })
    }

    fn revalidate_target(
        &self,
        target: &TargetIdentity,
        expected: &HostExecutionContext,
    ) -> TargetValidation {
        assert_eq!(expected, &self.inspect_execution_context().unwrap());
        target.validate().unwrap();
        TargetValidation::verified(target, expected, "stable isolated fixture")
    }
}

struct FixtureAuthorizer;

impl ExecutionAuthorizer for FixtureAuthorizer {
    fn authorize(
        &self,
        req: &AuthorizationRequest,
    ) -> Result<AuthorizationGrant, AuthorizationError> {
        // Deliberately allow the fixture effect even during recovery. If
        // recovery accidentally replays it, the effect ledger exposes it.
        Ok(AuthorizationGrant::new(req.principal.id.clone(), "fixture"))
    }
}

struct FixtureProvider {
    dir: PathBuf,
    pause_before_return: Option<bool>,
}

impl FixtureProvider {
    fn record_effect(&self, effect: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.dir.join("effects"))?;
        file.write_all(effect)?;
        file.sync_all()
    }

    fn apply_effect(&self) -> io::Result<()> {
        self.record_effect(b"apply\n")?;
        let path = self.dir.join("observed-proof");
        let mut file = OpenOptions::new().create_new(true).write(true).open(path)?;
        file.write_all(b"verified configuration")?;
        file.sync_all()
    }
}

impl TypedResourceHandler for FixtureProvider {
    type Spec = NetworkSpec;

    fn capabilities(&self) -> ResourceHandlerCapabilities {
        ResourceHandlerCapabilities {
            can_apply: true,
            can_rollback: true,
            ..ResourceHandlerCapabilities::read_only(
                ResourceKind::Network,
                NetworkSpec::SCHEMA_VERSION,
            )
        }
    }

    fn observe<'a>(
        &'a self,
        desired: &'a TypedDesiredResource<Self::Spec>,
        _context: &'a OperationContext,
    ) -> HandlerFuture<'a, Option<ObservedResource>> {
        Box::pin(async move {
            match fs::read(self.dir.join("observed-proof")) {
                Ok(proof) if proof == b"verified configuration" => Ok(Some(ObservedResource {
                    id: desired.id.clone(),
                    kind: ResourceKind::Network,
                    fingerprint: fingerprint(&serde_json::to_value(&desired.spec).unwrap()),
                    healthy: true,
                    attributes: Default::default(),
                })),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
                result => panic!("unexpected fixture state: {result:?}"),
            }
        })
    }

    fn plan(
        &self,
        desired: &TypedDesiredResource<Self::Spec>,
        _before: Option<&ObservedResource>,
    ) -> Result<ExecutionPlan, HandlerError> {
        Ok(ExecutionPlan {
            summary: "mutate a disposable fixture file".into(),
            reversible: true,
            required_host_capabilities: Vec::new(),
            target: TargetIdentity::new(
                ResourceKind::Network,
                desired.id.clone(),
                "netdev:fixture0",
                TargetScope::NetworkInterface {
                    name: "fixture0".into(),
                    ifindex: 1,
                    namespace_inode: 2,
                },
            ),
        })
    }

    fn apply<'a>(
        &'a self,
        _desired: &'a TypedDesiredResource<Self::Spec>,
        _plan: &'a ExecutionPlan,
        _before: Option<&'a ObservedResource>,
        _context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()> {
        Box::pin(async move {
            if self.pause_before_return != Some(false) {
                self.apply_effect().unwrap();
            }
            if self.pause_before_return.is_some() {
                fs::write(self.dir.join("inside-apply"), []).unwrap();
                // The parent must kill us here, before apply returns or
                // runtime recovery can be marked complete.
                std::future::pending::<()>().await;
            }
            Ok(())
        })
    }

    fn rollback<'a>(
        &'a self,
        _desired: &'a TypedDesiredResource<Self::Spec>,
        _before: Option<&'a ObservedResource>,
        _context: &'a OperationContext,
    ) -> HandlerFuture<'a, ()> {
        Box::pin(async move {
            self.record_effect(b"rollback\n").unwrap();
            Ok(())
        })
    }
}

fn store(dir: &Path) -> FileStateStore {
    FileStateStore::new(dir.join("runtime.json")).unwrap()
}

async fn bootstrap(
    dir: &Path,
    pause_before_return: Option<bool>,
) -> Result<RuntimeLifecycle<FileStateStore>, RuntimeBootstrapError> {
    let mut handlers = ResourceHandlerRegistry::default();
    handlers
        .register(FixtureProvider {
            dir: dir.into(),
            pause_before_return,
        })
        .unwrap();
    RuntimeLifecycle::bootstrap(FixtureInspector, handlers, FixtureAuthorizer, store(dir)).await
}

#[tokio::test]
#[ignore = "subprocess fixture; launched by recovery test"]
async fn crash_writer_fixture() {
    let dir = PathBuf::from(std::env::var_os(FIXTURE_DIR).expect("fixture directory"));
    let apply_effect = std::env::var(FIXTURE_APPLY_EFFECT).unwrap() == "1";
    let runtime = bootstrap(&dir, Some(apply_effect)).await.unwrap();
    let result = runtime
        .reconcile(&[DesiredResource {
            id: ResourceId("fixture-network".into()),
            kind: ResourceKind::Network,
            revision: 1,
            spec: json!({"interface": "fixture0", "addresses": [], "routes": [], "mtu": 1400}),
        }])
        .await;
    panic!("crash fixture returned from apply unexpectedly: {result:?}");
}

#[tokio::test]
async fn writer_crash_releases_lock_and_recovers_by_observation_without_replay() {
    for effect_completed in [false, true] {
        let tmp = TestDirectory::new();
        let dir = &tmp.0;
        let mut writer = ChildGuard(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "crash_writer_fixture",
                    "--nocapture",
                ])
                .env(FIXTURE_DIR, dir)
                .env(
                    FIXTURE_APPLY_EFFECT,
                    if effect_completed { "1" } else { "0" },
                )
                .spawn()
                .unwrap(),
        );
        let marker = dir.join("inside-apply");
        let deadline = Instant::now() + Duration::from_secs(15);
        while !marker.is_file() {
            assert_eq!(
                writer.0.try_wait().unwrap(),
                None,
                "writer exited before applying"
            );
            assert!(
                Instant::now() < deadline,
                "timed out waiting for fixture apply"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let interrupted = store(dir).load().await.unwrap();
        assert_eq!(interrupted.operations.operations.len(), 1);
        let interrupted_op = &interrupted.operations.operations[0];
        assert_eq!(interrupted_op.phase, OperationPhase::Applying);
        assert!(matches!(
            bootstrap(dir, None).await,
            Err(RuntimeBootstrapError::StateStoreLock(
                StoreError::WriterAlreadyLocked
            ))
        ));

        writer.0.kill().unwrap();
        assert_eq!(writer.0.wait().unwrap().signal(), Some(libc::SIGKILL));
        // Recovery must acquire the existing lock, not delete the lock file.
        let lock_path = dir.join("runtime.json.lock");
        let before_lock = fs::metadata(&lock_path).unwrap();
        let recovered = bootstrap(dir, None).await.unwrap();
        let after_lock = fs::metadata(&lock_path).unwrap();
        assert_eq!(
            (before_lock.dev(), before_lock.ino()),
            (after_lock.dev(), after_lock.ino())
        );
        let status = recovered.status().snapshot();
        let summary = status.recovery.unwrap();
        let persisted = store(dir).load().await.unwrap();
        assert_eq!(persisted.operations.operations.len(), 1);
        let final_op = &persisted.operations.operations[0];
        assert_eq!(final_op.id, interrupted_op.id);
        assert_eq!(summary.applied, 0, "startup may observe but must not apply");

        if effect_completed {
            assert_eq!(status.phase, RuntimePhase::Ready);
            assert_eq!(summary.unchanged, 1);
            assert_eq!(summary.failed, 0);
            assert_eq!(final_op.phase, OperationPhase::Committed);
            assert!(final_op.after.is_some());
            assert_eq!(fs::read(dir.join("effects")).unwrap(), b"apply\n");
        } else {
            assert_eq!(status.phase, RuntimePhase::Degraded);
            assert_eq!(summary.failed, 1);
            assert_eq!(final_op.phase, OperationPhase::Failed);
            assert!(!dir.join("effects").exists());
            assert!(!dir.join("observed-proof").exists());
        }
    }
}
