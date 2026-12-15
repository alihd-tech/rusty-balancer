# Eyval Host Runtime integration

Rusty Balancer remains an independently usable networking and host-runtime substrate. Eyval is an optional control plane that owns desired state, authenticated identity, policy decisions and durable operation/attempt/dispatch records. Rusty executes only a single explicitly authorized dispatch at a time.

## Protocol boundary

The Rusty-side adapter accepts `EyvalRuntimeReconcileRequest` with `protocolVersion: 3`. The request is strict JSON (`deny_unknown_fields`) and contains:

- the durable Eyval operation envelope;
- the currently executing attempt;
- the short-lived dispatch envelope; and
- one typed desired resource.

The caller context and local installation identity are separate trusted inputs:

- `EyvalCallerContext` must be derived from authenticated local IPC peer credentials, not copied from an untrusted request body;
- `EyvalLocalIdentity` must be read from the Core OS API-owned installation identity store;
- the internal API dispatch service must validate that the operation, attempt and dispatch are still durable, current and assigned to this host before calling `RuntimeLifecycle::reconcile_eyval_v3`.

This crate supplies the typed runtime entry point and authorization adapter. The separate Eyval host-runtime process and Core OS API must provide the Unix-socket server, peer-credential extraction and durable API lookup. No browser-facing mutation endpoint or generic shell capability is added here.

## Authorization and replay protection

Every dispatch is bound to the exact operation ID, attempt ID, dispatch ID, idempotency key, capability/action, target, principal, administrative scope, installation and node.

The runtime rejects:

- offline authority grants in this integration slice;
- missing or mismatched operation/dispatch idempotency keys;
- expired dispatches or decisions, or a dispatch that outlives its policy decision;
- mismatched IPC caller, initiator, effective principal, delegation, installation or node;
- a Rusty target identity that does not match the exact Eyval resource; and
- reuse of an attempt ID already recorded for the local operation.

A retry after interruption must use a new Eyval attempt ID, current dispatch and current authorization. Rusty preserves the logical operation ID and the new attempt ID in its local journal and handler contexts.

## Startup and persistence safety

Startup recovery is observation-only. It may verify that a previously interrupted operation already converged or that a rollback had already restored the captured state. It never replays an interrupted apply or rollback. An incomplete or partially applied operation is classified as failed and waits for a fresh authorized dispatch.

The file-backed state store uses a non-blocking exclusive writer lease held for the complete `RuntimeLifecycle` lifetime. The lock is kernel-managed and released automatically when the process exits or crashes. Stores that provide their own external serialization may retain the default no-op lock hook.

Optional provider availability is reported per handler. A missing Docker socket, nftables facility or delegated cgroup root does not by itself mark an otherwise idle runtime degraded. A requested resource that cannot be observed or reconciled does affect runtime health.

## Mutation acceptance gate

`EyvalMutationGate::default()` is `Disabled`. Observation and status reporting remain available, but apply and rollback are denied until the installation acceptance process explicitly supplies `EyvalMutationGate::Accepted`.

The accepted state must be controlled by the trusted installer/runtime integration, not by a client-provided request field. Keep the gate disabled in standalone Rusty Balancer deployments.

## Verification

Run the workspace checks and provider-specific tests:

```bash
cargo fmt --all -- --check
cargo check --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
cargo audit --deny warnings
```

The acceptance suite must also cover multi-process writer locking, interrupted apply/rollback recovery, attempt replay rejection, expired decisions, exact target mismatch, and host-provider rollback under injected failures.
