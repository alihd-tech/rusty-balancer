# Contributing to Rusty Balancer

Thank you for helping improve Rusty Balancer. Contributions are welcome across networking correctness, load balancing, security, resource management, observability, performance methodology, documentation, and deployment tooling.

The workspace version is currently **1.1.0**. HTTP/3 remains experimental. See [Security policy](SECURITY.md), [Security and operational hardening](docs/security.md), and the [Roadmap](docs/roadmap.md) before proposing deployment-facing changes.

## Development environment

- Stable Rust toolchain and Cargo 1.85 or newer.
- Git.
- Python 3 for selected smoke tests and the local benchmark harness.
- OpenSSL for TLS smoke tests.
- `aioquic==1.6.1` when the local curl build does not support HTTP/3.

Clone the repository and validate the default configuration:

```sh
git clone https://github.com/alihd-tech/rusty-balancer.git
cd rusty-balancer
cargo run --locked -p rusty-balancer -- validate
```

## Verification

Run the core workspace checks before opening a pull request:

```sh
cargo fmt --all -- --check
cargo check --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

For changes affecting TLS, management, TCP/UDP, or HTTP/3, run the relevant smoke tests. The complete verification gate is:

```sh
cargo install cargo-audit --locked
bash scripts/release-check.sh
```

Keep tests local and deterministic. Do not make CI depend on public services, production credentials, private keys, or externally managed upstream availability.

## Tests and regression coverage

- Add a focused regression test for each deterministic bug fix.
- Add configuration validation tests for accepted and rejected settings.
- Test protocol behavior at the narrowest practical layer, then add an end-to-end smoke test when integration boundaries are involved.
- Include timeout, cancellation, overload, and shutdown cases when changing asynchronous lifetimes.
- Keep performance benchmarks separate from correctness tests.
- Avoid tests that require real credentials or production infrastructure.

CI runs formatting, locked compilation, strict Clippy, workspace tests, TLS/management/transport smoke tests, HTTP/3 end-to-end tests, and RustSec advisory scanning. A separate job publishes an LCOV workspace coverage artifact. Coverage is reported without a percentage gate until a reliable baseline is reviewed.

## Architecture and code organization

Preserve the workspace boundaries described in [Architecture](docs/architecture.md). Prefer changes within the crate that owns the behavior. Cross-crate changes should explain why the boundary or interface needs to change.

The [Configuration reference](docs/configuration.md) is the source for TOML field names, defaults, and validation rules. Update examples and documentation whenever configuration behavior changes.

## Benchmarking evidence

The current `scripts/benchmark.py` is a loopback HTTP/1.1 harness, not a comprehensive protocol benchmark suite. Performance claims must include:

- Commit SHA and build profile.
- CPU, memory, operating system, and kernel.
- Rust toolchain version.
- Exact configuration, route, payload, and workload.
- Warm-up, request count, concurrency, and duration.
- Raw output and the command used to produce it.

Do not claim performance improvements without comparable repeated measurements. See [Build and deployment](docs/release.md) and [Roadmap](docs/roadmap.md).

## Pull request expectations

A pull request should:

1. Explain the problem and intended behavior.
2. Keep changes scoped and preserve crate boundaries.
3. Include tests or explain why tests are not applicable.
4. Update user-facing, configuration, and operational documentation when behavior changes.
5. Describe security, compatibility, configuration, and migration implications.
6. Include reproducible benchmark evidence for performance claims.

Use the pull request template and avoid combining unrelated refactors with behavior changes.

## Security reports

Do not publish exploit details, credentials, private keys, tokens, or live infrastructure configuration in public issues. Follow [SECURITY.md](SECURITY.md) for responsible disclosure.

## License

Rusty Balancer is dual-licensed under **MIT OR Apache-2.0**, at your option. The complete license texts are in [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE). Every workspace crate inherits the SPDX expression `MIT OR Apache-2.0` from the root workspace package metadata.

By intentionally submitting a contribution for inclusion, you agree that it is offered under the same dual-license terms, unless you clearly state otherwise. Do not submit code unless you have the right to contribute it under these terms. See the Apache-2.0 license for the applicable patent and contribution provisions.
