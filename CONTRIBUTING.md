# Contributing to Rusty Balancer

Thank you for taking an interest in Rusty Balancer. The project is an experimental Rust networking engine, and contributions should improve correctness, security, performance, operability, or documentation without overstating production readiness.

## Project status

The current project line is **0.1.0 development**. HTTP/3 remains experimental, and the project has not undergone an independent security audit. See [SECURITY.md](SECURITY.md), [docs/security.md](docs/security.md), and [docs/release.md](docs/release.md) before proposing deployment-facing changes.

## Development environment

- Stable Rust toolchain (the workspace MSRV is Rust 1.85).
- Cargo and Git.
- Python 3 for selected smoke tests.
- OpenSSL for TLS smoke tests.
- `aioquic==1.6.1` for the HTTP/3 smoke test when the local curl build does not support HTTP/3.

Clone the repository and validate the default configuration:

```sh
git clone https://github.com/alihd-tech/rusty-balancer.git
cd rusty-balancer
cargo run --locked -p rusty-balancer -- validate
```

## Before opening a pull request

Run the checks relevant to your change:

```sh
cargo fmt --all -- --check
cargo check --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

For changes affecting TLS, the management API, TCP/UDP, or HTTP/3, run the corresponding smoke checks. The complete release-candidate gate is:

```sh
bash scripts/release-check.sh
```

The full gate requires the additional tools listed above and `cargo-audit`. A passing CI run does not replace deployment-specific load, fault-injection, or security testing.

## Tests and regression coverage

- Add a focused regression test for each fixed bug when the behavior can be tested deterministically.
- Add configuration validation tests for accepted and rejected settings.
- Exercise protocol behavior at the narrowest practical layer, then add an end-to-end smoke test when integration boundaries are involved.
- Keep network tests local and deterministic. Do not make CI depend on public services or external upstream availability.
- Avoid tests that require real credentials, private keys, or production infrastructure.
- Do not use benchmark results as correctness tests. Performance tests should record their environment and workload separately.

The CI workflow runs workspace unit tests and dedicated TLS, management, transport, and HTTP/3 smoke checks. A separate coverage job publishes an LCOV artifact. Coverage is initially reported without a percentage gate so that a trustworthy baseline can be reviewed before setting thresholds.

## Benchmarking evidence

The current `scripts/benchmark.py` is a loopback-only HTTP/1.1 harness. It is not a comprehensive protocol or runtime benchmark suite. When publishing results, include:

- Commit SHA and build profile.
- CPU, memory, operating system, and kernel.
- Rust toolchain version.
- Exact configuration and workload.
- Warm-up, request count, concurrency, and duration.
- Raw output and the command used to produce it.

Do not claim performance improvements without comparable repeated measurements. See [Release and deployment](docs/release.md).

## Pull request expectations

A pull request should:

1. Explain the problem and the intended behavior.
2. Keep changes scoped and preserve the crate boundaries.
3. Include tests or explain why tests are not applicable.
4. Update user-facing and operational documentation when behavior changes.
5. Call out security, compatibility, configuration, and migration implications.
6. Include reproducible benchmark evidence for performance claims.

Use the pull request template and avoid bundling unrelated refactors with behavior changes.

## Security reports

Do not publish exploit details, credentials, private keys, tokens, or live infrastructure configuration in public issues. Follow [SECURITY.md](SECURITY.md) for responsible disclosure.

## License

Rusty Balancer is dual-licensed under **MIT OR Apache-2.0**, at your option. The complete license texts are in [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE). Every workspace crate inherits the SPDX expression `MIT OR Apache-2.0` from the root workspace package metadata.

By intentionally submitting a contribution for inclusion, you agree that it is offered under the same dual-license terms, unless you clearly state otherwise. Do not submit code unless you have the right to contribute it under these terms. See the Apache-2.0 license for the applicable patent and contribution provisions.
