# Build, verification, and deployment

This guide covers building Rusty Balancer 1.1.0 from source, running the release verification gate, creating a local Linux distribution archive, and deploying the supplied container or systemd examples.

The workspace version is declared once in the root `Cargo.toml` and inherited by all crates. The CLI reports that version with `rusty-balancer --version`.

## Build from source

Requirements:

- Rust and Cargo 1.85 or newer.
- A committed `Cargo.lock`.
- Python 3 and OpenSSL for the full integration smoke suite.
- `cargo-audit` for the dependency advisory gate.

Build and validate:

```bash
cargo check --locked --workspace
cargo build --locked --release -p rusty-balancer
./target/release/rusty-balancer --version
./target/release/rusty-balancer --config configs/balancer.toml validate
```

## Verification

Run the standard workspace checks:

```bash
cargo fmt --all -- --check
cargo check --locked --workspace
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

Run the complete release gate:

```bash
cargo install cargo-audit --locked
bash scripts/release-check.sh
```

The release gate includes formatting, locked compilation, strict Clippy, workspace tests, TLS, management, TCP/UDP and HTTP/3 smoke tests, and RustSec advisory scanning. The HTTP/3 smoke test uses an HTTP/3-capable curl or `aioquic==1.6.1`. A failed check should be resolved rather than bypassed.

The GitHub Actions workflow runs the corresponding checks and publishes an LCOV workspace coverage artifact. Coverage is reported without a percentage threshold until the baseline has been reviewed.

## Create a local distribution archive

```bash
bash scripts/package.sh
```

The packaging script:

1. Reads the version and target triple from Cargo metadata and the Rust toolchain.
2. Runs workspace tests, builds the optimized CLI, and runs the RustSec audit.
3. Creates a versioned archive under `dist/`.
4. Includes the binary, README, lockfile, both license texts, operational documentation, systemd example, configuration examples, static example, and dependency metadata.
5. Writes a SHA-256 checksum beside the archive.

The script currently supports Linux on the build host's architecture. It creates a local, unsigned archive; it does not create a Git tag, GitHub Release, signature, provenance attestation, container image, or registry publication. A checksum detects accidental corruption but does not authenticate the publisher.

## Docker Compose

From the repository root:

```bash
docker compose -f deploy/compose.yaml up --build
curl http://127.0.0.1:8080/
```

The image uses the included container configuration, which serves the static example on port 8080. The Compose example binds the host port to loopback, runs as UID 10001, drops Linux capabilities, uses a read-only root filesystem, and applies PID and memory limits.

To use application routes or other listeners, provide an explicitly reviewed image configuration and network mapping. Do not expose the management listener through a public port mapping. Mount certificate and persistent ACME state directories with restrictive ownership and permissions when those features are used.

## systemd

The repository includes:

- `deploy/systemd/rusty-balancer.service`: a hardened systemd unit.
- `deploy/systemd/balancer.toml`: a loopback-safe static-site configuration.

The unit runs as the dedicated `rusty-balancer` user, uses a private state directory, applies filesystem and kernel restrictions, limits capabilities, and validates the configuration before starting the service.

A typical installation layout is:

- Binary: `/usr/local/bin/rusty-balancer`
- Configuration: `/etc/rusty-balancer/balancer.toml`
- Static content: `/var/lib/rusty-balancer/public`
- Service: `/etc/systemd/system/rusty-balancer.service`

Create the user and directories, install the reviewed binary and configuration, set ownership so the service can read configuration and content without modifying them, then enable the unit:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now rusty-balancer
sudo systemctl status rusty-balancer --no-pager
sudo journalctl -u rusty-balancer -f
```

The sample configuration binds to loopback. Change listener exposure only after reviewing firewall rules, upstream trust, static roots, certificates, and resource limits.

## Benchmark procedure

The current benchmark harness measures loopback HTTP/1.1:

```bash
python3 scripts/benchmark.py --requests 10000 --concurrency 32
```

It reports successful requests per second, errors, received body bytes, and latency percentiles. Use the same binary profile, payload, configuration, host, connection reuse, concurrency, and warm-up when comparing revisions.

Record at least:

- Commit SHA and Rust toolchain.
- CPU, memory, operating system, and kernel.
- Build profile and configuration.
- URL/route, payload size, request count, concurrency, and warm-up.
- Raw JSON output and any errors.

This harness does not currently benchmark HTTP/2, HTTP/3, cross-host traffic, or production network conditions. Do not present a loopback result as a universal throughput claim.

## Versioning and publication

The root workspace package version is the source of truth. Crates inherit it through `version.workspace = true`; `Cargo.lock` records the resolved workspace package versions.

For a version update:

1. Update `[workspace.package].version` in the root `Cargo.toml`.
2. Regenerate or carefully synchronize the workspace package entries in `Cargo.lock`.
3. Run `cargo check --locked --workspace`, tests, and the complete release gate.
4. Confirm `rusty-balancer --version`, package archive naming, README badge, and release notes.
5. Create and publish a tag/release only after review of artifacts, checksums, signatures, and provenance.

The local packaging script does not create a tag or publish a release. The `.github/workflows/release.yml` workflow publishes a GitHub Release when a `v*` tag is pushed. It verifies that the tag matches the workspace version, builds the archive, runs tests and the RustSec audit, extracts the matching changelog section, and attaches the archive and checksum. The published archive is unsigned and has no provenance attestation; the SHA-256 checksum detects accidental corruption but does not authenticate the publisher.

After merging the release workflow, publish a version with an annotated tag on the reviewed `main` commit:

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
git tag -a v1.1.0 -m "Rusty Balancer v1.1.0"
git push origin v1.1.0
```

The tag push starts the release workflow. Wait for its checks and confirm the GitHub Release contains both the Linux archive and its `.sha256` file before announcing the release.
