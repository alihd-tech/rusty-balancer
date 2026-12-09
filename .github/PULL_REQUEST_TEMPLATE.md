## Summary

Describe the change and the user-visible or operational behavior it affects.

## Motivation and context

What problem does this solve? Link related issues or design notes.

## Change type

- [ ] Bug fix
- [ ] Feature
- [ ] Performance
- [ ] Security / hardening
- [ ] Documentation
- [ ] Refactoring

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo check --locked --workspace`
- [ ] `cargo clippy --locked --workspace --all-targets -- -D warnings`
- [ ] `cargo test --locked --workspace`
- [ ] Relevant smoke tests (TLS / management / TCP-UDP / HTTP/3)
- [ ] `bash scripts/release-check.sh` (when practical)

Describe any checks not run and why.

## Security and compatibility

- Security implications:
- Configuration or migration impact:
- Backward-compatibility impact:

## Evidence

Attach logs, screenshots, test output, or reproducible benchmark results as applicable. Performance claims must include the commit, hardware, OS, toolchain, configuration, workload, warm-up, and raw output.
