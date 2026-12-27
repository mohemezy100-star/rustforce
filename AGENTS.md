# AGENTS.md

## Project
`rust-force`: a CLI and library that gates AI agent tool calls for Rust projects.

## Commands
    cargo build
    cargo test
    cargo clippy --all-targets -- -D warnings
    cargo fmt --check

## Layout
- `src/main.rs`: CLI
- `src/engine.rs`: combines checks into an allow / warn / block outcome
- `src/gate.rs`: budget and structural rules
- `src/security.rs`: shell, path and secret checks
- `src/hooks.rs`, `src/integrations.rs`, `src/mcp.rs`: agent interfaces
- `src/config.rs`, `src/report.rs`: configuration and finding types
- `tests/gate.rs`: integration tests

## Conventions
- Return `anyhow::Result`; no `unwrap` outside tests.
- No `unsafe`.
- Dependencies are pinned with `=`; ask before adding or upgrading.
- Exit code 2 from `hook` means block. Keep that contract.
- Add a test in `tests/gate.rs` for every new or changed rule, and update the rule table in `README.md`.
- Never weaken a rule or test just to make a change pass.
