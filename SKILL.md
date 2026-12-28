---
name: rust-force
description: Enforce compact, current and safe Rust code in projects using Rust-FORCE.
---

# Rust-FORCE

Before editing, run `rust-force contract --file <path>`.

Validate candidates with `rust-force compress --file <path> < candidate.rs`.

- Keep functions within the configured line, complexity and nesting limits.
- Prefer current maintained crates and verify APIs before adding dependencies.
- Avoid unnecessary wrappers, cloning, duplicate logic and unsafe Rust.
- Do not weaken policy or tests to make a change pass.
- For an edit that cannot be reconstructed exactly, use a full-file replacement.
- After changes, run `cargo fmt --all`, `cargo clippy --all-targets --all-features -- -D warnings` and `cargo test --all-targets --all-features`.
