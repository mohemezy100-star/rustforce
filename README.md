# Rust-FORCE

Rust quality and security gates for Claude Code, Qoder, Codex and OpenCode.

## Install

\`\`\`sh
cargo build --release
cargo install --path . --force
\`\`\`

## Commands

\`\`\`sh
rust-force hook <claude|qoder|codex|opencode> [PostToolUse]
rust-force scan [--index] [PATH...]
rust-force compress [--file PATH] < candidate.rs
rust-force contract [--file PATH]
rust-force fix [--apply] [PATH...]
rust-force audit | deny | freshness | enforce
rust-force mcp
\`\`\`

Hook exit codes: 0 allow/warn; 2 deny. Invalid configuration denies pre-tool operations.

- Capability-rooted file I/O; traversal and symlink paths are rejected.
- AST checks for unsafe blocks, functions, traits, implementations, foreign blocks and macro tokens.
- Full writes are gated before execution; edits must be reconstructable exactly.
- Patch targets are validated before execution and checked after execution.
- Secret and destructive-command pattern checks. This is not an OS sandbox.
- Read-only MCP tools with current and legacy protocol support.

Project hook configurations: \`.claude/settings.json\`, \`.qoder/settings.json\`, \`.codex/hooks.json\`, \`.opencode/plugins/rust-force.ts\`.

\`compression.enforce=false\` disables only line-budget checks. Structural and security checks stay enabled. Post-tool hooks report findings but cannot reverse completed writes.
