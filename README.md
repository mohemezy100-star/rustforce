# rust-force

A Rust quality gate for AI coding agents. It checks commands and file writes before they run, and blocks Rust code that exceeds a size or complexity budget.

> **Status:** not yet built or tested. `src/engine.rs` uses `finding!` without `use crate::finding;`, so compilation is expected to fail until that line is added.

## Install

```bash
cargo build
cargo test
cargo install --path .
```

## Commands

Run inside a Cargo project (the nearest `Cargo.toml` upward is the root).

| Command | Purpose | Exit code |
|---|---|---|
| `rust-force contract [--file F]` | Print the budget to follow before writing `F` | 0 |
| `rust-force compress --file F < new.rs` | Check `new.rs` as a replacement for `F` (empty input checks `F` itself) | 0 pass, 1 fail |
| `rust-force hook <agent> [event]` | Read a tool-call JSON on stdin | 0 allow, 2 block |
| `rust-force mcp` | JSON-RPC over stdio: `check_compression`, `compression_contract` | |

## Budget

- Rewrite: `max(ceil(old_lines × 0.75), 40) + new_items × 25`
- New file: `max(items × 25, 40)`

Lines exclude blanks and `//` comments.

## Rules

| Rule | Meaning | Level |
|---|---|---|
| RF100–105 | Dangerous shell pattern | Error |
| RF110 / RF111 | Path or patch outside the project root | Error |
| RF120–123 | Possible secret | Warning |
| RF130 | The text `unsafe` appears in written content | Error |
| RF500 / RF501 | Rewrite / new file over budget | Error |
| RF510–512 | Function too long (50), complex (10) or nested (4) | Error |
| RF513 | Pass-through wrapper | Error |
| RF550 / RF551 / RF553 | Verbose `if` return / dead tail `let` / tail `return` | Error |
| RF552 | `.clone()` on a temporary | Warning |

## Configuration

Optional `.rust-force.json` in the project root:

```json
{
  "compression": {
    "enforce": true,
    "min_compression_ratio": 0.25,
    "max_fn_lines": 50,
    "max_cyclomatic": 10,
    "max_nesting": 4,
    "max_lines_per_item": 25,
    "min_lines_for_ratio": 40
  }
}
```

`enforce: false` turns off only the line budget (RF500/501) in `compress` and `hook`. The `enforcement` section is parsed but not used yet.

## Claude Code hook

`.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "Bash|Write", "hooks": [{ "type": "command", "command": "rust-force hook claude" }] }
    ]
  }
}
```

## Known limitations

- Only full-content writes are budget-checked. Partial edits are not.
- Relative paths in `apply_patch` are reported as traversal (RF111).
- The MCP server does not implement `initialize`, so standard MCP clients are unlikely to connect.
- Shell, secret and `unsafe` checks are plain text matches. They can be bypassed or raise false positives, so this is not a sandbox.
- The compression check also applies to non-Rust files written through the hook.
