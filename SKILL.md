---
name: rust-force
description: Write compact Rust that passes the rust-force quality gate. Use whenever creating, rewriting or refactoring .rs files in a project that uses rust-force (has .rust-force.json or a rust-force hook), or when a write is blocked with an RF rule code.
---

# rust-force

## Before writing
Run `rust-force contract --file <path>` and keep to the printed budget.

## Check a candidate
Save it to a temporary file, then run:

    rust-force compress --file <path> < candidate.rs

Exit 0 means pass. Otherwise read `findings` in the JSON output.

## Write code that passes
- Keep functions within 50 lines, complexity 10 and nesting 4.
- Prefer iterator adapters over manual loops.
- End with an expression, not `return`.
- Call the target directly instead of adding a pass-through wrapper.
- Avoid `.clone()` on temporaries.
- Avoid `unsafe`.

## When blocked
- RF500/501: remove duplication and merge logic. Do not cram statements onto one line or delete needed behavior or tests.
- RF510-512: split by responsibility.
- RF130: check whether the word is only in a comment or string; reword it, or ask the user if the code really needs `unsafe`.

Do not edit `.rust-force.json` or the hook settings to get past the gate without the user's approval. If the budget would harm correctness, say so and ask.
