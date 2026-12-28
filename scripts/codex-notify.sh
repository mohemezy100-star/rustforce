#!/usr/bin/env bash
# Codex passes an event JSON object on stdin; normalize it to the
# rust-force hook payload and forward to the gate.
set -euo pipefail

if ! command -v jq >/dev/null 2>&1; then
    echo "rust-force: jq required for Codex adapter" >&2
    exit 0
fi

jq -c '{
    hook_event_name: "PreToolUse",
    tool_name:       (.tool // .tool_name // "unknown"),
    tool_input:      (.args // .tool_input // {})
}' | rust-force hook codex PreToolUse
