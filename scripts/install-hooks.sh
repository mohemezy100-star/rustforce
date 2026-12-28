#!/usr/bin/env bash
# Install the rust-force pre-commit hook into the current repo.
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
HOOK="$ROOT/.git/hooks/pre-commit"

cat > "$HOOK" <<'INNER'
#!/usr/bin/env bash
set -euo pipefail

ROOT="$(git rev-parse --show-toplevel)"
cd "$ROOT"

RF=""
if command -v rust-force >/dev/null 2>&1; then
    RF="rust-force"
elif [ -x "./target/release/rust-force" ]; then
    RF="./target/release/rust-force"
elif [ -x "./target/debug/rust-force" ]; then
    RF="./target/debug/rust-force"
else
    echo "rust-force: not built, skipping gate" >&2
    exit 0
fi

mapfile -t files < <(git diff --cached --name-only --diff-filter=ACM -- '*.rs' || true)
[ ${#files[@]} -eq 0 ] && exit 0

"$RF" scan "${files[@]}"
INNER

chmod +x "$HOOK"
echo "installed $HOOK"
