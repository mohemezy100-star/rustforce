#!/usr/bin/env bash
set -euo pipefail
(( BASH_VERSINFO[0] >= 4 )) || { echo "Bash 4+ required" >&2; exit 1; }

root="$(git rev-parse --show-toplevel)"
hook="$(git -C "$root" rev-parse --git-path hooks/pre-commit)"
rf="$(command -v rust-force || true)"
[ -n "$rf" ] || rf="$root/target/release/rust-force"
[ -x "$rf" ] || { echo "run cargo build --release first" >&2; exit 1; }

mkdir -p "$(dirname "$hook")"
if [ -e "$hook" ]; then
  grep -q "rust-force" "$hook" && { echo "already installed"; exit 0; }
  cp "$hook" "$hook.backup.$(date +%s)"
fi

cat > "$hook" <<'HOOK_EOF'
#!/usr/bin/env bash
set -euo pipefail
root="$(git rev-parse --show-toplevel)"
rf="$(command -v rust-force || true)"
[ -n "$rf" ] || rf="$root/target/release/rust-force"
[ -x "$rf" ] || exit 2
files=()
while IFS= read -r -d '' file; do files+=("$file"); done < <(
  git -C "$root" diff --cached --name-only -z --diff-filter=ACM -- '*.rs'
)
[ "\${#files[@]}" -eq 0 ] || "$rf" scan --index "\${files[@]}"
HOOK_EOF
chmod +x "$hook"
