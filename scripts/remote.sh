#!/usr/bin/env bash
# Run a cargo command for THIS checkout on a remote build host.
# Usage: scripts/remote.sh cargo test --lib redact
#        scripts/remote.sh cargo clippy --all-targets -- -D warnings
# Each checkout (worktree) syncs to its own remote dir and target dir, so parallel
# agents never collide. Set CLODEX_LOCAL=1 to run locally instead.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ "${CLODEX_LOCAL:-0}" == "1" ]]; then cd "$ROOT" && exec "$@"; fi
if [[ -z "${CLODEX_REMOTE_HOST:-}" && -f "$ROOT/.remote-dev.env" ]]; then source "$ROOT/.remote-dev.env"; fi
if [[ -z "${CLODEX_REMOTE_HOST:-}" ]]; then
  COMMON="$(git -C "$ROOT" rev-parse --git-common-dir 2>/dev/null || true)"
  if [[ -n "$COMMON" && -f "$COMMON/../.remote-dev.env" ]]; then source "$COMMON/../.remote-dev.env"; fi
fi
if [[ -z "${CLODEX_REMOTE_HOST:-}" ]]; then cd "$ROOT" && exec "$@"; fi
HOST="$CLODEX_REMOTE_HOST"
ID="$(printf '%s' "$ROOT" | shasum | cut -c1-12)"
REL="clodex-builds/$ID"
ssh -o BatchMode=yes -o ConnectTimeout=8 "$HOST" "mkdir -p \"\$HOME/$REL\""
rsync -az --delete --exclude '/target/' --exclude '/.git/' --exclude '/.remote-dev.env' "$ROOT/" "$HOST:$REL/"
printf -v CMD '%q ' "$@"
exec ssh -o BatchMode=yes "$HOST" "export PATH=\"\$HOME/.cargo/bin:\$PATH\"; cd \"\$HOME/$REL\" && $CMD"
