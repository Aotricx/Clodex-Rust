#!/usr/bin/env bash
# Regenerates a Go reference corpus by running a generator under scripts/ in a temporary
# workspace that also uses the read-only Go Clodex checkout (the generators import its
# internal packages).
# Usage: scripts/gen_translate_corpus/run.sh GO_CLODEX_DIR OUTPUT [GENERATOR]
#   e.g. scripts/gen_translate_corpus/run.sh ../Clodex testdata/translate/corpus.jsonl
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GO_SRC="$(cd "$1" && pwd)"
OUT="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
GEN="${3:-gen_translate_corpus}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
printf 'go 1.26.0\n\nuse (\n\t%s\n\t%s\n)\n' "$GO_SRC" "$ROOT/scripts" > "$WORK/go.work"
GOWORK="$WORK/go.work" GOTOOLCHAIN=go1.26.12 go -C "$ROOT/scripts" run "./$GEN" "$OUT"
