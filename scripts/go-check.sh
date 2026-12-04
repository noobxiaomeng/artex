#!/usr/bin/env bash
# go-check.sh — build + vet + test the module while EXCLUDING ./data/ (#16).
#
# data/ lives inside the module root but holds runtime task workspaces that can
# contain third-party Go projects (data/tasks/<id>/src/...). Their unresolved
# imports break `go list ./...` for the WHOLE module, so a bare ./... is not
# usable here. This script enumerates top-level directories that directly
# contain Go sources (plus ./cmd/...) — vendored trees under data/, mcp/ and
# findings/ never enter package resolution. ARTEX_PG_DSN selects the
# (isolated) test database.
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"

PKGS=""
for d in */; do
  case "$d" in data/|docs/|web/|screenshots/|skills/|mcp/|findings/) continue ;; esac
  if ls "${d}"*.go >/dev/null 2>&1; then
    PKGS="$PKGS ./${d%/}/..."
  fi
done
[ -d cmd/artex ] && PKGS="$PKGS ./cmd/..."
PKGS="${PKGS# }"
if [ -z "$PKGS" ]; then
  echo "no packages resolved" >&2
  exit 1
fi

echo "== go build =="
go build $PKGS
echo "== go vet =="
go vet $PKGS
echo "== go test =="
go test $PKGS "$@"
