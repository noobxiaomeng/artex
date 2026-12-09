#!/usr/bin/env bash
# go-check.sh — build + vet + test the module while EXCLUDING ./data/ (#16).
#
# data/ lives inside the module root but holds runtime task workspaces that can
# contain third-party Go projects (data/tasks/<id>/src/...). Their unresolved
# imports break `go list ./...` for the WHOLE module, so a bare ./... is not
# usable here. This script enumerates top-level directories that directly
# contain Go sources (plus ./cmd/... and ./internal/..., whose packages sit one
# level deeper) — vendored trees under data/, mcp/ and findings/ never enter
# package resolution. ARTEX_PG_DSN selects the (isolated) test database.
#
# 强制 -mod=readonly：本机 go env GOFLAGS 常是 -mod=mod，裸跑 build/vet/test 会
# 静默改写被跟踪的 go.mod / go.sum（本仓禁止 git checkout/restore，回滚只能手工还原）。
set -euo pipefail
cd "$(cd "$(dirname "$0")/.." && pwd)"
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-mod=readonly"

PKGS=""
for d in */; do
  case "$d" in data/|docs/|web/|screenshots/|skills/|mcp/|findings/) continue ;; esac
  if ls "${d}"*.go >/dev/null 2>&1; then
    PKGS="$PKGS ./${d%/}/..."
  fi
done
[ -d cmd/artex ] && PKGS="$PKGS ./cmd/..."
# internal/ 根下没有 .go 文件，上面的循环收不到它，但 internal/dbtest 与
# internal/execsandboxtest 是真实测试包（DB 守卫内核与沙箱集成用例）。
[ -d internal ] && PKGS="$PKGS ./internal/..."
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
