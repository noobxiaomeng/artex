#!/usr/bin/env bash
# sync_publish.sh —— 单向漂移检测（P4-5）：比对 scripts/cloud 与 publish/cloud-src-scout/scripts
# 同名文件 md5；不一致的列出来并提醒「以 scripts/cloud 为部署事实源，手工同步」。
# 排除 README-DIVERGENCE.md 里登记的有意差异文件（解析其「登记文件清单」节）。
# 只检测、不覆盖——同步动作永远人工做，防止误判覆盖掉有意差异。
# 用法：bash scripts/cloud/sync_publish.sh
set -uo pipefail   # 故意不加 -e：检测脚本要把所有差异列完再退出

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"      # → <包根>（scripts/cloud 的上两级）
SRC="$BASE_DIR/scripts/cloud"
PUB="$BASE_DIR/publish/cloud-src-scout/scripts"
DIV_MD="$BASE_DIR/publish/cloud-src-scout/README-DIVERGENCE.md"

# ---- 1) 从 README-DIVERGENCE.md 提取登记的有意差异文件（scripts/ 相对路径） ----
DECLARED=""
if [ -f "$DIV_MD" ]; then
  # 「登记文件清单」节里形如「- scripts/xxx.py：」的行，取路径部分
  DECLARED="$(sed -n '/登记文件清单/,/^## /p' "$DIV_MD" | grep -oE 'scripts/[A-Za-z0-9_./@-]+' | sort -u || true)"
fi

is_declared() {  # $1 = scripts/ 相对路径；登记项以 / 结尾视为目录前缀排除
  [ -n "$DECLARED" ] || return 1
  local d
  for d in $DECLARED; do
    case "$d" in
      */) case "$1" in "$d"*) return 0 ;; esac ;;
      *)  [ "$1" = "$d" ] && return 0 ;;
    esac
  done
  return 1
}

echo "==================== 漂移检测：scripts/cloud → publish ===================="
[ -n "$DECLARED" ] && echo "已登记有意差异（跳过）：$(printf '%s' "$DECLARED" | tr '\n' ' ')"
echo

# ---- 2) 收集两侧文件清单（排除 __pycache__ / .pyc / 备份临时件） ----
cd "$SRC"
SRC_FILES="$(find . -type f ! -path '*__pycache__*' ! -name '*.pyc' | sed 's|^\./||' | sort)"
cd "$PUB"
PUB_FILES="$(find . -type f ! -path '*__pycache__*' ! -name '*.pyc' ! -name '*.md' | sed 's|^\./||' | sort)"
cd - >/dev/null

DRIFT=0

# ---- 3) 本地有、publish 没有（或内容不同）的 ----
while IFS= read -r f; do
  [ -n "$f" ] || continue
  rel="scripts/$f"
  if ! [ -f "$PUB/$f" ]; then
    if is_declared "$rel"; then
      echo "[登记差异] 仅在 scripts/cloud：$f"
    else
      echo "[漂移] publish 缺文件：$f（以 scripts/cloud 为源，手工拷过去或登记差异）"
      DRIFT=$((DRIFT + 1))
    fi
    continue
  fi
  a="$(md5sum "$SRC/$f" | cut -d' ' -f1)"
  b="$(md5sum "$PUB/$f" | cut -d' ' -f1)"
  if [ "$a" != "$b" ]; then
    if is_declared "$rel"; then
      echo "[登记差异] 内容不同：$f"
    else
      echo "[漂移] 内容不同：$f（以 scripts/cloud 为源手工同步；若属有意差异，登记进 README-DIVERGENCE.md）"
      DRIFT=$((DRIFT + 1))
    fi
  fi
done <<< "$SRC_FILES"

# ---- 4) publish 有、本地没有的（不比对 .md：文档各自维护） ----
while IFS= read -r f; do
  [ -n "$f" ] || continue
  rel="scripts/$f"
  if ! [ -f "$SRC/$f" ]; then
    if is_declared "$rel"; then
      echo "[登记差异] 仅在 publish：$f"
    else
      echo "[漂移] scripts/cloud 缺文件：$f（publish 独有；确认是否要搬回或登记差异）"
      DRIFT=$((DRIFT + 1))
    fi
  fi
done <<< "$PUB_FILES"

echo
if [ "$DRIFT" -eq 0 ]; then
  echo "[OK] 无未登记漂移：两边技术内容一致（差异都在 README-DIVERGENCE.md 登记范围内）"
else
  echo "[WARN] 共 $DRIFT 处未登记漂移。处理口径：功能修复方向 scripts/cloud → publish 手工同步；"
  echo "       通用化/脱敏差异不搬，登记进 publish/cloud-src-scout/README-DIVERGENCE.md。"
fi
exit "$DRIFT"
