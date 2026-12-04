#!/usr/bin/env bash
# 本机按需拉某站 JS（进站用；云上已不保管 JS 正文，只留 js_manifest.tsv）
#
# 用法：
#   bash scripts/fetch_site_js.sh aao.univ-d.example.edu.cn                 # → tasks/任务_SRC挖洞/js/aao.univ-d.example.edu.cn/
#   bash scripts/fetch_site_js.sh https://x.edu.cn/app --limit 40  # 指定入口页
#   bash scripts/fetch_site_js.sh host --out /tmp/js               # 指定输出目录
#   bash scripts/fetch_site_js.sh host --via-cloud                 # 本地不通时走云出口取
#
# 行为：抓入口页 → 提 <script src> 外链 + 内联块 → 逐个下载（上限 --limit，单文件上限 --max-bytes）
#       落地文件名用 URL 末段；同名冲突加序号。输出 TSV 清单（url / file / bytes / sha256）。
set -u
# 输出根目录优先级：--out > $TASK_ROOT > $PWD/js
# 说明：本脚本随 skill 分发，skill 根不是任务目录；产物应落当前任务工作目录。
SKILL_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEFAULT_OUT="${TASK_ROOT:-$PWD/js}"
LIMIT=30
MAX_BYTES=4194304
VIA_CLOUD=0
CLOUD_HOST="${CLOUD_HOST:-src-scout}"
OUT="$DEFAULT_OUT"
TARGET=""
while [ $# -gt 0 ]; do
  case "$1" in
    --limit) LIMIT="$2"; shift 2 ;;
    --max-bytes) MAX_BYTES="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --via-cloud) VIA_CLOUD=1; shift ;;
    --ssh-host) CLOUD_HOST="$2"; shift 2 ;;
    *) TARGET="$1"; shift ;;
  esac
done
[ -z "$TARGET" ] && { echo "用法: bash $0 <host|url> [--limit N] [--out DIR] [--via-cloud [--ssh-host 别名]]"; exit 1; }

case "$TARGET" in
  http://*|https://*) BASE="$TARGET" ;;
  *) BASE="https://$TARGET/" ;;
esac
HOST=$(printf '%s' "$BASE" | sed -E 's#^https?://##; s#/.*$##')
DIR="$OUT/$HOST"
mkdir -p "$DIR"

fetch() { # $1=url  $2=输出文件  → 成功返回 0
  if [ "$VIA_CLOUD" = "1" ]; then
    timeout 60 ssh -o BatchMode=yes -o LogLevel=ERROR -o ConnectTimeout=15 "$CLOUD_HOST" \
      "curl -sk -m 30 -A 'Mozilla/5.0' --max-filesize $MAX_BYTES '$1' -o -" > "$2" 2>/dev/null
  else
    curl -sk -m 30 -A 'Mozilla/5.0' --max-filesize "$MAX_BYTES" "$1" -o "$2" 2>/dev/null
  fi
  [ -s "$2" ]
}

echo "=== 抓入口页: $BASE ==="
if ! fetch "$BASE" "$DIR/_index.html"; then
  if [ "$VIA_CLOUD" = "0" ]; then
    echo "本地直连失败 → 改走云出口重试"
    VIA_CLOUD=1
    fetch "$BASE" "$DIR/_index.html" || { echo "云出口也失败，放弃"; exit 2; }
  else
    echo "云出口失败，放弃"; exit 2
  fi
fi
SZ=$(wc -c < "$DIR/_index.html")
echo "入口页 ${SZ} 字节（已存 _index.html）"

# 提取 script src（含协议相对 //host/x.js、根相对 /x.js、相对路径）
mapfile -t SRCS < <(command grep -oE '<script[^>]+src="[^"]+"' "$DIR/_index.html" 2>/dev/null \
  | sed -E 's/.*src="//; s/"$//' | sort -u | head -"$LIMIT")
LIST="$DIR/_js_list.tsv"; : > "$LIST"
n=0
for s in "${SRCS[@]}"; do
  [ -z "$s" ] && continue
  case "$s" in
    //*)   URL="https:$s" ;;
    /*)    URL="$(printf '%s' "$BASE" | sed -E 's#(^https?://[^/]+).*#\1#')$s" ;;
    http*) URL="$s" ;;
    *)     URL="$(printf '%s' "$BASE" | sed -E 's#[^/]*$##')$s" ;;
  esac
  fname=$(printf '%s' "$URL" | sed -E 's#\?.*$##' | awk -F/ '{print $NF}')
  [ -z "$fname" ] && fname="inline.js"
  fname=$(printf '%s' "$fname" | tr -c 'A-Za-z0-9._-' '_')
  out="$DIR/$fname"
  i=1; while [ -e "$out" ]; do out="$DIR/${fname%.js}_$i.js"; i=$((i+1)); done
  if fetch "$URL" "$out"; then
    b=$(wc -c < "$out"); h=$(sha256sum "$out" | cut -c1-16)
    printf '%s\t%s\t%s\t%s\n' "$URL" "$(basename "$out")" "$b" "$h" >> "$LIST"
    n=$((n+1)); echo "  + $(basename "$out")  ($b 字节)"
  else
    rm -f "$out" 2>/dev/null
    echo "  - 失败: $URL"
  fi
done

# 内联脚本（每个 <script>…</script> 块存一份，便于看硬编码钥匙）
python - "$DIR/_index.html" "$DIR" <<'PY' 2>/dev/null || true
import re, sys, pathlib
html = open(sys.argv[1], encoding='utf-8', errors='replace').read()
outdir = pathlib.Path(sys.argv[2])
blocks = re.findall(r'<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>', html, re.S | re.I)
k = 0
for b in blocks:
    b = b.strip()
    if len(b) < 40:      # 太短的多是埋点/占位，跳过
        continue
    k += 1
    (outdir / ("inline_%02d.js" % k)).write_text(b, encoding='utf-8')
print("  + 内联脚本 %d 段（inline_NN.js）" % k)
PY

echo "--- 完成：外链 $n 个 → $DIR ---"
echo "清单：$LIST"
