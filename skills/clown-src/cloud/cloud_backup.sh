#!/usr/bin/env bash
# cloud_backup.sh —— src-scout 云上数据每日备份（P0-10）
# 打包 state/history.db（经 sqlite iterdump 一致性快照，Python 3.6 兼容）、state/last/*.json、
# watch/、brute/ 到 $SCOUT_HOME/backup/src-scout-$(date +%F).tar.gz，保留最近 7 份。
# 硬边界：绝不打包 .env（tar 只点名明确路径，天然排除）；绝不 rm -rf 数据目录。
# 用法（服务器上）：bash /opt/src-scout/cloud_backup.sh   # SCOUT_HOME 可覆盖
# 恢复：tar xzf 解开；history.db.dump 用「sqlite3 state/history.db < history.db.dump」重建库。
# ============================================================================
set -euo pipefail

SCOUT_HOME="${SCOUT_HOME:-/opt/src-scout}"
BACKUP_DIR="$SCOUT_HOME/backup"
STAMP="$(date +%F)"
KEEP=7
DB_REL="state/history.db"   # pipeline.py 的 DB_PATH = SCOUT_HOME/state/history.db

# ---------- 重叠锁（与 pipeline 同口径：上一轮没跑完就跳过，不排队） ----------
# flock 不存在（如 Windows Git Bash 本机测试）时跳过锁，不阻塞备份本身。
if command -v flock >/dev/null 2>&1; then
    exec 9>"$SCOUT_HOME/.backup.lock"
    if ! flock -n 9; then
        echo "[skip] 上一轮备份未结束，本轮跳过"
        exit 0
    fi
fi

mkdir -p "$BACKUP_DIR"
STAGE="$(mktemp -d "$BACKUP_DIR/.stage.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

# ---------- 1) history.db 一致性导出（SQL dump；规避直接 cp 库文件遇上 WAL 半写的风险） ----------
# iterdump 在单事务快照上迭代，Python 3.6 自带，不依赖 sqlite3 CLI。
if [ -f "$SCOUT_HOME/$DB_REL" ]; then
    SCOUT_HOME="$SCOUT_HOME" STAGE="$STAGE" DB_REL="$DB_REL" python3 - <<'PYDUMP'
import os
import sqlite3

home = os.environ["SCOUT_HOME"]
stage = os.environ["STAGE"]
db_rel = os.environ["DB_REL"]
out_dir = os.path.join(stage, "pkg", os.path.dirname(db_rel))
os.makedirs(out_dir, exist_ok=True)
src = sqlite3.connect(os.path.join(home, db_rel))
out_path = os.path.join(out_dir, "history.db.dump")
with open(out_path, "w", encoding="utf-8") as f:
    for line in src.iterdump():
        f.write(line + "\n")
src.close()
print("history.db 一致性导出完成：state/history.db.dump")
PYDUMP
    TAR_DIR="$STAGE/pkg"
else
    echo "提示：$SCOUT_HOME/$DB_REL 不存在，本轮库备份跳过（pipeline 还没跑过？）"
    TAR_DIR="$SCOUT_HOME"
fi

# ---------- 2) 把 SCOUT_HOME 下的数据目录补拷进 TAR_DIR（保持相对路径，统一单根打包） ----------
# dump 场景 TAR_DIR=stage/pkg（全新目录）；直拷场景 TAR_DIR=SCOUT_HOME（原地，cp 幂等）。
for p in state/last watch brute; do
    if [ -e "$SCOUT_HOME/$p" ] || [ -L "$SCOUT_HOME/$p" ]; then
        mkdir -p "$TAR_DIR/$(dirname "$p")"
        cp -a "$SCOUT_HOME/$p" "$TAR_DIR/$p"
    fi
done

# ---------- 3) 基于 TAR_DIR 实际内容定最终名单 ----------
FINAL_ITEMS=()
for p in state/history.db.dump state/history.db state/last watch brute; do
    if [ -e "$TAR_DIR/$p" ] || [ -L "$TAR_DIR/$p" ]; then
        FINAL_ITEMS+=("$p")
    fi
done
if [ "${#FINAL_ITEMS[@]}" -eq 0 ]; then
    echo "错误：没有任何可备份的路径（$SCOUT_HOME 下 state/、watch、brute 均不存在）"
    exit 1
fi

# ---------- 4) 原子打包：先 .tmp 再 mv（同分区 rename 原子） ----------
TMP_TGZ="$BACKUP_DIR/src-scout-$STAMP.tar.gz.tmp"
tar czf "$TMP_TGZ" -C "$TAR_DIR" "${FINAL_ITEMS[@]}"
mv "$TMP_TGZ" "$BACKUP_DIR/src-scout-$STAMP.tar.gz"
echo "备份完成：$BACKUP_DIR/src-scout-$STAMP.tar.gz ($(du -h "$BACKUP_DIR/src-scout-$STAMP.tar.gz" | cut -f1))"

# ---------- 5) 只保留最近 $KEEP 份（只删 src-scout-20xx-xx-xx.tar.gz 模式，不碰别的文件） ----------
cd "$BACKUP_DIR"
ls -t src-scout-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].tar.gz 2>/dev/null | tail -n +$((KEEP + 1)) | while IFS= read -r old; do
    echo "清理旧备份：$old"
    rm -f -- "$old"
done
echo "当前保留 $(ls src-scout-[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9].tar.gz 2>/dev/null | wc -l) 份（上限 $KEEP）"
