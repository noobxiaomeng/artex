#!/usr/bin/env bash
# 本地执行：把云上产出拉回本地
#
# 用法：
#   bash cloud/pull.sh <任务名>          # 拉任务产出：
#                                       #   报告 → <任务根>/{短名}_dig/cloud/
#                                       #   新host → <任务根>/资产/cloud_{日期}_新host.txt
#                                       #   JS → <任务根>/js/{host}/
#   bash cloud/pull.sh --aux       # 拉运维类产出（不属于任何任务）：
#                                          #   邮箱验证码 → cloud-inbox/mail/
#                                          #   短信验证码 → cloud-inbox/sms/
#                                          #   自站防护 → cloud-inbox/selfguard/
#   bash cloud/pull.sh --backup    # 拉云上每日备份 → cloud-backup/*.tar.gz（P0-10）
#   bash cloud/pull.sh --all       # 任务 + 运维类都拉（--all 遍历 */_SRC挖洞）
#   bash cloud/pull.sh --help      # 本说明
#
# 健壮化（P5-3）：set -euo pipefail；mktemp 统一 trap 清理；scp 统一带
# ConnectTimeout/ServerAliveInterval 并套 timeout 300；--all 汇总各任务退出码（单个失败不拖垮整轮）。
# TTL（P5-4）：--aux 拉取后清理 cloud-inbox 里 7 天前的旧文件（先打印将删清单再删）。
set -euo pipefail

SCP_TARGET="${SCP_TARGET:?需设置 SCP_TARGET=ssh 节点别名}"
REMOTE_HOME="${REMOTE_HOME:-/opt/recon}"
PROJECT="${PROJECT:-.}"

SCP_OPTS=(-q -o ConnectTimeout=15 -o ServerAliveInterval=30 -o ServerAliveCountMax=5)
SCP_TIMEOUT=300

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

# 云端连通性预检：ssh 不可达时给明确报错，而不是三个 scp 各自超时半天
check_ssh() {
  if ! timeout 30 ssh -o ConnectTimeout=15 -o BatchMode=yes "$SCP_TARGET" true 2>/dev/null; then
    echo "错误：连不上 $SCP_TARGET（ssh 别名检查 ~/.ssh/config；对方是否开机/网络是否通）"
    exit 2
  fi
}

# 统一入口的 scp（带超时；$3 传 1 时静默 stderr——用于「探测目录是否存在」的场合）
do_scp() {
  local silent="${3:-0}"
  if [ "$silent" = "1" ]; then
    timeout "$SCP_TIMEOUT" scp "${SCP_OPTS[@]}" -r "$1" "$2" 2>/dev/null
  else
    timeout "$SCP_TIMEOUT" scp "${SCP_OPTS[@]}" -r "$1" "$2"
  fi
}

pull_task() {
  local TASK="$1"
  local ROOT="$PROJECT/tasks/${TASK}_SRC挖洞"
  if [ ! -d "$ROOT" ]; then
    echo "任务目录不存在: $ROOT（先在项目里建任务根，或检查任务名）"
    return 1
  fi
  local DIG
  DIG="$(ls -d "$ROOT"/*_dig 2>/dev/null | head -1 || true)"
  [ -n "$DIG" ] || { DIG="$ROOT/cloud_dig"; mkdir -p "$DIG"; }
  mkdir -p "$DIG/cloud" "$ROOT/资产" "$ROOT/js"

  local TMP="$STAGE/$TASK"
  mkdir -p "$TMP"
  if ! do_scp "${SCP_TARGET}:${REMOTE_HOME}/outbox/${TASK}/." "$TMP/" 1; then
    echo "云端没有 ${TASK} 的产出（或该任务还没跑过）：${REMOTE_HOME}/outbox/${TASK}/"
    return 1
  fi

  local n=0
  while IFS= read -r f; do
    cp "$f" "$DIG/cloud/"
    n=$((n + 1))
  done < <(find "$TMP" -name '新增.md')

  local f
  for f in "$TMP"/*/新host.txt; do
    [ -e "$f" ] || continue
    local d
    d="$(basename "$(dirname "$f")")"
    cp "$f" "$ROOT/资产/cloud_${d}_新host.txt"
  done

  local j
  for j in "$TMP"/*/js; do
    [ -d "$j" ] || continue
    cp -r "$j/." "$ROOT/js/"
  done

  echo "已拉回 ${TASK}：报告 ${n} 份 → $DIG/cloud/"
  echo "  新 host → $ROOT/资产/cloud_*_新host.txt"
  echo "  JS      → $ROOT/js/"
}

# cloud-inbox TTL（P5-4）：清理 7 天前的文件，先列清单再删
prune_inbox() {
  local DEST="$PROJECT/cloud-inbox"
  [ -d "$DEST" ] || return 0
  local old
  # shellcheck disable=SC2044
  for old in $(find "$DEST" -type f -mtime +7 2>/dev/null); do
    echo "TTL 清理（>7 天）：$old"
  done
  find "$DEST" -type f -mtime +7 -delete 2>/dev/null || true
}

pull_aux() {
  local DEST="$PROJECT/cloud-inbox"
  mkdir -p "$DEST/mail" "$DEST/sms" "$DEST/selfguard"
  local got=0
  if do_scp "${SCP_TARGET}:${REMOTE_HOME}/outbox/_mail/." "$DEST/mail/" 1; then
    echo "已拉回邮箱验证码 → $DEST/mail/"
    got=1
  else
    echo "云端暂无邮箱验证码产出（_mail 为空或邮件模块未启用）"
  fi
  if do_scp "${SCP_TARGET}:${REMOTE_HOME}/outbox/_sms/." "$DEST/sms/" 1; then
    echo "已拉回短信验证码 → $DEST/sms/"
    got=1
  else
    echo "云端暂无短信验证码产出（_sms 为空）"
  fi
  if do_scp "${SCP_TARGET}:${REMOTE_HOME}/outbox/_selfguard/." "$DEST/selfguard/" 1; then
    echo "已拉回自站防护 → $DEST/selfguard/"
    got=1
  else
    echo "云端暂无自站防护产出（_selfguard 为空）"
  fi
  prune_inbox
  [ "$got" -eq 1 ] || return 1
  return 0
}

# P0-10：拉云上每日备份到本地 cloud-backup/（云上源头由 cloud_backup.sh 每日 04:10 生成）
pull_backup() {
  local DEST="$PROJECT/cloud-backup"
  mkdir -p "$DEST"
  if ! do_scp "${SCP_TARGET}:${REMOTE_HOME}/backup/." "$DEST/" 1; then
    echo "云端暂无备份产出（$REMOTE_HOME/backup/ 为空，或 cloud_backup.sh 还没跑过）"
    return 1
  fi
  echo "已拉回云上备份 → $DEST/"
  ls -t "$DEST"/src-scout-*.tar.gz 2>/dev/null | head -3 | while IFS= read -r f; do
    echo "  $(basename "$f") ($(du -h "$f" | cut -f1))"
  done
}

usage() {
  sed -n '2,17p' "$0" | sed 's/^# \{0,1\}//'
}

if [ $# -lt 1 ]; then
  usage
  exit 1
fi

case "$1" in
  --help|-h)
    usage
    ;;
  --backup)
    check_ssh
    pull_backup
    ;;
  --aux)
    check_ssh
    pull_aux
    ;;
  --all)
    check_ssh
    rc=0
    pull_aux || rc=1
    for d in "$PROJECT"/*/_SRC挖洞; do
      [ -d "$d" ] || continue
      pull_task "$(basename "$d" | sed 's/_SRC挖洞$//')" || rc=1
    done
    if [ "$rc" -ne 0 ]; then
      echo "（--all 汇总：本轮有部分拉取失败，退出码 $rc）"
    fi
    exit "$rc"
    ;;
  *)
    check_ssh
    pull_task "$1"
    ;;
esac
