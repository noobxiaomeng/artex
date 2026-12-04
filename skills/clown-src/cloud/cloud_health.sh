#!/usr/bin/env bash
# cloud_health.sh —— ssh src-scout 一键体检（只读操作，P4-4）
# 检查：① timer 状态 ② 各 src-scout-* service active/failed ③ 磁盘 ④ .env 键覆盖度（只报缺失键名，绝不打印值）
# 用法：bash scripts/cloud/cloud_health.sh
set -euo pipefail

SCP_TARGET="${SCP_TARGET:-src-scout}"
REMOTE_HOME="${REMOTE_HOME:-/opt/src-scout}"

# 云上六个 Python 脚本 + intel-sync.sh 实读的 .env 键全集（与 scripts/cloud/.env.example 对齐）
# 格式：键名:必需性（req=缺了对应功能不工作；opt=可选）
KEYS='DINGTALK_WEBHOOK:req
WECOM_WEBHOOK:opt
MAIL_PASS:req
MAIL_USER:req
MAIL_IMAP_HOST:opt
MAIL_IMAP_PORT:opt
MAIL_FOLDERS:opt
MAIL_LOOKBACK_HOURS:opt
MAIL_MAX:opt
SMS_TOKEN:req
SMS_PORT:opt
SMS_RATE_LIMIT:opt
SMS_ALLOW_IPS:opt
SMS_DEBUG:opt
MAX_RECON_HOSTS:opt
MAX_JS_FILES:opt
MAX_JS_BYTES:opt
MAX_JS_CHECK:opt
BRUTE_WORDLIST:opt
BRUTE_RL:opt
BRUTE_MAX_WORDS:opt
INTEL_DIR:opt
HTTPS_PROXY:opt
INTEL_MIRRORS:opt
SELFGUARD_WEBROOT:req
SELFGUARD_EXTS:opt
SELFGUARD_EXCLUDE:opt
SELFGUARD_ACCESSLOG:req
SELFGUARD_LOG_WINDOW_MIN:opt
SELFGUARD_LOGIN_THRESHOLD:opt
SELFGUARD_WP_THRESHOLD:opt
SELFGUARD_404_THRESHOLD:opt
SELFGUARD_LOGIN_PATHS:opt
SELFGUARD_LOGIN_ALERT:opt
SELFGUARD_LOGIN_WINDOW_MIN:opt
SELFGUARD_LOGIN_SUCCESS_CODES:opt
SELFGUARD_LOGIN_ALLOW_IPS:opt
SELFGUARD_LOGIN_ALLOW_RANGES:opt'

echo "==================== src-scout 云主机体检 ===================="
echo "目标：$SCP_TARGET:$REMOTE_HOME   时间：$(date '+%F %T')"

if ! timeout 30 ssh -o ConnectTimeout=15 -o BatchMode=yes "$SCP_TARGET" true 2>/dev/null; then
  echo "[FAIL] 连不上 $SCP_TARGET（ssh 别名检查 ~/.ssh/config；对方是否开机）"
  exit 2
fi
echo "[OK] ssh 连通"

echo
echo "---- ① systemd timer 状态 ----"
ssh "$SCP_TARGET" "systemctl list-timers 'src-scout-*' --no-pager 2>/dev/null | head -20"

echo
echo "---- ② src-scout-* 服务状态 ----"
ssh "$SCP_TARGET" "systemctl --no-pager --plain list-units 'src-scout-*' --all 2>/dev/null | awk '{printf \"%-32s %-8s %-10s %s\n\", \$1, \$3, \$4, \$5}' | head -25; echo; echo 'failed 计数：'; systemctl --failed --no-pager --plain 2>/dev/null | grep -c 'src-scout' || true"

echo
echo "---- ③ 磁盘与数据规模 ----"
ssh "$SCP_TARGET" "df -h /opt | tail -1; du -sh $REMOTE_HOME/state/history.db $REMOTE_HOME/outbox $REMOTE_HOME/logs $REMOTE_HOME/backup 2>/dev/null || true"

echo
echo "---- ④ .env 键覆盖度（只报缺失键名，不读值）----"
# 把键清单传到云上比对（清单经 stdin 传，不落云盘）
MISSING="$(printf '%s\n' "$KEYS" | ssh "$SCP_TARGET" "
while IFS=: read -r key kind; do
  [ -z \"\$key\" ] && continue
  if ! cut -d= -f1 '$REMOTE_HOME/.env' 2>/dev/null | grep -qx \"\$key\"; then
    echo \"\$key:\$kind\"
  fi
done")"
if [ -n "$MISSING" ]; then
  echo "缺失键（req=影响功能，opt=可选）："
  echo "$MISSING" | sed 's/^/    /'
  REQ_MISS="$(echo "$MISSING" | grep -c ':req' || true)"
  [ "$REQ_MISS" -gt 0 ] && echo "[WARN] 有 $REQ_MISS 个必填键缺失（见上）" || echo "[OK] 必填键齐全，缺的都是可选键"
else
  echo "[OK] 全部键已配置"
fi

echo
echo "---- ⑤ 备份新鲜度 ----"
LAST="$(ssh "$SCP_TARGET" "ls -t '$REMOTE_HOME/backup'/src-scout-*.tar.gz 2>/dev/null | head -1")"
if [ -n "$LAST" ]; then
  echo "最新备份：$(basename "$LAST")"
  ssh "$SCP_TARGET" "find '$REMOTE_HOME/backup' -name 'src-scout-*.tar.gz' -mtime +2 | head -3 | sed 's/^/    [WARN] 超过48小时没新备份：/'"
else
  echo "[WARN] 云上还没有任何备份（cloud_backup.sh 未跑过或 timer 未启用）"
fi

echo
echo "==================== 体检结束 ===================="
