#!/usr/bin/env bash
# alert_failure.sh —— src-scout unit 失败告警（P0-7）
# 由 src-scout-failure@.service 调用：ExecStart=/bin/bash /opt/src-scout/alert_failure.sh %i
# 参数 $1 = 失败的 unit 名（systemd 的 %i，由 unit 层展开后传入，不经过本文件的引号解析）。
# webhook 只从 /opt/src-scout/.env 的 DINGTALK_WEBHOOK 读取（与 pipeline.notify 同键），本文件不落密钥。
set -u

UNIT_NAME="${1:-unknown}"
ENV_FILE="${SCOUT_HOME:-/opt/src-scout}/.env"

# 提取 DINGTALK_WEBHOOK 的值：容忍行首空白 / export 前缀 / 成对引号 / 尾部空白
W=$(grep -oP "^[[:space:]]*(export[[:space:]]+)?DINGTALK_WEBHOOK=\K.+" "$ENV_FILE" 2>/dev/null \
    | head -n1 | tr -d '"' | tr -d "'" | tr -d " ")
if [ -z "$W" ]; then
    echo "[alert] $ENV_FILE 未配置 DINGTALK_WEBHOOK，跳过失败告警（unit：$UNIT_NAME）"
    exit 0
fi

MSG="src-scout 服务失败：$UNIT_NAME（$(date '+%F %T')）—— unit 异常退出，请上云检查 journalctl -u $UNIT_NAME -n 50"
curl -sS -m 10 -H "Content-Type: application/json" \
     -d "{\"msgtype\":\"text\",\"text\":{\"content\":\"$MSG\"}}" "$W" || true
