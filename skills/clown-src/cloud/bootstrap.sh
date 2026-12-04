#!/usr/bin/env bash
# src-scout bootstrap —— 在云主机上以 root 执行，完成/更新初始化
# 用法：把整个 scripts/ 目录（含 vendor/、systemd/、selfguard/）上传到服务器后，root 执行 ./bootstrap.sh
# 幂等：可反复执行（升级工具、补装新模块都用它）
# 系统依赖：unzip 必装（缺了直接报错退出）；git 可缺（只影响情报同步 timer，会跳过启用）
# 说明：只维护 $SCOUT_HOME（默认 /opt/src-scout）与 systemd 单元；不碰 nginx / 面板 / 防火墙 / fail2ban 配置
# 可覆盖的环境变量（都有默认值）：
#   SCOUT_HOME=/opt/src-scout     云上安装根目录
#   SCOUT_USER=scout              运行流水线的低权限用户（非 root）
#   ⚠ 注意：systemd/ 下的单元里写死了 /opt/src-scout 与 User=scout（WorkingDirectory /
#     Environment / ExecStart 三处）。要改这两个变量，必须同步改 systemd/*.service，
#     否则 timer 起来了也找不到脚本。
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCOUT_HOME="${SCOUT_HOME:-/opt/src-scout}"
SCOUT_USER="${SCOUT_USER:-scout}"

# ============================ uninstall 子命令（P5-4） ============================
# 用法：
#   bootstrap.sh uninstall               # 停全部服务、删 unit；数据目录保留（默认保守）
#   bootstrap.sh uninstall --keep-data   # 同上（显式保留数据）
#   bootstrap.sh uninstall --purge-data  # 连数据目录一起删：先提示备份，再要求输入 YES 确认
# 注意：nginx 反代 location（伪静态文件）与宝塔/防火墙配置不在本脚本管辖范围，卸载后人工清理。
uninstall() {
  local MODE="${1:-}"
  echo "== 卸载 src-scout =="
  # 1) 停止并禁用全部 src-scout 单元（timer + service；不存在也不报错）
  systemctl disable --now 'src-scout-*.timer' 'src-scout-*.service' >/dev/null 2>&1 || true
  # 2) 删 unit 文件（只删 src-scout-*，绝不碰别的）
  local removed=0
  local u
  for u in /etc/systemd/system/src-scout-*; do
    [ -e "$u" ] || continue
    rm -f -- "$u"
    removed=$((removed + 1))
  done
  systemctl daemon-reload
  systemctl reset-failed 'src-scout-*' >/dev/null 2>&1 || true
  echo "已停止并移除 $removed 个 systemd 单元"
  # 3) 数据目录处置
  if [ "$MODE" = "--purge-data" ]; then
    echo
    echo "!! 即将删除数据目录：$SCOUT_HOME（含 history.db / watch/ / brute/ / outbox/ / .env）"
    echo "!! 建议先在本地拉一份备份："
    echo "      bash scripts/cloud/cloud_backup.sh          # 云上打包到 $SCOUT_HOME/backup/"
    echo "      bash scripts/cloud/pull.sh --backup         # 本地拉回到 cloud-backup/"
    echo "      （--purge-data 会连备份目录一起删，务必先拉回本地）"
    echo
    printf '确认删除请输入 YES（大写），其他任意输入取消：'
    local ANSWER
    read -r ANSWER
    if [ "$ANSWER" = "YES" ]; then
      rm -rf -- "$SCOUT_HOME"
      echo "已删除数据目录：$SCOUT_HOME"
    else
      echo "已取消删除数据目录（服务与 unit 已卸载，数据保留在 $SCOUT_HOME）"
    fi
  else
    echo "数据目录保留：$SCOUT_HOME（history.db / watch/ / .env 都还在）"
    echo "若以后要彻底清理：$0 uninstall --purge-data（会先提示备份并要求输入 YES）"
  fi
  # 4) 提醒人工清理项
  echo
  echo "以下内容不在本脚本管辖，需要人工处理："
  echo "  - 短信反代 location（宝塔伪静态文件里「src-scout 短信验证码直收」那段；删后 nginx -t && nginx -s reload）"
  echo "  - 站点加固 mu-plugin（如部署过 scripts/cloud/site-hardening/，删对应文件即回滚）"
  echo "  - logrotate / crontab 里为 src-scout 加过的条目（如有）"
  echo "  - 低权限用户 $SCOUT_USER（确认不再用后：userdel $SCOUT_USER）"
}

case "${1:-install}" in
  uninstall)
    uninstall "${2:-}"
    exit 0
    ;;
  install|"")
    : # 走下面的安装流程
    ;;
  *)
    echo "用法：$0 [install | uninstall [--keep-data | --purge-data]]" >&2
    exit 1
    ;;
esac

echo "== 0/8 依赖自检 =="
# unzip 是「有 zip 才需要」的硬依赖：第 3 步要解包 vendor/*.zip，缺它会在解包处直接中断
# （.env / 单元 / 属主全没做）。只做「自有站点自保 + 收码」时不往 vendor/ 放 zip，就不用装它。
# Ubuntu 等云镜像默认不带 unzip，所以这里要说清楚。
shopt -s nullglob
VENDOR_ZIPS=("$SRC_DIR"/vendor/*.zip)
shopt -u nullglob
if [ "${#VENDOR_ZIPS[@]}" -gt 0 ]; then
  if ! command -v unzip >/dev/null 2>&1; then
    echo "错误：scripts/vendor/ 里有 ${#VENDOR_ZIPS[@]} 个 zip 要解包，但系统缺 unzip（第 3/8 步）。请先安装，再重跑本脚本：" >&2
    echo "    Debian/Ubuntu:  apt install -y unzip" >&2
    echo "    RHEL/CentOS:    dnf install -y unzip" >&2
    exit 1
  fi
  echo "unzip: $(command -v unzip)（将解包 ${#VENDOR_ZIPS[@]} 个 zip）"
else
  echo "提示：scripts/vendor/ 里没有 *.zip，跳过 unzip 检查 ——"
  echo "      没有 subfinder / httpx / dnsx 时侦察主链跑不出结果（各脚本只打一行日志就跳过，不报错）。"
  echo "      要跑侦察：按 references/deployment.md §2 下载三个 zip 放进 scripts/vendor/ 后重跑本脚本。"
fi
# git 是软依赖：只有 intel-sync.sh（情报同步 timer）用它 clone/pull nuclei-templates。
# 没装就不启用 src-scout-intel.timer（不退出），避免每天一个 failed unit。
HAVE_GIT=1
if ! command -v git >/dev/null 2>&1; then
  HAVE_GIT=0
  echo "未安装 git，已跳过情报同步 timer；装了之后重跑本脚本即可"
  echo "      （intel-sync.sh 需要 git；安装：apt install -y git 或 dnf install -y git）"
else
  echo "git: $(command -v git)"
fi

echo "== 1/8 用户 =="
groupadd -f "$SCOUT_USER"
if id "$SCOUT_USER" >/dev/null 2>&1; then
  echo "已存在: $SCOUT_USER"
else
  useradd -r -M -g "$SCOUT_USER" -d "$SCOUT_HOME" -s /bin/bash "$SCOUT_USER"
  echo "已创建: $SCOUT_USER"
fi

echo "== 2/8 目录 =="
mkdir -p "$SCOUT_HOME"/bin "$SCOUT_HOME"/watch "$SCOUT_HOME"/brute \
         "$SCOUT_HOME"/state/last "$SCOUT_HOME"/state/tmp "$SCOUT_HOME"/outbox "$SCOUT_HOME"/logs \
         "$SCOUT_HOME"/vendor/wordlists "$SCOUT_HOME"/vendor/intel

echo "== 3/8 二进制（subfinder / httpx / dnsx）=="
shopt -s nullglob
for z in "$SRC_DIR"/vendor/*.zip; do
  tmp="$(mktemp -d)"
  unzip -o -q "$z" -d "$tmp"
  for f in "$tmp"/*; do
    case "$(basename "$f")" in
      LICENSE.md|README.md|LICENSE|README.txt) continue ;;
    esac
    if [ -f "$f" ]; then install -m 0755 "$f" "$SCOUT_HOME/bin/$(basename "$f")"; fi
  done
  rm -rf "$tmp"
  echo "已解包: $(basename "$z")"
done
# 词表（非 zip，直接放 vendor/ 根下的 .txt）
for w in "$SRC_DIR"/vendor/*.txt; do
  install -m 0644 "$w" "$SCOUT_HOME/vendor/wordlists/$(basename "$w")"
done
ls -l "$SCOUT_HOME/bin"
ls -l "$SCOUT_HOME/vendor/wordlists" 2>/dev/null || true

echo "== 4/8 脚本与配置 =="
install -m 0755 "$SRC_DIR/pipeline.py" "$SCOUT_HOME/pipeline.py"
# 可选模块：不存在就跳过（分模块上线）
for extra in mailcode.py intel-sync.sh smscode.py; do
  if [ -f "$SRC_DIR/$extra" ]; then
    install -m 0755 "$SRC_DIR/$extra" "$SCOUT_HOME/$extra"
    echo "已安装: $extra"
  fi
done
for sg in selfguard-files.py selfguard-logs.py selfguard-login.py; do
  if [ -f "$SRC_DIR/selfguard/$sg" ]; then
    install -m 0755 "$SRC_DIR/selfguard/$sg" "$SCOUT_HOME/$sg"
    echo "已安装: selfguard/$sg"
  fi
done
# 配置体检工具：本机预检用 --local，装到服务器后跑完整版（会真的检查路径是否存在）
if [ -f "$SRC_DIR/preflight.py" ]; then
  install -m 0755 "$SRC_DIR/preflight.py" "$SCOUT_HOME/preflight.py"
  echo "已安装: preflight.py"
fi
# unit 失败告警脚本（P0-7；src-scout-failure@.service 调它，webhook 从 .env 读）
if [ -f "$SRC_DIR/alert_failure.sh" ]; then
  install -m 0755 "$SRC_DIR/alert_failure.sh" "$SCOUT_HOME/alert_failure.sh"
  echo "已安装: alert_failure.sh"
fi
# 每日数据备份脚本（P0-10；配套 src-scout-backup.timer 每日 04:10 调它）
if [ -f "$SRC_DIR/cloud_backup.sh" ]; then
  install -m 0755 "$SRC_DIR/cloud_backup.sh" "$SCOUT_HOME/cloud_backup.sh"
  mkdir -p "$SCOUT_HOME/backup"
  echo "已安装: cloud_backup.sh"
fi
if [ ! -f "$SCOUT_HOME/.env" ]; then install -m 0600 "$SRC_DIR/.env.example" "$SCOUT_HOME/.env"; fi
if [ ! -f "$SCOUT_HOME/watch/README.txt" ]; then
  printf '%s\n' "watch/ 下：一个任务一个 {任务名}.txt，一行一个授权域名；# 开头为注释。" > "$SCOUT_HOME/watch/README.txt"
fi
if [ ! -f "$SCOUT_HOME/brute/README.txt" ]; then
  printf '%s\n' "brute/ 下：只有写进 {任务名}.txt 的域名才会做主动 DNS 枚举（dnsx+词表，限速）。默认不开。" > "$SCOUT_HOME/brute/README.txt"
fi

echo "== 5/8 systemd 单元 =="
for u in "$SRC_DIR"/systemd/*.service "$SRC_DIR"/systemd/*.timer; do
  install -m 0644 "$u" "/etc/systemd/system/$(basename "$u")"
done
chown -R "$SCOUT_USER":"$SCOUT_USER" "$SCOUT_HOME"
chmod 600 "$SCOUT_HOME/.env"
systemctl daemon-reload
# 侦察主流程：无条件启用（不依赖外部站点/账号）
for t in src-scout-light.timer src-scout-full.timer src-scout-backup.timer; do
  if [ -f "/etc/systemd/system/$t" ]; then systemctl enable --now "$t" >/dev/null; fi
done
# 情报同步：intel-sync.sh 用 git clone/pull nuclei-templates；没装 git 就不启用（否则每天一个 failed unit）
if [ "$HAVE_GIT" = "1" ]; then
  if [ -f "/etc/systemd/system/src-scout-intel.timer" ]; then
    systemctl enable --now src-scout-intel.timer >/dev/null
    echo "已启用: src-scout-intel.timer"
  fi
else
  echo "未启用: src-scout-intel.timer（未安装 git，已跳过情报同步 timer；装了之后重跑本脚本即可）"
fi
# 站点自保 / 登录告警：需要站点根目录（SELFGUARD_WEBROOT）或访问日志（SELFGUARD_ACCESSLOG）至少配一个，
# 纯侦察场景（没有自己的站点）一律不启用——否则每 5 分钟一个 failed unit。填好后重跑本脚本即可。
# 下面的 grep 容忍行首空白与 `export ` 前缀（Python 侧解析同样容忍），
# 免得「顺手写成 export SELFGUARD_WEBROOT=... 就静默不启用」。
if grep -qE '^[[:space:]]*(export[[:space:]]+)?(SELFGUARD_WEBROOT|SELFGUARD_ACCESSLOG)=.+' "$SCOUT_HOME/.env" 2>/dev/null; then
  for t in src-scout-selfguard.timer src-scout-login.timer; do
    if [ -f "/etc/systemd/system/$t" ]; then systemctl enable --now "$t" >/dev/null; fi
  done
  echo "已启用: src-scout-selfguard.timer / src-scout-login.timer（检测到 SELFGUARD_WEBROOT 或 SELFGUARD_ACCESSLOG 已配置）"
else
  systemctl disable --now src-scout-selfguard.timer >/dev/null 2>&1 || true
  systemctl disable --now src-scout-login.timer >/dev/null 2>&1 || true
  echo "未启用: src-scout-selfguard.timer / src-scout-login.timer（SELFGUARD_WEBROOT / SELFGUARD_ACCESSLOG 都为空；填好后重跑 bootstrap.sh 即可）"
fi
# 短信直收：只有在 .env 里填了 SMS_TOKEN 之后才启用（常驻服务，nginx 反代到 127.0.0.1）
if [ -f "/etc/systemd/system/src-scout-smscode.service" ]; then
  if grep -qE '^[[:space:]]*(export[[:space:]]+)?SMS_TOKEN=.+' "$SCOUT_HOME/.env" 2>/dev/null; then
    systemctl enable --now src-scout-smscode.service >/dev/null
    echo "已启用: src-scout-smscode.service（检测到 SMS_TOKEN 已配置）"
  else
    echo "未启用: src-scout-smscode.service（.env 里 SMS_TOKEN 还空着）"
  fi
fi
# 邮件读码：只有在 .env 里填了 MAIL_PASS（QQ 授权码）之后才启用，避免每 2 分钟报一次错
if [ -f "/etc/systemd/system/src-scout-mail.timer" ]; then
  if grep -qE '^[[:space:]]*(export[[:space:]]+)?MAIL_PASS=.+' "$SCOUT_HOME/.env" 2>/dev/null; then
    systemctl enable --now src-scout-mail.timer >/dev/null
    echo "已启用: src-scout-mail.timer（检测到 MAIL_PASS 已配置）"
  else
    systemctl disable --now src-scout-mail.timer >/dev/null 2>&1 || true
    echo "未启用: src-scout-mail.timer（.env 里 MAIL_PASS 还空着；填好授权码后重跑 bootstrap.sh 即可）"
  fi
fi

echo "== 6/8 服务器信息 =="
echo "python: $(/usr/bin/python3 -V 2>&1)"
echo "磁盘剩余: $(df -h / | awk 'NR==2{print $4}')"

echo "== 7/8 状态 =="
systemctl list-timers 'src-scout*' --no-pager || true
echo
echo "常用命令："
echo "  跑一轮:      sudo -u $SCOUT_USER env SCOUT_HOME=$SCOUT_HOME python3 $SCOUT_HOME/pipeline.py --all --mode full"
echo "  看历史库:    sudo -u $SCOUT_USER env SCOUT_HOME=$SCOUT_HOME python3 $SCOUT_HOME/pipeline.py --stats"
echo "  加监控任务:  echo 'example.com' > $SCOUT_HOME/watch/任务名.txt"
echo "  开主动枚举:  echo 'example.com' > $SCOUT_HOME/brute/任务名.txt"
