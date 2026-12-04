#!/usr/bin/env bash
# =============================================================================
# src-scout intel-sync —— 每日把侦察弹药同步到 /opt/src-scout/vendor/intel/
#   目标 1: projectdiscovery/nuclei-templates → $INTEL_DIR/nuclei-templates
#   目标 2: SecLists 子域词表（top1million-110000）→ $INTEL_DIR/../wordlists/
# 网络顺序（每轮自动探测，日志里记录实际命中哪一条）：
#   1) 本地代理：HTTPS_PROXY（本地电脑经反向 SSH 隧道借出的 127.0.0.1:7897，
#      仅本地电脑开机时存在；探测 https://github.com 返回 200 才用）
#   2) 国内 GitHub 加速镜像（前缀式拼接 {mirror}https://github.com/...；
#      INTEL_MIRRORS 可覆盖内置列表）
#   3) 直连（这台服务器直连 GitHub 大概率失败，会明确记日志）
# 退出码：全部成功 → 0；部分成功 → 0（摘要注明）；全部失败 → 1
# 幂等：重复运行安全；任何失败都不会删除 $INTEL_DIR 下已有内容
# 用法（服务器上，scout 用户）：bash /opt/src-scout/intel-sync.sh
# =============================================================================
set -uo pipefail   # 故意不加 -e：单个目标失败不能中断整轮

# ---------- P0-9 重叠锁：上一轮未结束则本轮直接跳过（不排队，防多轮叠跑） ----------
SCOUT_HOME="${SCOUT_HOME:-/opt/src-scout}"
exec 9>"$SCOUT_HOME/.intel-sync.lock"
if ! flock -n 9; then
    echo "[skip] 上一轮 intel-sync 未结束，本轮跳过"
    exit 0
fi

ENV_FILE=/opt/src-scout/.env
BUILTIN_MIRRORS="https://ghfast.top/ https://gh-proxy.com/"

INTEL_DIR="$SCOUT_HOME/vendor/intel"
WL_DIR=""
WORDLIST_FILE=""

NET_MODE=direct
NET_DESC="直连"
MIRROR=""

# ---------- 日志（先建日志，后面所有动作都有记录） ----------
LOG_DIR="$SCOUT_HOME/logs"
LOG=""
mkdir -p "$LOG_DIR" 2>/dev/null || true
if [ -d "$LOG_DIR" ] && [ -w "$LOG_DIR" ]; then
  LOG="$LOG_DIR/intel-$(date '+%Y%m%d').log"
  : >>"$LOG" 2>/dev/null || LOG=""
fi

ts() { date '+%Y-%m-%d %H:%M:%S'; }

log() {  # 同时 print 与追加写日志，每行带 [YYYY-MM-DD HH:MM:SS] 前缀
  local line
  line="[$(ts)] $*"
  printf '%s\n' "$line"
  [ -n "$LOG" ] && printf '%s\n' "$line" >>"$LOG"
  return 0
}

# ---------- 配置 ----------
if [ -f "$ENV_FILE" ]; then
  # shellcheck source=/dev/null
  . "$ENV_FILE" 2>/dev/null || log "读取 $ENV_FILE 失败，改用默认配置"
fi
INTEL_DIR="${INTEL_DIR:-$SCOUT_HOME/vendor/intel}"
WL_DIR="$INTEL_DIR/../wordlists"   # 等价于 $INTEL_DIR/../wordlists/
WORDLIST_FILE="$WL_DIR/subdomains-top1million-110000.txt"

PROXY="${HTTPS_PROXY:-${https_proxy:-}}"
PROXY="${PROXY%/}"
MIRRORS="${INTEL_MIRRORS:-$BUILTIN_MIRRORS}"

# ---------- 网络路径探测 ----------
pick_network() {
  local code m url

  # 1) 代理：本地电脑经反向 SSH 隧道借出的 127.0.0.1:7897
  if [ -n "$PROXY" ]; then
    code="$(curl -x "$PROXY" -sS -m 8 -o /dev/null -w '%{http_code}' https://github.com 2>/dev/null || true)"
    if [ "$code" = "200" ]; then
      export HTTP_PROXY="$PROXY" HTTPS_PROXY="$PROXY" http_proxy="$PROXY" https_proxy="$PROXY"
      NET_MODE=proxy
      NET_DESC="本地代理 $PROXY（反向 SSH 隧道）"
      log "网络路径: 命中本地代理 $PROXY（探测 https://github.com -> 200）"
      return 0
    fi
    log "网络路径: 代理 $PROXY 探测未通过（http_code=${code:-000}），隧道可能未开，继续找镜像"
  else
    log "网络路径: 未设置 HTTPS_PROXY（本地电脑没开机/隧道未建时属正常）"
  fi

  # 代理不可用：清掉可能继承来的代理变量，避免 curl/git 死等隧道
  unset HTTP_PROXY HTTPS_PROXY http_proxy https_proxy 2>/dev/null || true

  # 2) 国内 GitHub 加速镜像（前缀式：{mirror}https://raw.githubusercontent.com/...）
  for m in $MIRRORS; do
    m="${m%/}/"
    url="${m}https://raw.githubusercontent.com/danielmiessler/SecLists/master/README.md"
    code="$(curl -sS -m 10 -o /dev/null -w '%{http_code}' "$url" 2>/dev/null || true)"
    case "$code" in
      200|206)
        MIRROR="$m"
        NET_MODE=mirror
        NET_DESC="加速镜像 $m"
        log "网络路径: 命中镜像 $m（探测 -> $code）"
        return 0
        ;;
      *)
        log "网络路径: 镜像 $m 探测未通过（http_code=${code:-000}）"
        ;;
    esac
  done

  # 3) 直连兜底
  NET_MODE=direct
  NET_DESC="直连（无可用代理、镜像均不可用）"
  log "网络路径: 回退直连 —— 这台服务器直连 GitHub 大概率失败，失败属预期"
}

# 前缀候选：主路径优先，然后各镜像，最后直连（去重）
# $1 为站点前缀：https://github.com 或 https://raw.githubusercontent.com
prefix_candidates() {
  local target="$1" p m
  local list="$target"
  if [ "$NET_MODE" = mirror ] && [ -n "$MIRROR" ]; then
    list="${MIRROR}${target} $list"
  fi
  for m in $MIRRORS; do
    m="${m%/}/"
    list="$list ${m}${target}"
  done
  local seen=" "
  for p in $list; do
    case "$seen" in
      *" $p "*) continue ;;
    esac
    printf '%s\n' "$p"
    seen="$seen$p "
  done
}

net_curl() {  # 代理模式自动补 -x；镜像模式靠 URL 前缀，不需要 -x
  if [ "$NET_MODE" = proxy ] && [ -n "$PROXY" ]; then
    curl -x "$PROXY" "$@"
  else
    curl "$@"
  fi
}

run_logged() {  # 执行命令，输出进临时文件；失败时把尾部几行写进日志
  local desc="$1"
  shift
  local out rc
  out="$(mktemp 2>/dev/null)" || out="/tmp/intel-sync.$$.out"
  "$@" >"$out" 2>&1
  rc=$?
  if [ "$rc" -ne 0 ]; then
    log "  ↳ ${desc} 失败（rc=${rc}），输出尾部："
    while IFS= read -r l; do log "      $l"; done < <(tail -n 5 "$out" 2>/dev/null)
  fi
  rm -f "$out"
  return "$rc"
}

# ---------- 磁盘纪律 ----------
check_disk() {
  local avail_kb
  avail_kb="$(df -Pk / 2>/dev/null | awk 'NR==2{print $4}')"
  case "$avail_kb" in
    ''|*[!0-9]*)
      log "磁盘检查: 读不到 / 剩余空间，按通过处理"
      return 0
      ;;
  esac
  if [ "$avail_kb" -lt $((2 * 1024 * 1024)) ]; then
    log "磁盘检查: / 剩余 $((avail_kb / 1024))MB < 2048MB，本轮只记日志、跳过同步"
    return 1
  fi
  log "磁盘检查: / 剩余 $((avail_kb / 1024))MB，通过"
  return 0
}

# ---------- 目标 1：nuclei-templates ----------
sync_nuclei() {
  local NT="$INTEL_DIR/nuclei-templates" prefix url tpl
  mkdir -p "$INTEL_DIR" || { log "目标 1 nuclei-templates: 创建 $INTEL_DIR 失败"; return 1; }

  if [ -e "$NT" ] && [ ! -d "$NT/.git" ]; then
    log "目标 1 nuclei-templates: $NT 已存在但不是 git 仓库，跳过（按纪律不删任何东西）"
    return 1
  fi

  if [ -d "$NT/.git" ]; then
    log "目标 1 nuclei-templates: 已有仓库 → git pull --depth 1 --ff-only"
    while IFS= read -r prefix; do
      url="${prefix}/projectdiscovery/nuclei-templates"
      log "  → 更新走: $url"
      if run_logged "git pull（$prefix）" git -c safe.directory="$NT" -C "$NT" pull --depth 1 --ff-only "$url" main; then
        tpl="$(find "$NT" -name '*.yaml' 2>/dev/null | wc -l)"
        log "目标 1 nuclei-templates: 更新成功，模板 ${tpl} 个"
        return 0
      fi
    done < <(prefix_candidates "https://github.com")
    log "目标 1 nuclei-templates: 更新失败（现有仓库原样保留，不做任何删除）"
    return 1
  fi

  log "目标 1 nuclei-templates: 首次克隆（--depth 1）"
  while IFS= read -r prefix; do
    url="${prefix}/projectdiscovery/nuclei-templates"
    log "  → 克隆走: $url"
    if run_logged "git clone（$prefix）" git clone --depth 1 "$url" "$NT"; then
      tpl="$(find "$NT" -name '*.yaml' 2>/dev/null | wc -l)"
      log "目标 1 nuclei-templates: 克隆成功，模板 ${tpl} 个"
      return 0
    fi
    # 失败时 git 会自行清理半成品；若有残留且不成仓库，下轮会命中上面的保护分支
    if [ -e "$NT" ] && [ ! -d "$NT/.git" ]; then
      log "  克隆残留 $NT 且不是 git 仓库，停止后续尝试（不删除）"
      return 1
    fi
  done < <(prefix_candidates "https://github.com")
  log "目标 1 nuclei-templates: 全部路径克隆失败"
  return 1
}

# ---------- 目标 2：SecLists 子域词表 ----------
sync_wordlist() {
  local MIN_KB=500   # 完整性下限：正常约 1.4MB，被镜像错误页顶替时会明显偏小
  local prefix url tmp size_kb
  mkdir -p "$WL_DIR" || { log "目标 2 SecLists 词表: 创建 $WL_DIR 失败"; return 1; }
  tmp="$WL_DIR/.incoming-subdomains-top1million-110000.$$"
  log "目标 2 SecLists 子域词表: Discovery/DNS/subdomains-top1million-110000.txt"
  while IFS= read -r prefix; do
    url="${prefix}/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-110000.txt"
    log "  → 下载走: $url"
    if net_curl -fsSL --retry 2 --retry-delay 2 -m 120 -o "$tmp" "$url"; then
      size_kb=$(( $(wc -c <"$tmp" 2>/dev/null || echo 0) / 1024 ))
      if [ "$size_kb" -ge "$MIN_KB" ]; then
        if mv -f "$tmp" "$WORDLIST_FILE"; then
          log "目标 2 SecLists 词表: 成功（${size_kb}KB）→ $WORDLIST_FILE"
          return 0
        fi
        log "  落盘失败: $WORDLIST_FILE"
      else
        log "  文件偏小（${size_kb}KB < ${MIN_KB}KB，疑似镜像错误页），丢弃本次下载"
      fi
    fi
    rm -f "$tmp"
  done < <(prefix_candidates "https://raw.githubusercontent.com")
  log "目标 2 SecLists 词表: 全部路径失败（旧文件原样保留）"
  return 1
}

# ---------- 摘要 ----------
print_summary() {
  local r_n="$1" r_w="$2" tpl
  log "==================== 同步摘要 ===================="
  log "网络路径: $NET_DESC"
  case "$r_n" in
    ok) log "1) nuclei-templates: 成功" ;;
    *)  log "1) nuclei-templates: 失败" ;;
  esac
  tpl="$(find "$INTEL_DIR/nuclei-templates" -name '*.yaml' 2>/dev/null | wc -l)"
  log "   模板数量（*.yaml）: ${tpl}"
  case "$r_w" in
    ok) log "2) SecLists 子域词表: 成功" ;;
    *)  log "2) SecLists 子域词表: 失败" ;;
  esac
  log "磁盘占用（du -sh）:"
  du -sh "$INTEL_DIR" "$WL_DIR" 2>/dev/null | while IFS= read -r l; do log "  $l"; done
  log "日志文件: ${LOG:-未启用}"
  log "=================================================="
}

# ============================== main ==============================
log "===== intel-sync 开始（用户 $(id -un)，主机 $(hostname -s)，SCOUT_HOME=$SCOUT_HOME）====="

check_disk || exit 0        # 空间不足：只记日志并退出 0

pick_network

R_NUCLEI=fail
R_WORDLIST=fail

if sync_nuclei; then R_NUCLEI=ok; fi
if sync_wordlist; then R_WORDLIST=ok; fi

print_summary "$R_NUCLEI" "$R_WORDLIST"

if [ "$R_NUCLEI" = ok ] && [ "$R_WORDLIST" = ok ]; then
  log "结果: 全部成功（退出码 0）"
  exit 0
fi
if [ "$R_NUCLEI" != ok ] && [ "$R_WORDLIST" != ok ]; then
  log "结果: 全部失败（退出码 1），详见上方摘要与日志"
  exit 1
fi
log "结果: 部分成功 —— 失败项见上方摘要（退出码 0，下一轮定时任务会自动重试）"
exit 0
