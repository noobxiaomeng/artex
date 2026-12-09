#!/usr/bin/env bash
# ARTEX 安装脚本：① Docker（独立沙箱 + 全流量网关） ② 本地编译运行
#
# 非交互用法：./install.sh --docker --yes / --tag <TAG> --yes / --local
#
# 被 source 时（config 包的部署脚本用例）只取函数定义：不切目录、不改调用方的 shell 选项、
# 不跑菜单。判据是 BASH_SOURCE[0] 与 $0 是否同一个文件；空 BASH_SOURCE[0] 也算直接执行
# （`bash < install.sh` / `cat install.sh | bash` 这类 stdin 执行形态下 BASH_SOURCE[0] 为空、
# $0 是 bash，不这样判会让脚本静默什么都不做还返回 0）。
ARTEX_INSTALL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
if [ -z "${BASH_SOURCE[0]:-}" ] || [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
  set -euo pipefail
  cd "$ARTEX_INSTALL_DIR"
fi

# Source helpers relative to this script, not the caller's working directory.
# shellcheck source=scripts/deploy-lib.sh
. "${ARTEX_INSTALL_DIR}/scripts/deploy-lib.sh"

# ── 值写入：转义在这一层统一做，任何地方都不把用户输入塞进 sed 替换串 ──────────
#
# 手输的口令 / 密钥 / 地址里可能带 | & \ " $ 空格，这些字符在 sed 的替换串、未加引号的
# heredoc 与 compose 的 postgres:// DSN 里各有各的破坏方式（首装中止、值被拼接、JSON 非法、
# DSN 解析失败、百分号被解码）。所以：
#   - .env 用 env_set 整行重写（不用 sed）；
#   - config.json 用 write_config_json（逐字段 JSON 转义 + 端口数字校验 + 回读解析）；
#   - 会进 compose DSN 的口令用 check_env_password 限掉 .env 存不住 / compose 会改写的字符。

# env_set <文件> <键> <值>：把文件里 KEY=... 的行整行重写成 KEY=值；没有就追加。
# 同名行全部替换（基底用 sed 也是逐行替换）：只改第一条会留下旧值，值取决于读 .env 的一方
# 取哪一条，等于把口令静默写成别的。
env_set(){
  local file=$1 name=$2 value=$3 tmp line found=0
  tmp="$(mktemp)" || die "mktemp 失败"
  if [ -f "$file" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
      if [[ "$line" == "$name="* ]]; then
        printf '%s=%s\n' "$name" "$value"
        found=1
      else
        printf '%s\n' "$line"
      fi
    done < "$file" > "$tmp"
  fi
  if [ "$found" -eq 0 ]; then
    printf '%s=%s\n' "$name" "$value" >> "$tmp"
  fi
  cat "$tmp" > "$file"
  rm -f "$tmp"
}

# env_get <文件> <键>：取文件里 KEY=... 的值（没有则输出空）。
#
# 取值时剥掉行尾 \r 与成对引号：Windows 上 .env.example 以 CRLF 检出（本机
# core.autocrlf=true），尾 \r 会被当成值的一部分，让合法口令被 check_env_password
# 判成「含空白或非 ASCII」而中止安装；compose 也接受 POSTGRES_PASSWORD='Passw0rd1'
# 这种引号写法，引号不该进校验。
env_get(){
  local file=$1 name=$2 line value
  [ -f "$file" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    if [[ "$line" == "$name="* ]]; then
      value=${line#"$name="}
      value=${value%$'\r'}
      if [ ${#value} -ge 2 ]; then
        case $value in
          \'*\') value=${value:1:${#value}-2} ;;
          \"*\") value=${value:1:${#value}-2} ;;
        esac
      fi
      printf '%s' "$value"
      return 0
    fi
  done < "$file"
}

# json_escape 把一段文本转成 JSON 字符串的内容（不含两侧引号）。
# 控制字符写成 \u00XX（不丢信息：直接写原文会让 JSON 非法，换成空格则会静默改掉口令）。
json_escape(){
  local s=$1 out='' c i code
  for (( i=0; i<${#s}; i++ )); do
    c=${s:i:1}
    case $c in
      '\') out+='\\' ;;
      '"') out+='\"' ;;
      $'\n') out+='\n' ;;
      $'\t') out+='\t' ;;
      $'\r') out+='\r' ;;
      *) if [[ $c == [[:cntrl:]] ]]; then
           printf -v code '%d' "'$c"
           out+=$(printf '\\u%04x' "$code")
         else out+=$c; fi ;;
    esac
  done
  printf '%s' "$out"
}

# check_port <端口>：必须是数字（写进 JSON 的是裸数字，不是字符串）。
# 前导零也拒：`05432` 通过数字与范围校验，但写进 config.json 就是非法 JSON（"port": 05432）。
check_port(){
  [[ "$1" =~ ^[0-9]+$ ]] || die "端口不是数字：$1"
  [ ${#1} -eq 1 ] || [ "${1:0:1}" != "0" ] || die "端口不能有前导零：$1"
  [ "$1" -ge 1 ] && [ "$1" -le 65535 ] || die "端口超出范围：$1"
}

# check_env_value <名字> <值>：写进 .env 的值里不能有空白 / 换行 / 引号 / 反斜杠 / # / $（compose
# 读 .env 时会对它们做引号、去尾空白与变量展开处理，值会被改写）。ANTHROPIC_API_KEY 与口令同一口径。
check_env_value(){
  local what=$1 v=$2
  if [[ "$v" =~ [[:space:]] ]] || [[ "$v" == *[\"\'\\\#\$]* ]]; then
    die "$what 含空白 / \" ' \\ # \$ 之一（compose 读 .env 时会做引号/变量处理，值会被改写）：请换一个值，或手工编辑 .env 并自行加引号。"
  fi
}

# check_env_password <口令>：口令要原样写进 .env（再由 compose 交给容器）。写不进去的字符
# 明确报错，而不是静默写坏：
#   - 换行：.env 是一行一个键，值里的换行写不进去；
#   - 空格 / " / ' / \ / # / $：compose 读 .env 时会对它们做引号与变量展开处理，
#     值会被改写（$ 会被当变量插值、# 可能被当注释）。
# 其余可打印 ASCII 都放行（含 @ ! % + 等常见口令字符——它们现在不再进 URL，无需编码）。
check_env_password(){
  local pw=$1
  if [ -z "$pw" ]; then
    die "口令不能为空"
  fi
  if [[ ! "$pw" =~ ^[!-~]+$ ]]; then
    die "口令含空白或非 ASCII 字符（.env 里存不住）：请换一个口令，或手工编辑 .env 并自行加引号。"
  fi
  check_env_value "口令" "$pw"
}

# reuse_env_credentials：沿用已存在的 .env 时的校验（install_docker 的 else 分支）。
# 单独成函数好让用例直接打这条分支——Windows 上 .env.example 以 CRLF 检出、compose 也接受
# 带引号的口令，取值口径（env_get）与判据必须一致，否则合法口令会被判成非法而中止安装。
reuse_env_credentials(){
  local existing; existing="$(env_get .env POSTGRES_PASSWORD)"
  if [ "$existing" = "change-me-please" ] || [ -z "$existing" ]; then
    die ".env 里的 POSTGRES_PASSWORD 仍是公开占位值或为空：请先改掉（本次不自动覆盖已有 .env）"
  fi
  check_env_password "$existing"
}

# write_env_credentials <口令> <ANTHROPIC_API_KEY>：校验并写进当前目录的 .env（首装用）。
# 单独成函数，好让用例直接打这条写入路径（而不是只测底下的 env_set）。
# 密钥与口令同一口径：含 $ / # / 空格时会被 compose 的 .env 解析改写，属于同一类「值被
# 静默写成别的」，一并在这里拦住。
write_env_credentials(){
  check_env_password "$1"
  check_env_value "ANTHROPIC_API_KEY" "$2"
  env_set .env POSTGRES_PASSWORD "$1"
  env_set .env ANTHROPIC_API_KEY "$2"
}

# write_config_json <路径> <host> <port> <user> <pass> <dbname> <sslmode>
# 逐字段 JSON 转义后用 printf 写出（不走未加引号的 heredoc），写完回读解析。
write_config_json(){
  local out=$1 host=$2 port=$3 user=$4 pass=$5 dbname=$6 ssl=$7
  check_port "$port"
  printf '{\n  "database": {\n    "host": "%s",\n    "port": %s,\n    "user": "%s",\n    "password": "%s",\n    "dbname": "%s",\n    "sslmode": "%s"\n  }\n}\n' \
    "$(json_escape "$host")" "$port" "$(json_escape "$user")" "$(json_escape "$pass")" \
    "$(json_escape "$dbname")" "$(json_escape "$ssl")" > "$out"
  # 新建的权限由调用处 umask 077 保证；已有文件的重定向不收紧旧权限，因此显式归一到 600。
  chmod 600 "$out" || die "无法把 $out 的权限收紧为 600"
  # 回读解析：写坏了当场报错，不能等用户启动时只看到「未找到数据库配置」。
  if command -v python3 >/dev/null 2>&1; then
    python3 -c 'import json,sys; json.load(open(sys.argv[1], encoding="utf-8"))' "$out" \
      || die "生成的 config.json 解析失败：$out"
  elif command -v jq >/dev/null 2>&1; then
    jq -e . "$out" >/dev/null || die "生成的 config.json 解析失败：$out"
  else
    warn "未找到 python3 / jq：跳过 config.json 的回读校验"
  fi
}

# ── docker 环境检测 / 自动安装 ───────────────────
ensure_docker(){
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    ok_l "已检测到 docker 与 docker compose" "Detected docker and docker compose"; return
  fi
  warn_l "未检测到 docker / docker compose" "docker / docker compose not found"
  case "$(uname -s)" in
    Linux)
      if is_yes "$(ask_l '自动安装 Docker? (y/n)' 'Install Docker automatically? (y/n)' y)"; then
        curl -fsSL https://get.docker.com | sh
        sudo usermod -aG docker "$USER" || true
        ok_l "Docker 安装完成（用户组变更需重新登录后免 sudo）" \
             "Docker installed (re-login for docker group membership to take effect without sudo)"
      else
        die_l "请自行安装 docker 后重试" "Please install Docker manually and retry"
      fi ;;
    Darwin) die_l "macOS 请安装 Docker Desktop：https://www.docker.com/products/docker-desktop/" \
                  "On macOS, please install Docker Desktop: https://www.docker.com/products/docker-desktop/" ;;
    *)      die_l "请自行安装 docker 后重试" "Please install Docker manually and retry" ;;
  esac
}

# ── ① Docker 部署 ───────────────────────────────────────────────
install_docker(){
  local tag="${1:-}"
  ensure_docker
  preflight_docker
  validate_sandbox_compose "$COMPOSE_FILE" "$tag"
  umask 077
  local is_fresh=0
  [ -f .env ] || is_fresh=1

  prepare_env_for_docker "$tag" .env
  local existing; existing="$(env_get .env POSTGRES_PASSWORD)"
  if [ -z "$existing" ] || [ "$existing" = "change-me-please" ]; then
    env_set .env POSTGRES_PASSWORD "$(rand)"
  fi
  # 新装与升级都校验口令；不让解析器改写配置值。
  reuse_env_credentials
  local key=""
  if [ "$is_fresh" -eq 1 ] && [ "${ARTEX_NONINTERACTIVE:-0}" != "1" ]; then
    key="$(ask_l 'ANTHROPIC_API_KEY（可留空，后续在 UI 配）' 'ANTHROPIC_API_KEY (optional, can be set later in UI)' '')"
  fi
  check_env_value "ANTHROPIC_API_KEY" "$key"
  [ -n "$key" ] && env_set .env ANTHROPIC_API_KEY "$key"
  ok_l ".env 已校验并设置数据库口令" ".env validated and database password configured"

  pull_docker_images
  info_l "启动服务（${COMPOSE_FILE}）…" "Starting services (${COMPOSE_FILE})..."
  docker compose -f "$COMPOSE_FILE" up -d --remove-orphans
  wait_for_health "$COMPOSE_FILE" || warn_l "服务仍在启动中，请执行 docker compose -f ${COMPOSE_FILE} logs -f artex 观察" \
                                            "Service is still starting; watch logs with: docker compose -f ${COMPOSE_FILE} logs -f artex"
  apply_sandbox_firewall .env
  ok_l "启动完成 → http://localhost:8787" "Started -> http://localhost:8787"
  info_l "查看日志：docker compose -f ${COMPOSE_FILE} logs -f artex" "View logs: docker compose -f ${COMPOSE_FILE} logs -f artex"
  info_l "后续升级 / 回滚：./update.sh" "Future upgrades / rollbacks: ./update.sh"
}

# ── ② 本地编译运行 ──────────────────────────────
install_local(){
  # 直接执行时保留配置写入的权限边界；source 时由调用方只调用需要的函数。
  local old_umask; old_umask=$(umask)
  umask 077
  echo "$(msg '数据库安装方式：' 'PostgreSQL setup:')"
  echo "$(msg '  1) 连接已有 PostgreSQL' '  1) Connect to an existing PostgreSQL')"
  echo "$(msg '  2) 用 Docker 起一个 PostgreSQL（需要 docker）' '  2) Start a PostgreSQL container via Docker (requires docker)')"
  case "$(ask_l '选择' 'Select' 1)" in
    2)
      ensure_docker
      local pw; pw="$(ask_l 'Postgres 密码（回车随机）' 'Postgres password (Enter to auto-generate)' "$(rand)")"
      docker run -d --name artex-pg -p 127.0.0.1:5432:5432 \
        -e POSTGRES_USER=artex -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=artex \
        -v artex-pg:/var/lib/postgresql/data postgres:16-alpine
      DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=artex DB_PASS="$pw" DB_NAME=artex DB_SSL=disable ;;
    *)
      DB_HOST="$(ask_l '数据库地址' 'Database host' 127.0.0.1)"
      DB_PORT="$(ask_l '端口' 'Port' 5432)"
      DB_USER="$(ask_l '账号' 'Username' artex)"
      DB_PASS="$(ask_l '密码' 'Password' '')"
      DB_NAME="$(ask_l '数据库名' 'Database name' artex)"
      DB_SSL="$(ask_l 'sslmode (disable/require)' 'sslmode (disable/require)' disable)" ;;
  esac

  # 生成 config.json：逐字段 JSON 转义 + 端口数字校验 + 回读解析。
  # 原来用未加引号的 heredoc 直接插值，口令里的 " 或 \ 会让文件非法（启动 log.Fatalf）、
  # \b 之类会被 shell 解释成退格（口令被静默改写）。
  write_config_json config.json "$DB_HOST" "$DB_PORT" "$DB_USER" "$DB_PASS" "$DB_NAME" "$DB_SSL"
  ok "已生成 config.json"
  # 077 只保护配置写入；编译与前端产物按调用者原有 umask 创建。
  umask "$old_umask"

  command -v go >/dev/null 2>&1 || die_l "未检测到 Go，请先安装 Go（>=1.26）：https://go.dev/dl/" \
                                         "Go not found; please install Go (>=1.26): https://go.dev/dl/"
  ok "Go: $(go version)"

  if command -v npm >/dev/null 2>&1; then
    info_l "构建前端静态产物…" "Building static frontend assets..."
    ( cd web && npm ci && npm run build:static )
    rm -rf server/webui/dist && cp -r web/out server/webui/dist
    info_l "编译内嵌单二进制…" "Building embedded single binary..."
    CGO_ENABLED=0 go build -tags embedui -trimpath -o artex ./cmd/artex
  else
    warn_l "未检测到 npm：将编译**不内嵌前端**的后端（前端需另跑 npm run dev）" \
           "npm not found: building backend WITHOUT embedded frontend (run npm run dev separately)"
    CGO_ENABLED=0 go build -o artex ./cmd/artex
  fi
  ok_l "编译完成 → ./artex" "Build complete -> ./artex"

  info_l "启动…（Ctrl-C 退出）" "Starting... (Ctrl-C to exit)"
  umask "$old_umask"
  ./start.sh
}

usage(){
  if [ "$ARTEX_SCRIPT_LANG" = "zh" ]; then
    cat <<'USAGE'
用法: ./install.sh [选项]

选项:
  --docker        直接执行 Docker 部署（docker-compose.yml）
  --tag <TAG>     指定镜像版本 tag（如 v0.3.34 / latest）
  --local         使用本地 Go 编译运行
  --skip-pull     跳过镜像拉取（适用于本地已构建镜像）
  -y, --yes       非交互模式（自动填充默认值）
  -h, --help      显示本帮助
USAGE
  else
    cat <<'USAGE'
Usage: ./install.sh [options]

Options:
  --docker        Deploy with Docker (docker-compose.yml)
  --tag <TAG>     Target image tag (e.g. v0.3.34 / latest)
  --local         Build and run locally with Go
  --skip-pull     Skip pulling images (for locally built images)
  -y, --yes       Non-interactive mode (use default values)
  -h, --help      Show this help
USAGE
  fi
}

# 被 source 时只取函数定义；直接执行（含 stdin）才进入菜单。
if [ -z "${BASH_SOURCE[0]:-}" ] || [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
OPT_DOCKER=0
OPT_TAG=""
OPT_LOCAL=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --docker)    OPT_DOCKER=1 ;;
    --tag)       shift; [ "$#" -gt 0 ] || die_l "--tag 需要参数" "--tag requires a value"; OPT_TAG="$1" ;;
    --local)     OPT_LOCAL=1 ;;
    --skip-pull) export ARTEX_SKIP_PULL=1 ;;
    -y|--yes)    export ARTEX_NONINTERACTIVE=1 ;;
    -h|--help)   usage; exit 0 ;;
    *)           die_l "未知参数：$1（使用 --help 查看帮助）" "Unknown option: $1 (use --help for usage)" ;;
  esac
  shift
done

if [ "$OPT_LOCAL" -eq 1 ]; then
  install_local
  exit 0
fi

if [ "$OPT_DOCKER" -eq 1 ]; then
  install_docker "$OPT_TAG"
  exit 0
fi

echo "=============================="
echo "$(msg '  ARTEX 安装部署' '  ARTEX Installer')"
echo "$(msg '  1) Docker 部署（推荐：独立沙箱 + 全流量网关）' '  1) Docker deployment (recommended: isolated sandbox + transparent gateway)')"
echo "$(msg '  2) 本地运行（Go 编译）' '  2) Local run (build with Go)')"
echo "=========================================="
case "$(ask_l '选择' 'Select' 1)" in
  1) install_docker "$OPT_TAG" ;;
  2) install_local ;;
  *) die_l "无效选择" "Invalid selection" ;;
esac
fi