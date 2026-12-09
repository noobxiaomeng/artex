#!/bin/sh
# ARTEX 守护启动脚本（Linux / macOS / Docker ENTRYPOINT）
#
# 用法：
#   ./start.sh                       前台运行（Ctrl-C 停止）
#   nohup ./start.sh >artex.log 2>&1 &   后台常驻
#   ./start.sh -addr :9000           额外参数原样透传给 artex
#
# 它只做一件事：把 artex 跑起来，进程退出后按退出码决定要不要再拉起。
#
#   0      用户正常停止        → 退出循环
#   75     程序请求重启        → 立刻重跑（页面点了"一键更新"或"回滚"）
#   其他   崩溃                → 退避后重跑（1→2→4…最多 60 秒）
#
# 刻意不在这里做下载、SHA256 校验或换装：那些逻辑在 sh 和 bat 上要写两套，
# 而它们恰恰是最不能出错的一环——一旦换上跑不起来的二进制，本脚本会忠实地
# 反复拉起它，用户只能上机器手工救。所以校验/换装全部留在 Go 里（selfupdate 包），
# 由 artex 自己在启动时完成，脚本保持傻瓜化。
set -u

cd "$(dirname "$0")" || exit 1

detect_script_lang() {
	override=$(printf '%s' "${ARTEX_LANG:-}" | tr '[:upper:]' '[:lower:]')
	case "$override" in
		zh|zh_*|zh-*) printf 'zh\n'; return 0 ;;
		en|en_*|en-*) printf 'en\n'; return 0 ;;
	esac
	tz=""
	if [ -n "${TZ:-}" ]; then
		tz=${TZ#:}
	elif [ -r /etc/timezone ]; then
		tz=$(tr -d ' \t\r\n' < /etc/timezone 2>/dev/null || true)
	fi
	if [ -z "$tz" ] && [ -L /etc/localtime ]; then
		tz=$(readlink /etc/localtime 2>/dev/null || true)
	fi
	if [ -z "$tz" ] && command -v timedatectl >/dev/null 2>&1; then
		tz=$(timedatectl show -p Timezone --value 2>/dev/null || true)
	fi
	case "$tz" in
		*zoneinfo/*) tz=${tz#*zoneinfo/} ;;
	esac
	tz_lc=$(printf '%s' "$tz" | tr '[:upper:]' '[:lower:]')
	case "$tz_lc" in
		asia/shanghai|asia/chongqing|asia/chungking|asia/harbin|asia/kashgar|asia/urumqi|\
		asia/hong_kong|asia/macau|asia/macao|asia/taipei|\
		prc|roc|hongkong|etc/gmt-8|cst-8|cst-8:*|hkt|hkt-8*)
			printf 'zh\n'
			return 0
			;;
		"")
			abbr=$(date +%Z 2>/dev/null || true)
			offset=$(date +%z 2>/dev/null || true)
			if { [ "$abbr" = "CST" ] && [ "$offset" = "+0800" ]; } || [ "$abbr" = "HKT" ]; then
				printf 'zh\n'
				return 0
			fi
			;;
	esac
	printf 'en\n'
}

ARTEX_SCRIPT_LANG=$(detect_script_lang)
msg() {
	if [ "$ARTEX_SCRIPT_LANG" = "zh" ]; then
		printf '%s' "$1"
	else
		printf '%s' "$2"
	fi
}

BIN=./artex

# ---------------------------------------------------------------------------
# Host mode (WSL / Linux workstation, no local binary).
#
# Inside the image and in a single-binary install ./artex exists, so the daemon
# loop below runs it exactly as before. A WSL checkout has neither the binary
# nor a Go toolchain -- only docker-compose.yml -- so `./start.sh <cmd>` drives
# the compose stack instead. Same entry point, one command to bring ARTEX up.
# ---------------------------------------------------------------------------
host_mode() {
	COMPOSE="docker compose"
	HEALTH=http://127.0.0.1:8787/api/health
	UI=http://localhost:8787

	# WSL boots systemd and thus dockerd, but a freshly opened distro may still
	# be racing that startup -- nudge it once before giving up.
	if ! docker info >/dev/null 2>&1; then
		echo "[artex] docker daemon not up yet, starting it..."
		systemctl start docker 2>/dev/null || service docker start 2>/dev/null || true
		sleep 3
	fi
	if ! docker info >/dev/null 2>&1; then
		echo "[artex] docker daemon unavailable (try: systemctl start docker)" >&2
		exit 1
	fi

	case "${1:-up}" in
	up)
		$COMPOSE up -d || exit 1
		if ! command -v curl >/dev/null 2>&1; then
			echo "[artex] curl not found, skipping health wait"
			$COMPOSE ps
			exit 0
		fi
		printf '[artex] waiting for %s ' "$HEALTH"
		i=0
		while [ "$i" -lt 90 ]; do
			if body=$(curl -fsS -m 3 "$HEALTH" 2>/dev/null); then
				printf '\n[artex] %s\n' "$body"
				break
			fi
			printf '.'
			i=$((i + 1))
			sleep 1
		done
		if [ "$i" -ge 90 ]; then
			printf '\n[artex] health check timed out, last logs:\n' >&2
			$COMPOSE logs --tail=30 artex >&2
			exit 1
		fi
		# WSL powers the distro off once its last session ends, and dockerd plus
		# these containers go down with it. Closing this terminal ends that.
		echo "[artex] UI: $UI  (or $UI/dashboard)"
		echo "[artex] keep this WSL session open, or run './start.sh hold' in an idle one"
		;;
	stop)
		# Containers stop, the pgdata volume is untouched.
		$COMPOSE stop
		;;
	restart)
		$COMPOSE restart artex
		;;
	status)
		$COMPOSE ps
		curl -fsS -m 3 "$HEALTH" 2>/dev/null && echo ||
			echo "[artex] API not answering at $HEALTH"
		;;
	logs)
		$COMPOSE logs -f --tail=50
		;;
	hold)
		# Holds a WSL session open so the distro (and the stack) is not shut
		# down when every other terminal is closed. Ctrl-C releases it.
		echo "[artex] holding this session open, Ctrl-C to release"
		while :; do sleep 3600; done
		;;
	*)
		echo "usage: ./start.sh [up|stop|restart|status|logs|hold]" >&2
		exit 2
		;;
	esac
}

if [ ! -x "$BIN" ]; then
	if [ -f docker-compose.yml ] && command -v docker >/dev/null 2>&1; then
		host_mode "$@"
		exit $?
	fi
	printf "%s\n" "$(msg "[artex] 找不到可执行文件 $BIN" "[artex] Executable not found: $BIN")" >&2
	exit 1
fi
RESTART_CODE=75
MAX_DELAY=60

child=0
stopping=0

# 转发停止信号给 artex 本体。
#
# Docker 下这是必需的：docker stop 只把 SIGTERM 发给 PID 1（也就是本脚本），
# 不会发给子进程。不转发的话 artex 收不到信号、做不了优雅关闭，10 秒后被 SIGKILL
# 硬杀，正在跑的任务直接断在半路。
forward() {
	stopping=1
	if [ "$child" -ne 0 ]; then
		kill -TERM "$child" 2>/dev/null || true
	fi
}
trap forward INT TERM

delay=1
while :; do
	if [ "$stopping" -eq 1 ]; then
		printf '%s\n' "$(msg "[artex] 已停止" "[artex] Stopped")"
		exit 0
	fi
	"$BIN" "$@" &
	child=$!

	# 信号会打断 wait 并让它返回 >128。此时子进程其实还在做优雅关闭，
	# 必须再 wait 一次才能拿到它真正的退出码。
	wait "$child"
	code=$?
	if [ "$code" -gt 128 ]; then
		wait "$child"
		code=$?
	fi
	child=0

	if [ "$stopping" -eq 1 ]; then
		printf '%s\n' "$(msg "[artex] 已停止" "[artex] Stopped")"
		exit 0
	fi

	case "$code" in
		0)
			printf '%s\n' "$(msg "[artex] 正常退出" "[artex] Exited cleanly")"
			exit 0
			;;
		"$RESTART_CODE")
			# 更新/回滚已就绪：重跑后 artex 会在启动时完成换装（见 selfupdate.Bootstrap）。
			printf '%s\n' "$(msg "[artex] 请求重启（应用新版本）…" "[artex] Restart requested (applying update)...")"
			delay=1
			;;
		*)
			printf '%s\n' "$(msg "[artex] 异常退出 (code=$code)，${delay}s 后重启" "[artex] Exited unexpectedly (code=$code), restarting in ${delay}s")" >&2
			sleep "$delay" &
			child=$!
			wait "$child"
			code=$?
			if [ "$code" -gt 128 ]; then
				wait "$child"
			fi
			child=0
			if [ "$stopping" -eq 1 ]; then
				printf '%s\n' "$(msg "[artex] 已停止" "[artex] Stopped")"
				exit 0
			fi
			delay=$((delay * 2))
			[ "$delay" -gt "$MAX_DELAY" ] && delay=$MAX_DELAY
			;;
	esac
done
