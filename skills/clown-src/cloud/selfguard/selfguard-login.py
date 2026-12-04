#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selfguard-login —— WordPress「登录成功」实时告警（只读访问日志）

用途：爆破/扫描之外，最需要第一时间知道的是「有人真的登进去了」。
      判据：访问日志里对**配置的登录接口**发 POST、返回 SELFGUARD_LOGIN_SUCCESS_CODES
      （默认 302,303），且 action 为空或 action=login 才视为登录成功；失败通常是 200。
      WordPress 的 lostpassword/register/logout 等请求也会返回 302，绝不能算登录（2026-10-18 误报修复）。
      本脚本只读日志、只告警，不动站点、不动防火墙、不发任何请求到目标站。

配置（{SCOUT_HOME}/.env，SCOUT_HOME 默认 /opt/src-scout；均可选；非空的进程环境变量优先，.env 只补缺）
    SELFGUARD_ACCESSLOG=/www/wwwlogs/your-server.example.com.log
                                   # 站点访问日志；默认即本项目老大博客（宝塔）的站点日志。
                                   # 若换面板/换域名，以面板实际日志路径为准
    SELFGUARD_LOGIN_PATHS=/wp-login.php
                                   # 视为「登录接口」的路径（逗号分隔，按路径精确匹配；query 里 action 必须为空或 login）；
                                   # 默认即 WordPress 登录口（本项目监控目标为 WP 博客）；
                                   # 换别的站点按业务改，例如表单登录页的提交地址是
                                   # /member/login 就用它
    SELFGUARD_LOGIN_SUCCESS_CODES=302,303
                                   # 「登录成功」返回的 HTTP 状态码（逗号分隔），默认 302,303。
                                   # ⚠️ 上线前务必对着真实站点校准，别照抄默认值：
                                   #   ① 自己登一次，看成功返回什么码（F12 网络面板，或直接在访问日志里找那条 POST）；
                                   #   ② 再故意输错一次密码，看失败返回什么码（失败通常是 200）。
                                   # 若失败也返回 302（部分站点「失败也 302 跳回登录页」），本判据会误报——
                                   # 请改判定方式（换判据/换路径），或改用通知转发并人工确认。
    SELFGUARD_LOGIN_ALERT=1        # 0 = 只落盘不推送
    SELFGUARD_LOGIN_ALLOW_IPS=     # 逗号分隔「你自己的 IP」（如 <YOUR_IP>）：这些 IP 登录只记录不告警
    SELFGUARD_LOGIN_WINDOW_MIN=15  # 每次向前回看的分钟数（要大于 timer 周期）
    SELFGUARD_LOGIN_ALLOW_RANGES=  # 逗号分隔 CIDR，如 <YOUR_IP_RANGE>，命中视为己方

去重：state/selfguard_login.json 记录已告警的 (IP, 时间戳)，保留最近 500 条，
      同一条日志重复扫到不会重复推送。

退出码
    0 = 正常，以及「访问日志不存在」这类软失败（纯侦察场景，原因写在 stderr 与日志里）
    1 = 真错误（报告 / 状态写失败等异常会以非 0 退出）

用法
    python3 selfguard-login.py                     # 正常跑（timer 每 5 分钟触发）
    python3 selfguard-login.py --dry-run           # 只打印：不写 state/outbox、不通知
    python3 selfguard-login.py --logfile /path/log --since-min 60   # 指定日志/窗口（测用）

只读保证：只 open 日志文件读，不写任何站点路径；产出只落 SCOUT_HOME 下的 state/outbox/logs。
"""
import argparse
import datetime
import ipaddress
import json
import os
import pathlib
import re
import sys
import time

SCOUT_HOME = pathlib.Path(os.environ.get("SCOUT_HOME", "/opt/src-scout"))
LOG_DIR = SCOUT_HOME / "logs"
STATE_DIR = SCOUT_HOME / "state"
OUTBOX = SCOUT_HOME / "outbox"

LINE_RE = re.compile(r'^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) ([^"]*?) (?:HTTP/[^"]*)?" (\d{3})')
STATUS_RE = re.compile(r"^\d{3}$")

DEFAULT_LOG = "/www/wwwlogs/your-server.example.com.log"   # 本项目老大博客（宝塔）站点日志；换站点请在 .env 里覆盖
DEFAULT_LOGIN_PATHS = "/wp-login.php"   # 视为「登录接口」的路径（本项目目标为 WordPress，逗号分隔）
# 登录成功判据默认值；**务必对着真实站点校准**（见文件头 docstring），用 SELFGUARD_LOGIN_SUCCESS_CODES 覆盖
DEFAULT_SUCCESS_CODES = "302,303"
MAX_SEEN = 500
FUTURE_SLACK_SEC = 600    # 日志时间戳比本机时钟快 10 分钟内的行仍计入（防小漂移，与 selfguard-logs.py 同口径）

MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
          "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}

# [15/Sep/2026:12:00:00 +0800]：必须连时区偏移一起解析——否则日志与本机不在同一时区时，
# 窗口过滤会把真实登录整段漏掉（这个脚本就是「有人真登进来了」的告警，漏报等于失效）。
TS_RE = re.compile(
    r'^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-])(\d{2})(\d{2}))?$')


def now():
    return datetime.datetime.now()


DRY_RUN = False   # 由 main() 设置；--dry-run 下不落日志文件（与另两个 selfguard 脚本一致）


def _write(stream, text):
    """写 stdout/stderr；LANG=C 等 ascii 环境下退化为替换字符，绝不因输出编码而崩。"""
    try:
        stream.write(text)
    except UnicodeEncodeError:
        stream.write(text.encode("ascii", "replace").decode("ascii"))


def log(msg):
    line = "[%s] %s" % (now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    _write(sys.stdout, line + "\n")
    if DRY_RUN:
        return
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(LOG_DIR / ("selfguard-login-%s.log" % now().strftime("%Y%m%d")), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def parse_env(path):
    """极简 .env 解析：KEY=VALUE，#/; 开头跳过，去掉成对引号，兼容 CRLF、丢弃行内注释。

    与另两个 selfguard 脚本、pipeline.py、mailcode.py、smscode.py 用同一份实现，
    避免同一个 .env 被不同脚本读出两种结果。读失败按「没有配置」处理，不抛异常。
    """
    env = {}
    try:
        fh = open(str(path), "r", encoding="utf-8", errors="replace")
    except (OSError, IOError):
        return env
    with fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            stripped = value.strip()
            if stripped[:1] in ("'", '"'):
                # 引号包起来的值：取引号内的内容，里面的 # 不当注释
                end = stripped.find(stripped[0], 1)
                value = stripped[1:end] if end > 0 else stripped[1:]
            else:
                # 引号外的「空白 + #」之后是行内注释（与 bash source 一致）：
                # `KEY=   # 待确认` 因此得到空串 —— 不能把注释本身当成值
                value = re.split(r"\s+#", value, 1)[0].strip()
            if key:
                env[key] = value
    return env


def load_env():
    """把 {SCOUT_HOME}/.env 合入 os.environ。

    优先规则（全仓库统一）：非空的进程环境变量优先，.env 只补缺；空字符串按「未设置」处理——
    免得 systemd 里写 Environment=KEY= 这类占位把 .env 里的值静默废掉。配置一律从 os.environ 读。
    """
    for key, value in parse_env(SCOUT_HOME / ".env").items():
        if not os.environ.get(key):
            os.environ[key] = value


def env_int(key, default):
    raw = (os.environ.get(key, "") or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        log("警告：%s=%s 不是整数，用默认值 %s" % (key, raw, default))
        return default
    return value if value > 0 else default


def env_list(key):
    return [x.strip() for x in (os.environ.get(key, "") or "").split(",") if x.strip()]


def env_login_paths():
    """视为「登录接口」的路径：.env 覆盖，空则用默认三件套（去重、保序）。"""
    paths = env_list("SELFGUARD_LOGIN_PATHS")
    if not paths:
        paths = [x.strip() for x in DEFAULT_LOGIN_PATHS.split(",") if x.strip()]
    seen = set()
    out = []
    for p in paths:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


def env_success_codes():
    """「登录成功」状态码：.env 的 SELFGUARD_LOGIN_SUCCESS_CODES 覆盖，空则用默认 302,303（去重、保序）。

    非 3 位数字的项会被忽略并写日志（避免把 "302 303" 这种写成一整条、静默永不命中）。
    """
    codes = env_list("SELFGUARD_LOGIN_SUCCESS_CODES")
    if not codes:
        codes = [x.strip() for x in DEFAULT_SUCCESS_CODES.split(",") if x.strip()]
    out, bad, seen = [], [], set()
    for c in codes:
        if not STATUS_RE.match(c):
            bad.append(c)
            continue
        if c not in seen:
            seen.add(c)
            out.append(c)
    if bad:
        log("警告：SELFGUARD_LOGIN_SUCCESS_CODES 里这些项不是 3 位状态码，已忽略：%s" % ",".join(bad))
    if not out:
        out = [x.strip() for x in DEFAULT_SUCCESS_CODES.split(",") if x.strip()]
        log("警告：SELFGUARD_LOGIN_SUCCESS_CODES 没有有效值，回退默认 %s" % ",".join(out))
    return out


def parse_log_time(text):
    """解析 [15/Sep/2026:12:00:00 +0800] → 带时区偏移的 datetime；失败返回 None。

    不用 strptime：%b 依赖 locale（非 C locale 下 "Sep" 直接解析失败、静默 0 命中），
    而且 strptime 不带偏移。与 selfguard-logs.py 同一份实现，保证同一份日志一个口径。
    """
    m = TS_RE.match(text.strip())
    if not m:
        return None
    day, mon, year, hour, minute, sec, sign, off_h, off_m = m.groups()
    month = MONTHS.get(mon.lower())
    if not month:
        return None
    tzinfo = None
    if sign:
        offset = datetime.timedelta(hours=int(off_h), minutes=int(off_m))
        if sign == "-":
            offset = -offset
        tzinfo = datetime.timezone(offset)
    try:
        return datetime.datetime(int(year), month, int(day), int(hour), int(minute), int(sec), 0, tzinfo)
    except ValueError:
        return None


LOGIN_ACTIONS = ("", "login")


def is_login_action(query):
    """query 里的 action 为空或 login 才算登录；lostpassword/register/logout 等一律排除。"""
    for part in query.split("&"):
        if not part:
            continue
        key, _, value = part.partition("=")
        if key == "action":
            return value.lower() in LOGIN_ACTIONS
    return True


def parse_log(path, window_sec, login_paths, success_codes):
    """返回 [(datetime, ip, status), ...]：只含「对配置的登录接口发 POST、状态码命中成功判据、
    且落在最近 window_sec 秒内」的行。

    窗口按**绝对时间（epoch）**判定：日志时间戳带 +0800 这类偏移时，日志时区与本机不一致
    也不会漏报；不带偏移的时间戳按本机时区解释（与旧行为一致）。
    """
    hits = []
    cutoff = time.time() - window_sec
    horizon = time.time() + FUTURE_SLACK_SEC
    with open(path, "r", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            m = LINE_RE.match(line)
            if not m:
                continue
            ip, ts, method, path_, status = m.group(1), m.group(2), m.group(3), m.group(4), m.group(5)
            if method != "POST":
                continue
            path_only, _, query = path_.partition("?")
            if path_only not in login_paths:
                continue
            # 找回密码/注册/登出等动作也会 302，不能算「登录成功」。
            if not is_login_action(query):
                continue
            if status not in success_codes:
                continue
            t = parse_log_time(ts)
            if t is None:
                continue
            epoch = t.timestamp()
            if epoch < cutoff or epoch > horizon:
                continue
            hits.append((t, ip, status))
    return hits


def is_own(ip, allow_ips, allow_ranges):
    if ip in allow_ips:
        return True
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for r in allow_ranges:
        try:
            if addr in ipaddress.ip_network(r, strict=False):
                return True
        except ValueError:
            continue
    return False


def load_seen():
    f = STATE_DIR / "selfguard_login.json"
    if not f.exists():
        return []
    try:
        data = json.loads(f.read_text(encoding="utf-8"))
        return data if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def save_seen(keys):
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    keys = keys[-MAX_SEEN:]
    tmp = STATE_DIR / "selfguard_login.json.tmp"
    tmp.write_text(json.dumps(keys, ensure_ascii=False), encoding="utf-8")
    os.replace(str(tmp), str(STATE_DIR / "selfguard_login.json"))


def notify_pipeline(task, summary_md):
    try:
        if str(SCOUT_HOME) not in sys.path:
            sys.path.insert(0, str(SCOUT_HOME))
        import pipeline
        pipeline.load_env()
        pipeline.notify(task, summary_md)
        return True
    except Exception as e:  # noqa: BLE001 —— 推送失败绝不能影响主流程
        log("提示：pipeline.notify 不可用或失败，已跳过推送（落盘不受影响）：%s" % str(e)[:160])
        return False



def acquire_overlap_lock(name):
    """P0-9 重叠锁：非阻塞 flock。拿不到 = 上一轮还没跑完 → 本轮直接跳过（不排队）。

    返回持锁句柄（进程存活期间保持）；拿不到返回 None。fcntl 延迟导入——
    本脚本只部署在云上 Linux，但 Windows 下被 import 做单元测试时不能炸（放行空对象）。
    """
    try:
        import fcntl
    except ImportError:
        return object()
    lock_path = os.path.join(SCOUT_HOME, ".%s.lock" % name)
    try:
        fh = open(lock_path, "a")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except (OSError, IOError):
        return None

def main(argv):
    ap = argparse.ArgumentParser(description="selfguard-login：登录接口成功告警（只读）")
    ap.add_argument("--dry-run", action="store_true", help="只打印：不写 state/outbox、不通知、不落日志")
    ap.add_argument("--logfile", help="覆盖日志路径（默认取 .env 的 SELFGUARD_ACCESSLOG）")
    ap.add_argument("--since-min", type=int, help="覆盖回看分钟数")
    args = ap.parse_args(argv)

    _lock = acquire_overlap_lock("selfguard-login")
    if _lock is None:
        _write(sys.stderr, "[skip] 上一轮 selfguard-login 未结束，本轮跳过\n")
        return 0

    global DRY_RUN
    DRY_RUN = bool(args.dry_run)

    load_env()
    logfile = args.logfile or os.environ.get("SELFGUARD_ACCESSLOG") or DEFAULT_LOG
    login_paths = env_login_paths()
    success_codes = env_success_codes()
    window = args.since_min if (args.since_min and args.since_min > 0) else env_int("SELFGUARD_LOGIN_WINDOW_MIN", 15)
    alert_on = True
    if (os.environ.get("SELFGUARD_LOGIN_ALERT", "1") or "1").strip() in ("0", "false", "no"):
        alert_on = False
    allow_ips = env_list("SELFGUARD_LOGIN_ALLOW_IPS")
    allow_ranges = env_list("SELFGUARD_LOGIN_ALLOW_RANGES")

    p = pathlib.Path(logfile)
    if not p.exists():
        # 软失败：纯侦察场景（没有 Web 服务器 / 没有访问日志）属正常，退出码 0，不刷 failed unit
        log("跳过（软失败，退出码 0）：访问日志不存在：%s" % logfile)
        log("  未配置 SELFGUARD_ACCESSLOG、且默认路径 %s 也不存在时即走到这里。" % DEFAULT_LOG)
        log("  纯侦察场景属正常：本 timer 不应启用，可执行 systemctl disable --now src-scout-login.timer")
        log("  要启用：在 %s 里设置（示例）SELFGUARD_ACCESSLOG=/www/wwwlogs/your-server.example.com.log"
            % (SCOUT_HOME / ".env"))
        return 0

    hits = parse_log(str(p), window * 60, set(login_paths), set(success_codes))
    log("登录接口路径：%s" % ",".join(login_paths))
    log("登录成功判据：HTTP %s（SELFGUARD_LOGIN_SUCCESS_CODES；上线前请按真实站点校准）"
        % "/".join(success_codes))
    log("回看 %d 分钟：命中「登录成功」%d 条（文件 %s）" % (window, len(hits), logfile))
    if not hits:
        return 0

    seen = load_seen()
    seen_set = set(seen)
    fresh = []
    for t, ip, status in hits:
        key = "%s|%s" % (ip, t.strftime("%Y-%m-%d %H:%M:%S"))
        if key in seen_set:
            continue
        fresh.append((t, ip, status, key))

    if not fresh:
        log("命中条目均已告警过（去重生效），本轮不重复推送")
        return 0

    own_hits = [h for h in fresh if is_own(h[1], allow_ips, allow_ranges)]
    other_hits = [h for h in fresh if not is_own(h[1], allow_ips, allow_ranges)]

    lines = ["# 登录成功告警", "",
             "- 时间：%s" % now().strftime("%Y-%m-%d %H:%M:%S"),
             "- 日志：%s（回看 %d 分钟）" % (logfile, window),
             "- 登录接口：%s" % ",".join(login_paths),
             "- 成功判据：HTTP %s（SELFGUARD_LOGIN_SUCCESS_CODES）" % "/".join(success_codes),
             "- 新增登录成功：%d 条（其中白名单来源 %d 条）" % (len(fresh), len(own_hits)), ""]
    if other_hits:
        lines.append("## 非白名单来源（要确认是不是你本人）")
        lines.append("")
        for t, ip, status, _ in other_hits[:20]:
            lines.append("- %s | %s | HTTP %s" % (t.strftime("%Y-%m-%d %H:%M:%S"), ip, status))
        lines.append("")
    if own_hits:
        lines.append("## 白名单来源（只记录不告警）")
        lines.append("")
        for t, ip, status, _ in own_hits[:20]:
            lines.append("- %s | %s | HTTP %s" % (t.strftime("%Y-%m-%d %H:%M:%S"), ip, status))
        lines.append("")
    lines.append("> 判据：访问日志里对配置的登录接口发 POST、返回 HTTP %s 视为登录成功"
                 "（由 SELFGUARD_LOGIN_SUCCESS_CODES 配置，默认 302/303；上线前务必按真实站点校准）。"
                 % "/".join(success_codes))

    report = "\n".join(lines) + "\n"

    if args.dry_run:
        _write(sys.stdout, report)
        log("--dry-run：不写 outbox、不更新去重状态、不发通知、不落日志")
        return 0

    out_dir = OUTBOX / "_selfguard" / now().strftime("%Y-%m-%d")
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = now().strftime("%H%M")
    out_path = out_dir / (stamp + "-login.md")
    if out_path.exists():
        # 同一分钟重复跑（手动触发等）时加秒数后缀，避免覆盖上一份报告（与另两个 selfguard 脚本一致）
        out_path = out_dir / (stamp + "-" + now().strftime("%S") + "-login.md")
    out_path.write_text(report, encoding="utf-8")
    log("报告已写入：%s" % out_path)

    save_seen(seen + [h[3] for h in fresh])

    if other_hits and alert_on:
        summary = ["**⚠️ 登录成功 · 需要确认**",
                   "时间：%s" % now().strftime("%Y-%m-%d %H:%M"),
                   "非白名单来源 %d 条：" % len(other_hits)]
        for t, ip, status, _ in other_hits[:5]:
            summary.append("> %s  %s  HTTP %s" % (t.strftime("%m-%d %H:%M:%S"), ip, status))
        summary.append("若不是你本人登录：立刻改管理员口令 + 查新增/被改文件（可对照 selfguard 文件基线）")
        notify_pipeline("selfguard-login", "\n".join(summary))
    elif other_hits:
        log("本次有 %d 条非白名单登录成功，但 SELFGUARD_LOGIN_ALERT=0（只落盘不推送）" % len(other_hits))
    else:
        log("本次命中全部来自白名单，不推送")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
