#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selfguard-logs.py — 站点访问日志异常统计（Python 3.6.8 兼容，只读日志）。

用途
    按 nginx/Apache combined 日志里**时间戳**取最近窗口，统计两类异常：
      1) 同一 IP 在窗口内对**配置的登录接口**（SELFGUARD_LOGIN_PATHS）的 POST 次数 >= 阈值（登录爆破）；
      2) 同一 IP 在窗口内 404 次数 >= 阈值（目录/文件扫描）。
    只告警，不封禁——防火墙/fail2ban 属于另一层，由你自己的防护方案托管，本脚本不碰。

行为
    - 命中阈值 → 写 {SCOUT_HOME}/outbox/_selfguard/{YYYY-MM-DD}/{HHMM}-logs.md，
      并调用 pipeline.notify("selfguard", 摘要)（没有 webhook 也不会崩）。
    - 去重：{SCOUT_HOME}/state/selfguard_logs.json 记录已告警的 (IP, 类型, 小时桶)，
      同一小时内同一 IP 同一类型只报一次（保留最近 48 小时桶）。
    - 每次从日志文件头全量扫、按时间戳取窗口：logrotate 清空后窗口内旧数据会缺，
      这是有意的取舍（宁可少报，不臆造）。

配置（{SCOUT_HOME}/.env，SCOUT_HOME 默认 /opt/src-scout；均可选，下面即默认值；
      非空的进程环境变量优先，.env 只补缺；空值视为未设置）
    SELFGUARD_ACCESSLOG=/www/wwwlogs/your-server.example.com.log
                                   # 站点访问日志；默认即这个标准路径。
                                   # 若用面板，日志路径以面板为准（面板通常放在自己的站点日志目录）
    SELFGUARD_LOGIN_PATHS=/login,/admin/login,/user/login
                                   # 视为「登录接口」的路径（逗号分隔，按路径精确匹配、忽略 ?query）
    SELFGUARD_LOG_WINDOW_MIN=60     # 统计窗口（分钟）
    SELFGUARD_LOGIN_THRESHOLD=20    # 窗口内同一 IP 的登录接口 POST 阈值
    SELFGUARD_404_THRESHOLD=300     # 窗口内同一 IP 的 404 阈值

退出码
    0 = 正常，以及「访问日志不存在」这类软失败（未配置 / 纯侦察场景，原因写在 stderr 与日志里）
    1 = 真错误：日志读取失败、outbox / 去重状态写失败等

用法
    python3 selfguard-logs.py                              # 正常跑（窗口 60 分钟）
    python3 selfguard-logs.py --dry-run                    # 只打印：不写 state/outbox、不通知
    python3 selfguard-logs.py --dry-run --since-min 1440   # 拉长窗口回溯一天（只读，安全）
"""

import argparse
import json
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

SCOUT_HOME = os.environ.get("SCOUT_HOME", "/opt/src-scout")
ENV_PATH = os.path.join(SCOUT_HOME, ".env")
STATE_PATH = os.path.join(SCOUT_HOME, "state", "selfguard_logs.json")
OUTBOX_DIR = os.path.join(SCOUT_HOME, "outbox", "_selfguard")
LOG_DIR = os.path.join(SCOUT_HOME, "logs")

DEFAULT_ACCESSLOG = "/www/wwwlogs/your-server.example.com.log"   # 本项目老大博客（宝塔）站点日志；换站点请在 .env 里覆盖
DEFAULT_LOGIN_PATHS = "/wp-login.php"   # 视为「登录接口」的路径（本项目目标为 WordPress，逗号分隔）
DEFAULT_WINDOW_MIN = 60
DEFAULT_LOGIN_THRESHOLD = 20
DEFAULT_404_THRESHOLD = 300

FUTURE_SLACK_SEC = 600    # 日志时间戳比本机时钟快 10 分钟内的行仍计入（防小漂移）
STATE_KEEP_HOURS = 48     # 去重状态保留的小时桶数

MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
          "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}

# 常见 nginx 访问日志（Apache combined 格式）：
# 1.2.3.4 - - [15/Sep/2026:12:00:00 +0800] "POST /wp-login.php HTTP/1.1" 200 1234 "-" "UA"
LINE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<ts>[^\]]+)\]\s+"(?P<request>[^"]*)"\s+(?P<status>\d{3})'
)
TS_RE = re.compile(
    r'^(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s+([+-])(\d{2})(\d{2}))?$')

LOG_FILE = None   # 正常模式打开的日志句柄；--dry-run 下保持 None（不落盘）


def _write(stream, text):
    """写 stdout/stderr；LANG=C 等 ascii 环境下退化为替换字符，绝不因输出编码而崩。"""
    try:
        stream.write(text)
    except UnicodeEncodeError:
        stream.write(text.encode("ascii", "replace").decode("ascii"))


def log(message):
    """带 [YYYY-MM-DD HH:MM:SS] 前缀：stdout（进 journal）+ 当天日志文件。"""
    line = "[{0}] {1}".format(time.strftime("%Y-%m-%d %H:%M:%S"), message)
    _write(sys.stdout, line + "\n")
    if LOG_FILE is not None:
        try:
            LOG_FILE.write(line + "\n")
            LOG_FILE.flush()
        except (OSError, IOError):
            pass


def fail(message):
    """致命/重要错误：stderr + 日志文件（若有）。"""
    _write(sys.stderr, message + "\n")
    if LOG_FILE is not None:
        try:
            LOG_FILE.write("[{0}] {1}\n".format(time.strftime("%Y-%m-%d %H:%M:%S"), message))
            LOG_FILE.flush()
        except (OSError, IOError):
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
    for key, value in parse_env(ENV_PATH).items():
        if not os.environ.get(key):
            os.environ[key] = value


def env_int(key, default):
    raw = (os.environ.get(key) or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        log("警告：{0}={1} 不是整数，用默认值 {2}".format(key, raw, default))
        return default
    return value if value > 0 else default


def env_paths(key, default):
    """逗号分隔路径清单；空值/全空项回落到 default（保序、去重）。"""
    items = [x.strip() for x in (os.environ.get(key) or "").split(",") if x.strip()]
    if not items:
        items = [x.strip() for x in default.split(",") if x.strip()]
    seen = set()
    out = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out


def parse_log_time(text):
    """解析 [15/Sep/2026:12:00:00 +0800]；失败返回 None（不用 strptime %b，避开 locale 坑）。"""
    m = TS_RE.match(text.strip())
    if not m:
        return None
    day, mon, year, hour, minute, sec, sign, off_h, off_m = m.groups()
    month = MONTHS.get(mon.lower())
    if not month:
        return None
    tzinfo = None
    if sign:
        offset = timedelta(hours=int(off_h), minutes=int(off_m))
        if sign == "-":
            offset = -offset
        tzinfo = timezone(offset)
    try:
        return datetime(int(year), month, int(day), int(hour), int(minute), int(sec), 0, tzinfo)
    except ValueError:
        return None


def scan_log(path, window_sec, login_paths):
    """只读扫描日志，按时间戳取窗口；返回 (stats, parsed, bad)。

    stats[ip] = {login_count, login_first, login_last, login_samples,
                 s404_count, s404_first, s404_last, s404_samples}
    只有「登录接口 POST」或「404」的相关行才会建桶，控制内存。
    login_paths 是「视为登录接口」的路径集合（已去掉 ?query）。
    """
    stats = {}
    parsed = 0
    bad = 0
    now_epoch = time.time()
    cutoff = now_epoch - window_sec
    horizon = now_epoch + FUTURE_SLACK_SEC
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            m = LINE_RE.match(line)
            if not m:
                bad += 1
                continue
            ts = parse_log_time(m.group("ts"))
            if ts is None:
                bad += 1
                continue
            ts_epoch = ts.timestamp()
            if ts_epoch < cutoff or ts_epoch > horizon:
                continue   # 窗口外：按日志时间戳过滤，不是按读了多少行
            parsed += 1
            request = m.group("request")
            parts = request.split()
            method = parts[0].upper() if parts else "-"
            raw_path = parts[1] if len(parts) > 1 else ""
            path_only = raw_path.split("?", 1)[0]
            status = m.group("status")
            is_login = (method == "POST" and path_only in login_paths)
            is_404 = (status == "404")
            if not is_login and not is_404:
                continue
            ip = m.group("ip")
            st = stats.get(ip)
            if st is None:
                st = {"login_count": 0, "login_first": None, "login_last": None, "login_samples": [],
                      "s404_count": 0, "s404_first": None, "s404_last": None, "s404_samples": []}
                stats[ip] = st
            if is_login:
                st["login_count"] += 1
                if st["login_first"] is None:
                    st["login_first"] = ts
                st["login_last"] = ts
                if len(st["login_samples"]) < 2 and raw_path not in st["login_samples"]:
                    st["login_samples"].append(raw_path)
            if is_404:
                st["s404_count"] += 1
                if st["s404_first"] is None:
                    st["s404_first"] = ts
                st["s404_last"] = ts
                if len(st["s404_samples"]) < 2 and path_only not in st["s404_samples"]:
                    st["s404_samples"].append(path_only)
    return stats, parsed, bad


def load_alerts():
    """读取去重表（{hour_bucket|type|ip: 首次告警时间}）；读不了按空处理。"""
    if not os.path.isfile(STATE_PATH):
        return {}
    try:
        with open(STATE_PATH, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, IOError, ValueError) as exc:
        log("警告：去重状态读取失败，按空状态处理：{0}".format(exc))
        return {}
    alerts = data.get("alerts") if isinstance(data, dict) else None
    return alerts if isinstance(alerts, dict) else {}


def save_alerts(alerts):
    parent = os.path.dirname(STATE_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = STATE_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8", errors="replace", newline="\n") as fh:
        json.dump({"alerts": alerts}, fh, ensure_ascii=False, sort_keys=True,
                  separators=(",", ":"))
        fh.write("\n")
    os.replace(tmp_path, STATE_PATH)


def prune_alerts(alerts, now_epoch):
    cutoff_bucket = time.strftime("%Y-%m-%dT%H",
                                  time.localtime(now_epoch - STATE_KEEP_HOURS * 3600))
    kept = {}
    for key in alerts:
        if key.split("|", 1)[0] >= cutoff_bucket:
            kept[key] = alerts[key]
    return kept


def render_ip_lines(ips, stats, kind):
    count_key = "login_count" if kind == "login" else "s404_count"
    first_key = "login_first" if kind == "login" else "s404_first"
    last_key = "login_last" if kind == "login" else "s404_last"
    samples_key = "login_samples" if kind == "login" else "s404_samples"
    lines = []
    for ip in ips:
        st = stats[ip]
        first = st[first_key].strftime("%m-%d %H:%M:%S") if st[first_key] else "-"
        last = st[last_key].strftime("%m-%d %H:%M:%S") if st[last_key] else "-"
        samples = "; ".join(st[samples_key]) if st[samples_key] else "-"
        lines.append("- {0} | 次数 {1} | {2} ~ {3} | 样本: {4}".format(
            ip, st[count_key], first, last, samples))
    return lines


def build_report(now_struct, log_path, window_min, cutoff_str, login_threshold, s404_threshold,
                 login_hits, s404_hits, new_login, new_404, stats, login_paths):
    lines = [
        "# selfguard 日志异常报告",
        "",
        "- 时间：{0}".format(time.strftime("%Y-%m-%d %H:%M:%S", now_struct)),
        "- 日志文件：{0}".format(log_path),
        "- 统计窗口：最近 {0} 分钟（since {1}）".format(window_min, cutoff_str),
        "- 登录接口：{0}".format(",".join(login_paths)),
        "- 阈值：登录接口 POST >= {0}；404 >= {1}".format(login_threshold, s404_threshold),
        "- 去重：同一小时内同一 IP 同一类型只报一次，下表只列本小时新增命中的 IP。",
        "",
        "## 登录接口 POST 超阈值（窗口共 {0} 个 IP，本小时新增 {1} 个）".format(
            len(login_hits), len(new_login)),
        "",
    ]
    if new_login:
        lines.extend(render_ip_lines(new_login, stats, "login"))
    else:
        lines.append("（无新增）")
    lines.append("")
    lines.append("## 404 扫描超阈值（窗口共 {0} 个 IP，本小时新增 {1} 个）".format(
        len(s404_hits), len(new_404)))
    lines.append("")
    if new_404:
        lines.extend(render_ip_lines(new_404, stats, "404"))
    else:
        lines.append("（无新增）")
    lines.append("")
    return "\n".join(lines) + "\n"


def write_outbox(now_struct, report_text):
    out_dir = os.path.join(OUTBOX_DIR, time.strftime("%Y-%m-%d", now_struct))
    os.makedirs(out_dir, exist_ok=True)
    stamp = time.strftime("%H%M", now_struct)
    path = os.path.join(out_dir, stamp + "-logs.md")
    if os.path.exists(path):
        path = os.path.join(out_dir, stamp + "-" + time.strftime("%S", now_struct) + "-logs.md")
    with open(path, "w", encoding="utf-8", errors="replace", newline="\n") as fh:
        fh.write(report_text)
    return path


def notify(summary):
    """调用 SCOUT_HOME 下 pipeline.notify("selfguard", 摘要)；失败/缺失一律忽略。"""
    try:
        sys.path.insert(0, str(SCOUT_HOME))
        import pipeline
        if hasattr(pipeline, "load_env"):
            pipeline.load_env()
        pipeline.notify("selfguard", summary)
        return True
    except Exception as exc:
        log("提示：pipeline.notify 不可用或失败，已跳过（outbox 报告不受影响）：{0}".format(exc))
        return False


def build_parser():
    parser = argparse.ArgumentParser(
        description="selfguard：站点访问日志异常统计（只读，Python 3.6+）")
    parser.add_argument("--dry-run", action="store_true",
                        help="只打印结果：不写 state/outbox、不发通知、不落日志")
    parser.add_argument("--since-min", type=int, default=0,
                        help="覆盖统计窗口分钟数（默认用 .env 的 SELFGUARD_LOG_WINDOW_MIN）")
    return parser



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
    global LOG_FILE
    args = build_parser().parse_args(argv)

    _lock = acquire_overlap_lock("selfguard-logs")
    if _lock is None:
        _write(sys.stderr, "[skip] 上一轮 selfguard-logs 未结束，本轮跳过\n")
        return 0

    load_env()
    log_path = ((os.environ.get("SELFGUARD_ACCESSLOG") or "").strip()
                or DEFAULT_ACCESSLOG)
    if args.since_min and args.since_min > 0:
        window_min = args.since_min
    else:
        window_min = env_int("SELFGUARD_LOG_WINDOW_MIN", DEFAULT_WINDOW_MIN)
    login_paths = env_paths("SELFGUARD_LOGIN_PATHS", DEFAULT_LOGIN_PATHS)
    login_threshold = env_int("SELFGUARD_LOGIN_THRESHOLD",
                          env_int("SELFGUARD_WP_THRESHOLD", DEFAULT_LOGIN_THRESHOLD))
    s404_threshold = env_int("SELFGUARD_404_THRESHOLD", DEFAULT_404_THRESHOLD)

    if not os.path.isfile(log_path):
        # 软失败：纯侦察场景（没有 Web 服务器 / 没有访问日志）属正常，退出码 0，不刷 failed unit
        fail("跳过（软失败，退出码 0）：访问日志不存在：{0}".format(log_path))
        fail("  未配置 SELFGUARD_ACCESSLOG、且默认路径 {0} 也不存在时即走到这里。".format(DEFAULT_ACCESSLOG))
        fail("  纯侦察场景属正常：本 timer 不应启用，可执行")
        fail("      systemctl disable --now src-scout-selfguard.timer")
        fail("  要启用：在 {0} 中设置（示例）".format(ENV_PATH))
        fail("      SELFGUARD_ACCESSLOG=/www/wwwlogs/your-server.example.com.log")
        return 0

    if not args.dry_run:
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            log_name = "selfguard-{0}.log".format(time.strftime("%Y%m%d"))
            LOG_FILE = open(os.path.join(LOG_DIR, log_name), "a",
                            encoding="utf-8", errors="replace", newline="\n")
        except (OSError, IOError) as exc:
            _write(sys.stderr, "警告：日志文件打不开（{0}），本次只输出到 stdout\n".format(exc))

    started = time.localtime()
    window_sec = window_min * 60
    cutoff_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - window_sec))
    log("开始统计：{0}".format(log_path))
    log("登录接口路径：{0}".format(",".join(login_paths)))
    log("窗口：最近 {0} 分钟（since {1}）；阈值：登录接口 POST >= {2}，404 >= {3}".format(
        window_min, cutoff_str, login_threshold, s404_threshold))

    try:
        stats, parsed, bad = scan_log(log_path, window_sec, set(login_paths))
    except (OSError, IOError) as exc:
        fail("错误：日志读取失败：{0}".format(exc))
        return 1

    log("窗口内可解析行：{0}；无法解析行：{1}；候选 IP：{2}".format(parsed, bad, len(stats)))

    login_hits = [ip for ip in stats if stats[ip]["login_count"] >= login_threshold]
    s404_hits = [ip for ip in stats if stats[ip]["s404_count"] >= s404_threshold]
    login_hits.sort(key=lambda ip: (-stats[ip]["login_count"], ip))
    s404_hits.sort(key=lambda ip: (-stats[ip]["s404_count"], ip))
    log("超阈值：登录接口 {0} 个 IP；404 扫描 {1} 个 IP".format(len(login_hits), len(s404_hits)))

    if not login_hits and not s404_hits:
        log("窗口内无超阈值 IP，退出。")
        return 0

    alerts = load_alerts()
    bucket = time.strftime("%Y-%m-%dT%H")
    now_iso = time.strftime("%Y-%m-%d %H:%M:%S")
    new_login = [ip for ip in login_hits if "{0}|login|{1}".format(bucket, ip) not in alerts]
    new_404 = [ip for ip in s404_hits if "{0}|scan404|{1}".format(bucket, ip) not in alerts]

    if not new_login and not new_404:
        log("超阈值 IP 本小时均已告警过（去重生效），本次不重复报告。")
        if not args.dry_run:
            alerts = prune_alerts(alerts, time.time())
            try:
                save_alerts(alerts)
            except (OSError, IOError) as exc:
                log("提示：去重状态清理写入失败（忽略）：{0}".format(exc))
        return 0

    report_text = build_report(started, log_path, window_min, cutoff_str,
                               login_threshold, s404_threshold,
                               login_hits, s404_hits, new_login, new_404, stats, login_paths)

    _write(sys.stdout, report_text)
    try:
        sys.stdout.flush()
    except (OSError, IOError, ValueError):
        pass

    log("本小时新增命中：登录接口 {0} 个 / 404 扫描 {1} 个".format(len(new_login), len(new_404)))

    if args.dry_run:
        log("--dry-run：不写 outbox、不更新去重状态、不发通知。")
        return 0

    try:
        report_path = write_outbox(started, report_text)
    except (OSError, IOError) as exc:
        fail("错误：outbox 报告写入失败：{0}（本次不记去重，下次会重新报告）".format(exc))
        return 1
    log("报告已写入：{0}".format(report_path))

    for ip in new_login:
        alerts["{0}|login|{1}".format(bucket, ip)] = now_iso
    for ip in new_404:
        alerts["{0}|scan404|{1}".format(bucket, ip)] = now_iso
    alerts = prune_alerts(alerts, time.time())
    try:
        save_alerts(alerts)
    except (OSError, IOError) as exc:
        fail("警告：去重状态写入失败：{0}（下次可能重复报告）".format(exc))
        return 1
    log("去重状态已更新：{0}".format(STATE_PATH))

    summary = "窗口 {0}m：登录接口 新增 {1} 个 IP / 404 扫描新增 {2} 个 IP（{3}）".format(
        window_min, len(new_login), len(new_404), os.path.basename(log_path))
    notify(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
