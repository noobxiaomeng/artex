#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""src-scout pipeline —— 云主机常驻侦察流水线（仅用于授权 SRC 目标）

用法（服务器上，scout 用户）:
    python3 pipeline.py --all --mode light            # 每 6h：被动枚举 + 探活 + 变更 diff + 通知
    python3 pipeline.py --all --mode full             # 每日：light + 主动 DNS 枚举 + 轻量侦察 + JS 巡检
    python3 pipeline.py --task 知乎 --mode full       # 只跑单个任务
    python3 pipeline.py --stats                       # 看资产历史库统计
    python3 pipeline.py --task 知乎 --mode full --no-notify

设计约束（对齐 rules/dig-scope-workflow.md 与 rules/desktop-task-folder.md）:
  * 只处理 watch/{任务}.txt 里列出的授权域名；拒绝 IP / CIDR / 泛域名，不做范围扩张
  * 全局限速（httpx -rl/-threads、dnsx -rl），不做全端口扫描、不做高频爆破
  * 主动 DNS 枚举（dnsx）只对 brute/{任务}.txt 里点名的域名开，默认关闭
  * 第三资产源 crt.sh（证书透明度，零额度）：full 模式默认开（CRT_ENABLED=0 关闭）
  * 被动枚举默认带 -all（SUBFINDER_ALL=0 关闭）：实测同耗时下 53→254 host
  * JS 正文不上云（JS_KEEP_FILES=1 恢复落盘）：只写 js_manifest.tsv，进站本机按需拉
  * 只推「相对上次的新增 / 变化」，0 变化不发通知（对齐 dig-scope §1.3-C）
  * 产出落 outbox/{任务}/{日期}/，由本地 pull 回任务目录；云上不写正式报告

数据：
  * state/last/{任务}.json   —— 上一轮快照（人眼可读，保留兼容）
  * state/history.db         —— SQLite 资产历史库（hosts / js / js_api / runs 四表）
"""
import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import socket
import sqlite3
import subprocess
import sys
import traceback
import urllib.error
import urllib.request
from urllib.parse import urljoin, urlparse

SCOUT_HOME = pathlib.Path(os.environ.get("SCOUT_HOME", "/opt/src-scout"))
BIN = SCOUT_HOME / "bin"
WATCH_DIR = SCOUT_HOME / "watch"
BRUTE_DIR = SCOUT_HOME / "brute"
STATE_DIR = SCOUT_HOME / "state"
OUTBOX = SCOUT_HOME / "outbox"
LOGS = SCOUT_HOME / "logs"
DB_PATH = STATE_DIR / "history.db"

SUBFINDER = BIN / "subfinder"
HTTPX = BIN / "httpx"
HTTPX_RL = (lambda v: v if v and v.isdigit() and int(v) > 0 else "25")(os.environ.get("HTTPX_RATELIMIT", "25").strip())
DNSX = BIN / "dnsx"

UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36")

DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}$")

COMMON_PATHS = [
    "/robots.txt", "/sitemap.xml", "/favicon.ico",
    "/swagger-ui.html", "/swagger/index.html", "/v2/api-docs", "/v3/api-docs",
    "/api-docs", "/openapi.json", "/actuator", "/actuator/health", "/actuator/env",
    "/.git/config", "/.env", "/.svn/entries", "/backup.zip", "/www.zip",
    "/admin", "/login", "/user/login", "/manage",
    "/console", "/druid/index.html", "/nacos", "/graphql",
    "/wp-login.php", "/wp-admin/", "/xmlrpc.php", "/phpmyadmin/",
]

SECRET_PATTERNS = [
    ("阿里云AK", re.compile(r"\bLTAI[A-Za-z0-9]{12,20}\b")),
    ("AWS AK", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("腾讯云AK", re.compile(r"\bAKID[A-Za-z0-9]{13,40}\b")),
    ("私钥", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("内网IP", re.compile(r"\b(?:10\.\d{1,3}|192\.168\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3})\.\d{1,3}\b")),
    ("疑似密钥赋值", re.compile(
        r"(?i)(?:api[_-]?key|secret|access[_-]?key|auth[_-]?token|token|passwd|password)"
        r"[\"']?\s*[:=]\s*[\"']([A-Za-z0-9_\-]{12,64})[\"']")),
]
API_PATH_RE = re.compile(r"[\"'`](/[A-Za-z0-9_\-/]{2,80}(?:api|Api|API)[A-Za-z0-9_\-/]{0,80})[\"'`]")
SOURCEMAP_RE = re.compile(r"sourceMappingURL=([^\s*'\"]+)")
SCRIPT_SRC_RE = re.compile(r"<script[^>]+src=[\"']([^\"']+)[\"']", re.I)


class _TolerantStream(object):
    """把「当前编码装不下的字符」降级成 ?，而不是抛 UnicodeEncodeError 打崩整个进程。

    LANG=C 等 ascii 环境下 print 中文会直接抛异常（Python 3.6 没有 sys.stdout.reconfigure）；
    单元里虽已设 PYTHONIOENCODING=utf-8，手工在 C locale 下跑也不能崩。
    """

    def __init__(self, stream):
        self._stream = stream

    def write(self, text):
        try:
            return self._stream.write(text)
        except UnicodeEncodeError:
            return self._stream.write(text.encode("ascii", "replace").decode("ascii"))

    def __getattr__(self, name):
        return getattr(self._stream, name)


def harden_output():
    """只在 stdout/stderr 的编码确实装不下中文时包一层，且不重复包；装得下就什么都不做。

    （三个 selfguard 脚本打印点少、还要同时写日志文件，用的是 _write() 逐点包装；这里
      print 调用点多，改成启动时包一层流，效果相同。）
    """
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name)
        if isinstance(stream, _TolerantStream):
            continue
        enc = getattr(stream, "encoding", None)
        if not enc:
            continue
        try:
            u"中".encode(enc)
        except (UnicodeEncodeError, LookupError):
            setattr(sys, name, _TolerantStream(stream))


harden_output()


def now():
    return datetime.datetime.now()


def log(task, msg):
    line = "[%s] %s" % (now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line)
    try:
        LOGS.mkdir(parents=True, exist_ok=True)
        with open(LOGS / ("%s-%s.log" % (task, now().strftime("%Y%m%d"))), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def parse_env(path):
    """极简 .env 解析：KEY=VALUE，#/; 开头跳过，去掉成对引号，兼容 CRLF、丢弃行内注释。

    与三个 selfguard 脚本、mailcode.py、smscode.py 用同一份实现，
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
    免得 systemd 里写 Environment=KEY= 这类占位把 .env 里的值静默废掉。
    """
    for key, value in parse_env(SCOUT_HOME / ".env").items():
        if not os.environ.get(key):
            os.environ[key] = value


def env_int(key, default):
    """整数配置：非法值告警并回默认；非正数一律回默认（0 不当「关掉某个阶段」用）。

    与三个 selfguard 脚本同一口径 —— 免得把 0 / 负数原样递给下游（dnsx -rl 0 等于不限速）。
    """
    raw = (os.environ.get(key, "") or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        print("[warn] %s=%s 不是整数，用默认值 %s" % (key, raw, default))
        return default
    return value if value > 0 else default


def sh(cmd, stdin_text=None, timeout=300):
    try:
        # universal_newlines 而非 text= ：服务器是 Python 3.6，text= 要 3.7+
        p = subprocess.run(cmd, input=stdin_text, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except FileNotFoundError:
        return 127, "", "not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timeout after %ss: %s" % (timeout, " ".join(cmd[:2]))
    except OSError as exc:
        # 二进制在但起不来（缺执行位 PermissionError / 架构不符 Exec format error / 占位文件）：
        # 必须在这里兜住，否则 OSError 会穿到 main 把整个 timer 轮次带 traceback 崩掉。
        return 126, "", "exec failed: %s (%s)" % (cmd[0], exc)


def mask(s):
    s = str(s)
    if len(s) <= 8:
        return s[:2] + "*" * (len(s) - 2)
    return s[:4] + "*" * 4 + "(len=%d)" % len(s)


def read_domain_file(path):
    """读一份域名清单：一行一个，跳过注释；拒绝 IP / 带 * 或 / 或 : 的条目。"""
    if not path.exists():
        return []
    good, bad = [], []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        invalid = (not DOMAIN_RE.match(s)) or ("*" in s) or ("/" in s) or (":" in s)
        if not invalid:
            try:
                ipaddress.ip_address(s)
                invalid = True
            except ValueError:
                pass
        (bad if invalid else good).append(s)
    if bad:
        print("[warn] %s 拒绝 %d 条不合规条目（仅允许域名）: %s" % (path.name, len(bad), ", ".join(bad[:5])))
    return sorted(set(x.lower() for x in good))


def read_watchlist(task):
    return read_domain_file(WATCH_DIR / ("%s.txt" % task))


def read_brute_list(task):
    return read_domain_file(BRUTE_DIR / ("%s.txt" % task))


# ---------------------------------------------------------------- 历史库（SQLite）

def db_connect():
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(DB_PATH), timeout=30)
    conn.execute("""CREATE TABLE IF NOT EXISTS hosts (
        task TEXT, host TEXT, url TEXT, status INTEGER, title TEXT, tech TEXT,
        webserver TEXT, hash TEXT, first_seen TEXT, last_seen TEXT,
        js_checked TEXT, PRIMARY KEY (task, host))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS js (
        task TEXT, host TEXT, url TEXT, file TEXT, sha256 TEXT, size INTEGER,
        first_seen TEXT, last_seen TEXT, PRIMARY KEY (task, host, url))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS js_api (
        task TEXT, host TEXT, path TEXT, first_seen TEXT, last_seen TEXT,
        PRIMARY KEY (task, host, path))""")
    conn.execute("""CREATE TABLE IF NOT EXISTS runs (
        task TEXT, ts TEXT, mode TEXT, hosts INTEGER, new_hosts INTEGER, changed INTEGER,
        brute_new INTEGER, js_new INTEGER, js_changed INTEGER, api_new INTEGER)""")
    try:
        conn.execute("ALTER TABLE hosts ADD COLUMN last_full TEXT")
        conn.commit()
    except sqlite3.OperationalError:
        pass  # 列已存在（幂等重跑）
    conn.commit()
    return conn


def db_upsert_hosts(conn, task, records, mode="light"):
    today = now().strftime("%Y-%m-%d")
    with conn:
        for host, r in records.items():
            conn.execute(
                "INSERT OR IGNORE INTO hosts (task, host, first_seen) VALUES (?,?,?)", (task, host, today))
            conn.execute(
                "UPDATE hosts SET url=?, status=?, title=?, tech=?, webserver=?, hash=?, last_seen=? "
                "WHERE task=? AND host=?",
                (r.get("url", ""), r.get("status"), r.get("title", ""),
                 ", ".join(r.get("tech") or []), r.get("webserver", ""), r.get("hash", ""),
                 today, task, host))
            if mode == "full":
                # last_full = 最近一次 full 模式探活日；gone 判定只认它，
                # light 的被动源抖动不再把 full 视角的存活集搅浑
                conn.execute("UPDATE hosts SET last_full=? WHERE task=? AND host=?",
                             (today, task, host))


def db_get_js(conn, task, host):
    rows = conn.execute(
        "SELECT url, file, sha256, size FROM js WHERE task=? AND host=?", (task, host)).fetchall()
    return dict((r[0], {"file": r[1], "sha256": r[2], "size": r[3]}) for r in rows)


def db_upsert_js(conn, task, host, url, fname, sha, size):
    today = now().strftime("%Y-%m-%d")
    with conn:
        conn.execute(
            "INSERT OR IGNORE INTO js (task, host, url, file, sha256, size, first_seen) VALUES (?,?,?,?,?,?,?)",
            (task, host, url, fname, sha, size, today))
        conn.execute(
            "UPDATE js SET sha256=?, size=?, file=?, last_seen=? WHERE task=? AND host=? AND url=?",
            (sha, size, fname, today, task, host, url))


def db_touch_js_checked(conn, task, host):
    with conn:
        conn.execute("UPDATE hosts SET js_checked=? WHERE task=? AND host=?",
                     (now().strftime("%Y-%m-%d %H:%M"), task, host))


def db_add_api_paths(conn, task, host, paths):
    """写入 API 路径，返回其中「首次出现」的那些（= 新 API，最强的回扫证据）"""
    today = now().strftime("%Y-%m-%d")
    new_paths = []
    with conn:
        for p in sorted(set(paths)):
            cur = conn.execute("SELECT 1 FROM js_api WHERE task=? AND host=? AND path=?",
                               (task, host, p)).fetchone()
            if cur:
                conn.execute("UPDATE js_api SET last_seen=? WHERE task=? AND host=? AND path=?",
                             (today, task, host, p))
            else:
                conn.execute("INSERT INTO js_api (task, host, path, first_seen, last_seen) VALUES (?,?,?,?,?)",
                             (task, host, p, today, today))
                new_paths.append(p)
    return new_paths


def db_log_run(conn, task, mode, stats):
    with conn:
        conn.execute("INSERT INTO runs VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (task, now().strftime("%Y-%m-%d %H:%M:%S"), mode,
                      stats.get("hosts", 0), stats.get("new_hosts", 0), stats.get("changed", 0),
                      stats.get("brute_new", 0), stats.get("js_new", 0),
                      stats.get("js_changed", 0), stats.get("api_new", 0)))


def print_stats():
    if not DB_PATH.exists():
        print("还没有历史库（%s 不存在），先跑一轮。" % DB_PATH)
        return 0
    conn = db_connect()
    tasks = [r[0] for r in conn.execute("SELECT DISTINCT task FROM hosts ORDER BY task").fetchall()]
    if not tasks:
        print("历史库为空。")
        return 0
    print("%-16s %6s %6s %8s %8s %s" % ("任务", "host", "JS", "API路径", "巡检轮次", "最近一轮"))
    for t in tasks:
        n_host = conn.execute("SELECT COUNT(*) FROM hosts WHERE task=?", (t,)).fetchone()[0]
        n_js = conn.execute("SELECT COUNT(*) FROM js WHERE task=?", (t,)).fetchone()[0]
        n_api = conn.execute("SELECT COUNT(*) FROM js_api WHERE task=?", (t,)).fetchone()[0]
        row = conn.execute("SELECT ts, mode FROM runs WHERE task=? ORDER BY ts DESC LIMIT 1", (t,)).fetchone()
        print("%-16s %6d %6d %8d %8s %s" % (t, n_host, n_js, n_api,
                                            conn.execute("SELECT COUNT(*) FROM runs WHERE task=?", (t,)).fetchone()[0],
                                            ("%s %s" % row) if row else "-"))
    print()
    print("首见时间最早 10 个 host：")
    for host, task, fs in conn.execute(
            "SELECT host, task, first_seen FROM hosts ORDER BY first_seen LIMIT 10").fetchall():
        print("  %s  %s  (%s)" % (task, host, fs))
    return 0


# ---------------------------------------------------------------- 枚举 / 探活

def enumerate_hosts(task, domains):
    hosts = set(domains)
    if not SUBFINDER.exists():
        log(task, "subfinder 不存在，跳过被动子域枚举")
        return hosts
    use_all = env_int("SUBFINDER_ALL", 1)
    for d in domains:
        cmd = [str(SUBFINDER), "-d", d, "-silent", "-timeout", "8"]
        if use_all:
            cmd.append("-all")
        rc, out, err = sh(cmd, timeout=400)
        if rc != 0:
            log(task, "subfinder 失败 %s: %s" % (d, (err or "").strip()[:160]))
            continue
        for line in out.splitlines():
            h = line.strip().lower()
            if h and DOMAIN_RE.match(h):
                hosts.add(h)
    log(task, "被动枚举 host %d 个（含 watchlist 原域名 %d 个）" % (len(hosts), len(domains)))
    return hosts


def crt_hosts(task, domains):
    """第三资产源：证书透明度日志（零额度，无 FOFA 也能长面）。

    主源 crt.sh（不稳，重试+退避），回退 certspotter（免费版仅回近期签发，量少但稳定）。
    只查 watch/ 点名的授权域；只留属于该域、通过 DOMAIN_RE 的合格主机名。
    """
    if not domains:
        return set()
    retries = env_int("CRT_RETRIES", 2)
    timeout = env_int("CRT_TIMEOUT", 45)
    gap = env_int("CRT_SLEEP", 3)
    found = set()
    crt_fail = 0          # crt.sh 连续失败域数（≥2 = 本轮熔断，直接走回退源，省 20s/域空等）
    for d in domains:
        names = set()

        def _collect(raw, into):
            for part in str(raw or "").splitlines():
                for h in part.split(","):
                    h = h.strip().lower()
                    if h.startswith("*."):
                        h = h[2:]
                    if "@" in h or " " in h or len(h) > 253:
                        continue
                    if (h == d or h.endswith("." + d)) and DOMAIN_RE.match(h):
                        into.add(h)

        # 主源：crt.sh（退避 5s / 15s；连续 2 域全败则本轮熔断）
        crt_ok = False
        for attempt in range(retries + 1) if crt_fail < 2 else []:
            if attempt:
                import time as _t
                _t.sleep(5 if attempt == 1 else 15)
            try:
                url = "https://crt.sh/?q=%%25.%s&output=json" % d
                req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                           "Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    data = r.read(8 * 1024 * 1024)
                entries = json.loads(data.decode("utf-8", "replace"))
                for e in entries if isinstance(entries, list) else []:
                    _collect(e.get("name_value"), names)
                    _collect(e.get("common_name"), names)
                if names:
                    crt_ok = True
                    break
                log(task, "crt.sh %s: 返回空（第 %d 次）" % (d, attempt + 1))
            except Exception as e:
                log(task, "crt.sh %s 第 %d 次失败: %s" % (d, attempt + 1, str(e)[:110]))
        if crt_fail >= 2:
            log(task, "crt.sh 本轮熔断（连续 %d 域失败）→ 直接用回退源" % crt_fail)
        crt_fail = 0 if crt_ok else (crt_fail + 1)

        # 回退：certspotter（免费无 token）
        if not names:
            try:
                url = ("https://api.certspotter.com/v1/issuances?domain=%s"
                       "&include_subdomains=true&match_wildcards=true&expand=dns_names" % d)
                req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                           "Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    entries = json.loads(r.read(4 * 1024 * 1024).decode("utf-8", "replace"))
                for e in entries if isinstance(entries, list) else []:
                    for n in e.get("dns_names") or []:
                        _collect(n, names)
                log(task, "certspotter %s: %d host（回退源）" % (d, len(names)))
            except Exception as e:
                log(task, "certspotter %s 失败: %s" % (d, str(e)[:110]))

        got = len(names - found)
        found |= names
        log(task, "证书源 %s: +%d host（累计 %d）" % (d, got, len(found)))
        if gap:
            import time as _t
            _t.sleep(gap)
    log(task, "证书源合计新增 host %d 个" % len(found))
    return found


def is_wildcard_domain(d, samples=3):
    """泛解析预检：随机假子域解析测试。≥2 个假子域可解析 = 泛解析域（词表命中全是兜底假站）。

    返回 True 表示跳过该域的词表枚举；资产改走 FOFA 反筛 + crt.sh 证书源（本地侧口径）。
    """
    import socket
    import random
    import string
    ok = 0
    for _ in range(samples):
        label = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
        try:
            socket.getaddrinfo("%s.%s" % (label, d), None, socket.AF_INET)
            ok += 1
        except Exception:
            pass
    return ok >= 2


def run_brute(task, domains):
    """主动 DNS 枚举（dnsx + 词表）。只对 brute/{任务}.txt 点名的域名开，限速。"""
    if not domains:
        return set()
    wl = pathlib.Path(os.environ.get("BRUTE_WORDLIST",
                                     str(SCOUT_HOME / "vendor" / "wordlists" / "subdomains-top1million-110000.txt")))
    if not DNSX.exists() or not wl.exists():
        log(task, "brute 跳过：缺 dnsx 或词表（%s）" % wl)
        return set()
    max_words = env_int("BRUTE_MAX_WORDS", 0)
    use_wl = wl
    if max_words > 0:
        tmp = STATE_DIR / "tmp" / "brute_subset.txt"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        with open(str(wl), "r", encoding="utf-8", errors="ignore") as src, \
                open(str(tmp), "w", encoding="utf-8") as dst:
            for i, line in enumerate(src):
                if i >= max_words:
                    break
                dst.write(line)
        use_wl = tmp
    rl = env_int("BRUTE_RL", 150)
    retry = env_int("BRUTE_RETRY", 3)
    found = set()
    wildcard_skipped = []
    for d in domains:
        if is_wildcard_domain(d):
            log(task, "泛解析预检命中: %s（假子域可解析）→ 跳过词表枚举，资产改走 FOFA 反筛 + 证书源（本地侧）" % d)
            wildcard_skipped.append(d)
            continue
        log(task, "主动 DNS 枚举: %s（词表 %s，限速 %s qps，重试 %s）" % (d, use_wl.name, rl, retry))
        rc, out, err = sh([str(DNSX), "-d", d, "-w", str(use_wl), "-silent",
                           "-rl", str(rl), "-retry", str(retry)], timeout=3600)
        if (err or "").strip() and ("flag provided" in err or "unknown flag" in err):
            rc, out, err = sh([str(DNSX), "-d", d, "-w", str(use_wl), "-silent"], timeout=3600)
        warn = ""
        for _ln in (err or "").splitlines():
            if "failed to resolve" in _ln:
                warn = _ln.strip()
                break
        if warn:
            log(task, "dnsx 漏报风险 %s: %s（本轮该域可能有子域未解出；BRUTE_RETRY 现为 %s，"
                      "2026-09-25 实测 retry=2 每轮约丢 0.14%% 已知子域，retry=3 归零）" % (d, warn, retry))
        if not out and (err or "").strip():
            log(task, "dnsx 无输出 %s (rc=%s): %s" % (d, rc, (err or "").strip()[:200]))
        for line in out.splitlines():
            h = line.strip().lower().split()[0] if line.strip() else ""
            if h and DOMAIN_RE.match(h):
                found.add(h)
    if wildcard_skipped:
        log(task, "泛解析跳过词表 %d 个域: %s" % (len(wildcard_skipped), ",".join(wildcard_skipped)))
    log(task, "主动枚举得到 host %d 个" % len(found))
    return found


def _self_loop_ips():
    """本机全部接口 IP + loopback（300s 缓存）。P0-7 自环守卫用。"""
    import time as _time
    cache = getattr(_self_loop_ips, "_cache", None)
    if cache and _time.time() - cache[0] < 300:
        return cache[1]
    ips = {"127.0.0.1", "0.0.0.0", "::1"}
    try:
        for ai in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(ai[4][0].split("%")[0])
    except socket.gaierror:
        pass
    try:
        _rc, out, _err = sh(["ip", "-o", "addr", "show"])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and "/" in parts[3]:
                ips.add(parts[3].split("/")[0])
    except Exception:
        pass
    _self_loop_ips._cache = (_time.time(), ips)
    return ips


def split_self_loop(hosts):
    """P0-7 自环守卫（2026-10-02）：域名解析到 127.0.0.0/8、::1 或本机自身 IP 时，
    httpx 会打到侦察机自己的 web 服务（任意 Host 兜底 vhost），把本机当目标资产——
    2026-10-02 厦大任务 oauth/pwd/status「影子博客」假象根因。
    解析失败不拦（维持 httpx 原行为）。返回 (正常 host 列表, 自环 host 列表)。
    """
    mine = _self_loop_ips()
    ok, bad = [], []
    for h in hosts:
        name = str(h).strip().lower()
        name = name.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if not name or not DOMAIN_RE.match(name):
            ok.append(h)
            continue
        try:
            infos = socket.getaddrinfo(name, None)
        except socket.gaierror:
            ok.append(h)
            continue
        hit = False
        for ai in infos:
            ip = ai[4][0].split("%")[0].lower()
            if ip.startswith("::ffff:"):
                ip = ip[7:]
            if ip in mine or ip.startswith("127."):
                hit = True
                break
        if hit:
            bad.append(h)
        else:
            ok.append(h)
    return ok, bad


def probe_hosts(task, hosts):
    records = {}
    if not HTTPX.exists():
        log(task, "httpx 不存在，无法探活")
        return records
    hosts, _selfloop = split_self_loop(sorted(hosts))
    if _selfloop:
        log(task, "自环守卫：跳过解析到本机/loopback 的 host %d 个（防把侦察机自身 vhost 当资产）: %s"
            % (len(_selfloop), ",".join(_selfloop[:20]) + ("..." if len(_selfloop) > 20 else "")))
    if not hosts:
        log(task, "自环守卫后无可探活 host")
        return records
    # 注意：httpx 的并发参数是 -threads（nuclei/katana 才是 -c）；写错会静默退出码 0
    cmd = [str(HTTPX), "-json", "-silent", "-no-color", "-rl", HTTPX_RL, "-threads", "25",
           "-timeout", "8", "-retries", "1",
           "-title", "-tech-detect", "-status-code", "-hash", "sha256"]
    rc, out, err = sh(cmd, stdin_text="\n".join(sorted(hosts)) + "\n", timeout=3600)
    if not out and (err or "").strip():
        log(task, "httpx 无输出（rc=%s）: %s" % (rc, (err or "").strip()[:200]))
    elif rc != 0:
        log(task, "httpx 退出码 %s" % rc)
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        host = (o.get("input") or "").strip().lower()
        if not host:
            continue
        h = o.get("hash")
        if isinstance(h, dict):
            hashval = h.get("body_sha256") or h.get("body_md5") or json.dumps(h, sort_keys=True)
        else:
            hashval = str(h or "")
        tech = o.get("tech") or []
        if not isinstance(tech, list):
            tech = [str(tech)]
        records[host] = {
            "url": o.get("url") or "",
            "status": o.get("status_code"),
            "title": (o.get("title") or "").strip(),
            "tech": sorted(t for t in tech if t),
            "webserver": o.get("webserver") or "",
            "hash": hashval,
        }
    log(task, "探活成功 %d / %d" % (len(records), len(hosts)))
    return records


def load_state(task):
    """读上一轮快照。P0-6：读不出来不再静默当空状态——返回 None 哨兵并告警。

    静默返回 {} 的旧口径会让 diff_records 把全部 host 当「新增」，触发一次全量误报推送；
    调用方（run_task / save_state）看到 None 各自保守处理（见对应注释）。
    """
    f = STATE_DIR / "last" / ("%s.json" % task)
    if not f.exists():
        return {}
    try:
        return json.loads(f.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        log(task, "WARNING：状态文件 %s 读取/解析失败（%s）；本轮按无基线处理，防全量误报" % (f, exc))
        return None


def save_state(task, records):
    STATE_DIR.joinpath("last").mkdir(parents=True, exist_ok=True)
    prev = load_state(task)
    if prev is None:
        # 状态文件已坏：没有可靠 first_seen 依据，重建（日志已在 load_state 里说明原因）
        prev = {}
    merged = {}
    for host, rec in records.items():
        old = prev.get(host) or {}
        rec = dict(rec)
        rec["first_seen"] = old.get("first_seen") or now().strftime("%Y-%m-%d")
        rec["last_seen"] = now().strftime("%Y-%m-%d")
        merged[host] = rec
    out = {"updated": now().strftime("%Y-%m-%d %H:%M:%S"), "hosts": merged}
    # P0-6 原子写：先写同目录临时文件再 os.replace（Linux 上即原子 rename）——
    # 写一半崩掉不会留下截断 JSON；配合 load_state 的 None 哨兵双保险。
    target = STATE_DIR.joinpath("last", "%s.json" % task)
    tmp = STATE_DIR.joinpath("last", "%s.json.tmp" % task)
    tmp.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    os.replace(str(tmp), str(target))


def diff_records(prev, cur):
    prev_hosts = prev.get("hosts") or {}
    new_hosts, changed = [], []
    for host, rec in sorted(cur.items()):
        old = prev_hosts.get(host)
        if not old:
            new_hosts.append((host, rec))
            continue
        for field in ("status", "title", "hash", "tech"):
            a, b = old.get(field), rec.get(field)
            if a != b:
                changed.append((host, field, a, b))
                break
    gone = [h for h in prev_hosts if h not in cur]
    return new_hosts, changed, gone


# ---------------------------------------------------------------- 抓取

def diff_from_db(conn, task, cur, mode):
    """B 方案（2026-09-20）：host diff 以 history.db hosts 表为准，快照只写不读（兼容保留）。

    - 新增 = 库中无此 host
    - 变化 = 与库中最近一次探测值比对；库内 tech 是 ", ".join 串，须还原成 list 再比
    - 消失 = 仅 full 模式：上次 full 运行日仍有 last_full、本轮未出现。
      light 只有被动源探测面，对 brute 域判消失全是误报，故 light 不产 gone。
    """
    prev_hosts = {}
    for host, status, title, tech, hsh, last_full in conn.execute(
            "SELECT host, status, title, tech, hash, last_full FROM hosts WHERE task=?",
            (task,)).fetchall():
        prev_hosts[host] = {
            "status": status,
            "title": title,
            "tech": [t.strip() for t in (tech or "").split(",") if t.strip()],
            "hash": hsh or "",
            "last_full": last_full,
        }
    new_hosts, changed = [], []
    for host, rec in sorted(cur.items()):
        old = prev_hosts.get(host)
        if not old:
            new_hosts.append((host, rec))
            continue
        for field in ("status", "title", "hash", "tech"):
            a, b = old.get(field), rec.get(field)
            if a != b:
                changed.append((host, field, a, b))
                break
    gone = []
    if mode == "full":
        row = conn.execute(
            "SELECT date(ts) FROM runs WHERE task=? AND mode='full' ORDER BY ts DESC LIMIT 1",
            (task,)).fetchone()
        if row and row[0]:
            gone = sorted(h for h, v in prev_hosts.items()
                          if v.get("last_full") == row[0] and h not in cur)
    return new_hosts, changed, gone


def http_get(url, limit=262144):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=10) as r:
        ct = (r.headers.get("Content-Type") or "").lower()
        data = r.read(limit)
    return data, ct


def extract_js_urls(html, base):
    urls, seen = [], set()
    for m in SCRIPT_SRC_RE.finditer(html):
        u = urljoin(base, m.group(1))
        if u in seen:
            continue
        seen.add(u)
        urls.append(u)
    return urls


def scan_js_text(body):
    """返回 (secrets, api_paths, sourcemaps)"""
    hits, api_paths, sourcemaps = {}, set(), []
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(body):
            v = m.group(1) if m.groups() else m.group(0)
            hits.setdefault(label, set()).add(mask(v))
    for m in API_PATH_RE.finditer(body):
        api_paths.add(m.group(1))
    for m in SOURCEMAP_RE.finditer(body):
        sourcemaps.append(m.group(1)[:120])
    return hits, api_paths, sourcemaps


def light_recon(task, date_dir, host, rec, conn):
    """对单个新增/变化 host 做轻量侦察：常见路径 + 首页 JS 抓取与线索扫描（并把 JS 收进历史库）"""
    base = rec.get("url") or ("https://" + host)
    out = {"paths": [], "js": [], "api_paths": [], "secrets": [], "notes": []}

    paths_file = STATE_DIR / "tmp" / "common_paths.txt"
    paths_file.parent.mkdir(parents=True, exist_ok=True)
    paths_file.write_text("\n".join(COMMON_PATHS) + "\n", encoding="utf-8")
    probe_flags = ["-json", "-silent", "-no-color", "-rl", "10", "-threads", "5", "-timeout", "8",
                   "-status-code", "-title", "-content-length",
                   "-mc", "200,204,301,302,307,401,403,500"]
    cmd = [str(HTTPX)] + probe_flags + ["-path", str(paths_file)]
    rc, out_s, err = sh(cmd, stdin_text=base + "\n", timeout=300)
    if (err or "").strip() and ("flag provided" in err or "unknown flag" in err):
        cmd = [str(HTTPX)] + probe_flags + ["-path", ",".join(COMMON_PATHS)]
        rc, out_s, err = sh(cmd, stdin_text=base + "\n", timeout=300)
    for line in out_s.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        path = urlparse(o.get("url") or "").path or "/"
        if path in ("/", ""):
            continue
        out["paths"].append({
            "path": path, "status": o.get("status_code"),
            "title": (o.get("title") or "").strip(), "len": o.get("content_length"),
        })
    out["paths"] = out["paths"][:40]

    try:
        html, ctype = http_get(base)
        text = html.decode("utf-8", errors="ignore") if html else ""
        if "html" not in ctype and "<script" not in text.lower():
            out["notes"].append("首页非 HTML（Content-Type: %s），跳过 JS 抽取" % (ctype or "?"))
            return out
    except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as e:
        out["notes"].append("首页抓取失败: %s" % str(e)[:120])
        return out

    js_urls = extract_js_urls(text, base)
    js_dir = date_dir / "js" / host
    max_files = env_int("MAX_JS_FILES", 20)
    max_bytes = env_int("MAX_JS_BYTES", 2097152)
    all_hits, all_apis, notes = {}, set(), []
    for u in js_urls[:max_files]:
        try:
            data, _ = http_get(u, limit=max_bytes)
            if not data:
                continue
            body = data.decode("utf-8", errors="ignore")
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as e:
            notes.append("JS 抓取失败 %s: %s" % (u, str(e)[:80]))
            continue
        fname = urlparse(u).path.rsplit("/", 1)[-1] or "inline.js"
        sha = hashlib.sha256(data).hexdigest()
        out["js"].append({"url": u, "file": fname, "bytes": len(data), "sha256": sha})
        if env_int("JS_KEEP_FILES", 0):
            try:
                js_dir.mkdir(parents=True, exist_ok=True)
                (js_dir / fname).write_bytes(data)
            except OSError:
                pass
        else:
            _append_js_manifest(date_dir, host, u, sha, len(data))
        hits, apis, smaps = scan_js_text(body)
        for label, vals in hits.items():
            all_hits.setdefault(label, set()).update(vals)
        all_apis.update(apis)
        if smaps:
            out.setdefault("sourcemaps", []).extend(smaps)
        db_upsert_js(conn, task, host, u, fname, sha, len(data))
    for label, vals in all_hits.items():
        out["secrets"].append({"type": label, "samples": sorted(vals)[:5], "count": len(vals)})
    out["api_paths"] = sorted(all_apis)[:30]
    if all_apis:
        db_add_api_paths(conn, task, host, all_apis)
    db_touch_js_checked(conn, task, host)
    out["notes"].extend(notes[:5])
    return out


def _append_js_manifest(date_dir, host, url, sha, size):
    """JS 正文不落盘（JS_KEEP_FILES=0，默认）时，只记「哪个 host 的哪个 JS 变了」。

    进站要用 JS 时本机按需拉：scripts/fetch_site_js.sh <host>（本地直连优先；
    本地不通的 host 再走云出口或单点 scp）。
    """
    try:
        date_dir.mkdir(parents=True, exist_ok=True)
        with open(str(date_dir / "js_manifest.tsv"), "a", encoding="utf-8") as f:
            f.write("\t".join([host, url, (sha or "")[:16], str(size)]) + "\n")
    except OSError:
        pass


def js_watch(task, date_dir, records, skip_hosts, conn):
    """存量 host 的 JS / 构建号巡检：抓首页 → 取脚本清单 → 比对历史库（新增/变更/消失 + 新 API）"""
    max_check = env_int("MAX_JS_CHECK", 10)
    max_files = env_int("MAX_JS_FILES", 20)
    max_bytes = env_int("MAX_JS_BYTES", 2097152)
    # 优先巡检最久没检查过的
    candidates = []
    for host, rec in records.items():
        if host in skip_hosts:
            continue
        row = conn.execute("SELECT js_checked FROM hosts WHERE task=? AND host=?", (task, host)).fetchone()
        candidates.append(((row[0] if row and row[0] else ""), host))
    candidates.sort()
    result = {}
    for _, host in candidates[:max_check]:
        rec = records[host]
        base = rec.get("url") or ("https://" + host)
        try:
            html, ctype = http_get(base)
            text = html.decode("utf-8", errors="ignore") if html else ""
            if not text or ("html" not in ctype and "<script" not in text.lower()):
                continue
        except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError):
            continue
        urls = extract_js_urls(text, base)[:max_files]
        prev = db_get_js(conn, task, host)
        seen_urls, new, changed, gone, new_apis, notes = set(), [], [], [], [], []
        js_dir = date_dir / "js" / host
        for u in urls:
            try:
                data, _ = http_get(u, limit=max_bytes)
                if not data:
                    continue
            except (urllib.error.URLError, urllib.error.HTTPError, OSError, ValueError) as e:
                notes.append("JS 抓取失败 %s: %s" % (u, str(e)[:60]))
                continue
            seen_urls.add(u)
            fname = urlparse(u).path.rsplit("/", 1)[-1] or "inline.js"
            sha = hashlib.sha256(data).hexdigest()
            old = prev.get(u)
            if not old:
                new.append(fname)
            elif old.get("sha256") != sha:
                changed.append("%s (%s→%s)" % (fname, (old.get("sha256") or "")[:8], sha[:8]))
            if not old or old.get("sha256") != sha:
                if env_int("JS_KEEP_FILES", 0):
                    try:
                        js_dir.mkdir(parents=True, exist_ok=True)
                        (js_dir / fname).write_bytes(data)
                    except OSError:
                        pass
                else:
                    _append_js_manifest(date_dir, host, u, sha, len(data))
                _, apis, _ = scan_js_text(data.decode("utf-8", errors="ignore"))
                new_apis.extend(db_add_api_paths(conn, task, host, apis))
            db_upsert_js(conn, task, host, u, fname, sha, len(data))
        for u in prev:
            if u not in seen_urls:
                gone.append(prev[u].get("file") or u)
        db_touch_js_checked(conn, task, host)
        if new or changed or gone or new_apis:
            result[host] = {"new": new[:15], "changed": changed[:15], "gone": gone[:15],
                            "new_apis": sorted(set(new_apis))[:20], "notes": notes[:3]}
    if result:
        log(task, "JS 巡检：有变化的 host %d 个" % len(result))
    return result


# ---------------------------------------------------------------- 报告 / 通知

def write_report(task, mode, date_str, date_dir, domains, hosts_total, new_hosts, changed, gone,
                 recons, brute_new, js_diff):
    lines = []
    js_new_n = sum(len(v["new"]) for v in js_diff.values())
    js_ch_n = sum(len(v["changed"]) for v in js_diff.values())
    js_gone_n = sum(len(v["gone"]) for v in js_diff.values())
    api_n = sum(len(v["new_apis"]) for v in js_diff.values())
    lines.append("# src-scout 变更报告 · %s · %s（%s）" % (task, date_str, mode))
    lines.append("")
    lines.append("- 运行时间：%s" % now().strftime("%Y-%m-%d %H:%M:%S"))
    lines.append("- watchlist 授权域名：%d 个；本轮探测 host：%d 个" % (len(domains), hosts_total))
    lines.append("- 新增 host：%d；指纹变化：%d；消失：%d；主动枚举新增：%d" % (
        len(new_hosts), len(changed), len(gone), len(brute_new)))
    lines.append("- JS：新增 %d / 变更 %d / 消失 %d；**新出现 API 路径：%d**" % (js_new_n, js_ch_n, js_gone_n, api_n))
    lines.append("")
    lines.append("## 一、新增 host（%d）" % len(new_hosts))
    lines.append("")
    if new_hosts:
        lines.append("| host | 状态 | 标题 | 指纹 |")
        lines.append("|------|------|------|------|")
        for host, rec in new_hosts:
            lines.append("| %s | %s | %s | %s |" % (
                rec.get("url") or host, rec.get("status"), (rec.get("title") or "")[:40],
                ", ".join(rec.get("tech") or [])[:60]))
    else:
        lines.append("（无）")
    lines.append("")
    lines.append("## 二、指纹 / 首页变化（%d）" % len(changed))
    lines.append("")
    if changed:
        lines.append("| host | 变化项 | 旧 | 新 |")
        lines.append("|------|--------|----|----|")
        for host, field, a, b in changed:
            lines.append("| %s | %s | %s | %s |" % (host, field, str(a)[:40], str(b)[:40]))
    else:
        lines.append("（无）")
    if gone:
        lines.append("")
        lines.append("从快照消失（可能下线/解析变化）：%s" % ", ".join(gone[:20]))
    lines.append("")
    lines.append("## 三、轻量侦察线索（新增 / 变化 host）")
    lines.append("")
    if not recons:
        lines.append("（无：light 模式只做变更，或本轮没有新增/变化项）")
    for host, r in recons.items():
        lines.append("### %s" % host)
        if r.get("notes"):
            for n in r["notes"]:
                lines.append("- 备注：%s" % n)
        if r.get("paths"):
            lines.append("- 常见路径命中：")
            for p in r["paths"][:20]:
                lines.append("  - `%s` → %s %s" % (p["path"], p["status"], (p.get("title") or "")[:30]))
        if r.get("js"):
            lines.append("- JS 抓取：%d 个文件（%s）" % (
                len(r["js"]),
                "已存 outbox 对应 js/ 目录" if env_int("JS_KEEP_FILES", 0)
                else "未落盘，按需本机拉: scripts/fetch_site_js.sh <host>"))
        if r.get("secrets"):
            for s in r["secrets"]:
                lines.append("- **疑似敏感线索** %s ×%d：%s" % (s["type"], s["count"], ", ".join(s["samples"])))
        if r.get("api_paths"):
            lines.append("- 抽到 API 路径（前 20）：")
            for a in r["api_paths"][:20]:
                lines.append("  - `%s`" % a)
        if r.get("sourcemaps"):
            lines.append("- sourcemap：%s" % ", ".join(sorted(set(r["sourcemaps"]))[:5]))
        lines.append("")
    lines.append("## 四、JS / 构建号变化（存量巡检，%d 个 host 有变化）" % len(js_diff))
    lines.append("")
    if not js_diff:
        lines.append("（无：本轮未做巡检或无变化）")
    for host, r in js_diff.items():
        lines.append("### %s" % host)
        if r.get("new"):
            lines.append("- 新增 JS：%s" % ", ".join(r["new"]))
        if r.get("changed"):
            lines.append("- 变更 JS：%s" % ", ".join(r["changed"]))
        if r.get("gone"):
            lines.append("- 消失 JS：%s" % ", ".join(r["gone"]))
        if r.get("new_apis"):
            lines.append("- **新出现 API 路径**（回扫合格证据）：")
            for a in r["new_apis"]:
                lines.append("  - `%s`" % a)
        if r.get("notes"):
            for n in r["notes"]:
                lines.append("- 备注：%s" % n)
        lines.append("")
    lines.append("## 五、主动 DNS 枚举新增（brute）")
    lines.append("")
    if brute_new:
        lines.append("| host | 状态 | 标题 |")
        lines.append("|------|------|------|")
        for h, rec in brute_new[:50]:
            lines.append("| %s | %s | %s |" % (h, rec.get("status"), (rec.get("title") or "")[:40]))
    else:
        lines.append("（无：未开 brute 或未发现新 host）")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("> 本文件是「线索清单」，不是结论：所有候选都要人工验证后才进正式报告（口径见 rules/vuln-report-format.md）。")
    text = "\n".join(lines) + "\n"
    (date_dir / "新增.md").write_text(text, encoding="utf-8")
    (date_dir / "新host.txt").write_text(
        "".join((rec.get("url") or h) + "\n" for h, rec in new_hosts), encoding="utf-8")
    return text, (js_new_n + js_ch_n + api_n)


def notify(task, summary_md):
    wecom = os.environ.get("WECOM_WEBHOOK", "").strip()
    ding = os.environ.get("DINGTALK_WEBHOOK", "").strip()
    if not wecom and not ding:
        print("[notify] 未配置 webhook，跳过推送")
        return
    content = summary_md if len(summary_md.encode("utf-8")) <= 3800 else summary_md[:1800] + "\n（截断）"
    if wecom:
        payload = {"msgtype": "markdown", "markdown": {"content": content}}
        url = wecom
    else:
        payload = {"msgtype": "markdown", "markdown": {"title": "src-scout %s" % task, "text": content}}
        url = ding
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            status = r.status
            body = r.read(600).decode("utf-8", errors="ignore")
    except (urllib.error.URLError, OSError) as e:
        print("[notify] 推送失败: %s" % str(e)[:200])
        return
    # 钉钉/企业微信出错时 HTTP 仍是 200，只有 body 里的 errcode 才说明成功与否
    # （常见拒绝：关键词不符、IP 不在白名单、token 失效）
    try:
        obj = json.loads(body)
    except ValueError:
        obj = {}
    code = obj.get("errcode")
    if code in (0, None):
        print("[notify] 推送完成 http=%s errcode=0" % status)
    else:
        print("[notify] 推送被拒 http=%s errcode=%s errmsg=%s" % (
            status, code, str(obj.get("errmsg"))[:180]))


# ---------------------------------------------------------------- 主流程

def run_task(task, mode, do_notify=True):
    log(task, "=== 开始 %s 模式 ===" % mode)
    domains = read_watchlist(task)
    if not domains:
        log(task, "watchlist 为空或不存在：%s" % (WATCH_DIR / ("%s.txt" % task)))
        return 0

    conn = db_connect()
    hosts = enumerate_hosts(task, domains)
    if mode == "full" and env_int("CRT_ENABLED", 1):
        try:
            crt = crt_hosts(task, domains)
            if crt:
                hosts |= crt
        except Exception as e:
            log(task, "crt.sh 源异常: %s" % str(e)[:160])
    brute_domains = read_brute_list(task) if mode == "full" else []
    brute_hosts = run_brute(task, brute_domains) if brute_domains else set()
    if brute_hosts:
        hosts |= brute_hosts

    cur = probe_hosts(task, hosts)
    if not cur:
        log(task, "本轮没有任何存活记录，保留旧快照不动")
        return 0

    # B 方案（2026-09-20）：diff 以 history.db 为准（diff_from_db）；快照照常落盘但不再参与 diff。
    # brute_new 收窄为「本轮首次入库」的 brute host：原先每轮 full 把全部存活 brute host
    # 都当新增推送（主动枚举新增 800+ 洪水，09-20 误报泛解析的根源）。
    new_hosts, changed, gone = diff_from_db(conn, task, cur, mode)
    first_seen_new = {h for h, _ in new_hosts}
    brute_new = [(h, cur[h]) for h in sorted(brute_hosts) if h in cur and h in first_seen_new]

    date_str = now().strftime("%Y-%m-%d")
    date_dir = OUTBOX / task / date_str
    reconned = set()
    recons = {}
    max_recon = env_int("MAX_RECON_HOSTS", 5)
    if mode == "full" and (new_hosts or changed):
        targets = [h for h, _ in new_hosts][:max_recon]
        for c in changed:
            if len(targets) >= max_recon:
                break
            if c[0] not in targets:
                targets.append(c[0])
        date_dir.mkdir(parents=True, exist_ok=True)
        for h in targets:
            log(task, "轻量侦察: %s" % h)
            try:
                recons[h] = light_recon(task, date_dir, h, cur[h], conn)
                reconned.add(h)
            except Exception as e:  # 单个 host 失败不能拖垮整轮
                log(task, "轻量侦察异常 %s: %s" % (h, str(e)[:160]))
                recons[h] = {"notes": ["侦察异常: %s" % str(e)[:120]]}

    js_diff = {}
    if mode == "full":
        try:
            js_diff = js_watch(task, date_dir, cur, reconned, conn)
        except Exception as e:
            log(task, "JS 巡检异常: %s" % str(e)[:160])

    db_upsert_hosts(conn, task, cur, mode)
    save_state(task, cur)

    # JS 三项计数在多处要用（落库 / 通知摘要），只算一次
    js_new_n = sum(len(v["new"]) for v in js_diff.values())
    js_ch_n = sum(len(v["changed"]) for v in js_diff.values())
    js_gone_n = sum(len(v["gone"]) for v in js_diff.values())
    api_n = sum(len(v["new_apis"]) for v in js_diff.values())
    js_events = js_new_n + js_ch_n + api_n
    if not (new_hosts or changed or js_diff or brute_new):
        db_log_run(conn, task, mode, {"hosts": len(cur)})
        log(task, "0 新增 / 0 变化（不算进度，不发通知）")
        return 0

    if not date_dir.exists():
        date_dir.mkdir(parents=True, exist_ok=True)
    _, js_score = write_report(task, mode, date_str, date_dir, domains, len(cur),
                               new_hosts, changed, gone, recons, brute_new, js_diff)
    db_log_run(conn, task, mode, {
        "hosts": len(cur), "new_hosts": len(new_hosts), "changed": len(changed),
        "brute_new": len(brute_new),
        "js_new": js_new_n,
        "js_changed": js_ch_n,
        "api_new": api_n})
    log(task, "产出: %s" % (date_dir / "新增.md"))

    if do_notify:
        lines = ["**src-scout · %s · %s**" % (task, date_str),
                 "新增 host %d / 指纹变化 %d / 新 API %d" % (len(new_hosts), len(changed), api_n),
                 "JS 新增 %d / 变更 %d / 消失 %d" % (js_new_n, js_ch_n, js_gone_n)]
        if brute_new:
            lines.append("主动枚举新增 %d 个 host" % len(brute_new))
        for h, rec in new_hosts[:6]:
            lines.append("> %s %s %s" % (h, rec.get("status"), (rec.get("title") or "")[:24]))
        # JS 变化逐 host 列出（每类最多 3 个文件名）：纯 JS 构建号变化也能一眼看见，不用再去翻 outbox
        host_elsewhere = set(h for h, _ in new_hosts)
        host_elsewhere.update(c[0] for c in changed)
        for h, v in list(js_diff.items())[:6]:
            parts = []
            if v["new"]:
                parts.append("新增 %s" % ", ".join(v["new"][:3]))
            if v["changed"]:
                parts.append("变更 %s" % ", ".join(v["changed"][:3]))
            if v["gone"]:
                parts.append("消失 %s" % ", ".join(v["gone"][:3]))
            if v["new_apis"]:
                parts.append("新 API %s" % ", ".join(v["new_apis"][:3]))
            if not parts:
                continue
            suffix = "" if h in host_elsewhere else "（该 host 本轮仅 JS 有变化）"
            lines.append("> JS @%s：%s%s" % (h, "；".join(parts), suffix))
        if len(js_diff) > 6:
            lines.append("（另有 %d 个 host 的 JS 变化见明细）" % (len(js_diff) - 6))
        lines.append("明细：%s/%s/%s/新增.md" % (OUTBOX, task, date_str))
        notify(task, "\n".join(lines))
    log(task, "=== 结束（JS 事件 %d） ===" % js_events)
    return 0



def acquire_pipeline_lock():
    """P0-9 重叠锁：非阻塞 flock（.pipeline.lock）。拿不到 = 上一轮未结束 → 本轮跳过。

    返回持锁句柄（main 局部变量持有，进程存活期间保持）；拿不到返回 None。
    fcntl 延迟导入：云上 Linux 生效；Windows 本机 import 做单元测试时放行（无锁）。
    """
    try:
        import fcntl
    except ImportError:
        return object()
    try:
        fh = open(str(SCOUT_HOME / ".pipeline.lock"), "a")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except (OSError, IOError):
        return None

def main():
    lock = acquire_pipeline_lock()
    if lock is None:
        print("[skip] 上一轮未结束，本轮跳过（.pipeline.lock 被占用）")
        log("_pipeline", "上一轮 pipeline 未结束，本轮跳过（重叠锁）")
        return 0

    ap = argparse.ArgumentParser(description="src-scout pipeline")
    ap.add_argument("--task", help="任务名（对应 watch/{任务}.txt）")
    ap.add_argument("--all", action="store_true", help="跑 watch/ 下全部任务")
    ap.add_argument("--mode", choices=["light", "full"], default="light")
    ap.add_argument("--no-notify", action="store_true")
    ap.add_argument("--stats", action="store_true", help="打印资产历史库统计后退出")
    args = ap.parse_args()

    load_env()
    WATCH_DIR.mkdir(parents=True, exist_ok=True)
    if args.stats:
        return print_stats()
    if not args.all and not args.task:
        ap.error("需要 --task 或 --all")
    if args.all:
        tasks = sorted(p.stem for p in WATCH_DIR.glob("*.txt") if p.name != "README.txt")
        if not tasks:
            print("watch/ 下没有任务清单，先放 {任务}.txt")
            return 1
    else:
        tasks = [args.task]
    rc = 0
    failed_tasks = []
    for t in tasks:
        try:
            rc |= run_task(t, args.mode, do_notify=not args.no_notify)
        except Exception:
            # 单个任务异常（权限 / IO / 解析等）不得终止整轮：记栈、标记失败、继续后面的任务。
            # 退出码语义：1 = 进程级硬崩（旧行为）；2 = 有任务失败但整轮跑完（2026-09-25 加）。
            failed_tasks.append(t)
            rc |= 2
            why = traceback.format_exc().strip().splitlines()[-1]
            log(t, "任务失败但本轮继续：%s" % why)
            traceback.print_exc()
            if not args.no_notify:
                try:
                    notify(t, "**src-scout 任务失败**：`%s`（本轮继续跑其余任务）\n\n```\n%s\n```\n"
                              % (t, why))
                except Exception as exc2:
                    log(t, "失败通知发送失败：%s" % exc2)
    if failed_tasks:
        log("_pipeline", "本轮 %d/%d 个任务失败（已跑完其余任务）：%s"
            % (len(failed_tasks), len(tasks), ", ".join(failed_tasks)))
    return rc


if __name__ == "__main__":
    sys.exit(main())
