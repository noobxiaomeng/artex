#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mailcode.py —— QQ 邮箱 IMAP 验证码摘取（只读、不打扰、可离线自测）

定位：云主机 src-scout（Alibaba Cloud Linux 3 / Python 3.6.8 / 用户 scout）常驻脚本。
用途：授权 SRC 测试里登录、找回密码流程的「收码」环节——从 QQ 邮箱拉取最近的
      验证码类邮件，抽出验证码，落盘 outbox/_mail/{日期}/codes.md，并推送到通知渠道。

硬约束（改代码前先读）：
  * Python 3.6.8：禁止海象运算符、禁止 dataclasses、禁止 subprocess 的 text= 参数
  * 只用标准库；代码里不写任何密钥/授权码（全部走 {SCOUT_HOME}/.env）
  * 只读不打扰：select(readonly=True) + BODY.PEEK[]，绝不标记已读 / 删除 / 移动邮件
  * 目录：{SCOUT_HOME}/{logs,state,outbox}，默认 SCOUT_HOME=/opt/src-scout

用法（服务器上，scout 用户）：
    python3 mailcode.py --selftest          # 离线自测（不联网、不落盘，验证解析/抽码）
    python3 mailcode.py                     # 正常收码，回看 MAIL_LOOKBACK_HOURS（默认 24）
    python3 mailcode.py --hours 2           # 只看最近 2 小时
    python3 mailcode.py --no-notify         # 只落盘，不推送

配置（{SCOUT_HOME}/.env，KEY=VALUE，可被同名环境变量覆盖）：
    MAIL_IMAP_HOST=imap.qq.com    MAIL_IMAP_PORT=993
    MAIL_USER=your-email@example.com     MAIL_PASS=<IMAP 授权码，不是登录密码>
    MAIL_FOLDERS=INBOX            MAIL_LOOKBACK_HOURS=24    MAIL_MAX=50
"""

import argparse
import datetime
import email
import email.header
import email.mime.text
import email.utils
import imaplib
import json
import os
import pathlib
import re
import sys

# ---------------------------------------------------------------------------
# 常量与路径
# ---------------------------------------------------------------------------

HOME = pathlib.Path(os.environ.get("SCOUT_HOME", "/opt/src-scout"))
LOGS_DIR = HOME / "logs"
STATE_DIR = HOME / "state"
OUTBOX_DIR = HOME / "outbox"
MAIL_OUTBOX = OUTBOX_DIR / "_mail"          # 与 outbox/{任务}/ 隔开，避免和任务同名冲突
SEEN_FILE = STATE_DIR / "mail_seen.json"

SEEN_MAX = 2000              # state/mail_seen.json 最多保留多少条 Message-ID（超出丢最老的）
SEARCH_WINDOW = 60           # 关键词左右各多少字符算「附近」
CONTEXT_PAD = 20             # 输出上下文：关键词前后各约 20 字
TASK_NAME = "邮箱验证码"      # 推送给 pipeline.notify 时用的任务名
LOG_ENABLED = True           # --selftest 会关掉，避免自测往磁盘写日志

MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

# 关键词：中文直接子串匹配；英文加词边界，避免命中 zebra-code、postcode 之类
KW_RE = re.compile(
    r"(?i)(?:验证码|校验码|动态码|动态密码|短信验证码|验证代码|语音验证码|"
    r"(?<![a-z0-9])verification\s+code(?![a-z0-9])|"
    r"(?<![a-z0-9])verify\s+code(?![a-z0-9])|"
    r"(?<![a-z0-9])security\s+code(?![a-z0-9])|"
    r"(?<![a-z0-9])confirmation\s+code(?![a-z0-9])|"
    r"(?<![a-z0-9])one[\s-]?time\s+(?:code|password)(?![a-z0-9])|"
    r"(?<![a-z0-9])otp(?![a-z0-9])|"
    r"(?<![a-z0-9])code(?![a-z0-9]))"
)

# 4~8 位数字；前后不能再接数字，天然排除 11 位手机号 / 16 位订单号
NUM_RE = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")
# 噪声数字：连续 9 位以上；或 3 组以上用 - . 连接的号码（400-820-8820 / 138-0013-8000）；
# 或 3 组以上 4 位空格分组的卡号（6222 0202 0000 1234）。
# 命中后按同样长度填成空格再匹配，只影响匹配、不影响上下文原文。
MASK_RES = (
    re.compile(r"(?<!\d)\d{9,}(?!\d)"),
    re.compile(r"(?<![\d\-.])\d{2,5}(?:[\-.]\d{2,5}){2,}(?![\d\-.])"),
    re.compile(r"(?<!\d)\d{4}(?:[ \u3000]\d{4}){2,}(?!\d)"),
)
# 4 位年份（19xx / 20xx）与 8 位日期（20250915）都当干扰项排除
YEAR_RE = re.compile(r"^(?:19|20)\d{2}$")
DATE_RE = re.compile(r"^(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])$")
# 4~8 位字母数字混排码（如 A1B2C3），要求同时含字母和数字
ALNUM_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-Za-z]{4,8})(?![0-9A-Za-z])")
HAS_DIGIT_RE = re.compile(r"\d")
HAS_ALPHA_RE = re.compile(r"[A-Za-z]")
# 常见的「带数字但不是验证码」的英文/技术词，防误报
ALNUM_STOPWORDS = frozenset([
    "sha1", "sha256", "sha512", "md5", "base64", "utf8", "utf16", "ipv4", "ipv6",
    "x86", "x64", "smtp", "imap", "pop3", "http", "https", "www1", "www2", "v1", "v2",
])

TAG_RE = re.compile(r"<[^>]{0,200}>")
SCRIPT_STYLE_RE = re.compile(r"(?is)<\s*(?:script|style)\b.*?</\s*(?:script|style)\s*>")
BLOCK_TAG_RE = re.compile(
    r"(?i)<\s*/?\s*(?:br|p|div|tr|td|li|h[1-6]|table|blockquote|html|body|head|title)\b[^>]{0,120}>")
ENT_RE = re.compile(r"&(#?)([0-9a-zA-Z]+);")
ENT_NAMED = {
    "nbsp": " ", "amp": "&", "lt": "<", "gt": ">", "quot": '"', "apos": "'",
    "middot": ".", "mdash": "-", "ndash": "-", "hellip": "...", "ensp": " ",
}


def _fw_table():
    """全角 → 半角（数字/字母/冒号/括号），中文邮件里常是全角数字。"""
    src = "０１２３４５６７８９ＡＢＣＤＥＦＧＨＩＪＫＬＭＮＯＰＱＲＳＴＵＶＷＸＹＺａｂｃｄｅｆｇｈｉｊｋｌｍｎｏｐｑｒｓｔｕｖｗｘｙｚ：（）"
    dst = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz:()"
    return dict((ord(a), b) for a, b in zip(src, dst))


FW_TABLE = _fw_table()


# ---------------------------------------------------------------------------
# 基础工具：时间 / 日志 / 配置
# ---------------------------------------------------------------------------

def now():
    return datetime.datetime.now()


def ensure_dirs():
    """logs/ state/ outbox/ 一次建齐（幂等）。"""
    for d in (LOGS_DIR, STATE_DIR, MAIL_OUTBOX):
        d.mkdir(parents=True, exist_ok=True)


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


def log(msg):
    """追加写 {SCOUT_HOME}/logs/mail-{YYYYMMDD}.log，同时 print。"""
    line = "[%s] %s" % (now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line)
    if not LOG_ENABLED:
        return
    try:
        LOGS_DIR.mkdir(parents=True, exist_ok=True)
        path = LOGS_DIR / ("mail-%s.log" % now().strftime("%Y%m%d"))
        with path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def parse_env(path):
    """极简 .env 解析：KEY=VALUE，#/; 开头跳过，去掉成对引号，兼容 CRLF、丢弃行内注释。

    与 pipeline.py、smscode.py、三个 selfguard 脚本用同一份实现，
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
    for key, value in parse_env(HOME / ".env").items():
        if not os.environ.get(key):
            os.environ[key] = value


def env_str(key, default):
    v = os.environ.get(key, "")
    v = v.strip() if isinstance(v, str) else ""
    return v if v else default


def env_int(key, default):
    """整数配置：非法值告警并回默认；非正数一律回默认（0 不当「不限量」用）。

    与三个 selfguard 脚本、pipeline.py 同一口径 —— 免得 0 变成「取全部邮件」之类的意外语义。
    """
    raw = (os.environ.get(key, "") or "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        log("警告：%s=%s 不是整数，用默认值 %s" % (key, raw, default))
        return default
    return value if value > 0 else default


class Config(object):
    """运行配置（读环境变量；.env 已由 load_env() 灌入）。"""

    def __init__(self):
        self.host = env_str("MAIL_IMAP_HOST", "imap.qq.com")
        self.port = env_int("MAIL_IMAP_PORT", 993)
        self.user = env_str("MAIL_USER", "your-email@example.com")
        self.password = env_str("MAIL_PASS", "")          # 空 → 直接报错并给配置指引
        folders = env_str("MAIL_FOLDERS", "INBOX")
        self.folders = [f.strip() for f in folders.split(",") if f.strip()] or ["INBOX"]
        self.lookback_hours = env_int("MAIL_LOOKBACK_HOURS", 24)
        self.max_mails = env_int("MAIL_MAX", 50)


def imap_date(dt):
    """IMAP 日期格式 26-Sep-2026；月份名自己拼，避开 locale 坑。"""
    return "%02d-%s-%d" % (dt.day, MONTHS[dt.month - 1], dt.year)


def to_utc_naive(dt):
    """统一成 naive-UTC 便于比较；无时区信息的按本地时间原样看待。"""
    if dt is None or dt.tzinfo is None:
        return dt
    return dt.astimezone(datetime.timezone.utc).replace(tzinfo=None)


def fmt_mail_time(dt):
    if dt is None:
        return now().strftime("%Y-%m-%d %H:%M:%S")
    if dt.tzinfo is not None:
        dt = dt.astimezone()
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def msg_datetime(msg):
    raw = (msg.get("Date") or "").strip()
    if not raw:
        return None
    try:
        return email.utils.parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None


def cell(value, limit=140):
    """表格单元格：压空白、转义竖线、截断。"""
    s = re.sub(r"\s+", " ", str(value or "")).strip().replace("|", "\\|")
    if len(s) > limit:
        s = s[:limit - 1] + "…"
    return s


# ---------------------------------------------------------------------------
# MIME 解析：header 解码 / 正文解码 / HTML 剥标签
# ---------------------------------------------------------------------------

def decode_bytes(data, charset=None):
    """按 charset → utf-8 → gbk → gb18030 → latin-1 依次尝试解码。"""
    if data is None:
        return ""
    if isinstance(data, str):
        return data
    tried = []
    for cs in (charset, "utf-8", "gbk", "gb18030", "latin-1"):
        if not cs:
            continue
        key = cs.lower()
        if key in tried:
            continue
        tried.append(key)
        try:
            return data.decode(cs)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", "replace")


def decode_header_value(raw):
    """RFC2047 头解码（=?utf-8?B?...?=），charset 同样回退。"""
    if not raw:
        return ""
    try:
        chunks = email.header.decode_header(raw)
    except (TypeError, ValueError, email.errors.HeaderParseError):
        return str(raw).strip()
    out = []
    for data, charset in chunks:
        if isinstance(data, bytes):
            out.append(decode_bytes(data, charset))
        else:
            out.append(data)
    return "".join(out).strip()


def html_to_text(html):
    """剥标签 + 实体还原；块级标签换成换行，空白留给 normalize_text 压。"""
    text = html or ""
    text = SCRIPT_STYLE_RE.sub(" ", text)
    text = BLOCK_TAG_RE.sub("\n", text)
    text = TAG_RE.sub(" ", text)
    text = text.replace("&nbsp;", " ")

    def ent(m):
        name = m.group(2)
        if m.group(1) == "#":
            try:
                code = int(name, 16) if name[:1].lower() == "x" else int(name)
            except ValueError:
                return " "
            return chr(code) if 0 < code <= 0x10FFFF else " "
        return ENT_NAMED.get(name.lower(), m.group(0))

    return ENT_RE.sub(ent, text)


def extract_text(msg):
    """把一封邮件的 text/plain 与 text/html 全部取出，拼成一段可搜文本。"""
    plains = []
    htmls = []
    for part in msg.walk():
        ctype = (part.get_content_type() or "").lower()
        if ctype not in ("text/plain", "text/html"):
            continue
        if (part.get_content_disposition() or "").lower() == "attachment":
            continue
        raw = part.get_payload(decode=True)      # base64 / quoted-printable 都由 email 解掉
        if raw is None:
            fallback = part.get_payload()
            text = fallback if isinstance(fallback, str) else ""
        else:
            text = decode_bytes(raw, part.get_content_charset())
        if not text:
            continue
        if ctype == "text/html":
            htmls.append(html_to_text(text))
        else:
            plains.append(text)
    return "\n".join(plains + htmls)


def normalize_text(text):
    """全角转半角、压空白，保留换行（换行有助于上下文不串行）。"""
    text = (text or "").replace("\r\n", "\n").replace("\r", "\n")
    text = text.replace("\u3000", " ")
    text = text.translate(FW_TABLE)
    lines = []
    for line in text.split("\n"):
        line = re.sub(r"[ \t]+", " ", line).strip()
        if line:
            lines.append(line)
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# 抽码
# ---------------------------------------------------------------------------

def mask_noise(text):
    """把手机号 / 订单号 / 卡号一类的长数字按原长度替换成空格（偏移不变）。"""
    out = text
    for rx in MASK_RES:
        out = rx.sub(lambda m: " " * len(m.group(0)), out)
    return out


def find_codes(text):
    """在文本里找「关键词附近」的验证码，返回 [{"code":..., "context":...}]（可能为空）。"""
    norm = normalize_text(text)
    masked = mask_noise(norm)                    # 同长度：只在 masked 上匹配，上下文取 norm
    windows = []
    for m in KW_RE.finditer(masked):
        windows.append((max(0, m.start() - SEARCH_WINDOW),
                        min(len(masked), m.end() + SEARCH_WINDOW),
                        m.start(), m.end()))
    if not windows:
        return []

    found = []
    taken = set()

    def pick(code, start, end):
        """码必须落在某个关键词窗口里；上下文取「关键词 ±20 字」并覆盖码本身。"""
        if code in taken:
            return
        best = None
        for lo, hi, ks, ke in windows:
            if lo <= start and end <= hi:
                dist = min(abs(start - ke), abs(ks - end))
                if best is None or dist < best[0]:
                    best = (dist, ks, ke)
        if best is None:
            return
        taken.add(code)
        _, ks, ke = best
        lo = max(0, min(ks, start) - CONTEXT_PAD)
        hi = min(len(masked), max(ke, end) + CONTEXT_PAD)
        context = re.sub(r"\s+", " ", norm[lo:hi]).strip()
        found.append({"code": code, "context": context})

    for m in NUM_RE.finditer(masked):
        val = m.group(1)
        if YEAR_RE.match(val) or DATE_RE.match(val):
            continue                             # 19xx/20xx 年份、8 位日期当干扰
        pick(val, m.start(), m.end())

    for m in ALNUM_RE.finditer(masked):
        tok = m.group(1)
        if not HAS_DIGIT_RE.search(tok) or not HAS_ALPHA_RE.search(tok):
            continue                             # 必须字母数字混排
        if tok.lower() in ALNUM_STOPWORDS:
            continue
        pick(tok, m.start(), m.end())

    return found


# ---------------------------------------------------------------------------
# 去重状态
# ---------------------------------------------------------------------------

def load_seen():
    if not SEEN_FILE.exists():
        return []
    try:
        data = json.loads(SEEN_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        log("state/mail_seen.json 读不动，按空列表处理: %s" % SEEN_FILE)
        return []
    if isinstance(data, dict):
        seq = data.get("seen") or []
    elif isinstance(data, list):
        seq = data
    else:
        seq = []
    return [str(x) for x in seq if x]


def save_seen(seq):
    seq = seq[-SEEN_MAX:]                        # 超上限丢最老的
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True)
        obj = {"updated": now().strftime("%Y-%m-%d %H:%M:%S"),
               "count": len(seq),
               "seen": seq}
        tmp = SEEN_FILE.with_name(SEEN_FILE.name + ".tmp")
        tmp.write_text(json.dumps(obj, ensure_ascii=False), encoding="utf-8")
        os.replace(str(tmp), str(SEEN_FILE))     # 原子替换，避免半截文件
    except OSError as e:
        log("写 state/mail_seen.json 失败: %s" % e)


# ---------------------------------------------------------------------------
# IMAP（只读）
# ---------------------------------------------------------------------------

def fetch_raw(conn, uid):
    """取整封邮件：BODY.PEEK[] —— 只读，不会把邮件标成已读。"""
    try:
        typ, data = conn.uid("fetch", uid, "(BODY.PEEK[])")
    except imaplib.IMAP4.error as e:
        log("取信失败 uid=%s: %s" % (uid.decode("ascii", "replace"), e))
        return None
    if typ != "OK" or not data:
        log("取信返回异常 uid=%s: %s" % (uid.decode("ascii", "replace"), typ))
        return None
    for item in data:
        if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
            return item[1]
    return None


def uniq_contexts(codes, limit=3):
    out = []
    for c in codes:
        ctx = c["context"]
        if ctx and ctx not in out:
            out.append(ctx)
        if len(out) >= limit:
            break
    return out


def collect(conn, cfg, cutoff, seen_set):
    """遍历文件夹收码。返回 (rows, processed_keys, stats)。整个过程只读。"""
    rows = []
    processed = []                               # 处理过的（含无码邮件），避免下轮重扫
    stats = {"scanned": 0, "skipped": 0, "no_code": 0}
    for folder in cfg.folders:
        try:
            typ, data = conn.select(folder, readonly=True)
        except UnicodeEncodeError:
            log("跳过文件夹 %s：Python 3.6 的 imaplib 只认 ASCII 邮箱名，"
                "非 ASCII 请先在网页端改成英文名" % folder)
            continue
        except imaplib.IMAP4.error as e:
            log("跳过文件夹 %s（select 失败）: %s" % (folder, e))
            continue
        if typ != "OK":
            log("跳过文件夹 %s（select 返回 %s）: %s" % (folder, typ, data))
            continue
        try:
            typ, data = conn.uid("search", None, "SINCE", imap_date(cutoff))
        except imaplib.IMAP4.error as e:
            log("搜索失败 %s: %s" % (folder, e))
            continue
        if typ != "OK":
            log("搜索 %s 返回 %s" % (folder, typ))
            continue
        uids = data[0].split() if (data and data[0]) else []
        total = len(uids)
        uids = uids[-cfg.max_mails:]             # 只取最近 MAIL_MAX 封
        log("文件夹 %s：SINCE %s 命中 %d 封，本轮取最近 %d 封（readonly + BODY.PEEK）"
            % (folder, imap_date(cutoff), total, len(uids)))
        for uid in uids:
            stats["scanned"] += 1
            raw = fetch_raw(conn, uid)
            if raw is None:
                continue
            msg = email.message_from_bytes(raw)
            key = (msg.get("Message-ID") or "").strip()
            if not key:
                key = "uid:%s:%s" % (folder, uid.decode("ascii", "replace"))
            if key in seen_set:
                stats["skipped"] += 1
                continue
            dt = msg_datetime(msg)
            if dt is not None and to_utc_naive(dt) < cutoff:
                continue                         # SINCE 只精确到天，客户端再按小时过一遍
            processed.append(key)
            codes = find_codes(extract_text(msg))
            if not codes:
                stats["no_code"] += 1
                continue
            rows.append({
                "time": fmt_mail_time(dt),
                "sender": decode_header_value(msg.get("From")) or "(未知发件人)",
                "subject": decode_header_value(msg.get("Subject")) or "(无主题)",
                "codes": [c["code"] for c in codes],
                "context": " ｜ ".join(uniq_contexts(codes)),
                "folder": folder,
            })
    rows.sort(key=lambda r: r["time"], reverse=True)
    return rows, processed, stats


# ---------------------------------------------------------------------------
# 产出 / 通知
# ---------------------------------------------------------------------------

def write_codes_md(rows, when, hours):
    """追加写 {SCOUT_HOME}/outbox/_mail/{YYYY-MM-DD}/codes.md —— 不覆盖历史。"""
    path = MAIL_OUTBOX / when.strftime("%Y-%m-%d") / "codes.md"
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    if not path.exists():
        lines.append("# 邮箱验证码摘录（_mail）")
        lines.append("")
        lines.append("> QQ 邮箱 IMAP 只读摘取：不标记已读、不删除、不移动邮件。")
        lines.append("")
    lines.append("## 运行时间 %s（回看 %s 小时，新增 %d 条）"
                 % (when.strftime("%Y-%m-%d %H:%M:%S"), hours, len(rows)))
    lines.append("")
    lines.append("| 时间 | 发件人 | 主题 | 提取到的码 | 上下文 |")
    lines.append("|------|--------|------|-----------|--------|")
    for r in rows:
        lines.append("| %s | %s | %s | %s | %s |" % (
            cell(r["time"], 20), cell(r["sender"], 60), cell(r["subject"], 40),
            cell(", ".join(r["codes"]), 40), cell(r["context"], 160)))
    lines.append("")
    with path.open("a", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return path


def build_summary(rows, hours, when):
    lines = ["**邮箱验证码 · %s**" % when.strftime("%Y-%m-%d %H:%M:%S"),
             "新增 %d 条（回看 %s 小时）" % (len(rows), hours)]
    for r in rows[:10]:
        lines.append("> %s | %s | %s | `%s`" % (
            r["time"][11:], cell(r["sender"], 16), cell(r["subject"], 24),
            ", ".join(r["codes"])))
    if len(rows) > 10:
        lines.append("（还有 %d 条，见 outbox/_mail/）" % (len(rows) - 10))
    return "\n".join(lines)


def notify_pipeline(task, summary_md):
    """调同目录 pipeline.notify(task, summary_md)。没 webhook / import 失败都不许崩。"""
    try:
        if str(HOME) not in sys.path:
            sys.path.insert(0, str(HOME))
        import pipeline
    except Exception as e:
        log("未导入 pipeline（跳过推送，落盘不受影响）: %s" % str(e)[:160])
        return False
    try:
        try:
            pipeline.load_env()
        except Exception:
            pass
        fn = getattr(pipeline, "notify", None)
        if fn is None:
            log("pipeline.py 没有 notify()，跳过推送")
            return False
        try:
            fn(task, summary_md)
        except TypeError:
            fn(summary_md)                       # 兼容单参数签名
        log("已调用 pipeline.notify()")
        return True
    except Exception as e:
        log("推送失败（已忽略，落盘不受影响）: %s" % str(e)[:200])
        return False


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------

def run(args):
    ensure_dirs()
    load_env()
    cfg = Config()
    hours = args.hours if (args.hours and args.hours > 0) else cfg.lookback_hours
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(hours=hours)

    log("=== mailcode 开始（%s@%s:%s，文件夹 %s，回看 %s 小时，上限 %d 封） ==="
        % (cfg.user, cfg.host, cfg.port, ",".join(cfg.folders), hours, cfg.max_mails))

    if not cfg.password:
        log("MAIL_PASS 未配置：请在 %s 里加一行 MAIL_PASS=<QQ 邮箱 IMAP 授权码>（不是登录密码）"
            % (HOME / ".env"))
        log("授权码获取：QQ 邮箱 → 设置 → 账号 → 开启 IMAP/SMTP 服务 → 生成授权码（16 位）")
        return 2

    try:
        conn = imaplib.IMAP4_SSL(cfg.host, cfg.port)
    except (OSError, imaplib.IMAP4.error) as e:
        log("连接 %s:%s 失败: %s" % (cfg.host, cfg.port, e))
        return 3

    rc = 0
    try:
        try:
            conn.login(cfg.user, cfg.password)
        except imaplib.IMAP4.error as e:
            log("登录失败：QQ 邮箱需先在设置里开启 IMAP/SMTP 服务并生成授权码（不能用登录密码）")
            log("原始异常：%s" % e)
            return 2

        seen = load_seen()
        seen_set = set(seen)
        rows, processed, stats = collect(conn, cfg, cutoff, seen_set)

        if processed:
            merged = list(seen)
            merged_set = set(seen)
            for k in processed:
                if k not in merged_set:
                    merged.append(k)
                    merged_set.add(k)
            save_seen(merged)

        log("扫 %d 封，跳已处理 %d 封，无码 %d 封，新增含码 %d 封"
            % (stats["scanned"], stats["skipped"], stats["no_code"], len(rows)))

        if rows:
            when = now()
            path = write_codes_md(rows, when, hours)
            log("落盘: %s" % path)
            for r in rows:
                log("  + %s | %s | %s | %s" % (r["time"], r["sender"][:24], r["subject"][:30],
                                               ", ".join(r["codes"])))
            if args.no_notify:
                log("--no-notify：跳过推送")
            else:
                notify_pipeline(TASK_NAME, build_summary(rows, hours, when))
        else:
            log("0 新增含码邮件（不算进度：不写 outbox、不发通知）")
    finally:
        try:
            conn.logout()
        except Exception:
            pass
    log("=== mailcode 结束 ===")
    return rc


# ---------------------------------------------------------------------------
# --selftest：离线自测（不联网、不落盘）
# ---------------------------------------------------------------------------

SELFTEST_CASES = [
    {
        "name": "utf-8 纯文本 · 码在关键词后",
        "subject": "【登录提醒】本次验证码 683921",
        "subtype": "plain", "charset": "utf-8",
        "body": "您正在登录，本次验证码是 683921，5 分钟内有效。若非本人操作请忽略本邮件。",
        "expect": ["683921"], "forbid": [],
    },
    {
        "name": "html 版 · 标签与实体干扰",
        "subject": "Your verification code",
        "subtype": "html", "charset": "utf-8",
        "body": ("<html><body><p>Hello,</p><p>Your verification code is "
                 "<b>778899</b>.&nbsp;It expires in 5 minutes.</p>"
                 "<style>.x{color:#ffffff}</style></body></html>"),
        "expect": ["778899"], "forbid": [],
    },
    {
        "name": "GBK 编码 · base64 正文",
        "subject": "校验码通知",
        "subtype": "plain", "charset": "gbk",
        "body": "您的校验码为 654321，请勿泄露给他人。",
        "expect": ["654321"], "forbid": [],
    },
    {
        "name": "干扰项 · 订单号 / 手机号 / 年份 / 8 位日期",
        "subject": "订单验证码",
        "subtype": "plain", "charset": "utf-8",
        "body": ("订单号 2025091512345678，手机号 13800138000，卡号 6222 0202 0000 1234，"
                 "提交时间 2025-09-15 10:20，客服电话 400-820-8820。"
                 "您的验证码是 483920，10 分钟内有效。"),
        "expect": ["483920"],
        "forbid": ["20250915", "2025091512345678", "13800138000", "1380013", "6222",
                   "0202", "0000", "1234", "2025", "4008208820", "8820", "0202 0000"],
    },
    {
        "name": "字母数字混排码",
        "subject": "动态码",
        "subtype": "plain", "charset": "utf-8",
        "body": "动态码：A1B2C3，请在页面内输入，请勿转告他人。",
        "expect": ["A1B2C3"], "forbid": [],
    },
    {
        "name": "码在关键词之前 · 英文 OTP",
        "subject": "Your OTP",
        "subtype": "plain", "charset": "utf-8",
        "body": "267138 is your OTP. Do not share it with anyone.",
        "expect": ["267138"], "forbid": [],
    },
]


def build_sample(case):
    """按用例造一封真实 MIME 邮件（含 header 编码），再序列化成 bytes 走完整解析链。"""
    msg = email.mime.text.MIMEText(case["body"], case.get("subtype", "plain"),
                                   case.get("charset", "utf-8"))
    msg["From"] = "QQ Security <security@qq.com>"
    msg["To"] = "your-email@example.com"
    msg["Subject"] = email.header.Header(case["subject"], "utf-8")
    msg["Date"] = email.utils.formatdate(localtime=True)
    msg["Message-ID"] = email.utils.make_msgid()
    return msg.as_bytes()


def selftest():
    global LOG_ENABLED
    LOG_ENABLED = False                          # 自测不落盘
    print("== mailcode --selftest（离线：不联网、不读写 SCOUT_HOME）==")
    print("   链路：造 MIME bytes → message_from_bytes → 正文解码 → 关键词窗口抽码")
    print("")
    failed = 0
    for i, case in enumerate(SELFTEST_CASES, 1):
        msg = email.message_from_bytes(build_sample(case))
        subject = decode_header_value(msg.get("Subject"))
        found = find_codes(extract_text(msg))
        codes = [c["code"] for c in found]
        problems = []
        for want in case["expect"]:
            if want not in codes:
                problems.append("缺少期望码 %s" % want)
        for bad in case["forbid"]:
            if bad in codes:
                problems.append("误报 %s" % bad)
        ok = not problems
        if not ok:
            failed += 1
        print("[%s] %d. %s" % ("PASS" if ok else "FAIL", i, case["name"]))
        print("       主题解码: %s" % subject)
        print("       抽出(%d): %s" % (len(codes), ", ".join(codes) if codes else "（无）"))
        for c in found:
            print("       - %s ← %s" % (c["code"], c["context"]))
        if problems:
            print("       问题: %s" % "；".join(problems))
        print("")
    total = len(SELFTEST_CASES)
    print("== 自测结果：%d/%d 通过 ==" % (total - failed, total))
    if failed:
        print("    （抽码规则改动后请先跑通自测再上服务器）")
    return 1 if failed else 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv=None):
    ap = argparse.ArgumentParser(description="QQ 邮箱 IMAP 验证码提取（只读，不打扰）")
    ap.add_argument("--hours", type=int, default=0,
                    help="覆盖回看小时数（默认 MAIL_LOOKBACK_HOURS=24）")
    ap.add_argument("--no-notify", action="store_true",
                    help="只落盘，不调用 pipeline.notify 推送")
    ap.add_argument("--selftest", action="store_true",
                    help="离线自测解析/抽码逻辑（不联网、不落盘）")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
