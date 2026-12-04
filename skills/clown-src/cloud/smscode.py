#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""smscode —— 短信验证码直收接口（手机短信转发器 → 本机，经 nginx 443 反代）

设计
  * 只监听 127.0.0.1（不直接暴露公网）；外部访问走站点已有的 HTTPS：
        https://<站点>/sms-<随机路径>/?token=<随机token>
  * 只接受 POST，且必须带对 token（URL 参数 / 请求体 / X-Token 头任一）
  * 收到的短信只做「抽验证码」，**不保存原文**：落盘仅存 码 + 短上下文（各 40 字内）
  * 抽到码 → 追加写 {SCOUT_HOME}/outbox/_sms/{日期}/codes.md + 覆盖 latest.md → 推钉钉
  * 限速：同一来源 IP 每分钟最多 SMS_RATE_LIMIT 次（默认 30）；请求体上限 16KB
    —— 配额只被「token 正确的请求」消耗：错 token 先吃 403，不会把正常手机转发器的额度挤掉
    （校验顺序：白名单 → 体积 → token → 限速）

配置（{SCOUT_HOME}/.env）
    SMS_TOKEN=<必填，否则服务拒绝启动>
    SMS_PORT=19080
    SMS_RATE_LIMIT=30
    SMS_ALLOW_IPS=            # 可选：逗号分隔 CIDR，非空时只接受这些来源

用法
    python3 smscode.py                # systemd 常驻（Type=simple）
    python3 smscode.py --selftest     # 离线自测抽码逻辑
"""
import argparse
import datetime
import json
import os
import pathlib
import re
import sys
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

SCOUT_HOME = pathlib.Path(os.environ.get("SCOUT_HOME", "/opt/src-scout"))
OUTBOX = SCOUT_HOME / "outbox" / "_sms"
LOG_DIR = SCOUT_HOME / "logs"

MAX_BODY = 16 * 1024

KEYWORDS = ["验证码", "校验码", "动态码", "验证码为", "验证码是", "verification code", "otp", "code"]
DIGIT_RE = re.compile(r"(?<!\d)(\d{4,8})(?!\d)")
# 字母数字混排：只允许在「同一个连续字母数字串」内同时含数字和字母（避免 SubId：0 这种跨标点误匹配）
ALNUM_RE = re.compile(r"(?<![0-9A-Za-z])((?=[0-9A-Za-z]{4,8}(?![0-9A-Za-z]))(?=[0-9A-Za-z]*\d)(?=[0-9A-Za-z]*[A-Za-z])[0-9A-Za-z]{4,8})(?![0-9A-Za-z])")
# 转发器/短信元数据里的常见词，永远不当码（SIM1、SubId、IMSI 之类）
STOPWORDS = {
    "sim", "sim1", "sim2", "subid", "imsi", "imei", "iccid", "slot", "sms",
    "http", "https", "utf8", "text", "null", "none", "true", "false",
    "simid", "cardid", "sub_id", "android", "iphone", "mobile",
}
YEAR_RE = re.compile(r"^(19|20)\d{2}$")
PHONE_RE = re.compile(r"1[3-9]\d{9}")
# 带分隔符的长数字串：客服热线（400-820-8820）、银行卡（6222 0202 0000 1234）、订单号等
SEPARATED_DIGITS_RE = re.compile(r"\b\d{3,4}(?:[- ]\d{3,4}){2,}\b|\d{4,}(?:[- ]\d{4,})+")

_rate_lock = threading.Lock()
_rate_state = {}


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


def log(msg):
    line = "[%s] %s" % (now().strftime("%Y-%m-%d %H:%M:%S"), msg)
    print(line)
    try:
        LOG_DIR.mkdir(parents=True, exist_ok=True)
        with open(LOG_DIR / ("sms-%s.log" % now().strftime("%Y%m%d")), "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def parse_env(path):
    """极简 .env 解析：KEY=VALUE，#/; 开头跳过，去掉成对引号，兼容 CRLF、丢弃行内注释。

    与 pipeline.py、mailcode.py、三个 selfguard 脚本用同一份实现，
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
    """整数配置：非法值告警并回默认；非正数一律回默认（0 不当「不限速」用）。

    与三个 selfguard 脚本、pipeline.py 同一口径 —— 限速 0 在 rate_ok() 里等于「全拒」，必须回默认。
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


def env_list(key):
    return [x.strip() for x in (os.environ.get(key, "") or "").split(",") if x.strip()]


# ---------------------------------------------------------------- 抽码

def extract_codes(text):
    """返回 [(code, context), ...]；只看关键词附近的 4-8 位数字/字母数字混排"""
    if not text:
        return []
    # 先把手机号、客服热线、卡号「打码」，避免误抽
    safe = PHONE_RE.sub(lambda m: " " * len(m.group(0)), text)
    safe = SEPARATED_DIGITS_RE.sub(lambda m: " " * len(m.group(0)), safe)

    digit_hits = []   # 纯数字候选（短信验证码绝大多数是这种）
    alnum_hits = []   # 字母数字混排候选（只有在没有纯数字候选时才用）
    seen = set()
    lowered = safe.lower()
    for kw in KEYWORDS:
        k = kw.lower()
        start = 0
        while True:
            i = lowered.find(k, start)
            if i < 0:
                break
            start = i + len(k)
            lo = max(0, i - 40)
            hi = min(len(safe), i + len(k) + 40)
            window = safe[lo:hi]
            ctx = safe[max(0, i - 20):min(len(safe), i + len(k) + 20)].strip()
            for m in DIGIT_RE.finditer(window):
                code = m.group(1)
                if YEAR_RE.match(code):
                    continue
                if len(code) == 8 and code[:2] in ("19", "20"):
                    continue
                key = code.upper()
                if key in seen:
                    continue
                seen.add(key)
                digit_hits.append((code, ctx[:80]))
            for m in ALNUM_RE.finditer(window):
                code = m.group(1)
                if code.isdigit():
                    continue
                if code.lower() in STOPWORDS:
                    continue
                if sum(ch.isdigit() for ch in code) < 2:   # SIM1 这种只有 1 位数字的不要
                    continue
                key = code.upper()
                if key in seen:
                    continue
                seen.add(key)
                alnum_hits.append((code, ctx[:80]))
    return digit_hits if digit_hits else alnum_hits


def deep_text(obj, depth=0):
    """从任意 JSON 结构里捞出所有字符串（短信转发器的字段名五花八门）"""
    if depth > 4:
        return []
    out = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(deep_text(v, depth + 1))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(deep_text(v, depth + 1))
    return out


# ---------------------------------------------------------------- 落盘 / 通知

def write_codes(rows, source):
    day = now().strftime("%Y-%m-%d")
    out_dir = OUTBOX / day
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "codes.md"
    if not path.exists():
        path.write_text("# 短信验证码直收（_sms）\n\n"
                        "> 由手机短信转发器 POST 到本机接口；只存抽出的码与短上下文，不存原文。\n\n"
                        "| 时间 | 来源 | 提取到的码 | 上下文 |\n"
                        "|------|------|-----------|--------|\n", encoding="utf-8")
    with open(str(path), "a", encoding="utf-8") as f:
        for t, code, ctx in rows:
            f.write("| %s | %s | `%s` | %s |\n" % (t, source[:24], code, ctx.replace("|", "/")[:60]))
    latest = OUTBOX / "latest.md"
    latest.write_text("# 最近一条短信验证码\n\n- 时间：%s\n- 来源：%s\n- 码：`%s`\n- 上下文：%s\n"
                      % (rows[-1][0], source, rows[-1][1], rows[-1][2]), encoding="utf-8")
    return path


def notify_codes(codes, source, ctx):
    try:
        if str(SCOUT_HOME) not in sys.path:
            sys.path.insert(0, str(SCOUT_HOME))
        import pipeline
        pipeline.load_env()
        lines = ["**短信验证码 · %s**" % now().strftime("%H:%M:%S"),
                 "来源：%s" % source, ""]
        for c in codes:
            lines.append("> **`%s`**  %s" % (c, ctx.replace("\n", " ")[:40]))
        pipeline.notify("smscode", "\n".join(lines))
    except Exception as e:  # noqa: BLE001
        log("推送失败（不影响落盘）：%s" % str(e)[:160])


# ---------------------------------------------------------------- HTTP

def client_ip(handler):
    real = handler.headers.get("X-Real-IP") or handler.headers.get("X-Forwarded-For")
    if real:
        return real.split(",")[0].strip()
    return handler.client_address[0]


def rate_ok(ip, limit):
    with _rate_lock:
        bucket = _rate_state.setdefault(ip, [])
        cutoff = now() - datetime.timedelta(minutes=1)
        bucket[:] = [t for t in bucket if t > cutoff]
        if len(bucket) >= limit:
            return False
        bucket.append(now())
        return True


def ip_allowed(ip, allow):
    if not allow:
        return True
    import ipaddress
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    for r in allow:
        try:
            if addr in ipaddress.ip_network(r, strict=False):
                return True
        except ValueError:
            continue
    return False


class Handler(BaseHTTPRequestHandler):
    server_version = "src-scout-sms/1.0"

    def _reply(self, code, text):
        body = (text + "\n").encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):  # 默认会打到 stderr，改成走我们自己的日志
        return

    def do_GET(self):
        self._reply(405, "POST only")

    def do_POST(self):
        token = os.environ.get("SMS_TOKEN", "")
        ip = client_ip(self)
        limit = env_int("SMS_RATE_LIMIT", 30)
        allow = env_list("SMS_ALLOW_IPS")

        if not ip_allowed(ip, allow):
            log("拒绝（来源不在白名单）: %s" % ip)
            self._reply(403, "forbidden")
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            self._reply(413, "body too large")
            return
        raw = self.rfile.read(length) if length else b""
        body = raw.decode("utf-8", errors="ignore")

        # token 三处任一：URL 参数 / 请求头 / 请求体字段
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        given = (qs.get("token", [""])[0]
                 or self.headers.get("X-Token", "")
                 or "")
        source = "sms-forwarder"
        texts = []
        if body.strip().startswith("{"):
            try:
                obj = json.loads(body)
                given = given or str(obj.get("token", ""))
                source = str(obj.get("from") or obj.get("sender") or obj.get("phone") or source)[:40]
                # 优先只取"正文"字段：避免把发件号码/标题里的数字当成码
                preferred = []
                if isinstance(obj, dict):
                    for k in ("content", "msg", "message", "text", "sms", "body",
                              "smsContent", "content_text"):
                        v = obj.get(k)
                        if isinstance(v, str) and v.strip():
                            preferred.append(v)
                texts = preferred if preferred else deep_text(obj)
                # 只记字段名（不记内容），方便对转发器模板
                if isinstance(obj, dict):
                    log("JSON 字段: %s%s" % (",".join(sorted(str(k) for k in obj.keys()))[:180],
                                           "（命中正文字段）" if preferred else "（无正文字段，退化为全字段扫描）"))
            except ValueError:
                texts = [body]
        else:
            form = urllib.parse.parse_qs(body)
            given = given or (form.get("token", [""])[0])
            source = (form.get("from", [""])[0] or source)[:40]
            texts = [v for v in form.values() for v in v] or [body]

        if not token or given != token:
            log("拒绝（token 不符）: %s" % ip)
            self._reply(403, "forbidden")
            return

        # 限速放在 token 之后：错 token 不消耗配额，免得有人拿错 token 刷请求把手机转发器的
        # 额度挤掉——那会直接导致真正的验证码收不到（来源白名单仍是最前面那道闸）。
        if not rate_ok(ip, limit):
            log("拒绝（超过限速 %s/min）: %s" % (limit, ip))
            self._reply(429, "too many requests")
            return

        if (os.environ.get("SMS_DEBUG", "") or "").strip() == "1":
            log("DEBUG 到达字段（各前 100 字）: %s" % " || ".join(
                t.replace("\n", " ")[:100] for t in texts))

        # 逐字段抽码（窗口不跨字段），再按码去重——避免"发件号码+正文"拼接后互相污染
        codes, seen_codes = [], set()
        for t in texts:
            for c, ctx in extract_codes(t):
                if c.upper() not in seen_codes:
                    seen_codes.add(c.upper())
                    codes.append((c, ctx))
        if not codes:
            log("收到短信但没抽到码（来源 %s，字段数 %d）" % (ip, len(texts)))
            self._reply(200, "no code found")
            return

        t = now().strftime("%Y-%m-%d %H:%M:%S")
        ctx = codes[0][1]
        path = write_codes([(t, c, ctx) for c, ctx in codes], source)
        log("抽到码 %s（来源 %s，来自 IP %s）→ %s" % (
            ", ".join(c for c, _ in codes), source, ip, path.name))
        notify_codes([c for c, _ in codes], source, ctx)
        self._reply(200, "ok: " + ", ".join(c for c, _ in codes))


def selftest():
    samples = [
        ("【某某科技】您的验证码为 483920，5分钟内有效。", ["483920"]),
        ("验证码 A1B2C3，请勿泄露。客服 400-820-8820", ["A1B2C3"]),
        ("Your verification code is 267138. Do not share it.", ["267138"]),
        ("【XX】尾号1234的卡于2026年09月15日消费100元", []),
        # 真实转发器模板里的元数据干扰（SIM1_/SubId：0），只应抽到 123456
        ("验证码123456\nSIM1_\nSubId：0", ["123456"]),
        ("您的手机号 13812345678 已绑定，验证码 778899", ["778899"]),
        ("尊敬的用户，2020 年度账单已生成", []),
    ]
    ok = 0
    for text, expect in samples:
        got = [c for c, _ in extract_codes(text)]
        good = set(got) == set(expect)
        ok += 1 if good else 0
        print("[%s] %s → %s（期望 %s）" % ("PASS" if good else "FAIL", text[:34], got, expect))
    print("\n自测结果：%d/%d 通过" % (ok, len(samples)))
    return 0 if ok == len(samples) else 1


def main(argv):
    ap = argparse.ArgumentParser(description="smscode：短信验证码直收接口")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args(argv)
    if args.selftest:
        return selftest()

    load_env()
    token = os.environ.get("SMS_TOKEN", "").strip()
    if not token:
        log("SMS_TOKEN 未配置，拒绝启动（请在 .env 里设置）")
        return 2
    port = env_int("SMS_PORT", 19080)
    srv = HTTPServer(("127.0.0.1", port), Handler)
    log("smscode 已启动：监听 127.0.0.1:%d（外部经 nginx 443 反代，需 token + 随机路径）" % port)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
