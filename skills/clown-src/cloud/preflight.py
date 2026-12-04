#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""preflight.py — 上传 .env 之前的本地自检（只读：不联网、不建目录、不写任何文件）。

用途
    先在本机跑一遍，看清楚两件事：
      ① 按现在这份 .env，bootstrap.sh 会启用哪些 timer / service（清空某个键就等于关掉对应模块）；
      ② 哪些值是「白填的」—— 键名拼错、数值填成 0 / 负数 / 非整数、路径写错，脚本都不会报错，
         只会静默改用默认值或软失败退出 0，timer 看起来一切正常，而你从此收不到告警。
    所以把这些问题挡在上传之前，比上了服务器再对着 journalctl 猜便宜得多。
    本脚本只读「被检查的 .env」与「同目录的 .env.example」，不读也不改服务器上的任何东西。

配置
    --env PATH   要检查的 .env。默认 {SCOUT_HOME}/.env（SCOUT_HOME 未设置时用本脚本所在目录下的 .env）。
    --no-color   关闭 ANSI 颜色（默认按 stdout 是否终端自动判断；环境里有 NO_COLOR 也会关）。
    --local      本机预检：跳过「路径是否存在」的判定，只做格式检查与启用表
                 （.env 里写的 /var/www/… 是本机路径吗？当然不是，所以本机模式不该报错）。
    .env.example 与本脚本同目录（scripts/.env.example）：它同时是「已知键名」与「默认值」的来源。
                 已知键名不写死在本文件里，否则 .env.example 新增键以后这里会误报「未知键」。

检查项
    1. 未知键（大概率是拼写错误）：不在 .env.example 里的键，并给出最相近的已知键。
    2. 数值键：必须为正整数；BRUTE_MAX_WORDS 额外允许 0（0 = 全量词表）。
    3. 开关类键：SMS_DEBUG / SELFGUARD_LOGIN_ALERT 只认 0 / 1（后者也兼容 false / no）。
    4. 路径 / 主机名 / 端口：SELFGUARD_WEBROOT、SELFGUARD_ACCESSLOG、BRUTE_WORDLIST、INTEL_DIR、MAIL_IMAP_HOST、SMS_PORT。
    5. 启用表：完全按 scripts/bootstrap.sh 的判定口径
       （对 .env 原文 grep -E '^[[:space:]]*(export[[:space:]]+)?键名=.+'），列出 bootstrap 之后哪些单元是活的。
    6. 交叉检查：selfguard 半残、只落盘不推送、登录告警没有推送渠道。
    7. 机密卫生（.env 里填了 MAIL_PASS / SMS_TOKEN 时提醒）与 .env 写法提示（CRLF / 行内注释 / export 前缀）。
    说明：路径类检查默认按「在服务器上」的口径判断；只是在本机看配置就加 --local，
          此时跳过存在性判定，只做格式与启用判定（服务器上的 /var/www/… 本机当然没有）。

退出码
    0 = 没有 [错误]（有 [警告] 也算 0：警告不影响启用结果）
    1 = 至少一个 [错误]（会发生「模块静默失效」这类事，先修再上传）
    2 = 跑不起来（.env 不存在或读不出来）

用法
    python3 preflight.py                          # 检查 {SCOUT_HOME}/.env（SCOUT_HOME 未设置则用 ./.env）
    python3 preflight.py --env ./my.env           # 检查指定文件（本地预检常用）
    python3 preflight.py --env ./my.env --local   # 本机预检：跳过路径存在性判定（服务器路径本机没有）
    python3 preflight.py --no-color               # 关掉颜色（重定向到文件时本来就自动关）

只读保证：本脚本不 mkdir、不写 state/logs/outbox、不发任何网络请求。
"""

import argparse
import difflib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
EXAMPLE_ENV = os.path.join(HERE, ".env.example")


def resolve_example_env():
    """.env.example 在哪：先看脚本同目录（本地仓库用法），再看 {SCOUT_HOME}/.env.example。

    bootstrap.sh 会把模板一并装到 {SCOUT_HOME}，否则在服务器上跑本脚本就没有「已知键」表，
    键名拼错这类问题查不出来（而那正是最容易犯的错）。
    """
    here = os.path.join(HERE, ".env.example")
    if os.path.isfile(here):
        return here
    home = os.environ.get("SCOUT_HOME") or ""
    if home:
        alt = os.path.join(home, ".env.example")
        if os.path.isfile(alt):
            return alt
    return here   # 都没有时保持原值，由调用方按「读不到」提示

COLORS = {"OK": "\033[32m", "警告": "\033[33m", "错误": "\033[31m", "提示": "\033[36m"}
RESET = "\033[0m"

LOCAL_MODE = False   # --local：本机预检，跳过路径存在性判定（由 main() 设置）

# 数值键：(键名, 这个键管什么, 是否额外允许 0)。
# 口径来自 pipeline.py 的 env_int()：非整数 → 打印 [warn] 回默认；非正数 → 一律回默认（0 不当「关掉某阶段」用）。
NUMERIC_KEYS = (
    ("MAX_RECON_HOSTS", "每轮最多侦察几个新 host", False),
    ("MAX_JS_FILES", "每个 host 最多抓几个 JS 文件", False),
    ("MAX_JS_BYTES", "单个 JS 文件字节上限", False),
    ("MAX_JS_CHECK", "每轮 JS / 构建号巡检的 host 数", False),
    ("BRUTE_RL", "dnsx 主动枚举的限速（每秒查询数）", False),
    ("SMS_PORT", "短信直收服务监听端口", False),
    ("SMS_RATE_LIMIT", "同一来源 IP 每分钟的请求上限", False),
    ("MAIL_IMAP_PORT", "IMAP 端口", False),
    ("MAIL_LOOKBACK_HOURS", "邮件回看小时数", False),
    ("MAIL_MAX", "每次最多取几封邮件", False),
    ("SELFGUARD_LOG_WINDOW_MIN", "访问日志统计窗口（分钟）", False),
    ("SELFGUARD_LOGIN_THRESHOLD", "登录失败次数阈值", False),
    ("SELFGUARD_404_THRESHOLD", "404 次数阈值", False),
    ("SELFGUARD_LOGIN_WINDOW_MIN", "登录告警每次回看的分钟数", False),
    ("BRUTE_MAX_WORDS", "词表只取前 N 行", True),          # 0 = 全量词表，是文档写明的合法值
)

# bootstrap.sh 判定「这个键算不算已配置」时用的键 → 对应被启用的单元。
# 这些键一空，对应模块就整个消失（不是「跑起来但没数据」），所以要单独成表讲清楚。
GATE_UNITS = {
    "SELFGUARD_WEBROOT": "src-scout-selfguard.timer / src-scout-login.timer",
    "SELFGUARD_ACCESSLOG": "src-scout-selfguard.timer / src-scout-login.timer",
    "MAIL_PASS": "src-scout-mail.timer",
    "SMS_TOKEN": "src-scout-smscode.service",
}

# 「写成了引号里的空串」时各键的后果（bootstrap 会启用单元，但模块其实空跑）。
EMPTY_QUOTED_RISK = {
    "SELFGUARD_WEBROOT": "selfguard-files.py 打印原因后退出 0（软失败）：文件基线永远建不起来，网站被改你收不到告警",
    "SELFGUARD_ACCESSLOG": "selfguard-logs.py / selfguard-login.py 回落到默认日志路径 /www/wwwlogs/your-server.example.com.log（本项目老大博客站点日志）；面板站点的日志不在那里 → 空跑",
    "MAIL_PASS": "mailcode.py 没有授权码连不上 IMAP，timer 每 2 分钟失败一次（failed unit）—— 正是 bootstrap.sh 想避免的事",
    "SMS_TOKEN": "smscode.py 没有 token 起不来，常驻服务会一直失败",
}

# 进程环境里出现这些键时提示一句：脚本是「非空的进程环境变量优先，.env 只补缺」，两者不是一回事。
WATCH_KEYS = tuple([k for k, _d, _z in NUMERIC_KEYS] + list(GATE_UNITS) +
                   ["WECOM_WEBHOOK", "DINGTALK_WEBHOOK", "SMS_DEBUG", "SELFGUARD_LOGIN_ALERT"])

HOSTNAME_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")


def parse_env(path):
    """极简 .env 解析：KEY=VALUE，#/; 开头跳过，去掉成对引号，兼容 CRLF、丢弃行内注释。

    与 pipeline.py / mailcode.py / smscode.py / 三个 selfguard 脚本用同一份实现（逐字一致），
    免得同一个 .env 被本脚本读成一种结果、被真正干活的脚本读成另一种。读失败按「没有配置」处理，不抛异常。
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


def read_raw(path):
    """按原文读入（保留 CRLF）：bootstrap.sh 的 grep 判定与写法提示都要看原文。

    newline="" = 不做换行归一，否则 CRLF 与「= 后面有内容」的判定会和服务器上的 grep 不一致。
    """
    try:
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
            return fh.read()
    except (OSError, IOError):
        return None


def emit(text):
    """写 stdout；LANG=C 等 ascii 环境下退化为替换字符，绝不因为输出编码而崩。"""
    try:
        sys.stdout.write(text + "\n")
    except UnicodeEncodeError:
        sys.stdout.write(text.encode("ascii", "replace").decode("ascii") + "\n")


def pad(text, width):
    """按终端显示宽度补空格（中日韩字符算 2 列）：%-Ns 按字符数补，中文列会串行。"""
    shown = 0
    for ch in text:
        shown += 2 if ord(ch) >= 0x2E80 else 1
    return text + " " * max(0, width - shown)


class Report(object):
    """逐行输出 + 统计 [错误]/[警告] 数量；消息里的换行会缩进对齐，方便扫读。"""

    def __init__(self):
        self.errors = 0
        self.warnings = 0
        self.color = False

    def line(self, level, text):
        if level == "错误":
            self.errors += 1
        elif level == "警告":
            self.warnings += 1
        parts = text.split("\n")
        tag = "[" + level + "]"
        if self.color and level in COLORS:
            tag = COLORS[level] + tag + RESET
        emit("  " + tag + " " + parts[0])
        for extra in parts[1:]:
            emit("        " + extra)

    def ok(self, text):
        self.line("OK", text)

    def warn(self, text):
        self.line("警告", text)

    def err(self, text):
        self.line("错误", text)

    def note(self, text):
        self.line("提示", text)

    def mark(self):
        """记下当前计数，用来判断「这一节有没有出问题」——没出问题才打 [OK] 汇总行。"""
        return (self.errors, self.warnings)

    def since(self, mark):
        return (self.errors - mark[0], self.warnings - mark[1])


def section(title):
    emit("")
    emit("== " + title + " ==")


def raw_has_value(raw_text, key):
    """bootstrap.sh 的口径：对 .env 原文 grep -E '^[[:space:]]*(export[[:space:]]+)?键名=.+'。

    `.` 能匹配 \\r，所以 `KEY=` 后面紧跟 CRLF 也算「有值」—— 与服务器上的 GNU grep 行为一致，
    这里不「修好」它，否则本表就和 bootstrap.sh 实际做的事对不上。
    """
    if not raw_text:
        return False
    pattern = r"^[ \t]*(?:export[ \t]+)?" + re.escape(key) + r"=.+"
    return re.search(pattern, raw_text, re.MULTILINE) is not None


def is_on_switch(value, default="1"):
    """SELFGUARD_LOGIN_ALERT 的判定，照抄 selfguard-login.py 第 285 行。"""
    return (value if value else default).strip() not in ("0", "false", "no")


def has_inline_comment(raw_text):
    """原文里有没有「未加引号的值 + 空白 + #」这种行内注释（parse_env 会把它丢掉，照它的口径找）。"""
    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if "=" not in stripped:
            continue
        value = stripped.split("=", 1)[1].strip()
        if value[:1] in ("'", '"'):
            continue
        if re.search(r"\s+#", value):
            return True
    return False


def check_file_section(rep, env_path, env, raw_text, example_keys):
    """第 0 节：文件能不能跑、解析出了什么、有没有会让人意外的写法。"""
    section("0. 检查对象")
    rep.ok("被检查的 .env：%s" % env_path)
    if example_keys:
        rep.ok("已知键 / 默认值来源：%s（%d 个已知键）" % (EXAMPLE_ENV, len(example_keys)))
    else:
        rep.warn("读不到 .env.example（找过 %s，以及 {SCOUT_HOME}/.env.example）：跳过「未知键」检查，也无法引用默认值。\n"
                 "后果：键名拼错这类问题这次查不出来（本脚本不硬编码键名表，就是为了跟着它走）。\n"
                 "修法：本地从仓库里跑（scripts/.env.example 与 preflight.py 同目录）；服务器上重跑一次 bootstrap.sh，"
                 "它会把模板装到 {SCOUT_HOME}/.env.example。" % EXAMPLE_ENV)
    rep.ok("解析出 %d 个有效键" % len(env))

    # 写法提示：只提示一次，且尽量短 —— 这三样都会让「看 .env 的人」与「读 .env 的脚本」理解不一致。
    kinds = []
    if raw_text and "\r\n" in raw_text:
        kinds.append("CRLF 行尾")
    if raw_text and has_inline_comment(raw_text):
        kinds.append("值后面的行内注释")
    if raw_text and re.search(r"^\s*export\s+\w+=", raw_text, re.MULTILINE):
        kinds.append("export 前缀")
    if kinds:
        rep.note("这份 .env 用了这些写法：%s —— 都按项目统一口径解析（CRLF 与「空白+#」之后的注释会被去掉，"
                 "值里真要带 # 就用引号），不影响下面的结论。" % "、".join(kinds))

    shadowed = [k for k in WATCH_KEYS if (os.environ.get(k) or "").strip()]
    if shadowed:
        rep.note("当前进程环境里也设了：%s。脚本取值是「非空的进程环境变量优先，.env 只补缺」——"
                 "在 shell 里 export 不会写进 .env，bootstrap.sh 的启用判定只读 .env 原文。" % "、".join(sorted(shadowed)))


def check_unknown_keys(rep, env, example_keys):
    """第 1 节：不在 .env.example 里的键。它们不会被任何脚本读到（键名区分大小写、不做模糊匹配）。"""
    section("1. 未知键（拼写）")
    if not example_keys:
        rep.warn("没有 .env.example 做基准，本节跳过（见上一节）。")
        return
    unknown = [k for k in sorted(env.keys()) if k not in example_keys]
    if not unknown:
        rep.ok("所有键都能在 .env.example 里找到，没有拼错的键。")
        return
    upper_to_real = {}
    for key in example_keys:
        upper_to_real.setdefault(key.upper(), key)
    for key in unknown:
        fixed = upper_to_real.get(key.upper())
        if fixed:
            tips = "大小写不同：真正的键名是 %s。脚本按原样读键名（不做大小写归一），这个键等于没配。" % fixed
        else:
            close = difflib.get_close_matches(key.upper(), sorted(upper_to_real.keys()), n=3, cutoff=0.75)
            if close:
                tips = "最相近的已知键：%s（是不是写错了？）" % "、".join(upper_to_real[c] for c in close)
            else:
                tips = "没有相近的已知键，可能整行都是多余的。"
        rep.warn("未知键 %s：不在 .env.example 里 —— %s\n"
                 "后果：所有脚本都会忽略它（读不到就是「没配置」），你填的值白填；"
                 "若它本该是 SELFGUARD_WEBROOT / MAIL_PASS 这类启用闸门键，对应模块会整个不启用。\n"
                 "修法：改名成上面那个已知键，或把这一行删掉。" % (key, tips))


def check_numeric(rep, env, example):
    """第 2 节：数值键。照着 pipeline.py 的 env_int 口径报「你填的值会不会被丢掉、实际生效的是几」。"""
    section("2. 数值键")
    mark = rep.mark()
    unset = []
    for key, what, allow_zero in NUMERIC_KEYS:
        raw = (env.get(key) or "").strip()
        if not raw:
            unset.append(key)
            continue
        default = (env_default(example, key) or "内置默认值").strip() or "内置默认值"
        # BRUTE_MAX_WORDS 的 0 有明确含义，引用默认值时补一句，免得「0」看着像写错
        if key == "BRUTE_MAX_WORDS" and default == "0":
            default = "0（0 = 全量词表）"
        try:
            value = int(raw)
        except ValueError:
            rep.err("%s=%s 不是整数（管的是：%s）。\n"
                    "后果：脚本会打印一行 [warn] 然后按默认值 %s 跑 —— 你填的值被静默忽略，"
                    "不会报错、不会退出非 0，最容易「填了等于没填」。\n"
                    "修法：改成正整数（照 .env.example 里的 %s 写）。" % (key, raw, what, default, key))
            continue
        if value < 0 or (value == 0 and not allow_zero):
            if key == "BRUTE_MAX_WORDS":
                rep.err("%s=%s 是负数，而这个词表键只接受正整数或 0。\n"
                        "后果：env_int() 对非正数一律回默认 0 —— 实际生效的是「全量 11 万条词表」，"
                        "和你「少跑一点」的意图正好相反（最慢、最吵的那个选项）。\n"
                        "修法：填 0（全量）或一个正整数（只取前 N 行）。" % (key, raw))
            else:
                rep.err("%s=%s 不是正整数（管的是：%s）。\n"
                        "后果：脚本按「非正数一律回默认」处理，实际生效的是 %s —— 你填的 %s 被静默忽略；"
                        "0 / 负数并不会「关掉」这个阶段（要停某阶段就停它的 timer，或别给对应输入文件）。\n"
                        "修法：填一个正整数，或直接删掉这一行用默认值。" % (key, raw, what, default, raw))
            continue
        # 端口单独看一眼范围：1024 以下要 root 才能监听，65535 以上直接非法，都算「配置写错」而不是「值会被丢」
        if key == "SMS_PORT" and not (1024 <= value <= 65535):
            rep.warn("%s=%s 不在 1024–65535 之间。\n"
                     "后果：smscode.py 以 scout 用户（非 root）跑，1024 以下的内核不允许监听 → 服务起不来；"
                     "超过 65535 则端口非法，报错但很容易被当成没配。\n"
                     "修法：换一个 1024–65535 的端口（默认 19080），并同步改 nginx 反代里的端口。" % (key, raw))
    if rep.since(mark) == (0, 0):
        rep.ok("%d 个数值键都合规（%d 个未设置，按默认值算）。" % (len(NUMERIC_KEYS), len(unset)))


def env_default(example, key):
    """.env.example 里这个键的值；用它当「默认值」引用，避免把默认值硬编码在代码里。"""
    return example.get(key, "")


def check_switches(rep, env, example):
    """第 3 节：开关类键。这类键写错方向是「静默反向」——比数值写错更隐蔽。"""
    section("3. 开关类键")
    mark = rep.mark()
    sms_debug = (env.get("SMS_DEBUG") or "").strip()
    if sms_debug and sms_debug not in ("0", "1"):
        rep.warn("SMS_DEBUG=%s：smscode.py 只认字符串 \"1\"（其它一律按关处理，包括 true / yes / on）。\n"
                 "后果：你以为是开着的，其实没开（排查手机转发器模板时看不到那 100 字到达字段）。\n"
                 "修法：写 1 开启、写 0 关闭。" % sms_debug)
    elif sms_debug == "1":
        rep.note("SMS_DEBUG=1：日志里会带上短信正文片段，联调完务必改回 0（与「只存码、不存原文」的约定冲突）。")

    alert = (env.get("SELFGUARD_LOGIN_ALERT") or "").strip()
    if alert and alert not in ("0", "1", "false", "no"):
        rep.warn("SELFGUARD_LOGIN_ALERT=%s：只认 0 / 1（0 = 只落盘不推送；也兼容 false / no）。\n"
                 "后果：selfguard-login.py 的判据是「(值 or 1) not in (0,false,no)」，"
                 "写成 off / False / no! 都会被当成「开」——和你「想关掉」的意图正好相反。\n"
                 "修法：写 0（关）或 1（开）。" % alert)

    shown = "SMS_DEBUG=%s、SELFGUARD_LOGIN_ALERT=%s" % (sms_debug or "未设置",
                                                       alert or "未设置")
    if rep.since(mark) == (0, 0):
        rep.ok("开关类键：%s（.env.example 的默认：SMS_DEBUG=%s、SELFGUARD_LOGIN_ALERT=%s）。"
               % (shown, env_default(example, "SMS_DEBUG") or "0",
                  env_default(example, "SELFGUARD_LOGIN_ALERT") or "1"))


def check_paths(rep, env):
    """第 4 节：路径、主机名、端口。这里的所有 [错误] 都意味着「timer 起来了但模块不干活」。

    --local（本机预检）时跳过存在性判定：本机不可能有服务器上的 /var/www/...。
    """
    section("4. 路径 / 主机名 / 端口")
    if LOCAL_MODE:
        rep.note("--local：本机模式，下面只做格式检查、不判断路径是否存在"
                 "（本机上的 /var/www/… 当然不存在）；上机后请再跑一次不带 --local 的复核。")

    webroot = (env.get("SELFGUARD_WEBROOT") or "").strip()
    if webroot:
        if os.path.isdir(webroot):
            rep.ok("SELFGUARD_WEBROOT=%s：目录存在。" % webroot)
        elif LOCAL_MODE:
            rep.note("SELFGUARD_WEBROOT=%s：本机模式跳过存在性判定，上机后复核。" % webroot)
        else:
            rep.err("SELFGUARD_WEBROOT=%s 不是存在的目录。\n"
                    "后果：selfguard-files.py 会打印原因后退出 0（软失败）—— 文件基线永远建不起来，"
                    "网站文件被改 / 被挂马你收不到任何告警，而 timer 看上去完全正常。\n"
                    "修法：填站点根目录的绝对路径（例如 /www/wwwroot/你的域名），或留空并明确「不做文件完整性监控」。" % webroot)

    accesslog = (env.get("SELFGUARD_ACCESSLOG") or "").strip()
    if accesslog:
        if os.path.isfile(accesslog):
            rep.ok("SELFGUARD_ACCESSLOG=%s：文件存在。" % accesslog)
        elif LOCAL_MODE:
            rep.note("SELFGUARD_ACCESSLOG=%s：本机模式跳过存在性判定，上机后复核。" % accesslog)
        else:
            rep.err("SELFGUARD_ACCESSLOG=%s 不是存在的文件。\n"
                    "后果：selfguard-logs.py / selfguard-login.py 读不到日志，打印原因后软失败退出 0 —— "
                    "登录爆破、目录扫描、登录成功这三类告警全部消失，且不会有 failed unit 提醒你。\n"
                    "修法：填服务器上真实的访问日志路径（面板建站的日志通常在面板自己的站点目录里）。" % accesslog)
    else:
        rep.note("SELFGUARD_ACCESSLOG 为空：两个 selfguard 脚本会回落到默认路径 /www/wwwlogs/your-server.example.com.log，"
                 "面板站点的日志不在这里时等于空跑 —— 建议显式填上真实路径。"
                 "（另注意：它是 selfguard / login 两个 timer 共用的闸门键，两个都空时 timer 根本不会启用，见第 5 节。）")

    wordlist = (env.get("BRUTE_WORDLIST") or "").strip()
    if wordlist:
        if os.path.isfile(wordlist):
            rep.ok("BRUTE_WORDLIST=%s：文件存在。" % wordlist)
        elif LOCAL_MODE:
            rep.note("BRUTE_WORDLIST=%s：本机模式跳过存在性判定，上机后复核。" % wordlist)
        else:
            rep.err("BRUTE_WORDLIST=%s 不是存在的文件。\n"
                    "后果：主动 DNS 枚举会整段跳过（pipeline.py 检测到词表缺失就不跑 dnsx）——"
                    "你在 brute/{任务}.txt 里点了名的域名永远等不到结果，日志通常也不显眼。\n"
                    "修法：把词表放到该路径（bootstrap.sh 会把 scripts/vendor/*.txt 装到 vendor/wordlists/），"
                    "或改成你实际的词表路径。")
    intel_dir = (env.get("INTEL_DIR") or "").strip()
    if intel_dir and not os.path.isdir(intel_dir):
        rep.warn("INTEL_DIR=%s 现在不是目录。\n"
                 "后果：基本没有 —— bootstrap.sh 第 2 步会 mkdir -p 出来，intel-sync.sh 首次也会自建；"
                 "只是首次同步会慢一点（要 clone 模板库）。这里只做提示，不算错误。" % intel_dir)

    host = (env.get("MAIL_IMAP_HOST") or "").strip()
    if host and not HOSTNAME_RE.match(host):
        rep.warn("MAIL_IMAP_HOST=%s 不像主机名。\n"
                 "后果：mailcode.py 直接拿它去连 IMAP，带端口 / 带协议头的写法（imap.qq.com:993、https://…）"
                 "会连接失败，timer 每 2 分钟一个 failed unit。\n"
                 "修法：只填主机名（例如 imap.qq.com），端口写在 MAIL_IMAP_PORT。" % host)


def check_gates(rep, env, raw_text):
    """第 5 节：启用表。完全按 bootstrap.sh 第 5 步的实际判定复刻，别凭印象猜。"""
    section("5. bootstrap.sh 之后哪些单元是启用的")
    sg_raw = raw_has_value(raw_text, "SELFGUARD_WEBROOT") or raw_has_value(raw_text, "SELFGUARD_ACCESSLOG")
    mail_raw = raw_has_value(raw_text, "MAIL_PASS")
    sms_raw = raw_has_value(raw_text, "SMS_TOKEN")

    rows = (
        ("src-scout-light.timer", "会启用", "无条件（侦察主流程，bootstrap.sh 不看 .env）"),
        ("src-scout-full.timer", "会启用", "无条件（侦察主流程）"),
        ("src-scout-intel.timer", "看服务器", "需要服务器上装了 git（intel-sync.sh 走 git clone/pull）；"
                                              "本地无法判断，没装时 bootstrap.sh 只跳过、不报错"),
        ("src-scout-selfguard.timer", "会启用" if sg_raw else "不会启用",
         "SELFGUARD_WEBROOT / SELFGUARD_ACCESSLOG 至少一个非空" if sg_raw
         else "两个键都空 → bootstrap.sh 反倒会把它 disable 掉"),
        ("src-scout-login.timer", "会启用" if sg_raw else "不会启用",
         "与 selfguard 同一个闸门（两个 timer 一起启用/停用）" if sg_raw
         else "同上：两个键都空 → 两个 timer 都不存在"),
        ("src-scout-mail.timer", "会启用" if mail_raw else "不会启用",
         "MAIL_PASS 非空" if mail_raw else "MAIL_PASS 为空 → bootstrap.sh 会顺手 disable 它"),
        ("src-scout-smscode.service", "会启用" if sms_raw else "不会启用",
         "SMS_TOKEN 非空（常驻服务，nginx 反代到 127.0.0.1）" if sms_raw else "SMS_TOKEN 为空"),
    )
    emit("  " + pad("单元", 30) + "  " + pad("结果", 10) + "  依据")
    emit("  " + "-" * 100)
    for unit, state, why in rows:
        emit("  " + pad(unit, 30) + "  " + pad(state, 10) + "  " + why)
    rep.note("判定口径 = bootstrap.sh 对 .env 原文逐行 grep -E '^[[:space:]]*(export[[:space:]]+)?键名=.+'"
             "（不看引号、不剥注释；行首空白与 `export ` 前缀都被容忍）："
             "清空某个键就是关掉对应模块，填好后重跑一次 bootstrap.sh 就会启用/停用。"
             "单元文件本身要先在 scripts/systemd/ 里（上传整份 scripts/ 即可）。")

    if not sg_raw:
        rep.warn("SELFGUARD_WEBROOT 和 SELFGUARD_ACCESSLOG 都为空 → bootstrap 之后 selfguard 与 login 两个 timer 都不存在："
                 "既没有文件基线告警，也没有登录成功 / 爆破告警。\n"
                 "后果：站点被改、有人登进去了，你都收不到任何消息（这是「我只想收登录告警」最常见的坑："
                 "两个键是绑在一个闸门上的）。\n"
                 "修法：至少填 SELFGUARD_ACCESSLOG=/www/wwwlogs/你的域名.log（宝塔站点日志实际路径），"
                 "再重跑 bootstrap.sh；只想做纯侦察、确实不监控站点，就忽略这条。")

    # 原文口径 vs Python 口径不一致：bootstrap 启用的和脚本实际读到的不是一回事，最难查的一类问题。
    for key in sorted(GATE_UNITS.keys()):
        raw_hit = raw_has_value(raw_text, key)
        parsed = (env.get(key) or "").strip()
        if raw_hit and not parsed:
            rep.warn("%s 原文里有值、但脚本读到空串 —— 两种常见写法都会这样，别留着：\n"
                     "        ① %s=\"\"（引号里是空的）：bootstrap.sh 的 grep 只看「= 后面还有字符」，两个引号也算；\n"
                     "        ② %s=   # 注释（等号后面只跟注释）：grep 同样算「有值」，而脚本按 bash source 的规则把注释丢掉、得到空串。\n"
                     "        后果：bootstrap.sh 会「启用」%s，但脚本拿到空值 —— %s\n"
                     "        修法：要么真正留空（%s=），要么填真实值（注释单独写一行），改完重跑 bootstrap.sh。" %
                     (key, key, key, GATE_UNITS[key], EMPTY_QUOTED_RISK[key], key))
        elif parsed and not raw_hit:
            rep.warn("%s 有值，但原文里不是「%s=」（键名和 = 之间多了空格，或整行被别的写法包着）："
                     "bootstrap.sh 是按原文行首 grep 判定的，它读不到 → 不会启用 %s。\n"
                     "后果：手动跑脚本一切正常、timer 就是不跑 —— 最难查的一种「没生效」。\n"
                     "修法：改成行首直接写 %s=值（`export ` 前缀与行首空格是允许的，键名后不要再加空格），"
                     "再重跑 bootstrap.sh。" %
                     (key, key, GATE_UNITS[key], key))


def check_cross(rep, env):
    """第 6 节：单个键都合法、但组合起来会和你的预期不符的情况。"""
    section("6. 交叉检查")
    issues = 0
    webroot = (env.get("SELFGUARD_WEBROOT") or "").strip()
    accesslog = (env.get("SELFGUARD_ACCESSLOG") or "").strip()
    wecom = (env.get("WECOM_WEBHOOK") or "").strip()
    ding = (env.get("DINGTALK_WEBHOOK") or "").strip()
    no_webhook = not wecom and not ding

    if not webroot and accesslog:
        issues += 1
        rep.warn("SELFGUARD_WEBROOT 为空、但 SELFGUARD_ACCESSLOG 有值：selfguard 里「文件完整性」那一半是空跑 —— "
                 "selfguard-files.py 打印原因后退出 0，你只会收到访问日志类的告警（登录爆破 / 目录扫描）。\n"
                 "后果：网站文件被改、被上传后门这类事没有任何信号（登录告警照旧有）。\n"
                 "修法：想覆盖文件完整性就填 SELFGUARD_WEBROOT=/www/wwwroot/你的域名 再重跑 bootstrap.sh；"
                 "不想要这一半就保持现状（无害）。")

    if no_webhook:
        issues += 1
        rep.warn("WECOM_WEBHOOK 和 DINGTALK_WEBHOOK 都为空：所有告警只会落在服务器的 $SCOUT_HOME/outbox/ 里，"
                 "不会主动推给你（这是设计允许的「只落盘不推送」，不是错误）。\n"
                 "后果：不会漏数据，但「实时性」没了 —— 要等你自己去看才发现。\n"
                 "修法：打算推送就填其中一个 webhook；确认只落盘，就忽略本条。")

    alert_on = is_on_switch(env.get("SELFGUARD_LOGIN_ALERT"))
    if no_webhook and alert_on:
        issues += 1
        rep.warn("没有 webhook + SELFGUARD_LOGIN_ALERT 处于「开」（未设置也算开）：登录成功告警只会写进磁盘，"
                 "没人会被通知 —— 等你想起去看的时候，人早登进去、该干的事也干完了。\n"
                 "修法：填一个 webhook；若确实只落盘，就把 SELFGUARD_LOGIN_ALERT 明确设成 0，"
                 "让「不推送」是个决定而不是默认。")

    if issues == 0:
        rep.ok("交叉检查没发现问题。")


def check_hygiene(rep, env):
    """第 7 节：机密卫生。只提示，不改任何东西（本脚本不写文件）。"""
    section("7. 机密卫生")
    secrets = [k for k in ("MAIL_PASS", "SMS_TOKEN") if (env.get(k) or "").strip()]
    if secrets:
        rep.note("%s 里已经有值了：这两个只该写在服务器上的 .env（chmod 600），"
                 "任何情况下都别贴进对话 / 报告 / 工单 / 截图；本地预检用的 .env 也别提交进仓库。" % "、".join(secrets))
    else:
        rep.ok("MAIL_PASS / SMS_TOKEN 都还空着（对应模块不会启用，属正常）。")


def main(argv):
    parser = argparse.ArgumentParser(
        prog="preflight.py",
        description="上传前的 .env 自检：只读 .env 与 scripts/.env.example，不联网、不写任何文件。",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("退出码：0 = 没有错误；1 = 至少一个错误（会让模块静默失效）；2 = 跑不起来（.env 不存在/不可读）\n"
                "示例：\n"
                "  python3 preflight.py                     # 检查 {SCOUT_HOME}/.env（或本目录 .env）\n"
                "  python3 preflight.py --env ./my.env      # 检查指定文件\n"
                "  python3 preflight.py --env ./my.env --local   # 本机预检：跳过路径存在性判定\n"
                "  python3 preflight.py --no-color          # 关掉 ANSI 颜色"))
    parser.add_argument("--env", default=None, metavar="PATH",
                        help="要检查的 .env；默认 {SCOUT_HOME}/.env，SCOUT_HOME 未设置时用本脚本所在目录下的 .env")
    parser.add_argument("--no-color", action="store_true",
                        help="关闭 ANSI 颜色（默认按 stdout 是否终端自动判断）")
    parser.add_argument("--local", action="store_true",
                        help="本机预检：跳过路径存在性判定（服务器路径在本机当然不存在），只做格式与启用判定")
    args = parser.parse_args(argv)

    global LOCAL_MODE, EXAMPLE_ENV
    LOCAL_MODE = bool(args.local)
    EXAMPLE_ENV = resolve_example_env()

    rep = Report()
    rep.color = not args.no_color and "NO_COLOR" not in os.environ and sys.stdout.isatty()

    env_path = args.env or default_env_path()
    env_path = os.path.expanduser(env_path)

    if not os.path.isfile(env_path):
        emit("")
        emit("找不到要检查的 .env：%s" % env_path)
        emit("")
        emit("  本地预检：  cp scripts/.env.example %s   # 然后按你的实际情况改" % env_path)
        emit("  服务器上：  配置在 {SCOUT_HOME}/.env（默认 /opt/src-scout/.env）；也可以显式指定：")
        emit("              python3 preflight.py --env /opt/src-scout/.env")
        emit("")
        emit("（本脚本只读，不会替你创建这个文件。）")
        return 2

    raw_text = read_raw(env_path)
    if raw_text is None:
        emit("")
        emit("读不了这个文件：%s（权限或编码问题）。换个路径试试：--env PATH" % env_path)
        return 2

    env = parse_env(env_path)
    example = parse_env(EXAMPLE_ENV)
    example_keys = set(example.keys())

    emit("== src-scout 上传前自检 ==")
    check_file_section(rep, env_path, env, raw_text, example_keys)
    check_unknown_keys(rep, env, example_keys)
    check_numeric(rep, env, example)
    check_switches(rep, env, example)
    check_paths(rep, env)
    check_gates(rep, env, raw_text)
    check_cross(rep, env)
    check_hygiene(rep, env)

    section("结论")
    if rep.errors:
        rep.err("%d 个错误 / %d 个警告 —— 先改错误再上传：错误项会让对应模块静默失效（timer 看着正常，其实不干活）。"
                % (rep.errors, rep.warnings))
        return 1
    if rep.warnings:
        rep.ok("0 个错误 / %d 个警告 —— 可以上传：警告不影响启用结果，但值得顺手看一眼上面标出的行。" % rep.warnings)
        return 0
    rep.ok("0 个错误 / 0 个警告 —— 这份 .env 可以放心上传。")
    return 0


def default_env_path():
    """默认检查 {SCOUT_HOME}/.env；SCOUT_HOME 没设置就用本脚本同目录的 .env（本地预检场景）。"""
    scout_home = (os.environ.get("SCOUT_HOME") or "").strip()
    if scout_home:
        return os.path.join(os.path.expanduser(scout_home), ".env")
    return os.path.join(HERE, ".env")


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
