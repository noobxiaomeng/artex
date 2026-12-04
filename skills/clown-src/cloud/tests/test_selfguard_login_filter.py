#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_selfguard_login_filter —— 登录成功告警的 action 过滤回归测试。

背景（2026-10-18）：WordPress 的 POST /wp-login.php?action=lostpassword 成功时
返回 302，旧逻辑只看路径、把 query 整个丢掉，导致「找回密码」被误报成「有人登录」。
本测试锁定：只有 action 为空或 action=login 的 POST 302/303 才算登录成功。

不依赖服务器环境：用临时日志直接调用 parse_log()。
用法：python3 test_selfguard_login_filter.py   （退出码 0 = 全部通过）
"""

import datetime
import importlib.util
import os
import pathlib
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
TARGET = HERE.parent / "selfguard" / "selfguard-login.py"

spec = importlib.util.spec_from_file_location("selfguard_login", str(TARGET))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


def check(name, cond):
    print("%s %s" % ("[PASS]" if cond else "[FAIL]", name))
    if not cond:
        raise SystemExit(1)


def log_line(ip, ts, method, path, status):
    return '%s - - [%s +0000] "%s %s HTTP/1.1" %s 0 "-" "test"\n' % (ip, ts, method, path, status)


def main():
    # 用 UTC 时间 + +0000，避免测试机时区影响窗口判定
    now = datetime.datetime.now(datetime.timezone.utc)
    ts = "%02d/%s/%04d:%02d:%02d:%02d" % (
        now.day, MONTHS[now.month - 1], now.year, now.hour, now.minute, now.second)

    cases = [
        ("lostpassword 302", "203.0.113.10", "POST", "/wp-login.php?action=lostpassword", 302, False),
        ("register 302", "203.0.113.11", "POST", "/wp-login.php?action=register", 302, False),
        ("logout 302", "203.0.113.12", "POST", "/wp-login.php?action=logout", 302, False),
        ("no action 302", "203.0.113.13", "POST", "/wp-login.php", 302, True),
        ("action=login 302", "203.0.113.14", "POST", "/wp-login.php?action=login", 302, True),
        ("other param 302", "203.0.113.15", "POST", "/wp-login.php?foo=bar", 302, True),
        ("failed login 200", "203.0.113.16", "POST", "/wp-login.php", 200, False),
        ("GET 302", "203.0.113.17", "GET", "/wp-login.php", 302, False),
        ("lostpassword extra 302", "203.0.113.18", "POST", "/wp-login.php?action=lostpassword&x=1", 302, False),
    ]

    content = "".join(log_line(ip, ts, method, path, status)
                      for _, ip, method, path, status, _ in cases)
    fd, path = tempfile.mkstemp(prefix="selfguard-login-test-", suffix=".log")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
        hits = mod.parse_log(path, 3600, {"/wp-login.php"}, {"302", "303"})
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

    got = {ip for _, ip, _ in hits}
    expected = {ip for _, ip, _, _, _, want in cases if want}
    print("  parse_log 命中: %s" % sorted(got))
    check("只保留空 action / action=login 的 302", got == expected)

    check("is_login_action('') == True", mod.is_login_action("") is True)
    check("is_login_action('action=login') == True", mod.is_login_action("action=login") is True)
    check("is_login_action('action=lostpassword') == False",
          mod.is_login_action("action=lostpassword") is False)
    check("is_login_action('action=register') == False",
          mod.is_login_action("action=register") is False)
    check("is_login_action('foo=bar') == True", mod.is_login_action("foo=bar") is True)

    print("\n全部通过")


if __name__ == "__main__":
    main()
