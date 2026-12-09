# -*- coding: utf-8 -*-
"""fofa.py 的 _hostname 兜底回归：host 里出现不配对的 `[`/`]` 时 urlsplit 抛
ValueError（Invalid IPv6 URL），而 _hostname 在 _condense_repetitive_rows 的
listcomp 与 get_alerts 的 results 分支里都无人兜 —— 一次脏数据就让整页结果
既不展示也不落盘。这里钉住 _hostname 不再抛异常，并保证压缩启发式照常工作。

跑法（本目录下）：python -I -X utf8 test_fofa_hostname.py
退出码：0 = 通过；1 = 失败。
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fofa  # noqa: E402  (path set above: -I drops the script dir from sys.path)


def check_hostname_never_raises():
    fields = ["host", "ip", "port"]
    rows = [
        ["https://[::1]:443", "127.0.0.1", "443"],
        ["[bad-bracket", "1.2.3.4", "80"],       # 不配对的 [
        ["bad-bracket]", "1.2.3.4", "80"],       # 不配对的 ]
        ["http://[not-ipv6", "1.2.3.4", "80"],   # scheme + 不配对的 [
        ["", "", ""],
    ]
    for row in rows:
        got = fofa._hostname(row, fields)  # 不该抛
        assert isinstance(got, str), (row, got)


def check_hostname_values():
    fields = ["host", "ip", "port"]
    assert fofa._hostname(["https://example.com:8443", "1.2.3.4", "8443"], fields) == "example.com"
    assert fofa._hostname(["example.org", "1.2.3.4", "80"], fields) == "example.org"
    # 解析失败时退回 host 原文（小写），不能抛。
    assert fofa._hostname(["[bad", "1.2.3.4", "80"], fields) == "[bad"


def check_condense_survives_dirty_row():
    """一页 8 个同指纹主机 + 一个坏 host：压缩启发式照常跑完，不抛。"""
    fields = ["host", "ip", "port", "protocol", "server", "title"]
    rows = [["h%d.example.com" % i, "9.9.9.9", "80", "http", "nginx", "same"] for i in range(8)]
    rows.append(["[broken", "9.9.9.9", "80", "http", "nginx", "same"])
    kept, quality = fofa._condense_repetitive_rows(rows, fields)
    assert quality is not None, "同指纹 9 行应触发压缩提示"
    assert quality["sample_hosts"], quality


def main():
    checks = [
        check_hostname_never_raises,
        check_hostname_values,
        check_condense_survives_dirty_row,
    ]
    failed = 0
    for fn in checks:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("FAIL %s: %r" % (fn.__name__, exc))
        else:
            print("ok   %s" % fn.__name__)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
