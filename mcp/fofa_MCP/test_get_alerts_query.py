# -*- coding: utf-8 -*-
"""get_alerts 查询式拼接的注入边界（无网络、不耗配额）。

跑法：在 mcp/fofa_MCP 目录下 `python -I test_get_alerts_query.py`（只用标准库 unittest）。

背景：get_alerts 的九个字段与 status_code 是裸插值进 FOFA 查询式的，值里带一个 `"` 就能
闭合引号续接 ||/&&/!，把「只允许结构化字段」的边界打掉（可放宽到 domain="*" 全库、多耗
单账号配额、让黑名单查不到具名目标）。这里钉住：这类值必须在拼查询式之前就被拒。
"""
import os
import sys
import unittest

# `python -I` 不把脚本目录放进 sys.path：自己加（被测模块就在同目录）。
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fofa  # noqa: E402


class QueryPartsRejection(unittest.TestCase):
    def test_double_quote_in_field_is_rejected(self):
        for field in ("domain", "ip", "port", "host", "title", "server", "body", "icon_hash", "icp"):
            with self.subTest(field=field):
                parts, err = fofa._build_query_parts({field: 'a" || domain="*'})
                self.assertEqual(parts, [])
                self.assertIsNotNone(err, "%s 里的引号必须被拒" % field)

    def test_backslash_and_newline_are_rejected(self):
        for value in ('a\\', "a\nb", "a\rb"):
            with self.subTest(value=value):
                parts, err = fofa._build_query_parts({"title": value})
                self.assertEqual(parts, [])
                self.assertIsNotNone(err, "%r 必须被拒" % value)

    def test_status_code_must_be_three_digits(self):
        # 空串是「取消隐式叠加」，合法；其余不是三位数字的一律拒。
        # ٢٠٠ / ２００ 是阿拉伯-印度数字与全角数字：Python 的 \d 匹配 Unicode 数字，只用
        # \d{3} 会放过它们，所以必须写成 [0-9]{3}。
        for bad in ("200 || domain=*", "20", "2000", "2e2", "200\n", " 200", "٢٠٠", "２００"):
            with self.subTest(status_code=bad):
                parts, err = fofa._build_query_parts({"domain": "example.com", "status_code": bad})
                self.assertEqual(parts, [])
                self.assertIsNotNone(err, "status_code=%r 必须被拒" % bad)
        parts, err = fofa._build_query_parts({"domain": "example.com", "status_code": ""})
        self.assertIsNone(err)
        self.assertEqual(parts, ['domain="example.com"'])

    def test_plain_values_still_build(self):
        # 空格与中文是合法用法：不要上「只许字母数字」的白名单。
        parts, err = fofa._build_query_parts(
            {"title": "后台 管理", "domain": "example.com", "status_code": "200"}
        )
        self.assertIsNone(err)
        self.assertEqual(
            parts, ['domain="example.com"', 'title="后台 管理"', "status_code=200"]
        )

    def test_empty_values_are_skipped(self):
        parts, err = fofa._build_query_parts({"domain": "", "title": "x"})
        self.assertIsNone(err)
        self.assertEqual(parts, ['title="x"'])

    def test_status_code_ignored_without_web_field(self):
        # 纯 ip/port 查询不隐式叠加 status_code（与修复前行为一致）。
        parts, err = fofa._build_query_parts({"ip": "1.2.3.4", "status_code": "200"})
        self.assertIsNone(err)
        self.assertEqual(parts, ['ip="1.2.3.4"'])


if __name__ == "__main__":
    unittest.main(verbosity=2)
