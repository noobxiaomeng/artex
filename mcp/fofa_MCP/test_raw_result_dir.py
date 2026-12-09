# -*- coding: utf-8 -*-
"""原始结果落盘目录的平台默认值（infra-mcp-k3 回归，无网络、不耗配额）。

跑法（本目录下）：python -I -X utf8 test_raw_result_dir.py
退出码：0 = 通过；1 = 失败。

背景：默认值曾写死 Windows 字面量 `E:\\ARTEX\\data\\fofa_raw`。在 POSIX（VPS 上的 fofa MCP 就是
Linux venv）上它不是绝对路径：mkdir 会在进程 cwd 下建一个名字就是 `E:\\ARTEX\\data\\fofa_raw` 的目录，
回给模型的 raw_result_file 是 POSIX 解析不了的串——「原始行可复核」这条承诺在非 Windows 上失效。
这里钉住：Windows 沿用平台数据目录；其余平台给家目录下的绝对路径；env FOFA_RAW_RESULT_DIR 优先级不变。
"""
import os
import sys
import unittest
from pathlib import Path

# `python -I` 不把脚本目录放进 sys.path：自己加（被测模块就在同目录）。
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fofa  # noqa: E402


class RawResultDirDefaults(unittest.TestCase):
    def test_windows_default_keeps_platform_data_dir(self):
        self.assertEqual(
            fofa._default_raw_result_dir("nt"),
            Path(r"E:\ARTEX\data\fofa_raw"),
        )

    def test_posix_default_is_absolute_home_dir(self):
        got = fofa._default_raw_result_dir("posix")
        self.assertTrue(got.is_absolute(), "POSIX 默认目录必须是绝对路径：%r" % (got,))
        self.assertEqual(got, Path.home() / ".artex" / "fofa_raw")

    def test_posix_default_never_uses_cwd_literal(self):
        # 关键回归：默认值不能是 `E:\ARTEX\data\fofa_raw` 这种在 POSIX 上被当成相对名的串。
        got = fofa._default_raw_result_dir("posix")
        self.assertNotIn("ARTEX", str(got), "POSIX 默认目录不该带 Windows 盘符字面量：%r" % (got,))

    def test_env_override_wins_over_platform_default(self):
        self.assertEqual(
            fofa._raw_result_dir("/var/lib/fofa_raw", "nt"),
            Path("/var/lib/fofa_raw"),
        )
        self.assertEqual(
            fofa._raw_result_dir("/tmp/fofa_raw", "posix"),
            Path("/tmp/fofa_raw"),
        )

    def test_module_level_dir_follows_this_platform(self):
        # 本机是 Windows：模块级常量仍应是平台数据目录（env 未设置时）。
        if os.getenv("FOFA_RAW_RESULT_DIR") is None and os.name == "nt":
            self.assertEqual(fofa.RAW_RESULT_DIR, Path(r"E:\ARTEX\data\fofa_raw"))


if __name__ == "__main__":
    unittest.main()
