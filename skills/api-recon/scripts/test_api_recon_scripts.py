#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""api-recon 两个脚本的定向单测（纯标准库 unittest）。

    python3 -I -m unittest discover -s skills/api-recon/scripts -p 'test_*.py'

覆盖：
  - extract_route_map.py：routeMap 分散在多个 chunk 时合并，而不是只保留命中最多的那个；
  - build_perm_tree.py：resolve_ref 在 route_map 里没有该 KEY 的 link 时返回空串，
    不把裸 KEY 当 path 写进 userRouteAuth.json。
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest

_HERE = os.path.dirname(__file__)


def _load(name, filename):
    spec = importlib.util.spec_from_file_location(name, os.path.join(_HERE, filename))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


extract_route_map = _load("extract_route_map", "extract_route_map.py")
build_perm_tree = _load("build_perm_tree", "build_perm_tree.py")


class TestExtractRouteMapMergesChunks(unittest.TestCase):
    def test_routes_from_multiple_chunks_are_merged(self):
        with tempfile.TemporaryDirectory() as d:
            jsdir = os.path.join(d, "js")
            outdir = os.path.join(d, "out")
            os.makedirs(jsdir)
            # chunk A 有 3 条，chunk B 有 1 条：旧实现（整体替换）会丢掉 B 的 DASHBOARD。
            with open(os.path.join(jsdir, "a.js"), "w", encoding="utf-8") as f:
                f.write('x={MONITOR:{name:"监控",link:"/monitor"},THREAT:{name:"威胁",link:"/threat"},'
                        'ASSETS:{name:"资产",link:"/assets"}};')
            with open(os.path.join(jsdir, "b.js"), "w", encoding="utf-8") as f:
                f.write('y={DASHBOARD:{name:"仪表盘",link:"/dashboard"}};')
            r = subprocess.run(
                [sys.executable, "-I", os.path.join(_HERE, "extract_route_map.py"), jsdir, outdir],
                capture_output=True, text=True,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            with open(os.path.join(outdir, "route_map.json"), encoding="utf-8") as f:
                data = json.load(f)
            self.assertEqual(
                set(data.keys()), {"MONITOR", "THREAT", "ASSETS", "DASHBOARD"},
                "多 chunk 的 route 必须合并，不能只剩命中最多的那个文件",
            )
            self.assertEqual(data["DASHBOARD"]["link"], "/dashboard")
            self.assertEqual(data["MONITOR"]["link"], "/monitor")


class TestResolveRefNoBareKey(unittest.TestCase):
    def test_missing_alias_returns_empty_not_bare_key(self):
        aliases = {"He": "DASHBOARD"}       # He -> KEY DASHBOARD
        route_map = {}                      # 但 route_map 里没有 DASHBOARD 的 link
        self.assertEqual(build_perm_tree.resolve_ref("He", aliases, route_map), "")

    def test_present_alias_resolves_link(self):
        aliases = {"He": "DASHBOARD"}
        route_map = {"DASHBOARD": {"name": "仪表盘", "link": "/dashboard"}}
        self.assertEqual(build_perm_tree.resolve_ref("He", aliases, route_map), "/dashboard")

    def test_quoted_literal_passthrough(self):
        self.assertEqual(build_perm_tree.resolve_ref('"/x"', {}, {}), "/x")

    def test_unknown_token_passthrough(self):
        # 非别名 token 原样返回（可能是直接写的相对路径），这是既有行为。
        self.assertEqual(build_perm_tree.resolve_ref("/raw/path", {}, {}), "/raw/path")


if __name__ == "__main__":
    unittest.main()
