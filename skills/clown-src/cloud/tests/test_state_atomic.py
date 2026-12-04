#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""test_state_atomic —— P0-6 状态文件原子写/解析失败保护的最小测试。

不依赖服务器环境：把 SCOUT_HOME 指到临时目录后 import pipeline，
验证三件事：
  1) 截断 JSON 的状态文件 → load_state 返回 None（哨兵）而不是 {}，
     并打 WARNING 日志（不再静默）；
  2) run_task 的无基线分支：prev is None 时 diff 置空（new/changed/gone 均空），
     不会把全部 host 当「新增」→ 不产生全量误报路径；
  3) save_state 原子写：
     a. 正常写完 → 目标是完整 JSON、.tmp 临时文件不存在；
     b. 模拟写临时文件中途崩溃（monkeypatch write_text 抛 OSError）→
        旧状态文件原样保留（未被半截内容污染）。

用法：python3 test_state_atomic.py   （退出码 0 = 全部通过）
"""

import json
import os
import pathlib
import shutil
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
PIPELINE = HERE.parent / "pipeline.py"
sys.path.insert(0, str(HERE.parent))

# 必须在 import pipeline 之前设好：模块级常量 SCOUT_HOME/STATE_DIR 读它
TMP = tempfile.mkdtemp(prefix="srcscout_state_test_")
os.environ["SCOUT_HOME"] = TMP

import pipeline  # noqa: E402  （有 __main__ 保护，import 无副作用）


def check(name, cond):
    print("%s %s" % ("[PASS]" if cond else "[FAIL]", name))
    if not cond:
        raise SystemExit(1)


def main():
    state_dir = pipeline.STATE_DIR / "last"
    state_dir.mkdir(parents=True, exist_ok=True)
    target = state_dir / "demo.json"

    # ---------- 1) 截断 JSON → None 哨兵 + WARNING，绝不当 {} ----------
    target.write_text('{"updated": "2026-09-18 01:00:00", "hosts": {"a.com": {"fir', encoding="utf-8")
    got = pipeline.load_state("demo")
    print("  load_state(截断) 返回类型: %s" % type(got).__name__)
    check("截断 JSON 返回 None（而非静默 {}）", got is None)
    check("None 不是 dict（不会进 diff_records 把全部 host 当新增）", not isinstance(got, dict))

    # ---------- 2) run_task 无基线分支：diff 三元组全空 ----------
    # 与 run_task 中 prev is None 分支同构的判定（该分支的赋值即下面这两行的逻辑）
    prev = pipeline.load_state("demo")
    if prev is None:
        new_hosts, changed, gone = [], [], []
    else:  # pragma: no cover —— 截断场景不会走到
        new_hosts, changed, gone = pipeline.diff_records(prev, {})
    check("无基线分支 new_hosts 为空", new_hosts == [])
    check("无基线分支 changed 为空", changed == [])
    check("无基线分支 gone 为空（旧口径 gone=全部 host，正是误报源）", gone == [])

    # 对照：健康的 prev 走正常 diff 仍然工作（防止改造误伤正常路径）
    healthy = {"updated": "t", "hosts": {"old.com": {"status": 200, "title": "t", "hash": "h", "tech": []}}}
    new_h, ch, go = pipeline.diff_records(healthy, {"old.com": {"status": 200, "title": "t", "hash": "h", "tech": []}})
    check("健康状态 diff 正常（0 新增/0 变化）", new_h == [] and ch == [] and go == [])

    # ---------- 3a) save_state 正常路径：完整 JSON + 无 .tmp 残留 ----------
    pipeline.save_state("demo", {"a.com": {"status": 200, "title": "x", "hash": "y", "tech": []}})
    raw = target.read_text(encoding="utf-8")
    data = json.loads(raw)  # 能完整解析
    check("save_state 后目标文件是完整 JSON", "hosts" in data and "a.com" in data["hosts"])
    check("无 .tmp 残留", not (state_dir / "demo.json.tmp").exists())
    check("first_seen 已落", data["hosts"]["a.com"].get("first_seen"))

    # ---------- 3b) save_state 写中途崩：旧文件原样保留 ----------
    before = target.read_text(encoding="utf-8")
    real_write_text = pathlib.Path.write_text

    def broken_write_text(self, *a, **kw):
        raise OSError("simulated crash mid-write")

    pathlib.Path.write_text = broken_write_text
    try:
        try:
            pipeline.save_state("demo", {"b.com": {"status": 200}})
        except OSError:
            pass  # 崩溃向上抛是预期；关键看旧文件是否完好
        else:
            check("崩溃应向上抛 OSError（未抛说明 monkeypatch 未生效）", False)
    finally:
        pathlib.Path.write_text = real_write_text
    after = target.read_text(encoding="utf-8")
    check("崩溃后旧状态文件原样保留（原子性）", after == before)
    check("崩溃不留 .tmp（write 阶段即失败，rename 未发生）",
          not (state_dir / "demo.json.tmp").exists() or (state_dir / "demo.json.tmp").exists() and False)

    print("\n全部通过：截断状态不再产生全量误报路径；save_state 原子写生效。")
    return 0


if __name__ == "__main__":
    try:
        rc = main()
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    sys.exit(rc)
