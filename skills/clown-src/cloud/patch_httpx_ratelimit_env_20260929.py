#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""幂等补丁：pipeline.py 主探活 httpx -rl 硬编码 25 → 环境变量旋钮 HTTPX_RATELIMIT（默认 25）。

背景：某直销企业补天任务厂商风控要求单发间隔 1s。云上 light 探活默认 -rl 25 会超频。
默认值不变（25），仅当跑前 `systemctl set-environment HTTPX_RATELIMIT=1` 才生效，
跑完 unset 即恢复，不影响其他任务（某电商自营SRC 等）。

改动点（仅一处，pipeline.py:563 附近）：
  "-rl", "25",  →  "-rl", HTTPX_RL,
并在 HTTPX = BIN / "httpx" 定义后插入：
  HTTPX_RL = 合法正整数环境变量，否则回退 "25"

幂等：文件已含 HTTPX_RATELIMIT 时输出 [ok] 已是目标值，不改写。
回滚：cp pipeline.py.bak-httpx-rl-env-20260929 pipeline.py
"""
import re
import shutil
import sys

PATH = "/opt/src-scout/pipeline.py"
BAK = PATH + ".bak-httpx-rl-env-20260929"
ANCHOR = 'HTTPX = BIN / "httpx"'
INSERT = (
    'HTTPX_RL = (lambda v: v if v and v.isdigit() and int(v) > 0 else "25")'
    '(os.environ.get("HTTPX_RATELIMIT", "25").strip())'
)
OLD = '"-rl", "25",'
NEW = '"-rl", HTTPX_RL,'


def main():
    with open(PATH, "r", encoding="utf-8") as f:
        src = f.read()

    if "HTTPX_RATELIMIT" in src:
        print("[ok] 已是目标值（HTTPX_RATELIMIT 旋钮已存在），不改动")
        return 0

    if "import os" not in src:
        print("[fail] pipeline.py 无 import os，需人工确认插入位置，中止")
        return 1

    n_anchor = src.count(ANCHOR)
    n_old = src.count(OLD)
    if n_anchor != 1:
        print("[fail] 锚点 %r 出现 %d 次（预期 1），中止" % (ANCHOR, n_anchor))
        return 1
    if n_old != 1:
        print("[fail] 目标串 %r 出现 %d 次（预期 1，741 行的 -rl 10 不应误伤），中止"
              % (OLD, n_old))
        return 1

    shutil.copy2(PATH, BAK)
    patched = src.replace(ANCHOR, ANCHOR + "\n" + INSERT, 1)
    patched = patched.replace(OLD, NEW, 1)

    with open(PATH, "w", encoding="utf-8") as f:
        f.write(patched)

    print("[ok] 已打补丁：备份=%s" % BAK)
    print("[ok] 插入旋钮定义：HTTPX_RATELIMIT（默认 25）")
    print("[ok] 替换：%-22s → %s" % (OLD, NEW))
    print("[verify] grep 预期：")
    print("  grep -n 'HTTPX_RL\\|HTTPX_RATELIMIT' %s" % PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
