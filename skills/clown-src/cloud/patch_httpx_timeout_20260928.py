#!/usr/bin/env python3
"""幂等补丁：探活 httpx 的 sh() timeout 900 -> 3600
背景：某电商自营 SRC 首轮 full 枚举 8353 host / 批A 6484 host，探活 25/s 限速下
     900s 内跑不完（实测某能源集团 584 host ≈3min，线性外推 6484 ≈33min），
     rc=124 被杀导致「保留旧快照不动」整轮无产出。
     dnsx 侧同类调用已是 timeout=3600（pipeline.py:534），本补丁对齐。
定位：pipeline.py 全文 'timeout=900)' 仅 1 处（httpx 探活行）。
幂等：已是 3600 则跳过；出现次数 !=1 则报错不写。
回滚：cp pipeline.py.bak-httpx-timeout-20260928 覆盖回即可。
"""
import sys

P = "/opt/src-scout/pipeline.py"
OLD = "timeout=900)"
NEW = "timeout=3600)"

src = open(P, encoding="utf-8").read()
n_old, n_new = src.count(OLD), src.count(NEW)
if n_old == 0 and n_new >= 1:
    print("[skip] already patched")
    sys.exit(0)
if n_old != 1:
    print(f"[abort] expect exactly 1 occurrence of {OLD!r}, got {n_old} — 不写，人工核")
    sys.exit(1)
open(P, "w", encoding="utf-8").write(src.replace(OLD, NEW))
print("[ok] patched timeout=900 -> timeout=3600")
