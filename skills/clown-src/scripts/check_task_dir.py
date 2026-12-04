# -*- coding: utf-8 -*-
"""check_task_dir.py — 任务目录结构校验器（P4-3）

校验 tasks/*_SRC挖洞 的结构（依据 AGENTS.md 项目目录节 + rules/desktop-task-folder.md）：
  - 应有子目录：{短名}_dig/（至少一个 *_dig）、资产/、js/、报告/
  - 线程必读.md：应在任一 *_dig/ 内（开新任务起手建，条文 rules/hunt-iter.md）
  - 顶层散文件清单：任务根下除 README.md 与上述目录外的文件全部列出（供人工判断）
报告目录内非 .md 的混入物（PNG 等）也提示。

用法: python scripts/check_task_dir.py [tasks根]
输出: 逐任务判定 + 汇总（stdout）
"""
import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

EXPECT_DIRS = ["资产", "js", "报告"]


def check_task(tpath):
    """返回 (问题列表, 散文件列表)"""
    problems = []
    entries = sorted(os.listdir(tpath))
    digdirs = [e for e in entries if e.endswith("_dig") and os.path.isdir(os.path.join(tpath, e))]
    if not digdirs:
        problems.append("缺 *_dig/ 目录")
    for d in EXPECT_DIRS:
        if d not in entries or not os.path.isdir(os.path.join(tpath, d)):
            problems.append(f"缺目录「{d}/」")
    # 线程必读.md：在任一 *_dig/ 下即可（也可能在 *_dig/cloud/ 等，只查一层与两层）
    found = []
    for dd in digdirs:
        for root, dirs, files in os.walk(os.path.join(tpath, dd)):
            for fn in files:
                if fn == "线程必读.md":
                    found.append(os.path.relpath(os.path.join(root, fn), tpath))
    if not found:
        problems.append("缺 线程必读.md（应在 *_dig/ 内）")
    # 顶层散文件（README.md 视为合规）
    loose = [e for e in entries
             if os.path.isfile(os.path.join(tpath, e)) and e.lower() != "readme.md"]
    # 报告目录混入非 md
    rdir = os.path.join(tpath, "报告")
    if os.path.isdir(rdir):
        for e in sorted(os.listdir(rdir)):
            p = os.path.join(rdir, e)
            if os.path.isdir(p):
                problems.append(f"报告/ 下有子目录「{e}/」（正式报告应只有 .md）")
            elif not e.lower().endswith(".md"):
                problems.append(f"报告/ 下混入非 md 文件「{e}」")
    return problems, loose, found


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "tasks")
    root = os.path.abspath(root)
    tasks = [e for e in sorted(os.listdir(root))
             if e.endswith("_SRC挖洞") and os.path.isdir(os.path.join(root, e))]
    bad = 0
    for t in tasks:
        p, loose, found = check_task(os.path.join(root, t))
        status = "OK " if not p else "BAD"
        if p:
            bad += 1
        print(f"[{status}] {t}")
        for x in p:
            print(f"    ✗ {x}")
        if found:
            print(f"    · 线程必读: {found[0]}" + (f"（另 {len(found)-1} 处）" if len(found) > 1 else ""))
        if loose:
            print(f"    · 顶层散文件({len(loose)}): {'、'.join(loose[:6])}" + ("…" if len(loose) > 6 else ""))
    print(f"\n== 任务目录校验：共 {len(tasks)} 个任务，结构合规 {len(tasks)-bad}，不合规 {bad} ==")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
