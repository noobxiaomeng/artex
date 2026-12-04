# -*- coding: utf-8 -*-
"""task_ledger.py — 任务进度台账生成器（P4-8）

扫描 tasks/*_SRC挖洞，每任务输出：
  任务名 / 报告数（报告/*.md）/ *_dig 是否有线程必读.md /
  最后活动（该任务树最大 mtime，YYYY-MM-DD）/ 总体积 MB

输出：stdout + reports/任务台账_YYYY-MM-DD.md（CRLF，UTF-8 无 BOM）。
用法: python scripts/task_ledger.py [--no-file]
"""
import os
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TASKS = os.path.join(ROOT, "tasks")
TODAY = time.strftime("%Y-%m-%d")


def scan_task(tpath):
    reports = 0
    rdir = os.path.join(tpath, "报告")
    if os.path.isdir(rdir):
        reports = sum(1 for f in os.listdir(rdir) if f.lower().endswith(".md") and not f.startswith("00 "))
    has_mustread = False
    latest = 0.0
    size = 0
    for r, _dirs, files in os.walk(tpath):
        for fn in files:
            p = os.path.join(r, fn)
            try:
                st = os.stat(p)
            except OSError:
                continue
            size += st.st_size
            latest = max(latest, st.st_mtime)
            if fn == "线程必读.md" and "_dig" in r:
                has_mustread = True
    return reports, has_mustread, latest, size


def main():
    write_file = "--no-file" not in sys.argv
    tasks = [e for e in sorted(os.listdir(TASKS))
             if e.endswith("_SRC挖洞") and os.path.isdir(os.path.join(TASKS, e))]
    rows = []
    total_reports = 0
    for t in tasks:
        reports, has_mr, latest, size = scan_task(os.path.join(TASKS, t))
        total_reports += reports
        rows.append((t, reports, "有" if has_mr else "无",
                     time.strftime("%Y-%m-%d", time.localtime(latest)) if latest else "-",
                     f"{size/1024/1024:.1f}"))

    header = f"# 任务台账 {TODAY}\n\n由 `scripts/task_ledger.py` 生成（P4-8）；重跑刷新。\n"
    lines = [
        "| 任务 | 报告数 | 线程必读 | 最后活动 | 体积 MB |",
        "|------|--------|----------|----------|---------|",
    ] + [f"| {t} | {r} | {m} | {d} | {s} |" for t, r, m, d, s in rows]
    summary = f"\n共 {len(rows)} 个任务，报告 {total_reports} 篇。\n"
    md_text = header + "\n".join(lines) + "\n" + summary

    out = "\n".join(lines) + "\n" + summary
    sys.stdout.write(f"== 任务台账 {TODAY} ==\n{out}")

    if write_file:
        dest = os.path.join(ROOT, "reports", f"任务台账_{TODAY}.md")
        data = md_text.replace("\n", "\r\n").encode("utf-8")
        open(dest, "wb").write(data)
        back = open(dest, "rb").read()
        crlf = back.count(b"\r\n"); bare = back.count(b"\n") - crlf
        print(f"written: reports/任务台账_{TODAY}.md (CRLF={crlf}, bareLF={bare})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
