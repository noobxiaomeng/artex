# -*- coding: utf-8 -*-
"""kb_rot_check.py — 知识库腐化检查器（P4-9）

扫描 知识库/*.md，按两维标记"待复核"候选：
  1. 陈旧：mtime 超过阈值（默认 90 天）未更新。
  2. 无来源标注：正文无 SOURCE/来源/FIELD-DERIVED/RECONSTRUCTED/UPSTREAM 标注行。
两维都命中的优先级最高（老且无源 = 最可能腐化）。

设计口径：只报不改、不判死。知识库是实战沉淀，"老"不等于"错"——
稳定打法（如目录扫描基线）可以长期不动；本脚本只把"老且无源"的列出来
供人工决定是否复核/补源/归档，不自动删改。

来源标注识别：仅认行首（可带 > 引用）的 SOURCE/来源 等标记，
避免把正文里的 XSS payload 示例（如 `来源: <script>…`）误判为标注。

用法: python scripts/kb_rot_check.py [--days N]
输出: 待复核清单 + 统计（stdout）。只报不改。
"""
import os
import re
import sys
import time

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
KB = os.path.join(ROOT, "知识库")

# 来源标注：行首（允许 >、空白、# 前缀）后紧跟标记词。锚定行首避免误判正文示例。
SOURCE_RE = re.compile(
    r'^[\s>#*\-]*(SOURCE|来源|FIELD-DERIVED|RECONSTRUCTED|UPSTREAM)\b',
    re.IGNORECASE | re.MULTILINE,
)

# 机制/索引类文件：本就不需要外部来源标注，排除出"无源"判定。
EXEMPT = {"README.md", "打穿短表.md", "排障特征库.md", "false-positive-cases.md"}


def has_source(text):
    return bool(SOURCE_RE.search(text))


def main():
    days = 90
    if "--days" in sys.argv:
        i = sys.argv.index("--days")
        if i + 1 < len(sys.argv):
            days = int(sys.argv[i + 1])
    if not os.path.isdir(KB):
        print(f"知识库目录不存在: {KB}", file=sys.stderr)
        return 1

    now = time.time()
    cutoff = days * 86400
    stale, nosrc, both, ok = [], [], [], 0
    for fn in sorted(os.listdir(KB)):
        if not fn.endswith(".md"):
            continue
        path = os.path.join(KB, fn)
        age_days = int((now - os.path.getmtime(path)) / 86400)
        is_stale = (now - os.path.getmtime(path)) > cutoff
        try:
            text = open(path, "rb").read().decode("utf-8", "replace")
        except OSError:
            continue
        is_nosrc = (fn not in EXEMPT) and (not has_source(text))
        if is_stale and is_nosrc:
            both.append((fn, age_days))
        elif is_stale:
            stale.append((fn, age_days))
        elif is_nosrc:
            nosrc.append((fn, age_days))
        else:
            ok += 1

    total = len(both) + len(stale) + len(nosrc) + ok
    print(f"== 知识库腐化检查：共 {total} 篇，陈旧阈值 {days} 天 ==")
    print(f"   健康 {ok} · 老且无源 {len(both)} · 仅陈旧 {len(stale)} · 仅无源 {len(nosrc)}\n")

    if both:
        print(f"---- ⚠ 优先复核（老 ≥{days}天 且 无来源标注）----")
        for fn, age in sorted(both, key=lambda x: -x[1]):
            print(f"    {age:>4}天  {fn}")
    if stale:
        print(f"\n---- 仅陈旧（≥{days}天，但有来源，多为稳定打法，低优先）----")
        for fn, age in sorted(stale, key=lambda x: -x[1]):
            print(f"    {age:>4}天  {fn}")
    if nosrc:
        print(f"\n---- 仅无源标注（新但无 SOURCE，建议补标来源）----")
        for fn, age in sorted(nosrc, key=lambda x: -x[1]):
            print(f"    {age:>4}天  {fn}")
    if not (both or stale or nosrc):
        print("全部健康：无陈旧、无缺源。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
