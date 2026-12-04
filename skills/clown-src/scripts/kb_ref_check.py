# -*- coding: utf-8 -*-
"""kb_ref_check.py — 知识库/规则交叉引用检查器（P4-7）

扫描：AGENTS.md、rules/*.md、skills/clown-src/SKILL.md、skills/clown-src/知识库/*.md
  1. 「X.md」式文件引用 → 存在性检查（多根解析：引用文件所在目录、rules/、
     skills/clown-src/知识库/、skills/clown-src/、项目根、platforms/ 递归、reports/、
     reports/archive/）；URL 内的 .md 跳过。
  2. 「§数字/§汉字」式节引用 → 无法可靠定位目标文件的只做共现统计
     （「X.md §N」同行共现时 X.md 照常做存在性检查）。

用法: python scripts/kb_ref_check.py
输出: 悬空引用清单 + 统计（stdout）。只报不改。
"""
import os
import re
import sys
from collections import defaultdict

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
PROJECT_ROOT = os.path.abspath(os.path.join(ROOT, "..", ".."))
SCAN = [os.path.join(ROOT, "AGENTS.md")]
SCAN += [os.path.join(ROOT, "rules", f) for f in os.listdir(os.path.join(ROOT, "rules")) if f.endswith(".md")]
SCAN += [os.path.join(ROOT, "SKILL.md")]
KB_ROOT = os.path.join(ROOT, "知识库")
if os.path.isdir(KB_ROOT):
    SCAN += [os.path.join(KB_ROOT, f) for f in os.listdir(KB_ROOT) if f.endswith(".md")]

# 文件名 token：以 中英数/中文 开头，允许 .-_（）中文及 / \（支持 skills/clown-src/SKILL.md 式路径引用）；以 .md 结尾。
# lookbehind 挡住 \w - . / （ ( ，防止从长文件名中间切出尾巴（browser-division-of-labor.md -> division-of-labor.md）
MD_REF = re.compile(r"(?<![\w\-./（(])([\w\u4e00-\u9fff][\w\-./\\（）\u4e00-\u9fff]*?\.md)\b")
SEC_REF = re.compile(r"§[\d一二三四五六七八九十百\.．]+[a-zA-Z\d]?")

# 任务运行时动态产物 / 占位示例文件名：不在全局库内，单独归类不算真悬空（按 basename 匹配）
DYNAMIC_NAMES = {
    "线程必读.md", "账号.md", "种子队列.md", "seed_queue.md", "src经验.md", "经验.md", "复盘.md",
    "DONE.md", "待人工.md", "latest.md", "codes.md", "xxx.md", "交接文档.md", "提交台账.md",
    "AGENTS.md", "endpoints.md", "速查.md",  # 任务/运维上下文，不要求打包在 Skill 根
    "AGENT.md", "IDENTITY.md", "SOUL.md",  # 知识库 agent-tool-exec-test.md 内为举例文本，非真实引用
}


def find_file(name, src_dir):
    """多根解析：命中返回相对 ROOT 的路径，否则 None。name 可带路径（/ 或 \\）。"""
    name = name.strip("（）()")
    cands = []
    # 1) 引用文件所在目录（含知识库内部互引）
    cands.append(os.path.join(src_dir, name))
    # 2) Skill 根与工作区根的路径引用（例如 知识库/x.md、skills/clown-src/SKILL.md）
    cands.append(os.path.join(ROOT, name))
    cands.append(os.path.join(PROJECT_ROOT, name))
    cands.append(os.path.join(ROOT, "scripts", name))
    # 3) 常识根（全名与 basename 两轮：basename 覆盖从长路径中段切出的片段）
    base = os.path.basename(name.replace("\\", "/"))
    for nm in (name, base):
        for sub in ("rules", "知识库", "skills", "platforms", "reports", os.path.join("reports", "archive")):
            cands.append(os.path.join(ROOT, sub, nm))
            cands.append(os.path.join(PROJECT_ROOT, sub, nm))
    for c in cands:
        if os.path.isfile(c):
            return os.path.relpath(c, ROOT)
    # 4) Known shared reference roots, only when present in this checkout.
    for nm in (name, base):
        for sub in (os.path.join(PROJECT_ROOT, "platforms"), os.path.join(PROJECT_ROOT, "clown-src-6k-skill")):
            b = sub
            if not os.path.isdir(b):
                continue
            for r, _d, fs in os.walk(b):
                if nm in fs:
                    return os.path.relpath(os.path.join(r, nm), PROJECT_ROOT)
    return None


def main():
    dangling = defaultdict(list)   # src -> [(lineno, name)] 真悬空
    dyn = defaultdict(list)        # 动态/占位文件名（豁免）
    ban = defaultdict(list)        # 禁令/提法行内的引用（豁免：如「禁止按日期拆 打穿短表-2026-08.md」）
    ext = defaultdict(list)        # 外部弹药库/绝对路径引用（豁免：指向本仓库之外的真实路径）
    ok_count = 0
    sec_total = 0
    sec_with_file = 0
    # Only explicit external skill/path roots qualify; local references/ is resolved normally.
    EXT_MARKERS = ("src-hunter", "reverse-skill-router", "payloader", "C:\\Users", "C:/Users")
    for src in SCAN:
        if not os.path.isfile(src):
            continue
        rel = os.path.relpath(src, ROOT)
        text = open(src, "rb").read().decode("utf-8", "replace")
        for i, line in enumerate(text.splitlines(), 1):
            # 去掉 URL，防 http://x.md 误报
            clean = re.sub(r"https?://\S+", "", line)
            secs = SEC_REF.findall(clean)
            sec_total += len(secs)
            line_ban = "禁止" in clean
            line_ext = any(k in clean for k in EXT_MARKERS)
            for m in MD_REF.finditer(clean):
                name = m.group(1)
                hit = find_file(name, os.path.dirname(src))
                if hit:
                    ok_count += 1
                    if secs:
                        sec_with_file += 1
                elif line_ban:
                    ban[rel].append((i, name))
                elif line_ext or ("运维工作区" in clean and name.replace("\\", "/").startswith("reports/")):
                    ext[rel].append((i, name))
                elif os.path.basename(name.replace("\\", "/")) in DYNAMIC_NAMES:
                    dyn[rel].append((i, name))
                else:
                    dangling[rel].append((i, name))
    print("== kb_ref_check 悬空引用清单 ==")
    if not dangling:
        print("（无）")
    n = 0
    for src in sorted(dangling):
        print(f"\n[{src}]")
        for i, name in dangling[src]:
            print(f"  L{i}: {name}")
            n += 1
    ndyn = sum(len(v) for v in dyn.values())
    nban = sum(len(v) for v in ban.values())
    next_ = sum(len(v) for v in ext.values())
    print(f"\n== 统计：.md 引用解析成功 {ok_count}，悬空 {n}（来自 {len(dangling)} 个文件）"
          f"；另动态/占位名 {ndyn} 处、禁令提法行 {nban} 处、外部路径 {next_} 处（均豁免） ==")
    if ban:
        print("== 豁免明细（禁令提法）：")
        for src in sorted(ban):
            for i, name in ban[src]:
                print(f"  [{src}] L{i}: {name}")
    if ext:
        print("== 豁免明细（外部路径）：")
        for src in sorted(ext):
            for i, name in ext[src]:
                print(f"  [{src}] L{i}: {name}")
    print(f"== §节引用共 {sec_total} 处（其中与 .md 引用同行的 {sec_with_file} 处已随文件检查） ==")
    return 0


if __name__ == "__main__":
    sys.exit(main())
