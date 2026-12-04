# -*- coding: utf-8 -*-
"""validate_report.py — 漏洞报告格式校验器（P4-2）

校验 tasks/*_SRC挖洞/报告/*.md：
  1. 必填节是否齐全（标签行，来源 rules/vuln-report-format.md 表一「正文怎么写（版式 + 8 块）」
     ——2026-09-18 硬编码抽取：首行=漏洞标题（无标签）、目标网站URL：、漏洞等级：、
     漏洞描述：、漏洞危害：、涉及接口清单：、复现步骤：、修复建议：）
  2. 漏洞等级取值 ∈ {低危, 中危, 高危, 严重}（低危=参考级，规则允许）
  3. CRLF 字节校验（rb 读，数未被 \r 前置的裸 \n）
  4. 文件名与首行标题一致性（仅提示不判死；首行带「漏洞标题：」标签也提示）

用法: python scripts/validate_report.py [tasks根]
输出: 逐篇判定 + 汇总统计（stdout）
"""
import io
import os
import sys

sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# 必填节标签 —— 来源：rules/vuln-report-format.md 表一（8 块中的 7 个标签行；首行标题无标签）
REQUIRED_LABELS = [
    "目标网站URL：",
    "漏洞等级：",
    "漏洞描述：",
    "漏洞危害：",
    "涉及接口清单：",
    "复现步骤：",
    "修复建议：",
]
VALID_LEVELS = {"低危", "中危", "高危", "严重"}


def check_report(path):
    """返回 (问题列表, 提示列表)。问题=不合格原因；提示=不判死的观察项。"""
    problems, notes = [], []
    raw = open(path, "rb").read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return ["非 UTF-8 编码（或含 BOM 外杂字节）"], notes

    lines = text.split("\r\n") if "\r\n" in text else text.split("\n")

    # CRLF 字节校验：所有 \n 必须紧跟 \r
    bare_lf = 0
    for i, b in enumerate(raw):
        if b == 0x0A and (i == 0 or raw[i - 1] != 0x0D):
            bare_lf += 1
    if bare_lf:
        problems.append(f"裸 LF x{bare_lf}（应为全 CRLF）")

    first = lines[0].strip() if lines else ""

    # 首行标题
    if not first:
        problems.append("首行为空（应为漏洞标题行）")
    elif first.startswith("漏洞标题："):
        problems.append('首行带「漏洞标题：」标签（文件名已是标题，首行应为裸标题）')
        first_title = first[len("漏洞标题："):]
    else:
        first_title = first

    # 文件名一致性（提示级）：Windows 文件名禁用字符与空白做宽松归一比较
    stem = os.path.splitext(os.path.basename(path))[0]
    if len(stem) > 3 and stem[:2].isdigit() and stem[2] in (" ", "　"):
        stem = stem[3:].strip()  # 剥 NN 编号前缀再与首行标题比对
    def norm(s):
        return "".join(c for c in s if c not in '：:＂"＃#?*|<>/\\_、 \t').strip()
    if norm(first_title) != norm(stem):
        notes.append(f"首行标题与文件名不一致：文件名「{stem[:40]}」 vs 首行「{first_title[:40]}」")

    # 必填节（标签行允许同行带值，如「目标网站URL：https://…」→ startswith 判存在）
    stripped = [l.strip() for l in lines]
    for label in REQUIRED_LABELS:
        if not any(l.startswith(label) for l in stripped):
            problems.append(f"缺必填节「{label}」")

    # 漏洞等级取值（「低危（参考）」等纯括号后缀 = 规则允许的参考级写法，降为提示）
    for l in stripped:
        if l.startswith("漏洞等级："):
            val = l[len("漏洞等级："):].strip()
            if val in VALID_LEVELS:
                pass
            elif any(val.startswith(v) and val[len(v):].strip().startswith("（") for v in VALID_LEVELS):
                notes.append(f"漏洞等级带括号后缀「{val}」（合规参考级写法，建议归一为裸「低危」）")
            else:
                problems.append(f"漏洞等级取值异常「{val}」（应为 低危/中危/高危/严重）")
            break
    return problems, notes


# 假点库对照（B-2）——提示式，不判死。
# 设计原则（遵循 false-positive-cases.md 自述）：判例是“优先级过滤器不是黑名单”，
# 证据优先于经验规则。故本层只在报告命中某类假点的触发特征、且正文未见对应
# “反例/排除”论证时，输出 note 级提示（去论证哪条），绝不把报告判为不合格。
#
# 每条：vulnclass 触发词（报告命中即疑似该类）→ 该类假点要求论证排除的点（关键词任一出现即视为已论证）。
FP_CHECKS = [
    ("反射型 XSS 假点", ["反射型 XSS", "反射xss", "reflected xss", "反射型跨站"],
     ["谁会打开", "分享", "消息场景", "管理员预览", "csrf 自动触发", "他人上下文", "受害者"]),
    ("未授权访问公开资源假点", ["未授权访问", "越权访问", "unauthorized", "匿名可读"],
     ["非公开语义", "个人数据", "内部功能", "带/不带 token 差分", "token 差分", "内部路径", "内部架构"]),
    ("开放重定向不可控假点", ["开放重定向", "open redirect", "任意跳转"],
     ["外部域", "白名单", "参数可控", "跳到外部"]),
    ("CSRF 链断假点", ["csrf", "跨站请求伪造"],
     ["状态变更", "cookie 自动携带", "会话自动", "无 token", "origin 校验", "无 origin"]),
    ("SSRF 固定内容假点", ["ssrf", "服务端请求伪造"],
     ["独立证据", "排除重定向", "排除缓存", "带外", "oob", "dns 回连", "collaborator"]),
    ("SQLi 看起来可注入假点", ["sql 注入", "sqli", "sql注入"],
     ["基线", "差分", "延时", "布尔", "报错", "对照", "排除抖动"]),
    ("弱口令自注册账号假点", ["弱口令", "弱密码", "暴力破解", "爆破成功"],
     ["默认账号", "他人账号", "可影响他人", "出厂默认", "历史遗留", "账号枚举"]),
    ("越权对象归属不明假点", ["越权", "idor", "bola", "水平越权", "垂直越权"],
     ["对象归属", "对象来源", "归属字段", "身份上下文", "对象清单", "第二身份", "两个账号"]),
    ("竞态单次异常假点", ["竞态", "race condition", "条件竞争", "并发"],
     ["服务端状态", "独立对照", "排除重放", "排除缓存", "多次一致", "单包"]),
    ("支付金额前端假点", ["支付金额", "改价", "金额篡改", "0 元", "负数金额"],
     ["服务端接受", "结算状态", "订单状态", "后端可复核", "最终结算"]),
    ("短信邮件频控假点", ["短信轰炸", "邮件轰炸", "频控", "短信炸弹", "验证码轰炸"],
     ["授权号", "自家流程", "服务端状态", "实际投递", "配置"]),
]


def check_fp_crossref(text):
    """返回 note 列表：命中某类假点触发特征、但正文未见其排除论证时的提示。"""
    low = text.lower()
    notes = []
    for name, triggers, exclusions in FP_CHECKS:
        if not any(t.lower() in low for t in triggers):
            continue
        if any(e.lower() in low for e in exclusions):
            continue  # 已见排除论证，放行
        notes.append(
            f"疑似【{name}】触发特征命中，但正文未见对应「反例/排除」论证——"
            f"按 知识库/false-positive-cases.md 确认已排除该假点（如仍成立请在报告写明排除依据）"
        )
    return notes


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "tasks")
    root = os.path.abspath(root)
    rows = []  # (task, file, problems, notes)
    for entry in sorted(os.listdir(root)):
        if not entry.endswith("_SRC挖洞"):
            continue
        rdir = os.path.join(root, entry, "报告")
        if not os.path.isdir(rdir):
            continue
        for fn in sorted(os.listdir(rdir)):
            if fn.lower().endswith(".md") and not fn.startswith("00 "):
                fpath = os.path.join(rdir, fn)
                p, n = check_report(fpath)
                # 假点库对照（提示式，不判死）：追加 note，不进 problems
                try:
                    _raw = open(fpath, "rb").read().decode("utf-8", "replace")
                    n = n + check_fp_crossref(_raw)
                except OSError:
                    pass
                rows.append((entry, fn, p, n))

    total = len(rows)
    bad = [r for r in rows if r[2]]
    print(f"== 报告格式校验：共 {total} 篇，合格 {total - len(bad)}，不合格 {len(bad)} ==\n")
    if bad:
        print("---- 不合格明细 ----")
        for task, fn, p, n in bad:
            print(f"[{task}] {fn}")
            for x in p:
                print(f"    ✗ {x}")
            for x in n:
                print(f"    · 提示: {x}")
    notes_only = [r for r in rows if not r[2] and r[3]]
    if notes_only:
        print("\n---- 合格但有提示 ----")
        for task, fn, p, n in notes_only:
            print(f"[{task}] {fn}")
            for x in n:
                print(f"    · {x}")
    # 原因分布统计
    from collections import Counter
    dist = Counter()
    for _, _, p, _ in bad:
        for x in p:
            key = x.split("x")[0].split("「")[0].rstrip()
            dist[key] += 1
    if dist:
        print("\n---- 原因分布 ----")
        for k, v in dist.most_common():
            print(f"  {v:>3}  {k}")
    return 0 if not bad else 1


if __name__ == "__main__":
    sys.exit(main())
