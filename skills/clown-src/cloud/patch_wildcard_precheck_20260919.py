# -*- coding: utf-8 -*-
"""src-scout pipeline.py 泛解析预检补丁（2026-09-19，老大授权直接改造）

改动：
1. run_brute 前新增 is_wildcard_domain()：每域 3 个随机假子域解析测试，≥2 个可解析 = 泛解析域
2. run_brute 主循环枚举前先预检：泛解析域跳过词表（词表命中全是兜底假站，纯浪费），
   日志记一行"泛解析预检命中"，并指明资产改走 FOFA 反筛 + 证书源（本地侧口径）
3. 收尾补一行"泛解析跳过词表 N 个域: ..."

回滚：cp /opt/src-scout/pipeline.py.bak-20260919 /opt/src-scout/pipeline.py
用远端 python3 执行：python3 patch_wildcard_precheck_20260919.py
"""
import pathlib

P = pathlib.Path("/opt/src-scout/pipeline.py")
src = P.read_text(encoding="utf-8")

PRECHECK_FN = '''def is_wildcard_domain(d, samples=3):
    """泛解析预检：随机假子域解析测试。≥2 个假子域可解析 = 泛解析域（词表命中全是兜底假站）。

    返回 True 表示跳过该域的词表枚举；资产改走 FOFA 反筛 + crt.sh 证书源（本地侧口径）。
    """
    import socket
    import random
    import string
    ok = 0
    for _ in range(samples):
        label = "".join(random.choice(string.ascii_lowercase) for _ in range(12))
        try:
            socket.getaddrinfo("%s.%s" % (label, d), None, socket.AF_INET)
            ok += 1
        except Exception:
            pass
    return ok >= 2


'''

ANCHOR_FN = "def run_brute(task, domains):"
assert src.count(ANCHOR_FN) == 1, "run_brute 锚点不唯一"
src = src.replace(ANCHOR_FN, PRECHECK_FN + ANCHOR_FN, 1)

OLD_LOOP = '''    for d in domains:
        log(task, "主动 DNS 枚举: %s（词表 %s，限速 %s qps）" % (d, use_wl.name, rl))'''
assert src.count(OLD_LOOP) == 1, "主循环锚点不唯一"
NEW_LOOP = '''    wildcard_skipped = []
    for d in domains:
        if is_wildcard_domain(d):
            log(task, "泛解析预检命中: %s（假子域可解析）→ 跳过词表枚举，资产改走 FOFA 反筛 + 证书源（本地侧）" % d)
            wildcard_skipped.append(d)
            continue
        log(task, "主动 DNS 枚举: %s（词表 %s，限速 %s qps）" % (d, use_wl.name, rl))'''
src = src.replace(OLD_LOOP, NEW_LOOP, 1)

OLD_TAIL = '''    log(task, "主动枚举得到 host %d 个" % len(found))
    return found'''
assert src.count(OLD_TAIL) == 1, "收尾锚点不唯一"
NEW_TAIL = '''    if wildcard_skipped:
        log(task, "泛解析跳过词表 %d 个域: %s" % (len(wildcard_skipped), ",".join(wildcard_skipped)))
    log(task, "主动枚举得到 host %d 个" % len(found))
    return found'''
src = src.replace(OLD_TAIL, NEW_TAIL, 1)

P.write_text(src, encoding="utf-8")
print("patched OK: is_wildcard_domain + 预检跳过 + 收尾统计")
