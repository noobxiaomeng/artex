# -*- coding: utf-8 -*-
"""src-scout pipeline.py：subfinder 打开 -all 源（2026-09-21，老大授权）

实测（某电力高校，云上）：
  默认源  : 53 host / 31s
  -all    : 254 host / 31s   ← 同一耗时，+201 host（webvpn/财务/档案/保卫处等全冒出来）
结论：默认源只是「免 Key 子集」，-all 会把其余公开源（commoncrawl/waybackarchive/
threatcrowd/sitedossier/anubis/rapiddns 等）也查一遍；需要 Key 的源无 Key 会静默失败，无副作用。

改动：
1. enumerate_hosts 增加 SF_ALL 开关（env `SUBFINDER_ALL`，默认 1）→ 命中时给 subfinder 追加 -all
2. 文件头功能说明补一行

回滚：cp /opt/src-scout/pipeline.py.bak-sfall-20260921 /opt/src-scout/pipeline.py
应用：python3 patch_subfinder_all_20260921.py （幂等）
"""
import pathlib

P = pathlib.Path("/opt/src-scout/pipeline.py")
src = P.read_text(encoding="utf-8")

if "SUBFINDER_ALL" in src:
    print("[skip] 已打过 subfinder -all 补丁")
    raise SystemExit(0)

OLD = """    for d in domains:
        rc, out, err = sh([str(SUBFINDER), "-d", d, "-silent", "-timeout", "8"], timeout=300)
"""
NEW = """    use_all = env_int("SUBFINDER_ALL", 1)
    for d in domains:
        cmd = [str(SUBFINDER), "-d", d, "-silent", "-timeout", "8"]
        if use_all:
            cmd.append("-all")
        rc, out, err = sh(cmd, timeout=400)
"""
HEAD_ANCHOR = "  * 第三资产源 crt.sh（证书透明度，零额度）：full 模式默认开（CRT_ENABLED=0 关闭）\n"
HEAD_NEW = HEAD_ANCHOR + "  * 被动枚举默认带 -all（SUBFINDER_ALL=0 关闭）：实测同耗时下 53→254 host\n"

assert OLD in src, "enumerate_hosts 锚点未找到"
src = src.replace(OLD, NEW, 1)
if HEAD_ANCHOR in src:
    src = src.replace(HEAD_ANCHOR, HEAD_NEW, 1)
P.write_text(src, encoding="utf-8")
print("[ok] subfinder -all 补丁已应用 →", P)
