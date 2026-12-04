#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""幂等补丁：pipeline.py 探活入参加自环守卫（self-loop guard）。

背景（2026-10-02 某高校任务实证）：域名解析到 127.0.0.1（黑洞占位）时，侦察机上的
httpx 会把请求打到本机自身 web 服务——本机 443 vhost 对任意 Host 兜底应答，
pipeline 把侦察机自己的站点记成了目标资产（oauth/pwd/status「影子博客」假象，
W3-1 四重证伪）。同样适用解析到本机公网 IP 的自指场景。

改动点（两处，均在 probe_hosts 附近）：
  1) 在 `def probe_hosts(task, hosts):` 前插入两个辅助函数：
     _self_loop_ips()  —— 本机全部接口 IP + loopback（300s 缓存）
     split_self_loop() —— 按 DNS 解析结果切分 (正常, 自环) 两组；解析失败不拦
  2) probe_hosts() 开头（HTTPX.exists() 检查块后）插入过滤：
     自环 host 跳过并 log 标注；全自环时直接返回空 records

幂等：文件已含 "def split_self_loop" 时输出 [ok] 已是目标值，不改写。
回滚：cp pipeline.py.bak-selfloop-20261002 pipeline.py
（跑法：scp 本件到云 /tmp/ 后 `sudo -u scout python3 /tmp/patch_selfloop_guard_20261002.py`）
"""
import shutil
import sys

PATH = "/opt/src-scout/pipeline.py"
BAK = PATH + ".bak-selfloop-20261002"

ANCHOR_DEF = "def probe_hosts(task, hosts):"

HELPER = '''def _self_loop_ips():
    """本机全部接口 IP + loopback（300s 缓存）。P0-7 自环守卫用。"""
    import time as _time
    cache = getattr(_self_loop_ips, "_cache", None)
    if cache and _time.time() - cache[0] < 300:
        return cache[1]
    ips = {"127.0.0.1", "0.0.0.0", "::1"}
    try:
        for ai in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(ai[4][0].split("%")[0])
    except socket.gaierror:
        pass
    try:
        _rc, out, _err = sh(["ip", "-o", "addr", "show"])
        for line in out.splitlines():
            parts = line.split()
            if len(parts) >= 4 and "/" in parts[3]:
                ips.add(parts[3].split("/")[0])
    except Exception:
        pass
    _self_loop_ips._cache = (_time.time(), ips)
    return ips


def split_self_loop(hosts):
    """P0-7 自环守卫（2026-10-02）：域名解析到 127.0.0.0/8、::1 或本机自身 IP 时，
    httpx 会打到侦察机自己的 web 服务（任意 Host 兜底 vhost），把本机当目标资产——
    2026-10-02 某高校任务 oauth/pwd/status「影子博客」假象根因。
    解析失败不拦（维持 httpx 原行为）。返回 (正常 host 列表, 自环 host 列表)。
    """
    mine = _self_loop_ips()
    ok, bad = [], []
    for h in hosts:
        name = str(h).strip().lower()
        name = name.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
        if not name or not DOMAIN_RE.match(name):
            ok.append(h)
            continue
        try:
            infos = socket.getaddrinfo(name, None)
        except socket.gaierror:
            ok.append(h)
            continue
        hit = False
        for ai in infos:
            ip = ai[4][0].split("%")[0].lower()
            if ip.startswith("::ffff:"):
                ip = ip[7:]
            if ip in mine or ip.startswith("127."):
                hit = True
                break
        if hit:
            bad.append(h)
        else:
            ok.append(h)
    return ok, bad


'''

OLD_HEAD = '''    if not HTTPX.exists():
        log(task, "httpx 不存在，无法探活")
        return records
'''

NEW_HEAD = OLD_HEAD + '''    hosts, _selfloop = split_self_loop(sorted(hosts))
    if _selfloop:
        log(task, "自环守卫：跳过解析到本机/loopback 的 host %d 个（防把侦察机自身 vhost 当资产）: %s"
            % (len(_selfloop), ",".join(_selfloop[:20]) + ("..." if len(_selfloop) > 20 else "")))
    if not hosts:
        log(task, "自环守卫后无可探活 host")
        return records
'''


def main():
    with open(PATH, "r", encoding="utf-8") as f:
        src = f.read()

    if "def split_self_loop" in src:
        print("[ok] 已是目标值（split_self_loop 已存在），不改动")
        return 0

    if "import socket" not in src:
        print("[fail] pipeline.py 无 import socket，需人工确认，中止")
        return 1
    n_def = src.count(ANCHOR_DEF)
    n_head = src.count(OLD_HEAD)
    if n_def != 1:
        print("[fail] 锚点 %r 出现 %d 次（预期 1），中止" % (ANCHOR_DEF, n_def))
        return 1
    if n_head != 1:
        print("[fail] probe_heads 头块 %r 出现 %d 次（预期 1），中止" % (OLD_HEAD[:40], n_head))
        return 1

    shutil.copy2(PATH, BAK)
    patched = src.replace(ANCHOR_DEF, HELPER + ANCHOR_DEF, 1)
    patched = patched.replace(OLD_HEAD, NEW_HEAD, 1)

    with open(PATH, "w", encoding="utf-8") as f:
        f.write(patched)

    print("[ok] 已打补丁：备份=%s" % BAK)
    print("[ok] 插入辅助函数：_self_loop_ips / split_self_loop（probe_hosts 前）")
    print("[ok] probe_hosts 开头插入自环过滤（自环 log 标注 + 全自环返回空）")
    print("[verify] grep 预期：")
    print("  grep -n 'split_self_loop\\|自环守卫' %s" % PATH)
    print("[verify] 语法：python3 -m py_compile %s" % PATH)
    return 0


if __name__ == "__main__":
    sys.exit(main())
