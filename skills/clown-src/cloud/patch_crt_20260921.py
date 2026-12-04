# -*- coding: utf-8 -*-
"""src-scout pipeline.py 第三资产源 crt.sh 补丁（2026-09-21，老大授权）

背景：FOFA 无 backup Key、余额一把烧完即停（实测 1 F点/条，剩 3867 点）。
本补丁给云上 pipeline 加**零额度的第三资产源** crt.sh（证书透明度日志），
让「无 FOFA」也能持续长面。被动 subfinder + 主动 dnsx + crt.sh 三源合流。

改动：
1. 新增 crt_hosts(task, domains)：主源 crt.sh（重试+退避）→ 回退 certspotter（免费）
   - 失败重试（CRT_RETRIES，默认 2 次，间隔 5s）；域间礼貌间隔（CRT_SLEEP，默认 3s）
   - 解析 name_value / common_name，拆多行多值，去 *. 前缀，只留 DOMAIN_RE 合格且属于该域的
   - 单次响应上限 8MB（crt.sh 大校可达数百 KB）
2. run_task 中 enumerate_hosts 之后合流（**仅 full 模式**，CRT_ENABLED=0 可关）
3. 文件头功能说明补一行

回滚：cp /opt/src-scout/pipeline.py.bak-crt-20260921 /opt/src-scout/pipeline.py
应用：python3 patch_crt_20260921.py   （远端执行；幂等：已打过则跳过）
"""
import pathlib

P = pathlib.Path("/opt/src-scout/pipeline.py")
src = P.read_text(encoding="utf-8")

if "def crt_hosts(" in src:
    print("[skip] 已打过 crt.sh 补丁")
    raise SystemExit(0)

CRT_FN = '''def crt_hosts(task, domains):
    """第三资产源：证书透明度日志（零额度，无 FOFA 也能长面）。

    主源 crt.sh（不稳，重试+退避），回退 certspotter（免费版仅回近期签发，量少但稳定）。
    只查 watch/ 点名的授权域；只留属于该域、通过 DOMAIN_RE 的合格主机名。
    """
    if not domains:
        return set()
    retries = env_int("CRT_RETRIES", 2)
    timeout = env_int("CRT_TIMEOUT", 45)
    gap = env_int("CRT_SLEEP", 3)
    found = set()
    crt_fail = 0          # crt.sh 连续失败域数（≥2 = 本轮熔断，直接走回退源，省 20s/域空等）
    for d in domains:
        names = set()

        def _collect(raw, into):
            for part in str(raw or "").splitlines():
                for h in part.split(","):
                    h = h.strip().lower()
                    if h.startswith("*."):
                        h = h[2:]
                    if "@" in h or " " in h or len(h) > 253:
                        continue
                    if (h == d or h.endswith("." + d)) and DOMAIN_RE.match(h):
                        into.add(h)

        # 主源：crt.sh（退避 5s / 15s；连续 2 域全败则本轮熔断）
        crt_ok = False
        for attempt in range(retries + 1) if crt_fail < 2 else []:
            if attempt:
                import time as _t
                _t.sleep(5 if attempt == 1 else 15)
            try:
                url = "https://crt.sh/?q=%%25.%s&output=json" % d
                req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                           "Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    data = r.read(8 * 1024 * 1024)
                entries = json.loads(data.decode("utf-8", "replace"))
                for e in entries if isinstance(entries, list) else []:
                    _collect(e.get("name_value"), names)
                    _collect(e.get("common_name"), names)
                if names:
                    crt_ok = True
                    break
                log(task, "crt.sh %s: 返回空（第 %d 次）" % (d, attempt + 1))
            except Exception as e:
                log(task, "crt.sh %s 第 %d 次失败: %s" % (d, attempt + 1, str(e)[:110]))
        if crt_fail >= 2:
            log(task, "crt.sh 本轮熔断（连续 %d 域失败）→ 直接用回退源" % crt_fail)
        crt_fail = 0 if crt_ok else (crt_fail + 1)

        # 回退：certspotter（免费无 token）
        if not names:
            try:
                url = ("https://api.certspotter.com/v1/issuances?domain=%s"
                       "&include_subdomains=true&match_wildcards=true&expand=dns_names" % d)
                req = urllib.request.Request(url, headers={"User-Agent": UA,
                                                           "Accept": "application/json"})
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    entries = json.loads(r.read(4 * 1024 * 1024).decode("utf-8", "replace"))
                for e in entries if isinstance(entries, list) else []:
                    for n in e.get("dns_names") or []:
                        _collect(n, names)
                log(task, "certspotter %s: %d host（回退源）" % (d, len(names)))
            except Exception as e:
                log(task, "certspotter %s 失败: %s" % (d, str(e)[:110]))

        got = len(names - found)
        found |= names
        log(task, "证书源 %s: +%d host（累计 %d）" % (d, got, len(found)))
        if gap:
            import time as _t
            _t.sleep(gap)
    log(task, "证书源合计新增 host %d 个" % len(found))
    return found


'''

CALL_ANCHOR = """    hosts = enumerate_hosts(task, domains)
    brute_domains = read_brute_list(task) if mode == "full" else []
"""
CALL_NEW = """    hosts = enumerate_hosts(task, domains)
    if mode == "full" and env_int("CRT_ENABLED", 1):
        try:
            crt = crt_hosts(task, domains)
            if crt:
                hosts |= crt
        except Exception as e:
            log(task, "crt.sh 源异常: %s" % str(e)[:160])
    brute_domains = read_brute_list(task) if mode == "full" else []
"""

HEAD_ANCHOR = "  * 主动 DNS 枚举（dnsx）只对 brute/{任务}.txt 里点名的域名开，默认关闭\n"
HEAD_NEW = HEAD_ANCHOR + "  * 第三资产源 crt.sh（证书透明度，零额度）：full 模式默认开（CRT_ENABLED=0 关闭）\n"

FN_ANCHOR = "def is_wildcard_domain(d, samples=3):"

assert CALL_ANCHOR in src, "run_task 调用锚点未找到"
assert FN_ANCHOR in src, "函数插入锚点未找到"
assert HEAD_ANCHOR in src, "文件头锚点未找到"

src = src.replace(HEAD_ANCHOR, HEAD_NEW, 1)
src = src.replace(FN_ANCHOR, CRT_FN + FN_ANCHOR, 1)
src = src.replace(CALL_ANCHOR, CALL_NEW, 1)
P.write_text(src, encoding="utf-8")
print("[ok] crt.sh 补丁已应用 →", P)
