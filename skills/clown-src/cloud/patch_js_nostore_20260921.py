# -*- coding: utf-8 -*-
"""src-scout pipeline.py：JS 正文不再上云保管（2026-09-21，老大思路）

现状：light_recon / js_watch 会把新增或变更的 JS **正文**写进 outbox/{任务}/{日期}/js/{host}/，
      导致 outbox 总量 199MB（单校可达 7MB），回拉与磁盘都吃紧。
改动：**云只做「发现」不做「保管」**——照旧抓取 + 算 sha256 + 提 API 路径（入 history.db），
      但 JS 正文默认**不落盘**；改为在日期目录写 js_manifest.tsv（host / url / sha16 / size），
      进站要用 JS 时**本机按需拉**（scripts/fetch_site_js.sh <host>）。
      恢复旧行为：env `JS_KEEP_FILES=1`。

回滚：cp /opt/src-scout/pipeline.py.bak-jsns-20260921 /opt/src-scout/pipeline.py
应用：python3 patch_js_nostore_20260921.py （幂等）
"""
import pathlib

P = pathlib.Path("/opt/src-scout/pipeline.py")
src = P.read_text(encoding="utf-8")
if "JS_KEEP_FILES" in src:
    print("[skip] 已打过 JS 不落盘补丁")
    raise SystemExit(0)

# 本文件是「生成器」：写入 pipeline.py 的代码里需要真正的 \t / \n 转义，
# 所以下面字符串里写双反斜杠（\\t / \\n），否则会先被 Python 解释成真实制表符/换行。
HELPER = '''def _append_js_manifest(date_dir, host, url, sha, size):
    """JS 正文不落盘（JS_KEEP_FILES=0，默认）时，只记「哪个 host 的哪个 JS 变了」。

    进站要用 JS 时本机按需拉：scripts/fetch_site_js.sh <host>（本地直连优先；
    本地不通的 host 再走云出口或单点 scp）。
    """
    try:
        date_dir.mkdir(parents=True, exist_ok=True)
        with open(str(date_dir / "js_manifest.tsv"), "a", encoding="utf-8") as f:
            f.write("\\t".join([host, url, (sha or "")[:16], str(size)]) + "\\n")
    except OSError:
        pass


'''

OLD1 = """        try:
            js_dir.mkdir(parents=True, exist_ok=True)
            (js_dir / fname).write_bytes(data)
        except OSError:
            pass
        out["js"].append({"url": u, "file": fname, "bytes": len(data), "sha256": sha})
"""
NEW1 = """        out["js"].append({"url": u, "file": fname, "bytes": len(data), "sha256": sha})
        if env_int("JS_KEEP_FILES", 0):
            try:
                js_dir.mkdir(parents=True, exist_ok=True)
                (js_dir / fname).write_bytes(data)
            except OSError:
                pass
        else:
            _append_js_manifest(date_dir, host, u, sha, len(data))
"""

OLD2 = """            if not old or old.get("sha256") != sha:
                try:
                    js_dir.mkdir(parents=True, exist_ok=True)
                    (js_dir / fname).write_bytes(data)
                except OSError:
                    pass
                _, apis, _ = scan_js_text(data.decode("utf-8", errors="ignore"))
"""
NEW2 = """            if not old or old.get("sha256") != sha:
                if env_int("JS_KEEP_FILES", 0):
                    try:
                        js_dir.mkdir(parents=True, exist_ok=True)
                        (js_dir / fname).write_bytes(data)
                    except OSError:
                        pass
                else:
                    _append_js_manifest(date_dir, host, u, sha, len(data))
                _, apis, _ = scan_js_text(data.decode("utf-8", errors="ignore"))
"""

OLD3 = "            lines.append(\"- JS \u6293\u53d6\uff1a%d \u4e2a\u6587\u4ef6\uff08\u5df2\u5b58 outbox \u5bf9\u5e94 js/ \u76ee\u5f55\uff09\" % len(r[\"js\"]))\n"
NEW3 = ("            lines.append(\"- JS \u6293\u53d6\uff1a%d \u4e2a\u6587\u4ef6\uff08%s\uff09\" % (\n"
        "                len(r[\"js\"]),\n"
        "                \"\u5df2\u5b58 outbox \u5bf9\u5e94 js/ \u76ee\u5f55\" if env_int(\"JS_KEEP_FILES\", 0)\n"
        "                else \"\u672a\u843d\u76d8\uff0c\u6309\u9700\u672c\u673a\u62c9: scripts/fetch_site_js.sh <host>\"))\n")

HEAD_ANCHOR = "  * 被动枚举默认带 -all（SUBFINDER_ALL=0 关闭）：实测同耗时下 53→254 host\n"
HEAD_NEW = HEAD_ANCHOR + "  * JS 正文不上云（JS_KEEP_FILES=1 恢复落盘）：只写 js_manifest.tsv，进站本机按需拉\n"

for name, old in (("light_recon", OLD1), ("js_watch", OLD2), ("report", OLD3)):
    assert old in src, "锚点未找到: %s" % name

src = src.replace("def js_watch(task, date_dir, records, skip_hosts, conn):",
                  HELPER + "def js_watch(task, date_dir, records, skip_hosts, conn):", 1)
src = src.replace(OLD1, NEW1, 1)
src = src.replace(OLD2, NEW2, 1)
src = src.replace(OLD3, NEW3, 1)
if HEAD_ANCHOR in src:
    src = src.replace(HEAD_ANCHOR, HEAD_NEW, 1)
P.write_text(src, encoding="utf-8")
print("[ok] JS 不落盘补丁已应用 →", P)
