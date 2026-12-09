#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""scan_hardcoded.py — 落盘页面硬编码串扫描（web-fingerprint-fofa skill §5 配套）

用法:
    python scan_hardcoded.py <落盘目录> --out <输出文件>

纯标准库。把已落盘的 HTML/JS 页面扫一遍并分组输出（UTF-8 落盘，Read 工具读回）：
    [1] console.log 写死串            （A 类主战场）
    [2] 可解码的 base64 串            （A 类，给原文+解码，原文直接当 body= 用）
    [3] 厂商 CDN / OSS bucket        （B 类）
    [4] 注释里的版权 / 署名           （A/D 类）
    [5] 中文短语（独有候选 + 高频 TOP30）（D 类）
    [6] 静态资源路径 TOP20            （E 类）

编码处理：utf-8 → gb18030 顺序试解码；工作副本先还原 \\uXXXX 转义再提中文。
"""
import argparse
import base64
import re
import sys
from collections import Counter
from pathlib import Path

EXTS = {".html", ".htm", ".js", ".txt", ".bin", ".json", ".css"}
MAX_SIZE = 5 * 1024 * 1024


def decode_bytes(data: bytes) -> str:
    for enc in ("utf-8", "gb18030"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", errors="replace")


def unescape_js_unicode(text: str) -> str:
    return re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)


def iter_texts(root: Path):
    out_file = None
    for p in sorted(root.rglob("*")):
        if not p.is_file() or p.suffix.lower() not in EXTS:
            continue
        if p.stat().st_size > MAX_SIZE:
            continue
        data = p.read_bytes()
        if b"\x00" in data[:1024]:
            continue  # 二进制，跳过
        yield p, decode_bytes(data), unescape_js_unicode(decode_bytes(data))


def group1_console(raw: str):
    return re.findall(r"console\.log\(\s*['\"]([^'\"\n]{2,200})['\"]", raw)


# gb18030 能把随机字节映射成汉字；纯路径样式 token 需要额外的中文文本判据，
# 允许常见排版/版权符号及真实公司名中的 GBK 专有字，同时拒绝大比例的生僻伪中文。
_COMMON_HANZI_MIN_RATIO = 0.75


def _chinese_like(text: str) -> bool:
    hanzi = common = 0
    for c in text:
        if c.isspace() or " " <= c <= "~" or "\uff00" <= c <= "\uffef":
            continue
        if c in "\u00b7\u2014\u2026\u2018\u2019\u201c\u201d\u00a9\u00ae\u2122":
            continue
        if "\u4e00" <= c <= "\u9fa5" or "\u3000" <= c <= "\u303f":
            try:
                c.encode("gbk")
            except UnicodeEncodeError:
                return False
            if "\u4e00" <= c <= "\u9fa5":
                hanzi += 1
                try:
                    c.encode("gb2312")
                    common += 1
                except UnicodeEncodeError:
                    pass
            continue
        return False
    if hanzi == 0:
        return True
    return common / hanzi >= _COMMON_HANZI_MIN_RATIO


def group2_base64(raw: str):
    def plausible(cand: str) -> bool:
        # 十六进制串 / UUID 是标识符；含 '/' 的真实中文 base64 不能整条丢弃。
        if re.fullmatch(r"[0-9a-fA-F\-]+", cand):
            return False
        if re.fullmatch(r"[A-Za-z_]+", cand):           # 驼峰标识符
            return False
        return True

    def strict_decode(blob: bytes, require_chinese: bool = False):
        for enc in ("utf-8", "gb18030"):
            try:
                text = blob.decode(enc)  # 严格解码，乱码字节过不了这一关
            except UnicodeDecodeError:
                continue
            if enc == "gb18030" and require_chinese and not _chinese_like(text):
                continue
            cjk = len(re.findall(r"[一-龥]", text))
            if cjk < 2:
                return None
            visible = [c for c in text if not c.isspace()]
            ratio = cjk / max(len(visible), 1)
            if ratio < 0.35 or any(ord(c) < 32 for c in text):
                return None
            return text.strip()
        return None

    found = []
    for cand in set(re.findall(r"[A-Za-z0-9+/_-]{24,}={0,2}", raw)):
        if not plausible(cand):
            continue
        s = cand[: len(cand) - (len(cand) % 4)]  # 4 字符对齐截断
        if len(s) < 24:
            continue
        try:
            blob = base64.b64decode(s + "=" * (-len(s) % 4), altchars=b"-_", validate=True)
        except Exception:
            continue
        path_style = bool(re.fullmatch(r"[\w\-./]+", cand))
        text = strict_decode(blob, require_chinese=path_style)
        if text:
            found.append((cand, text))
    return found


def group3_hosts(raw: str):
    hosts = re.findall(r"https?://([A-Za-z0-9.\-:_]+)", raw)
    cloud_pat = re.compile(
        r"aliyuncs|oss-|qiniu|myqcloud|cos\.|azure|volces|qcloud|cdn|img-|static-|"
        r"upyun|bcebos|obs\.|s3[.\-]|kodo|zhitongche|hdslb|byteimg|meituan|jd\.com",
        re.I,
    )
    cloud = sorted({h for h in hosts if cloud_pat.search(h)})
    other = sorted({h for h in hosts if not cloud_pat.search(h)})
    return cloud, other


def group4_comments(raw: str):
    pat_kw = re.compile(r"版权|所有|Copyright|©|\(c\)|技术支持|制作|开发|设计|备案|署名", re.I)
    chunks = []
    chunks += re.findall(r"<!--(.*?)-->", raw, re.S)
    chunks += re.findall(r"/\*(.*?)\*/", raw, re.S)
    for line in raw.splitlines():
        m = re.search(r"(?://|#)(.+)", line)
        if m:
            chunks.append(m.group(1))
    hits = []
    for c in chunks:
        c = c.strip()
        if 4 <= len(c) <= 200 and pat_kw.search(c):
            hits.append(c)
    return sorted(set(hits))


def group5_chinese(plain: str):
    phrases = re.findall(r"[一-龥]{3,12}", plain)
    cnt = Counter(phrases)
    unique = sorted((w for w, n in cnt.items() if n <= 2), key=lambda w: -len(w))[:30]
    freq = [w for w, n in cnt.most_common(30)]
    return unique, freq


def group6_assets(raw: str):
    paths = re.findall(
        r"(?:src|href)=[\"']((?:\.?\.?/|(?:[A-Za-z0-9_./-]+/))?[A-Za-z0-9_./-]*\.(?:css|js|ico|png|jpe?g|gif|woff2?|map))",
        raw,
        re.I,
    )
    return [w for w, _ in Counter(p for p in paths if not re.match(r"(?i)^(?:[a-z][a-z0-9+.-]*:|//)", p)).most_common(20)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dir")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    root = Path(args.dir)
    if not root.is_dir():
        print(f"[!] not a directory: {root}", file=sys.stderr)
        sys.exit(2)

    c1, c2, c3_cloud, c3_other, c4 = [], [], [], [], []
    plain_all, raw_all = [], []
    n_files = 0
    for p, raw, plain in iter_texts(root):
        n_files += 1
        raw_all.append(raw)
        plain_all.append(plain)
        c1 += group1_console(plain)
        c2 += group2_base64(raw)
        cl, ot = group3_hosts(raw)
        c3_cloud += cl
        c3_other += ot
        c4 += group4_comments(plain)

    lines = [f"# scan_hardcoded 扫描报告  dir={root}  files={n_files}", ""]
    lines += ["## [1] console.log 写死串", ""]
    lines += [f"- {s}" for s in sorted(set(c1))] or ["- （无）"]
    lines += ["", "## [2] 可解码 base64 串（原文可直接作 body=；FOFA 不解码）", ""]
    if c2:
        for raw_s, dec in sorted(set(c2)):
            seg = raw_s[:40] if len(raw_s) > 40 else raw_s  # 语义前缀备选（4 字符对齐）
            lines += [f"- 原文: {raw_s}", f"  解码: {dec}", f"  前缀备选: body=\"{seg}\""]
    else:
        lines += ["- （无）"]
    lines += ["", "## [3] 厂商 CDN / OSS bucket（B 类，只取 host）", ""]
    lines += [f"- body=\"{h}\"" for h in sorted(set(c3_cloud))] or ["- （无）"]
    lines += ["", "### 其他外链 host（人工过目，排除公共库）", ""]
    lines += [f"- {h}" for h in sorted(set(c3_other))[:30]] or ["- （无）"]
    lines += ["", "## [4] 注释里的版权 / 署名", ""]
    lines += [f"- {c}" for c in sorted(set(c4))] or ["- （无）"]
    uniq, freq = group5_chinese("\n".join(plain_all))
    lines += ["", "## [5a] 中文短语 · 独有候选（出现 1~2 次，D 类优先看这里）", ""]
    lines += [f"- {w}" for w in uniq] or ["- （无）"]
    lines += ["", "## [5b] 中文短语 · 高频 TOP30（多为通用词，谨慎）", ""]
    lines += [f"- {w}" for w in freq] or ["- （无）"]
    assets = Counter()
    for raw in raw_all:
        assets.update(group6_assets(raw))
    lines += ["", "## [6] 静态资源路径 TOP20（E 类，取带厂商特征的目录）", ""]
    lines += [f"- {p}  ×{n}" for p, n in assets.most_common(20)] or ["- （无）"]
    lines += ["", "> 提醒：候选串必须能在「HTML 正文」里 grep 到才可作 body=（SKILL.md §3 规则 0）；",
              "> 产品名型串先过功能描述型证伪（SKILL.md §6）；base64 截断须 4 字符对齐。"]

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[+] done: {out}  files={n_files}")


if __name__ == "__main__":
    main()
