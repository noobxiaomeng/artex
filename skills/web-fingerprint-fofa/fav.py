#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""fav.py — favicon 哈希计算（web-fingerprint-fofa skill §8 配套，内部判定用）

用法:
    python fav.py <favicon文件> [--out <输出文件>]

纯标准库。输出：文件类型判定 + md5 + FOFA/Shodan 口径 icon_hash（mmh3 x86_32）。
icon_hash 口径 = mmh3( base64.encodebytes(icon) )，encodebytes 每 76 字符换行、尾部带换行。
⚠️ 判同款必须比 md5 / icon_hash，等字节数 ≠ 同图；框架出厂图标只能当收窄条件。
"""
import argparse
import base64
import hashlib
import sys
from pathlib import Path


def mmh3_32(key: bytes, seed: int = 0) -> int:
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h1 = seed
    nblocks = len(key) // 4
    for i in range(nblocks):
        k1 = int.from_bytes(key[i * 4: i * 4 + 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = key[nblocks * 4:]
    k1 = 0
    if len(tail) >= 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= len(key)
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 - 0x100000000 if h1 >= 0x80000000 else h1


def icon_hash(data: bytes) -> int:
    return mmh3_32(base64.encodebytes(data))


def detect(data: bytes) -> str:
    if data.startswith(b"\x00\x00\x01\x00"):
        return "ICO"
    if data.startswith(b"\x89PNG"):
        return "PNG（伪装成 .ico，icon_hash 照算，别调图片工具看图）"
    if data.startswith(b"GIF8"):
        return "GIF"
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WEBP"
    return "未知/其他"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()
    p = Path(args.file)
    if not p.is_file():
        print(f"[!] file not found: {p}", file=sys.stderr)
        sys.exit(2)
    data = p.read_bytes()
    lines = [
        f"file       : {p}",
        f"size       : {len(data)} B",
        f"type       : {detect(data)}",
        f"md5        : {hashlib.md5(data).hexdigest()}",
        f"icon_hash  : {icon_hash(data)}",
        "",
        "> icon_hash 为 FOFA/Shodan 口径；等字节数 ≠ 同图，判同款比 md5/icon_hash。",
        "> 框架出厂默认图标（ThinkAdmin/OSCShop 等）命中时只能当收窄条件，不能单独扩线。",
    ]
    text = "\n".join(lines) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"[+] written: {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
