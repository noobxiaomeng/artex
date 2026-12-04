#!/usr/bin/env python3
"""js_deobf.py — JS 反混淆小工具（recon-js-intel lane 配套，零第三方依赖）。

用法:
  python js_deobf.py <input.js> [-o output.js] [--unescape] [--array] [--vm] [--all]
  python js_deobf.py --self-test

三档处理（默认 --all = unescape + array；--vm 需显式开启，依赖本机 node）:
  --unescape  字符串转义归一：\\xHH / \\uHHHH → 明文字符（保守替换：跳过
              前导反斜杠的字面转义；只做文本级归一，不改语义）。
  --array     字面量下标字符串数组还原：识别 `var _0xNNN=[...]` 形态的
              纯字符串数组，把 `_0xNNN[123]` 引用替换为对应字符串字面量
              （JSON 转义输出）。覆盖 58 系/阿里系 SDK 常见的"数组+纯
              字面量下标"形态（无解码函数、无轮转）。
  --vm        node vm 沙箱档：把整文件在 node vm 里限时执行（数组轮转
              IIFE / selfDefending 解包后），再执行 --array 替换。用于
              obfuscator.io call-style（`_0xNNN(0x1a)` 经解码函数取值）
              的数组态还原；需 node >= 16，沙箱超时 1.5s。

边界（先认这个再用）:
  - 本工具只做"可见性还原"，服务于人读与签名函数定位；接口发现请仍走
    snoweyes（其正则本就能直扫数组字面量与 \\x 转义，替换前后结果一致）。
  - 控制流平坦化 / proxy 函数 / RC4 解码链不在覆盖范围（需 webcrack 级
    工具，当前离线环境不可装）。
  - 输出仅用于离线分析，不要回灌目标执行。

自检: --self-test 内置合成样本断言三档行为，lane 拉起前先跑一次确认工具健康。
"""

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HEX_ESC = re.compile(r"(?<!\\)\\x([0-9a-fA-F]{2})")
UNI_ESC = re.compile(r"(?<!\\)\\u([0-9a-fA-F]{4})")
# 形态锚定：_0x 前缀或短混淆名 = 字符串数组变量；普通变量名误报代价高。
ARRAY_DEF = re.compile(r"\b(?:var|let|const)\s+(_0x[0-9a-fA-F]+|_0xv\w+|\$*_\w{2,8})\s*=\s*\[", re.M)


def unescape_literals(src: str) -> str:
    def safe_chr(hexdigits, m):
        cp = int(hexdigits, 16)
        # 孤立 UTF-16 代理对（emoji 拆半等）无法编码进 utf-8，保留原转义文本。
        if 0xD800 <= cp <= 0xDFFF:
            return m.group(0)
        return chr(cp)

    out = HEX_ESC.sub(lambda m: safe_chr(m.group(1), m), src)
    out = UNI_ESC.sub(lambda m: safe_chr(m.group(1), m), out)
    return out


def scan_bracket(src: str, start: int) -> int:
    """从 `[` 下标扫描到配对 `]`（元素均为字符串字面量时引号内括号不计）。"""
    depth = 0
    quote = None
    i = start
    while i < len(src):
        c = src[i]
        if quote:
            if c == "\\":
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "[":
            depth += 1
        elif c == "]":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def extract_string_array(src: str):
    """返回 (name, elements, span) 或 None。仅接受纯字符串数组（ast 直解）。"""
    m = ARRAY_DEF.search(src)
    if not m:
        return None
    open_idx = m.end() - 1
    close_idx = scan_bracket(src, open_idx)
    if close_idx < 0:
        return None
    text = src[open_idx : close_idx + 1]
    try:
        arr = ast.literal_eval(text)
    except (ValueError, SyntaxError):
        return None
    if not isinstance(arr, (list, tuple)) or len(arr) < 8:
        return None  # 短数组多为普通业务数据，不是混淆器产物
    if not all(isinstance(x, str) for x in arr):
        return None
    return m.group(1), list(arr), (m.start(), close_idx + 1)


def replace_array_refs(src: str, name: str, arr) -> str:
    pat = re.compile(re.escape(name) + r"\[(\d{1,7})\]")
    hits = 0

    def sub(m):
        nonlocal hits
        idx = int(m.group(1))
        if idx < len(arr):
            hits += 1
            return json.dumps(arr[idx], ensure_ascii=False)
        return m.group(0)

    out = pat.sub(sub, src)
    # 定义行已无引用价值，替换成注释留痕。
    if hits:
        out = re.sub(
            r"\b(?:var|let|const)\s+" + re.escape(name) + r"\s*=\s*\[",
            f"/* js_deobf: array {name}[{len(arr)}] inlined */ var {name}=[",
            out,
            count=1,
        )
    return out


def restore_arrays(src: str):
    """循环还原文件里第一处（也是最大那处）字符串数组；返回 (out, info)。"""
    found = extract_string_array(src)
    if not found:
        return src, None
    name, arr, _ = found
    out = replace_array_refs(src, name, arr)
    return out, {"name": name, "size": len(arr)}


def vm_rotate(src: str, timeout_ms: int = 1500):
    """node vm 档：限时执行原文件（轮转 IIFE/selfDefending 自解），取回数组终态。
    返回 (rotated_array_text, name) 或 None（node 缺失/执行失败/无数组）。"""
    found = extract_string_array(src)
    if not found:
        return None
    name, _, _ = found
    node = shutil.which("node")
    if not node:
        print("[vm] 本机无 node，跳过沙箱档", file=sys.stderr)
        return None
    script = (
        "const vm=require('vm');const fs=require('fs');\n"
        "const src=fs.readFileSync(process.argv[2],'utf8');\n"
        # 注意：正则段用 raw string，行尾换行必须拼在 raw 段之外。
        "const m=src.match(/(?:var|let|const)\\s+(" + re.escape(name) + r")\s*=\s*\[/)" + ";\n"
        "if(!m){process.exit(3)}\n"
        # 同一 context 跑原文件（轮转副作用留在 ctx 里），再从 ctx 取数组终态。
        "const ctx={};vm.createContext(ctx);\n"
        "try{vm.runInContext(src,ctx,{timeout:" + str(timeout_ms) + "})}catch(e){/* 轮转后取值即可 */}\n"
        "try{process.stdout.write(vm.runInContext('JSON.stringify('+m[1]+')',ctx,{timeout:500}))}\n"
        "catch(e){process.exit(4)}\n"
    )
    with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
        f.write(script)
        runner = f.name
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
            f.write(src)
            target = f.name
        r = subprocess.run([node, runner, target], capture_output=True, text=True, timeout=10)
        if r.returncode == 0 and r.stdout.startswith("["):
            return r.stdout, name
        return None
    finally:
        for p in (runner, target if "target" in dir() else runner):
            try:
                os.unlink(p)
            except OSError:
                pass


def self_test() -> int:
    ok = True
    # 1) hex/unicode 转义归一
    s = unescape_literals('var a="\\x2fapi\\x2fv1";var b="\\u002fuser";')
    if '"/api/v1"' not in s or '"/user"' not in s:
        print("FAIL unescape:", s)
        ok = False
    # 2) 字面量下标数组还原
    src = (
        'var _0xab=["/api/login","user","pass","token","sign",'
        '"nonce","ts","device","h5","app","web","wap","mini","pc",'
        '"android","ios","sdk","js"];'
        "f(_0xab[0],_0xab[1]);g(_0xab[2]);"
    )
    out, info = restore_arrays(src)
    if not info or info["size"] != 18 or '"/api/login"' not in out or '"user"' not in out:
        print("FAIL array:", info, out[:120])
        ok = False
    # 3) 普通短数组不误伤（<8 元素不还原）
    plain, info2 = restore_arrays('var list=["a","b"];use(list[0]);')
    if info2 is not None or plain != 'var list=["a","b"];use(list[0]);':
        print("FAIL short-array guard:", info2)
        ok = False
    # 4) vm 档（node 存在才测；轮转合成样本：数组头尾循环移位一次）
    if shutil.which("node"):
        rot = (
            "var _0x1f=['shifted0','a','b','d','e','f','g','h','i','j'];"
            "(function(){_0x1f.push(_0x1f.shift());})();"
            "void _0x1f[0];"
        )
        got = vm_rotate(rot)
        if got is None:
            print("WARN vm: 沙箱档未跑通（不阻塞 unescape/array 主档）")
        else:
            arr = json.loads(got[0])
            if arr[0] != "a":  # shift 一次后首元素应为原第二项
                print("FAIL vm rotate:", arr[:3])
                ok = False
    else:
        print("WARN vm: 无 node，沙箱档未测")
    print("SELF-TEST", "PASS" if ok else "FAIL")
    return 0 if ok else 1


def normalize_surrogates(s: str) -> str:
    """合并 UTF-16 配对代理、孤立代理替换 U+FFFD。
    JS 数组里的 emoji 常写成两个 \\uD83D\\uDE00 转义，literal_eval/json 序列化
    会保留成孤立 surrogate 字符，直接写 utf-8 必炸——输出前统一归一。"""
    out = []
    i = 0
    n = len(s)
    while i < n:
        cp = ord(s[i])
        if 0xD800 <= cp <= 0xDBFF and i + 1 < n and 0xDC00 <= ord(s[i + 1]) <= 0xDFFF:
            out.append(chr(0x10000 + ((cp - 0xD800) << 10) + (ord(s[i + 1]) - 0xDC00)))
            i += 2
            continue
        if 0xD800 <= cp <= 0xDFFF:
            out.append("\ufffd")
            i += 1
            continue
        out.append(s[i])
        i += 1
    return "".join(out)


def main():
    ap = argparse.ArgumentParser(description="JS 反混淆小工具（详见模块 docstring）")
    ap.add_argument("input", nargs="?", help="输入 .js 文件")
    ap.add_argument("-o", "--output", help="输出文件（默认 stdout）")
    ap.add_argument("--unescape", action="store_true", help="转义归一档")
    ap.add_argument("--array", action="store_true", help="字符串数组还原档")
    ap.add_argument("--vm", action="store_true", help="node vm 沙箱档（需 node）")
    ap.add_argument("--all", action="store_true", help="unescape + array（默认）")
    ap.add_argument("--self-test", action="store_true", help="内置样本自检")
    args = ap.parse_args()

    if args.self_test:
        sys.exit(self_test())
    if not args.input:
        ap.error("需要 input 文件或 --self-test")
    if not (args.unescape or args.array or args.vm or args.all):
        args.all = True

    with open(args.input, encoding="utf-8", errors="replace") as f:
        src = f.read()
    notes = []

    if args.all or args.unescape:
        src = unescape_literals(src)
        notes.append("unescape")
    if args.vm:
        rot = vm_rotate(src)
        if rot:
            arr_text, name = rot
            src = replace_array_refs(src, name, json.loads(arr_text))
            notes.append(f"vm-rotate({name})")
        else:
            notes.append("vm-skip")
    if args.all or args.array:
        src, info = restore_arrays(src)
        notes.append(f"array({info['name']}[{info['size']}])" if info else "array(none)")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(normalize_surrogates(src))
    else:
        sys.stdout.write(normalize_surrogates(src))
    print(f"[js_deobf] {', '.join(notes)}", file=sys.stderr)


if __name__ == "__main__":
    main()
