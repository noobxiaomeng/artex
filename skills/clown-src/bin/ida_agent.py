#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ida_agent.py — ARTEX 自定义工具入口：把结构化参数翻译成 ida_cli.py 的 argv。

必须用 IDA 自带的 Python 解释器运行（含 idapro 模块）：
    F:/ida93sp2/python311/python.exe

用法（由 ARTEX 的 command 工具模板渲染）：
    <ida-python> ida_agent.py <binary> <action> [func] [addr] [count] [payload] [out]

设计：ARTEX 的 command 工具用 {param} 做 shell-quote 替换，无法条件性地拼 flags，
所以这里做一层转换，把 action 映射成 ida_cli.py 的开关。

patch 相关动作会强制要求 out（导出新文件，不覆盖原文件）。
"""

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CLI = os.path.join(HERE, "ida_cli.py")

# ARTEX 的 renderTemplate 只替换"调用方实际传入的"参数：没传的可选参数
# 会以字面量 "{func}" 形式留在命令行里。这里统一清空。
PLACEHOLDERS = {
    "{binary}", "{action}", "{func}", "{addr}", "{count}", "{payload}", "{out}",
    "''", '""',
}


def clean_arg(v: str) -> str:
    v = (v or "").strip()
    if v in PLACEHOLDERS:
        return ""
    # 去掉 ARTEX 模板可能带出的成对引号
    if len(v) >= 2 and ((v[0] == "'" and v[-1] == "'") or (v[0] == '"' and v[-1] == '"')):
        v = v[1:-1].strip()
        if v in PLACEHOLDERS:
            return ""
    return v


def jemit(msg, **extra):
    print("===IDA_JSON===")
    import json
    payload = {"ok": False, "error": msg}
    payload.update(extra)
    print(json.dumps(payload, ensure_ascii=False))


def main():
    if len(sys.argv) < 3:
        jemit("用法: ida_agent.py <binary> <action> [func] [addr] [count] [payload] [out]")
        return 0

    binary = clean_arg(sys.argv[1])
    action = (clean_arg(sys.argv[2]) or "overview").lower()
    func = clean_arg(sys.argv[3]) if len(sys.argv) > 3 else ""
    addr = clean_arg(sys.argv[4]) if len(sys.argv) > 4 else ""
    count = clean_arg(sys.argv[5]) if len(sys.argv) > 5 else ""
    payload = clean_arg(sys.argv[6]) if len(sys.argv) > 6 else ""
    out = clean_arg(sys.argv[7]) if len(sys.argv) > 7 else ""

    args = [sys.executable, CLI, binary]

    if action == "overview":
        pass  # 默认就是概览
    elif action == "functions":
        args.append("--funcs")
    elif action == "imports":
        args.append("--imports")
    elif action == "strings":
        args += ["--strings", count or "50"]
    elif action == "decompile":
        if not func:
            jemit("action=decompile 需要 func 参数（函数名或 0x 地址）")
            return 0
        args += ["--decompile", func]
    elif action == "xrefs":
        if not addr:
            jemit("action=xrefs 需要 addr 参数（如 0x140001000）")
            return 0
        args += ["--xrefs", addr]
    elif action == "all":
        args.append("--all")
    elif action == "patch_bytes":
        # payload 形如 0x140001000:9090
        if not payload:
            jemit("action=patch_bytes 需要 payload 参数，形如 0x140001000:9090")
            return 0
        if not out:
            jemit("action=patch_bytes 需要 out 参数（导出路径，不覆盖原文件）",
                  hint="例：out=E:/task/extracted/patched.exe")
            return 0
        args += ["--patch-bytes", payload, "--out", out]
    elif action == "patch_asm":
        # payload 形如 0x140001000:jmp 0x140001500
        if not payload:
            jemit("action=patch_asm 需要 payload 参数，形如 '0x140001000:jmp 0x140001500'")
            return 0
        if not out:
            jemit("action=patch_asm 需要 out 参数（导出路径，不覆盖原文件）")
            return 0
        args += ["--patch-asm", payload, "--out", out]
    else:
        jemit("未知 action: %s" % action,
              allowed=["overview", "functions", "imports", "strings",
                       "decompile", "xrefs", "all", "patch_bytes", "patch_asm"])
        return 0

    proc = subprocess.run(args, capture_output=True, text=True,
                          encoding="utf-8", errors="replace")
    if proc.stdout:
        sys.stdout.write(proc.stdout)
    if proc.returncode != 0 and proc.stderr:
        sys.stderr.write(proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    sys.exit(main())
