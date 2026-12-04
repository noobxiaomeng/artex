#!/usr/bin/env python3
"""ddddocr 本地服务管理（Windows 适配版，不依赖 GitHub 自动更新）。

用法:
  python service.py start    # 启动（127.0.0.1:8000，ocr/det/slide/mcp 全开）
  python service.py stop     # 停止（按端口找 PID，校验进程名后 taskkill）
  python service.py status   # 查看 /status

exe 位置: %USERPROFILE%\\.ddddocr_cache\\ddddocr.exe
安装/升级说明见 references/local-env.md。
"""
import argparse
import json
import os
import subprocess
import sys
import time
import urllib.request

EXE = os.path.join(os.path.expanduser("~"), ".ddddocr_cache", "ddddocr.exe")
HOST, PORT = "127.0.0.1", 8000


def is_running(host, port):
    try:
        with urllib.request.urlopen("http://%s:%s/status" % (host, port), timeout=1.5) as r:
            return r.status == 200
    except Exception:
        return False


def show_status(host, port):
    try:
        with urllib.request.urlopen("http://%s:%s/status" % (host, port), timeout=2) as r:
            print(r.read().decode("utf-8"))
        return 0
    except Exception as e:
        print("DOWN: %s:%s (%s)" % (host, port, e))
        return 1


def start(host, port, wait=30):
    if is_running(host, port):
        print("already running on %s:%s" % (host, port))
        return show_status(host, port)
    if not os.path.exists(EXE):
        print("missing: %s (see references/local-env.md for install)" % EXE, file=sys.stderr)
        return 1
    args = [EXE, "--address", "%s:%s" % (host, port), "--ocr", "--det", "--slide", "--mcp"]
    flags = 0
    if os.name == "nt":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    subprocess.Popen(args, creationflags=flags, close_fds=True,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(wait):
        if is_running(host, port):
            print("started on %s:%s" % (host, port))
            return show_status(host, port)
        time.sleep(1)
    print("timeout waiting for %s:%s" % (host, port), file=sys.stderr)
    return 1


def _run_text(cmd):
    """执行命令并解码输出。中文 Windows 的 netstat/tasklist 是 GBK，按 UTF-8 硬解会崩。"""
    r = subprocess.run(cmd, capture_output=True)
    raw = r.stdout or b""
    for enc in ("utf-8", "gbk", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def _listener_pid(port):
    out = _run_text(["netstat", "-ano"])
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].upper() == "TCP" and parts[3].upper() == "LISTENING":
            if parts[1].endswith(":%d" % port):
                return parts[4]
    return None


def stop(port):
    pid = _listener_pid(port)
    if not pid:
        print("no listener on :%d" % port)
        return 0
    # 只杀 ddddocr.exe，避免误伤同端口其它进程
    tl = _run_text(["tasklist", "/FI", "PID eq %s" % pid])
    if "ddddocr.exe" not in tl:
        print("pid %s on :%d is not ddddocr.exe, refuse to kill" % (pid, port), file=sys.stderr)
        return 1
    subprocess.run(["taskkill", "/F", "/PID", pid], capture_output=True)
    print("stopped pid %s" % pid)
    return 0


def main():
    ap = argparse.ArgumentParser(description="ddddocr service manager")
    ap.add_argument("command", choices=["start", "stop", "status"])
    ap.add_argument("--host", default=HOST)
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    if args.command == "start":
        return start(args.host, args.port)
    if args.command == "stop":
        return stop(args.port)
    return show_status(args.host, args.port)


if __name__ == "__main__":
    sys.exit(main())
