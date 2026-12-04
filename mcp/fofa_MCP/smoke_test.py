# -*- coding: utf-8 -*-
"""FOFA MCP server stdio 冒烟测试：initialize → tools/list → Key 状态检查。
只验证协议链路，不发起 FOFA 真实查询（省配额）。
用法: python smoke_test.py   （mcp-servers/fofa_MCP 目录下）
退出码: 0 = 协议可用（Key 缺失属正常状态，不算失败）；1 = 服务起不来/协议不通。
"""
import json, os, subprocess, sys, threading

HERE = os.path.dirname(os.path.abspath(__file__))


def build_cmd():
    """优先用当前 python（依赖齐时直跑）；否则回落 uv run（与 opencode.json 注册一致）。"""
    try:
        import mcp  # noqa: F401
        try:
            import httpx, dotenv  # noqa: F401
        except ImportError:
            pass
        return [sys.executable, os.path.join(HERE, "fofa.py")]
    except ImportError:
        pass
    uv = os.path.join(os.path.expanduser("~"), ".local", "bin", "uv.exe")
    if os.path.exists(uv):
        return [uv, "run", "--directory", HERE, "python", "fofa.py"]
    return None


def key_configured() -> bool:
    """读 .env：文件不存在或 FOFA_* 全为空占位 → 视为缺 Key。"""
    path = os.path.join(HERE, ".env")
    if not os.path.exists(path):
        return False
    try:
        for line in open(path, encoding="utf-8"):
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            if k.startswith("FOFA_") and v.strip():
                return True
    except OSError:
        return False
    return False


CMD = build_cmd()
if CMD is None:
    print("FAIL: 找不到可用启动方式（系统 python 缺 mcp 依赖，且无 uv.exe）。")
    print("      待 uv 环境首用时冒烟：uv run --directory <本目录> python fofa.py")
    sys.exit(1)

try:
    proc = subprocess.Popen(CMD, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, encoding="utf-8")
except Exception as e:
    print("FAIL: 子进程起不来:", e)
    sys.exit(1)


def send(obj):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()


def read_msg(timeout=60):
    box = {}
    def _r():
        line = proc.stdout.readline()
        box["line"] = line
    t = threading.Thread(target=_r, daemon=True)
    t.start(); t.join(timeout)
    return json.loads(box["line"]) if box.get("line") else None


def die(msg):
    err = ""
    if proc.poll() is not None:
        try:
            err = proc.stderr.read() or ""
        except Exception:
            pass
    print("FAIL:", msg)
    if err:
        print("[stderr]", err[:800])
    proc.kill()
    sys.exit(1)


# 1) initialize
send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
      "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                 "clientInfo": {"name": "smoke", "version": "0"}}})
m = read_msg()
if not m or m.get("id") != 1 or "result" not in m:
    die(f"initialize 失败: {m}")
print("[OK] initialize ->", m["result"].get("serverInfo"))

# 2) initialized 通知
send({"jsonrpc": "2.0", "method": "notifications/initialized"})

# 3) tools/list
send({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
m = read_msg()
tools = [t["name"] for t in m.get("result", {}).get("tools", [])] if m and "result" in m else []
if "get_alerts" not in tools:
    die(f"tools/list 缺 get_alerts: {m}")
print("[OK] tools/list ->", tools)

proc.stdin.close()
try:
    proc.wait(5)
except Exception:
    proc.kill()

# 4) Key 状态（不做真实 API 调用）
if not key_configured():
    print("Key 缺失（先 cp .env.template .env）")
    print("PASS: stdio 协议链路可用；填 Key 后即可实查")
    sys.exit(0)
print("Key 已配置（实查请走 tools/call get_alerts，注意配额）")
print("PASS: FOFA MCP server stdio 协议链路可用")
sys.exit(0)
