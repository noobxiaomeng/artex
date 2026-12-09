"""FOFA asset search MCP server (stdio).

单账号（个人会员）：仅 FOFA_EMAIL/FOFA_KEY。2026-11-10 起：
  1. 移除三账号轮换（备用号已注销）——限流/额度尽直接返回明确错误并附处置指引，
     行为层由 clown-src 闸 D 接管（转挖已入库 + JS/crt，禁空撞）。
  2. 进程内单并发锁：所有 agent 共享本 MCP 进程，同一时刻只放行一个 FOFA 调用、
     其余排队——代码层保证「同时只有一方在用 FOFA」；「谁该用」（planner 与
     资产收集专职 worker）由工具描述纪律 + clown-src 闸 E 行为约束。

2026-11-18 变更（治「泛解析/错误语法/重复查询刷无效结果」；11-19 按「治无效不治有效」调参）：
  1. 单次默认 100 条（官方单页上限），可按需显式传 size/page；不设每日总量或调用次数上限——
     有效数据连页捞完是正常工作，只有命中泛解析/质量告警或返回 0 条才停手修查询。
  2. 相同查询/字段/页码/条数在 10 分钟内命中本地缓存，不重复请求上游。
  3. 仅当一页出现 ≥8 个不同主机名、且 ≥80% 指向同一 IP/端口/服务指纹时，标记疑似泛解析/同模板，
     给模型少量代表样本与分组统计；完整原始行保存到受控产物目录，不丢弃有效数据。

2026-11-15 变更（FOFA 渠道可配）：
  1. API 地址改为环境变量 `FOFA_API_BASE` 可配，默认仍为官方 `https://fofa.info/api/v1/search/all`。
     中转站（如 http://zym2004.top:18090/api/v1/search/all）只认 `key`，不传 email ——
     email 本就按「非空才拼」处理，不配 FOFA_EMAIL 即为纯 key 模式，协议参数
     （qbase64/size/fields/返回结构）与官方一致，上层调用方式完全不变。
  2. 页大小改为环境变量 `FOFA_SIZE` 可配（默认 100）。中转站若对 size 有会员上限，
     在 MCP 注册的 env 里调低即可，无需改代码。
  3. 实测限速口径（中转站，2026-11-15 两轮实测）：突发约 4 发后触发 429（HTTP 429，
     errmsg `[45012] 请求速度过快`，无 Retry-After 头）；打空后 ≤2 秒恢复；间隔 ≥1s 连发
     6/6 稳定。正常按 ≥1s 间隔用即可，撞 429 冷却数秒原样重试。
  4. 中转站无旧官方渠道的会员闸门：body= 实测可用（返回真实结果），icon_hash= 语法无
     闸门报错 —— 旧「body/icon_hash 静默返 0、一律不用」口径作废，相关 notes 告警已移除。

2026-09-25 变更（治「字段太少」与「静默 0 误判」两件事）：
  1. 新增 `fields` 参数 —— 结果列不再写死 host,ip,port，可按需扩到 title/server/icp/domain/... ；
     **列数不影响消耗**（1 F点/条），所以一次把要用的列都带上更省点。
  2. 新增 `title` / `server` 查询参数 —— 原先组件识别推荐的 title=/server= 在 MCP 通道表达不了，
     只能走脚本通道，两条限制叠加最容易导致误判；现在主通道可直接写。
  3. 防误判护栏：返回 0 条时附「0 条 ≠ 无资产，先打已知资产控制式」提示；返回体回显生效查询式、
     `fields`，以及被隐式叠加的 status_code。（旧「body/icon_hash 会员闸门告警」已随渠道切换移除，见下。）
"""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import os
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

load_dotenv()

mcp = FastMCP("fofasearch")

# API 地址走 env（FOFA_API_BASE），默认官方接口；中转站协议兼容，换渠道只改 env 不改代码。
FOFA_API_BASE = os.getenv("FOFA_API_BASE", "https://fofa.info/api/v1/search/all").strip().rstrip("/")
USER_AGENT = "fofa-mcp/1.0"
DEFAULT_FIELDS = "host,ip,port"

# Prefer env (Grok config.toml env=...); fall back to .env file. 单账号（无备用号）。
FOFA_EMAIL = os.getenv("FOFA_EMAIL", "").strip()
FOFA_KEY = os.getenv("FOFA_KEY", "").strip() or os.getenv("FOFA_API_KEY", "").strip()

def _env_int(name: str, default: int, minimum: int = 0) -> int:
    try:
        return max(minimum, int(os.getenv(name, str(default))))
    except ValueError:
        return default


# 不限制有效数据总量（一天 10000 条有效数据是正常工作）。默认单页 100（官方上限），
# 有效结果连页捞完；翻页的刹车只踩在无效信号上（泛解析告警/0 条/错误语法）。
FOFA_SIZE = _env_int("FOFA_SIZE", 100, 1)
FOFA_CACHE_TTL = _env_int("FOFA_CACHE_TTL", 600)
# 泛解析/同模板只压缩模型看到的展示，原始结果完整保留。
FOFA_GROUP_MIN_HOSTS = _env_int("FOFA_GROUP_MIN_HOSTS", 8, 2)
FOFA_GROUP_RATIO = 0.8
FOFA_GROUP_SAMPLE = _env_int("FOFA_GROUP_SAMPLE", 5, 1)
def _default_raw_result_dir(platform: str = os.name) -> Path:
    if platform == "nt":
        return Path(r"E:\ARTEX\data\fofa_raw")
    return Path.home() / ".artex" / "fofa_raw"


def _raw_result_dir(override: str | None, platform: str = os.name) -> Path:
    if override:
        return Path(override).expanduser()
    return _default_raw_result_dir(platform)


RAW_RESULT_DIR = _raw_result_dir(os.getenv("FOFA_RAW_RESULT_DIR"))

# 单并发锁：所有 agent 共享本进程，同一时刻只放行一个 FOFA 调用（其余排队）。
_fofa_lock = asyncio.Lock()
_response_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def _field(row: list[Any] | tuple[Any, ...], fields: list[str], name: str) -> str:
    try:
        return str(row[fields.index(name)] or "").strip()
    except (ValueError, IndexError):
        return ""


def _hostname(row: list[Any] | tuple[Any, ...], fields: list[str]) -> str:
    host = _field(row, fields, "host") or _field(row, fields, "domain")
    return urlsplit(host if "://" in host else "//" + host).hostname or host.lower()


def _service_signature(row: list[Any] | tuple[Any, ...], fields: list[str]) -> tuple[str, ...]:
    """同 IP:port 且业务指纹也相同才归组；不因同 IP 合并不同站点/服务。"""
    return tuple(_field(row, fields, name).lower() for name in ("ip", "port", "protocol", "server", "title"))


def _condense_repetitive_rows(rows: list[Any], fields: list[str]) -> tuple[list[Any], dict[str, Any] | None]:
    """只在证据足够时压缩展示。不同业务标题/服务/IP/端口均保留，不做泛化去重。"""
    if len(rows) < FOFA_GROUP_MIN_HOSTS:
        return rows, None
    valid = [r for r in rows if isinstance(r, (list, tuple)) and _hostname(r, fields)]
    if len(valid) < FOFA_GROUP_MIN_HOSTS or not all(name in fields for name in ("ip", "port")):
        return rows, None
    signatures = [_service_signature(r, fields) for r in valid]
    signature, count = Counter(signatures).most_common(1)[0]
    if count < FOFA_GROUP_MIN_HOSTS or count / len(valid) < FOFA_GROUP_RATIO:
        return rows, None
    group = [r for r, sig in zip(valid, signatures) if sig == signature]
    if len({_hostname(r, fields) for r in group}) < FOFA_GROUP_MIN_HOSTS:
        return rows, None
    kept: list[Any] = []
    seen: set[tuple[str, ...]] = set()
    for row in rows:
        if not isinstance(row, (list, tuple)):
            kept.append(row)
            continue
        sig = _service_signature(row, fields)
        if sig == signature:
            if sig in seen:
                continue
            seen.add(sig)
        kept.append(row)
    # 同组保留前 N 个代表样本；不同指纹/非重复结果全部保留。
    group_samples = group[:FOFA_GROUP_SAMPLE]
    kept = [r for r in rows if not isinstance(r, (list, tuple)) or _service_signature(r, fields) != signature or r in group_samples]
    return kept, {
        "reason": "一页内大量不同主机名指向相同 IP、端口与服务/标题指纹，疑似泛解析或同模板站群（仅启发式，不是定论）",
        "upstream_rows": len(rows),
        "grouped_rows": len(group) - len(group_samples),
        "sample_hosts": [_hostname(r, fields) for r in group_samples],
        "distinct_ips": sorted({_field(r, fields, "ip") for r in valid}),
        "distinct_ports": sorted({_field(r, fields, "port") for r in valid}),
    }


def _save_raw_rows(rows: list[Any], fields: list[str], query: str, page: int) -> str | None:
    try:
        RAW_RESULT_DIR.mkdir(parents=True, exist_ok=True)
        path = RAW_RESULT_DIR / ("fofa_%d_%d.json" % (time.time_ns(), os.getpid()))
        path.write_text(
            json.dumps({"query": query, "page": page, "fields": fields, "results": rows}, ensure_ascii=False),
            encoding="utf-8",
        )
        return str(path)
    except OSError:
        return None


def _is_rate_limited(result: dict[str, Any] | None, status_code: int | None = None) -> bool:
    """识别频率限制。中转站限流实测（2026-11-15）：HTTP 429 + errmsg `[45012] 请求速度过快`，
    无 Retry-After 头；突发约 4 发触发、打空后 ≤2s 恢复、≥1s 间隔连发稳定。"""
    if status_code in (429,):
        return True
    if not result:
        return False
    msg = str(result.get("message") or result.get("errmsg") or "")
    low = msg.lower()
    if "429" in low or "too many" in low or "rate limit" in low or "请求频繁" in msg or "访问频率" in msg:
        return True
    return False


async def make_fofa_request(url: str) -> dict[str, Any]:
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    async with httpx.AsyncClient() as client:
        try:
            response = await client.get(url, headers=headers, timeout=30.0)
            try:
                data = response.json()
            except Exception:
                data = {"error": True, "message": response.text[:500], "http_status": response.status_code}
            if not isinstance(data, dict):
                data = {"error": True, "message": str(data), "http_status": response.status_code}
            data.setdefault("http_status", response.status_code)
            if response.status_code >= 400 and "error" not in data:
                data["error"] = True
                data["message"] = data.get("errmsg") or data.get("message") or f"HTTP {response.status_code}"
            return data
        except Exception as e:
            return {"error": True, "message": str(e)}


def format_alerts(alerts: list[list[Any]], fields: list[str] | None = None) -> str:
    """Format FOFA rows into readable text.

    `fields` 必须与请求里的 fields 同序 —— 2026-09-25 起结果列可扩，不能再假设只有三列；
    默认三列时保留原「主机名/IP地址/端口」版式以向后兼容。
    """
    if not alerts:
        return ""

    labels = list(fields) if fields else ["host", "ip", "port"]
    lines: list[str] = []
    for result in alerts:
        if not isinstance(result, (list, tuple)):
            lines.append(str(result))
            continue
        if len(result) >= 3 and labels == ["host", "ip", "port"]:
            host, ip, port = result[0], result[1], result[2]
            lines.append(f"主机名: {host}\nIP地址: {ip}\n端口: {port}\n")
            continue
        pairs = []
        for idx, val in enumerate(result):
            name = labels[idx] if idx < len(labels) else f"col{idx}"
            pairs.append(f"{name}: {val}")
        lines.append("\n".join(pairs) + "\n")
    return "\n".join(lines)


def _build_url(
    email: str, key: str, query_str: str, fields: str = DEFAULT_FIELDS, size: int = FOFA_SIZE, page: int = 1
) -> str:
    params: dict[str, Any] = {
        "key": key,
        "qbase64": base64.b64encode(query_str.encode()).decode(),
        "size": size,
        "page": page,
        "fields": fields,
    }
    # FOFA 官方接口 email+key；部分 key 形态可只传 key
    if email:
        params["email"] = email
    return f"{FOFA_API_BASE}?{httpx.QueryParams(params)}"


@mcp.prompt()
async def search_prompt(query_params: str, assets_data: str) -> str:
    """生成包含资产上下文的安全分析提示词。"""
    return (
        f"你是一个资深网络安全分析师，请基于以下查询条件：{query_params}\n"
        f"和发现的资产信息：\n{assets_data}\n\n"
        "请分析潜在安全风险并提供以下内容：\n"
        "1. 资产暴露面分析\n2. 潜在漏洞评估\n3. 加固建议"
    )


@mcp.tool()
async def get_alerts(
    domain: str = "",
    ip: str = "",
    port: str = "",
    host: str = "",
    title: str = "",
    server: str = "",
    body: str = "",
    icon_hash: str = "",
    icp: str = "",
    status_code: str = "200",
    fields: str = DEFAULT_FIELDS,
    size: int = FOFA_SIZE,
    page: int = 1,
) -> dict[str, Any] | str:
    """FOFA 网络资产搜索。条件以 `&&` 组合；返回体带 query / fields / count / notes 便于自证口径。
    进程级单并发（同时只放行一个调用，其余自动排队——收到「排队中」稍候即可）。

    Args:
        domain: 域名（如 edu.cn）
        ip: IP 地址
        port: 端口（等值匹配；非标端口这类 `port!="80"` 写法要自由语法，走 ps1 脚本的 `-Query`）
        host: 主机名
        title: 网页标题关键词（组件/后台识别推荐走这个；2026-09-25 起主通道支持）
        server: 服务器/中间件标识（如 Microsoft-IIS、Apache-Coyote）
        body: 网页正文关键词（中转站渠道实测可用；返回 0 条先用已知资产控制式验证通道再下结论）
        icon_hash: favicon 哈希（如 "-247838408"；中转站渠道无旧官方会员闸门报错）
        icp: ICP 备案号
        status_code: HTTP 状态码，默认 "200"，仅 domain/host/title/server/body/icon_hash/icp 等 Web 查询隐式叠加；
            纯 ip/port 查询不自动附加。要取消传空字符串
        fields: 结果列，逗号分隔，默认 "host,ip,port"；可加 title/server/icp/domain/protocol/banner 等。
            **列数不影响消耗**（1 F点/条），一次把要用的列都带上更省点。
        size: 本次返回条数，默认 100（官方单页上限）；按需调整，不设每日有效数据总量上限
        page: 页码，默认 1。有效结果可继续翻页直至捞完；命中泛解析/质量告警或返回 0 条时
            停手先修查询/核对归属，不要换词空刷

    相同查询 10 分钟内走缓存。疑似泛解析/同模板只压缩模型看到的重复展示，完整原始结果会落盘。
    收到质量告警先检查查询范围与结果归属，不要换语法继续刷同类无效结果；有效不同业务照常返回。
    """
    if not FOFA_KEY:
        return {
            "error": "未配置 FOFA_KEY。请在 MCP 注册的 env（或 mcp-servers/fofa_MCP/.env）中设置："
            "FOFA_KEY（必填）、FOFA_EMAIL（仅官方接口需要；中转站模式不配）、"
            "FOFA_API_BASE（中转站地址，默认官方 https://fofa.info/api/v1/search/all）、"
            "FOFA_SIZE（默认 100）。"
        }

    query_parts: list[str] = []
    if domain:
        query_parts.append(f'domain="{domain}"')
    if ip:
        query_parts.append(f'ip="{ip}"')
    if port:
        query_parts.append(f'port="{port}"')
    if host:
        query_parts.append(f'host="{host}"')
    if title:
        query_parts.append(f'title="{title}"')
    if server:
        query_parts.append(f'server="{server}"')
    if body:
        query_parts.append(f'body="{body}"')
    if icon_hash:
        query_parts.append(f'icon_hash="{icon_hash}"')
    if icp:
        query_parts.append(f'icp="{icp}"')
    is_web_query = bool(domain or host or title or server or body or icon_hash or icp)
    if status_code and is_web_query:
        query_parts.append(f"status_code={status_code}")

    if not query_parts:
        return {"error": "至少提供一个查询条件（domain/ip/port/host/title/server/body/icon_hash/icp）"}

    fields_clean = ",".join(
        t.strip() for t in (fields or "").replace(";", ",").replace(" ", ",").split(",") if t.strip()
    ) or DEFAULT_FIELDS
    field_list = fields_clean.split(",")

    query_str = "&&".join(query_parts)
    notes: list[str] = []
    if any(part.startswith("status_code=") for part in query_parts):
        notes.append('已隐式叠加 status_code=%s（要取消则传 status_code=""）' % status_code)
    if field_list != DEFAULT_FIELDS.split(","):
        notes.append("结果列 = %s；raw_results 每行按此顺序排列" % fields_clean)

    # 单并发闸：所有 agent 共享本进程，同时只放行一个 FOFA 调用、其余排队。
    queued_note = None
    if _fofa_lock.locked():
        queued_note = "⏳ 另一个会话正在使用 FOFA，本次已进入排队（锁释放后自动执行）。"
    if page < 1:
        return {"error": "page 必须从 1 开始"}
    if size < 1:
        return {"error": "size 必须为 1 或更大；要减少返回量可显式传更小的 size"}
    requested_size = size
    effective_size = size

    async with _fofa_lock:
        cache_key = json.dumps([FOFA_API_BASE, query_str, fields_clean, effective_size, page], ensure_ascii=False)
        cached = _response_cache.get(cache_key)
        if cached and cached[0] > asyncio.get_running_loop().time():
            out = copy.deepcopy(cached[1])
            out["cache_hit"] = True
            out["query_consumed"] = 0
            out["notes"] = list(out.get("notes") or []) + [
                "命中 10 分钟本地缓存：未请求 FOFA，避免重复消耗。"
            ]
            return out
        _response_cache.pop(cache_key, None)

        url = _build_url(FOFA_EMAIL, FOFA_KEY, query_str, fields_clean, effective_size, page)
        result = await make_fofa_request(url)

        http_status = result.get("http_status")
        if _is_rate_limited(result, http_status if isinstance(http_status, int) else None):
            return {
                "error": "触发频率限制: %s" % (result.get("message") or result.get("errmsg") or result),
                "http_status": http_status,
                "action": "停止快速重试；先处理已有资产，稍后按原查询、原页码重试。",
            }

        if result.get("error") and "results" not in result:
            msg = str(result.get("message") or result.get("errmsg") or "")
            return {"error": "请求异常: %s" % msg, "http_status": http_status, "raw": result}

        if "results" in result:
            rows = (result.get("results") or [])[:effective_size]
            display_rows, quality = _condense_repetitive_rows(rows, field_list)
            if quality:
                raw_path = _save_raw_rows(rows, field_list, query_str, page)
                if raw_path:
                    quality["raw_result_file"] = raw_path
                else:
                    # 原始结果无法保存时宁可照常返回，绝不因优化而丢数据。
                    display_rows = rows
                    quality = None
                    notes.append("原始结果落盘失败，为保证数据完整，本次不压缩展示")
            out: dict[str, Any] = {
                "query": query_str,
                "fields": field_list,
                "size": result.get("size", effective_size),
                "requested_size": requested_size,
                "effective_size": effective_size,
                "page": result.get("page", page),
                "mode": result.get("mode"),
                "query_consumed": result.get("consumed_fpoint") or result.get("required_fpoints"),
                "count": len(display_rows),
                "upstream_count": len(rows),
                "cache_hit": False,
                "quality": quality,
                "data": format_alerts(display_rows, field_list),
                "raw_results": display_rows,
            }
            final_notes = list(notes)
            if queued_note:
                final_notes = [queued_note] + final_notes
            if quality:
                final_notes.append("疑似泛解析/同模板：已给代表样本并完整保留原始行。先确认结果是否属于目标范围，再决定是否继续。")
            if display_rows:
                if len(rows) == effective_size and not quality:
                    final_notes.append("本页已满且无质量告警——是有效数据，按需继续翻页捞完即可。")
                if final_notes:
                    out["notes"] = final_notes
            else:
                out["notes"] = final_notes + [
                    "返回 0 条 ≠ 该域无资产：先用**已知资产控制式**（一个确定存在的 host / domain）"
                    "确认通道正常，再下结论；不要连续换词空刷。"
                ]
            if FOFA_CACHE_TTL > 0:
                if len(_response_cache) >= 128:
                    _response_cache.pop(next(iter(_response_cache)))
                _response_cache[cache_key] = (
                    asyncio.get_running_loop().time() + FOFA_CACHE_TTL,
                    copy.deepcopy(out),
                )
            return out

        return {"error": "未找到匹配的资产", "raw": result}


def main() -> None:
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
