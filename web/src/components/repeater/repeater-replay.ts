import type { ReplayParsed, ReplayRecord } from "@/lib/types";

import { connectionOrigin, extractHttpHost, joinRequestText, parseRawRequest, rawRequestTarget } from "./repeater-http";
import type { TabSeed } from "./repeater-state";

// 粘贴导入与留档记录共用的纯函数：把后端给的结构化请求 / 留档变成请求重发的新标签页。
// 不碰 store 与网络，方便单测。

/** 解析结果（Burp 原始报文 / curl 命令）→ 新标签页。请求行用 origin-form，头部按出现顺序。 */
export function tabSeedFromParsed(parsed: ReplayParsed, taskId?: string): TabSeed {
  const entries = Object.entries(parsed.headers);
  // 后端按出现顺序给了 header_names；老数据没有它时按对象的顺序。
  const ordered = parsed.header_names.length
    ? parsed.header_names.map((name) => [name, parsed.headers[name]] as const)
    : entries;
  const headers = ordered.map(([name, value]) => `${name}: ${value}`);
  const head = `${parsed.method} ${rawRequestTarget(parsed.url)} HTTP/1.1\n${headers.join("\n")}`;
  return tabSeedFromRaw(joinRequestText(head, parsed.body), parsed.url, taskId);
}

/**
 * 留档 → 新标签页。留档里没有 Host 头时按地址补上。
 * 凭据在入库前已遮掉，载入后 Cookie / Authorization / 口令参数的位置上是 [REDACTED]，发送前要手工补回。
 */
export function tabSeedFromRecord(
  record: Pick<ReplayRecord, "method" | "url" | "req_headers" | "req_body">,
  taskId?: string,
): TabSeed {
  const headers = { ...record.req_headers };
  if (!Object.keys(headers).some((key) => key.toLowerCase() === "host")) {
    const host = extractHttpHost(record.url);
    if (host) headers.Host = host;
  }
  const lines = Object.entries(headers).map(([name, value]) => `${name}: ${value}`);
  const head = `${record.method} ${rawRequestTarget(record.url)} HTTP/1.1\n${lines.join("\n")}`;
  return tabSeedFromRaw(joinRequestText(head, record.req_body ?? ""), record.url, taskId);
}

/** 原始报文 + 地址 → 新标签页；连接目标取地址的协议与主机（Host 头可以和它不同）。 */
export function tabSeedFromRaw(rawRequest: string, url: string, taskId?: string): TabSeed {
  const targetOrigin = connectionOrigin(url);
  const task = taskId ? { taskId } : {};
  try {
    const { httpVersion: _version, ...parts } = parseRawRequest(rawRequest, targetOrigin);
    return { ...parts, rawRequest, targetOrigin, ...task };
  } catch {
    // 还原不出结构化字段的报文（比如方法不在白名单里）原样进编辑器，由人改到能发为止。
    return { url, rawRequest, targetOrigin, ...task };
  }
}

/** 留档的响应半边 → 原始响应（状态行 + 头 + 空行 + 正文）。 */
export function recordToRawResponse(
  record: Pick<ReplayRecord, "proto" | "status" | "status_text" | "resp_headers" | "resp_body">,
): string {
  const statusLine = `${record.proto || "HTTP/1.1"} ${record.status}${
    record.status_text ? ` ${record.status_text}` : ""
  }`;
  const headers = Object.entries(record.resp_headers ?? {}).map(([name, value]) => `${name}: ${value}`);
  return [statusLine, ...headers, "", record.resp_body ?? ""].join("\n");
}

/** 列表里的状态：发送失败或没拿到响应的显示 ERR。 */
export function recordStatusLabel(status: number): string {
  return status > 0 ? String(status) : "ERR";
}

/** 刚刚 / N 分钟前 / N 小时前 / 日期时间；解析不了的回「—」。 */
export function formatRecordTime(iso: string, now = Date.now()): string {
  const timestamp = Date.parse(iso);
  if (Number.isNaN(timestamp)) return "—";
  const diff = Math.max(0, now - timestamp);
  if (diff < 60_000) return "刚刚";
  if (diff < 3_600_000) return `${Math.floor(diff / 60_000)} 分钟前`;
  if (diff < 86_400_000) return `${Math.floor(diff / 3_600_000)} 小时前`;
  return new Date(timestamp).toLocaleString("zh-CN", { hour12: false });
}

/** 地址去掉协议与主机，只留路径与查询；解析不了的原样返回。 */
export function shortUrl(url: string): string {
  const origin = connectionOrigin(url);
  if (!origin) return url;
  return url.slice(origin.length) || "/";
}

export function formatBytes(bytes: number): string {
  if (bytes <= 0) return "0 B";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/**
 * 从地址栏的定位参数取「归属哪个任务、看哪条留档」：?task=<任务 id>&record=<留档编号>。
 * 漏洞详情的「重放 #id」就是这么跳过来的；写得不对的参数当没有。
 */
export function parseRepeaterDeepLink(search: string): { task?: string; record?: number } {
  const params = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
  const task = params.get("task")?.trim() ?? "";
  const record = Number(params.get("record"));
  return {
    ...(task ? { task } : {}),
    ...(Number.isInteger(record) && record > 0 ? { record } : {}),
  };
}
