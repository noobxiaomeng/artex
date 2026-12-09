import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// MCP 页的 loadTools / refreshTools 没有请求身份：连点两个服务器时，先发的请求
// 后到会把后一个服务器的工具列表盖掉；openEdit 也不清空 tools，旧列表先挂在新
// 服务器名下显示。这里直接核对组件源码的接线。
const page = readFileSync(new URL("../app/(main)/system/mcp/page.tsx", import.meta.url), "utf8");

function bodyOf(name, kind = "async function") {
  const start = page.indexOf(`  ${kind} ${name}(`);
  assert.ok(start > 0, `找不到 ${name}`);
  const next = page.indexOf("\n  async function ", start + 1);
  const end = next > start ? next : page.indexOf("\n  function ", start + 1);
  assert.ok(end > start, `找不到 ${name} 的结尾`);
  return page.slice(start, end);
}

test("loadTools 有自增序号，过期响应不能 setTools / setToolsLoading", () => {
  assert.match(page, /const toolsReq = React\.useRef\(0\);/, "要有请求序号 ref");
  const body = bodyOf("loadTools");
  assert.match(body, /const req = \+\+toolsReq\.current;/, "每次取工具先自增序号");
  assert.match(body, /if \(req !== toolsReq\.current\) return;[\s\S]*setTools\(list\)/, "过期响应不能 setTools");
  assert.match(
    body,
    /finally\s*\{\s*if \(req === toolsReq\.current\) setToolsLoading\(false\);/,
    "只有最新一次能关 loading",
  );
});

// 复审：loadTools 与 refreshTools 共用同一个序号，各自只清自己的布尔标志。refreshTools
// 接手后，在飞的 loadTools 命中「过期就 return」进 finally 却不清 toolsLoading，
// refreshTools 又只清 refreshing —— toolsLoading 永远停在 true，renderTools 先判它，
// 于是刷新出来的列表被「加载中…」吞掉。反过来 loadTools 接手时 refreshing 也会卡死
// （刷新按钮永久 disabled）。占新身份的一方必须把被它作废的那一方的忙碌态一起清掉。
test("刷新接手加载时加载态跟着作废，不会被「加载中…」永久吞掉", () => {
  assert.match(page, /\{toolsLoading \? \(/, "renderTools 仍以 toolsLoading 先判，卡住就是用户可见的");
  const refresh = bodyOf("refreshTools");
  assert.match(
    refresh,
    /const req = \+\+toolsReq\.current;[\s\S]*?setToolsLoading\(false\);/,
    "refreshTools 占新身份后要清掉在飞 loadTools 的加载态",
  );
  const load = bodyOf("loadTools");
  assert.match(
    load,
    /const req = \+\+toolsReq\.current;[\s\S]*?setRefreshing\(false\);/,
    "loadTools 占新身份后要清掉在飞刷新的忙碌态，否则刷新按钮永久禁用",
  );
});

test("refreshTools 递增序号，作废还在飞的 loadTools", () => {
  const body = bodyOf("refreshTools");
  assert.match(body, /const req = \+\+toolsReq\.current;/, "刷新也要占一个新的请求身份");
  assert.match(body, /if \(req !== toolsReq\.current\) return;[\s\S]*setTools\(t\)/, "过期响应不能覆盖列表");
});

test("openEdit 取工具前先清空旧服务器的列表", () => {
  const body = bodyOf("openEdit", "function");
  assert.match(body, /setTools\(\[\]\);[\s\S]*loadTools\(s\.id\);/, "openEdit 里 loadTools 之前要 setTools([])");
});
