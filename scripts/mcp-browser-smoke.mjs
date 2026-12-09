// Smoke test: drive the real @playwright/mcp over stdio and actually navigate.
//
// Why this exists: the MCP handshake and tools/list work even when the browser
// binary is missing — the failure only shows up on the first browser_navigate
// ("Chromium distribution 'chrome' is not found" when --browser points at Google
// Chrome the image does not ship, or a missing Playwright chromium). So a smoke
// test that only lists tools proves nothing about the browser actually working.
//
// Run as: node mcp-browser-smoke.mjs <path-to-@playwright/mcp/cli.js> [extraArgs...]
// Exits non-zero if the navigation does not come back ok.

import { spawn } from "node:child_process";

const cli = process.argv[2];
const extra = process.argv.slice(3);
if (!cli) {
  console.error("usage: node mcp-browser-smoke.mjs <cli.js> [extraArgs...]");
  process.exit(2);
}

const child = spawn(process.execPath, [cli, ...extra], { stdio: ["pipe", "pipe", "pipe"] });

let buf = "";
const pending = new Map();
let nextId = 1;
let stderr = "";
child.stderr.on("data", (d) => {
  stderr += d.toString();
});

function send(msg) {
  child.stdin.write(JSON.stringify(msg) + "\n");
}

function request(method, params) {
  const id = nextId++;
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    send({ jsonrpc: "2.0", id, method, params: params ?? {} });
  });
}
function notify(method, params) {
  send({ jsonrpc: "2.0", method, params: params ?? {} });
}

child.stdout.on("data", (chunk) => {
  buf += chunk.toString();
  let idx;
  while ((idx = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, idx).trim();
    buf = buf.slice(idx + 1);
    if (!line) continue;
    let msg;
    try {
      msg = JSON.parse(line);
    } catch {
      continue; // MCP servers may emit non-JSON log lines on stdout.
    }
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) p.reject(new Error(JSON.stringify(msg.error)));
      else p.resolve(msg.result);
    }
  }
});

function fail(msg) {
  console.error("SMOKE FAIL:", msg);
  console.error("--- mcp stderr ---\n" + stderr.slice(-4000));
  try {
    child.kill("SIGKILL");
  } catch {}
  process.exit(1);
}

const timeout = setTimeout(() => fail("timed out after 120s"), 120000);

try {
  await request("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "artex-smoke", version: "1" },
  });
  notify("notifications/initialized", {});

  // tools/list must include browser_navigate (proves the toolset assembled).
  const tools = await request("tools/list", {});
  const names = (tools.tools || []).map((t) => t.name);
  if (!names.includes("browser_navigate")) {
    fail("tools/list 里没有 browser_navigate：" + names.join(","));
  }

  // The real assertion: actually navigate. This is the call that dies when the
  // image lacks the browser channel the MCP was pinned to.
  const nav = await request("tools/call", {
    name: "browser_navigate",
    arguments: { url: "data:text/html,<title>artex-smoke</title><h1>ok</h1>" },
  });
  const text = JSON.stringify(nav);
  if (nav.isError) fail("browser_navigate 返回错误：" + text.slice(0, 1500));
  if (/not found|Executable doesn't exist|distribution 'chrome'/i.test(text)) {
    fail("browser_navigate 报浏览器缺失：" + text.slice(0, 1500));
  }
  for (const c of nav.content || []) {
    if (c.type === "text") {
      process.stdout.write(c.text + "\n");
    }
  }
  clearTimeout(timeout);
  console.log("SMOKE OK: browser_navigate 成功");
  child.stdin.end();
  child.kill("SIGTERM");
  process.exit(0);
} catch (e) {
  clearTimeout(timeout);
  fail(e.message);
}
