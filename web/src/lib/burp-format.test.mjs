import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// 与重放器的测试同一种加载方式：Node 20 也能跑。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { isBurpReady, normalizeBurpRequest, normalizeBurpResponse } = require("./burp-format.ts");

test("normalizeBurpRequest：补版本号、切出头与正文、缺 Host 时兜底、行尾统一成 LF", () => {
  assert.equal(
    normalizeBurpRequest('get /a/b?x=1\r\nCookie: s=1\r\n\r\n{"a":1}\r\n'),
    'GET /a/b?x=1 HTTP/1.1\nCookie: s=1\n\n{"a":1}',
  );
  // 头部后没有空行、正文直接贴着最后一行头：按「头部行连续段」切开。
  assert.equal(
    normalizeBurpRequest("POST /login HTTP/1.1\nContent-Type: x\na=1&b=2", "target.test"),
    "POST /login HTTP/1.1\nHost: target.test\nContent-Type: x\n\na=1&b=2",
  );
  // 已经有 Host 就不再补；正文的空行只去首尾。
  assert.equal(
    normalizeBurpRequest("GET / HTTP/1.1\nHost: a.test\n\n\nbody\n\n"),
    "GET / HTTP/1.1\nHost: a.test\n\nbody",
  );
});

test("normalizeBurpRequest：不是请求行的文本原样返回（例如命令行 PoC）", () => {
  const poc = "python exp.py -u https://target.test\n# 注释";
  assert.equal(normalizeBurpRequest(poc, "target.test"), poc);
  assert.equal(normalizeBurpRequest("   "), "");
});

test("normalizeBurpResponse：状态行 + 头部 + 空行 + 正文", () => {
  assert.equal(
    normalizeBurpResponse("HTTP/1.1 200 OK\r\nContent-Type: json\r\n\r\n\r\n[1]\r\n"),
    "HTTP/1.1 200 OK\nContent-Type: json\n\n[1]",
  );
  // 不是状态行：当作纯正文，原样返回。
  assert.equal(normalizeBurpResponse("just text\nsecond line"), "just text\nsecond line");
});

test("isBurpReady：请求行带版本号、且头与正文之间有空行才算就绪", () => {
  assert.equal(isBurpReady("GET / HTTP/1.1\nHost: a.test\n\n"), true);
  assert.equal(isBurpReady("GET / HTTP/1.1\nHost: a.test"), false);
  assert.equal(isBurpReady("GET /\nHost: a.test\n\n"), false);
  assert.equal(isBurpReady("curl https://a.test"), false);
});
