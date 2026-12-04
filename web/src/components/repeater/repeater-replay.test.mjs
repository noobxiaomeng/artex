import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// Keep the tests runnable on Node 20 as well as versions with native TS support.
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const {
  formatBytes,
  formatRecordTime,
  parseRepeaterDeepLink,
  recordStatusLabel,
  recordToRawResponse,
  shortUrl,
  tabSeedFromParsed,
  tabSeedFromRaw,
  tabSeedFromRecord,
} = require("./repeater-replay.ts");

test("tabSeedFromParsed：请求行用 origin-form，头部按出现顺序，连接目标取地址的协议与主机", () => {
  const seed = tabSeedFromParsed(
    {
      format: "curl",
      scheme: "https",
      method: "POST",
      url: "https://api.example.com:8443/login?user=admin&password=%5BREDACTED%5D",
      host: "api.example.com",
      headers: { "X-First": "1", Cookie: "a=1", Host: "api.example.com:8443" },
      header_names: ["X-First", "Cookie", "Host"],
      body: "username=admin&password=%5BREDACTED%5D",
    },
    "18",
  );
  assert.equal(
    seed.rawRequest,
    "POST /login?user=admin&password=%5BREDACTED%5D HTTP/1.1\n" +
      "X-First: 1\n" +
      "Cookie: a=1\n" +
      "Host: api.example.com:8443\n" +
      "\n" +
      "username=admin&password=%5BREDACTED%5D",
  );
  assert.equal(seed.method, "POST");
  assert.equal(seed.url, "https://api.example.com:8443/login?user=admin&password=%5BREDACTED%5D");
  assert.equal(seed.headersText, "X-First: 1\nCookie: a=1\nHost: api.example.com:8443");
  assert.equal(seed.body, "username=admin&password=%5BREDACTED%5D");
  assert.equal(seed.targetOrigin, "https://api.example.com:8443");
  assert.equal(seed.taskId, "18");
});

test("tabSeedFromParsed：没有正文时不留空行；不传任务就不带 taskId", () => {
  const seed = tabSeedFromParsed({
    format: "burp",
    scheme: "http",
    method: "GET",
    url: "http://192.0.2.85/search?q=kobe",
    host: "192.0.2.85",
    headers: { Host: "192.0.2.85:8080", Accept: "*/*" },
    header_names: ["Host", "Accept"],
    body: "",
  });
  assert.equal(seed.rawRequest, "GET /search?q=kobe HTTP/1.1\nHost: 192.0.2.85:8080\nAccept: */*\n\n");
  assert.equal(seed.body, "");
  assert.equal(seed.targetOrigin, "http://192.0.2.85");
  assert.equal("taskId" in seed, false);
});

test("tabSeedFromRecord：没有 Host 头时按地址补上，凭据占位符原样带过来", () => {
  const seed = tabSeedFromRecord({
    method: "POST",
    url: "http://app.example.test/login?token=%5BREDACTED%5D",
    req_headers: { "Content-Type": "application/x-www-form-urlencoded", Cookie: "[REDACTED]" },
    req_body: "username=admin&password=%5BREDACTED%5D",
  });
  assert.equal(
    seed.rawRequest,
    "POST /login?token=%5BREDACTED%5D HTTP/1.1\n" +
      "Content-Type: application/x-www-form-urlencoded\n" +
      "Cookie: [REDACTED]\n" +
      "Host: app.example.test\n" +
      "\n" +
      "username=admin&password=%5BREDACTED%5D",
  );
  assert.equal(seed.body, "username=admin&password=%5BREDACTED%5D");
});

test("tabSeedFromRecord：Host 头与地址主机不同（虚拟主机）时各自保留", () => {
  const seed = tabSeedFromRecord({
    method: "GET",
    url: "http://192.0.2.10:8080/x",
    req_headers: { host: "app.corp.example.test" },
    req_body: "",
  });
  // 请求行用大写 Host 补齐时不能重复：这里已有小写 host，原样保留。
  assert.equal(seed.rawRequest, "GET /x HTTP/1.1\nhost: app.corp.example.test\n\n");
  assert.equal(seed.targetOrigin, "http://192.0.2.10:8080");
  assert.equal(seed.url, "http://192.0.2.10:8080/x");
});

test("tabSeedFromRaw：解析不了的报文原样进编辑器，不丢内容", () => {
  const seed = tabSeedFromRaw("PROPFIND /x HTTP/1.1\nHost: a.test\n\n", "http://a.test/x", "7");
  // PROPFIND 是合法方法名（字母），结构化字段能解析出来；换成确实不合法的首行才走兜底。
  assert.equal(seed.method, "PROPFIND");
  const fallback = tabSeedFromRaw("这不是请求行\nHost: a.test\n\n", "http://a.test/x", "7");
  assert.equal(fallback.rawRequest, "这不是请求行\nHost: a.test\n\n");
  assert.equal(fallback.url, "http://a.test/x");
  assert.equal(fallback.targetOrigin, "http://a.test");
  assert.equal(fallback.taskId, "7");
});

test("recordToRawResponse：状态行 + 头 + 空行 + 正文", () => {
  assert.equal(
    recordToRawResponse({
      proto: "HTTP/2.0",
      status: 200,
      status_text: "OK",
      resp_headers: { "Content-Type": "text/html", "Set-Cookie": "[REDACTED]" },
      resp_body: "<html>ok</html>",
    }),
    "HTTP/2.0 200 OK\nContent-Type: text/html\nSet-Cookie: [REDACTED]\n\n<html>ok</html>",
  );
  // 发送失败的记录：没有状态码，proto 为空。
  assert.equal(
    recordToRawResponse({ proto: "", status: 0, status_text: "", resp_headers: {}, resp_body: "" }),
    "HTTP/1.1 0\n\n",
  );
});

test("recordStatusLabel / formatRecordTime / shortUrl / formatBytes", () => {
  assert.equal(recordStatusLabel(200), "200");
  assert.equal(recordStatusLabel(0), "ERR");
  const now = Date.parse("2026-11-30T05:53:45+08:00");
  assert.equal(formatRecordTime("2026-11-30T05:53:30+08:00", now), "刚刚");
  assert.equal(formatRecordTime("2026-11-30T05:50:00+08:00", now), "3 分钟前");
  assert.equal(formatRecordTime("2026-11-30T02:53:45+08:00", now), "3 小时前");
  assert.equal(formatRecordTime("not-a-date", now), "—");
  assert.equal(shortUrl("https://app.example.com:8443/a/b?c=1"), "/a/b?c=1");
  assert.equal(shortUrl("https://app.example.com"), "/");
  assert.equal(shortUrl("not a url"), "not a url");
  assert.equal(formatBytes(0), "0 B");
  assert.equal(formatBytes(512), "512 B");
  assert.equal(formatBytes(2048), "2.0 KB");
  assert.equal(formatBytes(3 * 1024 * 1024), "3.0 MB");
});

test("parseRepeaterDeepLink：任务 id 与留档编号都要是合法的才带上", () => {
  assert.deepEqual(parseRepeaterDeepLink("?task=12&record=77"), { task: "12", record: 77 });
  assert.deepEqual(parseRepeaterDeepLink("?task=%2012%20"), { task: "12" });
  assert.deepEqual(parseRepeaterDeepLink("?record=77"), { record: 77 });
  assert.deepEqual(parseRepeaterDeepLink("?task=&record=0"), {});
  assert.deepEqual(parseRepeaterDeepLink("?task=abc&record=1.5"), { task: "abc" });
  assert.deepEqual(parseRepeaterDeepLink(""), {});
});
