import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 草稿会话（DraftChat）是先建会话、再发首条消息（chat/page.tsx 的 send / pickFiles）。
// 第二步失败时若只 toast、不删刚建的会话，用户重试就会再建一条，留下没有任何活动的
// 「新对话」孤儿。这里直接核对组件源码的接线（与 engagement-meta.test.mjs 同一做法）。
const page = readFileSync(new URL("../app/(main)/chat/page.tsx", import.meta.url), "utf8");

// 取 DraftChat 里某个函数的函数体（到下一个顶格两空格的方法定义为止）。
function bodyOf(name) {
  const start = page.indexOf(`  async function ${name}(`);
  assert.ok(start > 0, `找不到 ${name}`);
  const next = page.indexOf("\n  async function ", start + 1);
  const end = next > start ? next : page.indexOf("\n  const ", start + 1);
  assert.ok(end > start, `找不到 ${name} 的结尾`);
  return page.slice(start, end);
}

test("发送失败时把已建出来的会话删掉，不留孤儿会话", () => {
  const body = bodyOf("send");
  assert.match(body, /let c: Conversation \| null = null;/, "会话变量要提到 try 外面，catch 里才拿得到");
  assert.match(body, /c = await api\.createConversation\(/, "createConversation 的返回值要存进 c");
  const cleanup = /catch \(e\) \{([\s\S]*?)\n {4}\}/.exec(body);
  assert.ok(cleanup, "send 应有 catch 分支");
  assert.match(
    cleanup[1],
    /if \(c\) void api\.deleteConversation\(c\.id\)\.catch\(\(\) => \{/,
    "catch 里要删掉已建的会话",
  );
});

test("附件上传失败时同样删掉已建的会话", () => {
  const body = bodyOf("pickFiles");
  assert.match(body, /let c: Conversation \| null = null;/, "会话变量要提到 try 外面");
  assert.match(body, /c = await api\.createConversation\(/);
  const cleanup = /catch \(e\) \{([\s\S]*?)\n {4}\}/.exec(body);
  assert.ok(cleanup, "pickFiles 应有 catch 分支");
  assert.match(cleanup[1], /if \(c\) void api\.deleteConversation\(c\.id\)\.catch\(\(\) => \{/);
});
