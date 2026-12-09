import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 交付编辑对话框的起稿时机：与漏洞情报的测试同一种加载方式（Node 20 也能跑）。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { EMPTY_DRAFT_INIT, shouldInitDraft } = require("./delivery-draft.ts");

test("交付编辑对话框：只在这次打开的第一次起稿，之后 reload 不覆盖用户编辑", () => {
  // 打开：第一次起稿。
  assert.equal(shouldInitDraft(EMPTY_DRAFT_INIT, true, true), true);
  const opened = { open: true, hadData: true };
  // 关键回归：同一次打开会话里 data / reproduction 换了引用（第二步写失败后的 reload）→ 不再起稿，
  // 用户刚编辑的 entry_point / prerequisites / steps 不被还原。
  assert.equal(shouldInitDraft(opened, true, true), false);
  // 连续多次 reload 都不起稿。
  assert.equal(shouldInitDraft(opened, true, true), false);
  // 关掉对话框：不起稿；关掉之后重开：重新起稿。
  assert.equal(shouldInitDraft(opened, false, true), false);
  assert.equal(shouldInitDraft(EMPTY_DRAFT_INIT, true, true), true);
});

test("交付编辑对话框：打开时数据还没到，数据到了补一次起稿；之后不再重起稿", () => {
  // 打开但 data / reproduction 都是空：起稿一次（空稿）。
  assert.equal(shouldInitDraft(EMPTY_DRAFT_INIT, true, false), true);
  const openedEmpty = { open: true, hadData: false };
  // 数据到了：补一次起稿，别让对话框一直是空的。
  assert.equal(shouldInitDraft(openedEmpty, true, true), true);
  const openedWithData = { open: true, hadData: true };
  // 之后再 reload：不再起稿。
  assert.equal(shouldInitDraft(openedWithData, true, true), false);
  // 已经用空数据起过稿、数据仍没到：不重复起稿。
  assert.equal(shouldInitDraft(openedEmpty, true, false), false);
});

test("交付编辑对话框：调用点用 shouldInitDraft 起稿、依赖含 open/data/reproduction（源码钉子）", () => {
  const editor = readFileSync(new URL("../components/delivery/finding-delivery-editor.tsx", import.meta.url), "utf8");
  assert.match(editor, /shouldInitDraft\(draftInit\.current, open, data != null \|\| reproduction != null\)/);
  assert.match(editor, /\}, \[open, data, reproduction\]\);/);
  // 起稿时把步骤从服务端现状铺一遍（这段只在 shouldInitDraft 放行时才跑）。
  assert.match(editor, /setSteps\(existing\.length > 0 \? existing\.map\(draftStep\) : \[emptyStep\(\)\]\);/);
});
