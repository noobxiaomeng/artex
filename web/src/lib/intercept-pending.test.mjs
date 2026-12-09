import { normalizePendingPage } from "./intercept-pending.ts";
import assert from "node:assert/strict";
import test from "node:test";

// 服务端 /intercept/pending 列表封顶 200 条，并回 total / truncated。界面计数用 total：
// 拿列表长度当总数会与侧栏徽标（精确计数）长期不一致。
test("计数用 total 而不是列表长度，超出上限时标记 truncated", () => {
  const page = normalizePendingPage({
    pending: [{ id: 1 }, { id: 2 }],
    total: 250,
    truncated: true,
  });
  assert.equal(page.items.length, 2);
  assert.equal(page.count, 250);
  assert.equal(page.truncated, true);
});

test("没超上限时 count 等于列表长度、truncated 为 false", () => {
  const page = normalizePendingPage({ pending: [{ id: 1 }], total: 1, truncated: false });
  assert.equal(page.count, 1);
  assert.equal(page.truncated, false);
});

test("旧响应没有 total/truncated 时回退到列表长度（且按长度判截断）", () => {
  const page = normalizePendingPage({ pending: [{ id: 1 }, { id: 2 }] });
  assert.equal(page.count, 2);
  assert.equal(page.truncated, false);

  const empty = normalizePendingPage(null);
  assert.deepEqual(empty.items, []);
  assert.equal(empty.count, 0);
  assert.equal(empty.truncated, false);
});
