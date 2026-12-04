import { isPrefetchFresh, planPrefetch, REPREFETCH_INTERVAL_MS } from "./nav-prefetch-plan.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("空闲预取的名单：去掉不可用、新标签页打开、重复的和当前所在的页面，顺序照侧边栏", () => {
  const plan = planPrefetch(
    [
      { url: "/dashboard" },
      { url: "/function/tasks", disabled: true },
      { url: "/function/findings", newTab: true },
      { url: "/dashboard" },
      { url: "/function/assets/" },
      { url: "/chat" },
    ],
    "/function/assets",
  );
  assert.deepEqual(plan, ["/dashboard", "/chat"]);
});

test("同一个地址在新鲜期内不重复取：路由缓存还是好的，再取是浪费带宽", () => {
  const takenAt = 1_000_000;
  assert.equal(isPrefetchFresh(takenAt, takenAt + REPREFETCH_INTERVAL_MS - 1), true);
  assert.equal(isPrefetchFresh(takenAt, takenAt + REPREFETCH_INTERVAL_MS), false);
  assert.equal(isPrefetchFresh(undefined, takenAt), false);
});
