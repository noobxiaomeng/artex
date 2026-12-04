const assert = require("node:assert/strict");
const test = require("node:test");

// 用既有 TypeScript devDependency（ts-node）跑真实 mock 路由，不新增测试运行时。
require("ts-node").register({
  skipProject: true,
  transpileOnly: true,
  compilerOptions: { target: "ES2022", module: "CommonJS", moduleResolution: "Node" },
});
const { mockHandle } = require("./handler.ts");

// 演示模式下换档弹窗（overview-tab.tsx）两步提交都要拿到能安全解引用的回包：
// 探针 confirm:false 换到别的档 → 400 need_confirm（带 diffs/from/to）；确认 confirm:true → 200 changed:true 且带 to。
// 修前：PUT /tasks/{id}/profile 落到「写操作兜底」返回 {ok:true}，既没有 changed 也没有 to，
// 弹窗按 changed===false 才关窗的逻辑不成立、confirm 里读 ok.to.profile 直接 TypeError。

test("预览换档（confirm:false）回 400 need_confirm，带 diffs/from/to，供弹窗取 diffs", async () => {
  const res = await mockHandle(
    "PUT",
    "/tasks/t-acme-web/profile",
    JSON.stringify({ profile: "redteam", stance: "standard", confirm: false }),
  );
  assert.equal(res.need_confirm, true);
  assert.equal(res.from.profile, "general");
  assert.equal(res.to.profile, "redteam");
  assert.ok(Array.isArray(res.diffs) && res.diffs.length > 0);
});

test("确认换档（confirm:true）回 200 changed:true，带 to.profile/to.version（弹窗据此就地覆盖本地显示）", async () => {
  const res = await mockHandle(
    "PUT",
    "/tasks/t-acme-web/profile",
    JSON.stringify({ profile: "redteam", stance: "standard", confirm: true }),
  );
  assert.equal(res.ok, true);
  assert.equal(res.changed, true);
  assert.equal(res.to.profile, "redteam");
  assert.equal(typeof res.to.version, "string");
  // 换档后再 GET 详情，profile 已变（模拟内存句柄刷新）。
  const task = await mockHandle("GET", "/tasks/t-acme-web");
  assert.equal(task.profile, "redteam");
});

test("同档同口径预览回 200 changed:false（不弹确认，R10 幂等），不是 400", async () => {
  // t-acme-api 上一态刚从 general 换成 redteam（前一条用例改的是 t-acme-web，互不影响）。
  await mockHandle(
    "PUT",
    "/tasks/t-acme-api/profile",
    JSON.stringify({ profile: "src", stance: "standard", confirm: true }),
  );
  const res = await mockHandle(
    "PUT",
    "/tasks/t-acme-api/profile",
    JSON.stringify({ profile: "src", stance: "standard", confirm: false }),
  );
  assert.equal(res.ok, true);
  assert.equal(res.changed, false);
  assert.equal(res.profile, "src");
});
