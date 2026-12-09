const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

// api.interceptPending 必须把响应交给 normalizePendingPage：服务端列表按
// db.PendingInterceptListCap（200）封顶，计数要用响应里的 total，不能用列表长度。
// 这里跑的是 api.ts 的真实调用链（只替换 fetch 与演示传输），不是纯函数的单测——
// 只测 normalizePendingPage 的话，把 api.ts 改回 `.then((r) => arr(r.pending))`
// （丢掉 total / truncated）不会有用例变红。
const compiled = ts.transpileModule(fs.readFileSync(path.join(__dirname, "api.ts"), "utf8"), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
}).outputText;

const pendingExports = {};
vm.runInNewContext(
  ts.transpileModule(fs.readFileSync(path.join(__dirname, "intercept-pending.ts"), "utf8"), {
    compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
  }).outputText,
  { exports: pendingExports },
);

function boot(fetch) {
  const exports = {};
  vm.runInNewContext(compiled, {
    exports,
    process: { env: {} },
    URLSearchParams,
    window: {},
    localStorage: { getItem: () => "test-admin-token" },
    require: (id) => {
      if (id === "@/lib/intercept-pending") return pendingExports;
      if (id === "@/lib/mock/enabled") return { MOCK: false };
      if (id === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected demo request") };
      throw new Error(`Unexpected runtime import: ${id}`);
    },
    fetch,
  });
  return exports;
}

test("interceptPending 用响应里的 total 计数，并带出 truncated", async () => {
  let lastUrl;
  const { api } = boot(async (url) => {
    lastUrl = url;
    return {
      ok: true,
      status: 200,
      json: async () => ({
        pending: [{ id: 1, agent_name: "a", tool_name: "Bash", tool_input: {}, status: "pending", reason: "" }],
        total: 250,
        truncated: true,
      }),
    };
  });

  const page = await api.interceptPending();
  assert.equal(lastUrl, "/api/intercept/pending");
  assert.ok(
    page && Array.isArray(page.items) && typeof page.count === "number",
    "interceptPending 必须回 {items,count,truncated}，不能只回数组（total/truncated 会被丢掉）",
  );
  assert.equal(page.items.length, 1, "列表按原样带出");
  assert.equal(page.count, 250, "计数必须用响应里的 total，不是列表长度");
  assert.equal(page.truncated, true);
});

test("interceptPending 对旧响应（没有 total）回退到列表长度", async () => {
  const { api } = boot(async () => ({
    ok: true,
    status: 200,
    json: async () => ({
      pending: [
        { id: 1, agent_name: "a", tool_name: "Bash", tool_input: {}, status: "pending", reason: "" },
        { id: 2, agent_name: "a", tool_name: "Bash", tool_input: {}, status: "pending", reason: "" },
      ],
    }),
  }));

  const page = await api.interceptPending();
  assert.ok(
    page && Array.isArray(page.items) && typeof page.count === "number",
    "interceptPending 必须回 {items,count,truncated}，不能只回数组（total/truncated 会被丢掉）",
  );
  assert.equal(page.items.length, 2);
  assert.equal(page.count, 2);
  assert.equal(page.truncated, false);
});
