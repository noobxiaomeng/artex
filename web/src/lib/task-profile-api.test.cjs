const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
const vm = require("node:vm");
const ts = require("typescript");

const compiled = ts.transpileModule(fs.readFileSync(path.join(__dirname, "api.ts"), "utf8"), {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.CommonJS },
}).outputText;

function boot(fetch) {
  const exports = {};
  vm.runInNewContext(compiled, {
    exports,
    process: { env: {} },
    URLSearchParams,
    window: {},
    localStorage: { getItem: () => "test-admin-token" },
    require: (id) => {
      if (id === "@/lib/mock/enabled") return { MOCK: false };
      if (id === "@/lib/mock/handler") return { mockHandle: () => assert.fail("unexpected demo request") };
      throw new Error(`Unexpected runtime import: ${id}`);
    },
    fetch,
  });
  return exports;
}

// VM 里的数组来自另一个 realm，deepEqual 会按引用比；统一 Array.from 归一。
const list = (value) => Array.from(value);

test("createTask 带 profile 与 stance，且 mode 仍然照发", async () => {
  let last;
  const { api } = boot(async (url, init) => {
    last = { url, init };
    return { ok: true, status: 200, json: async () => ({ id: "t-1" }) };
  });
  await api.createTask({ description: "d", goal: "g", profile: "redteam", stance: "no_refusal" });
  assert.equal(last.url, "/api/tasks");
  assert.equal(last.init.method, "POST");
  const body = JSON.parse(last.init.body);
  assert.equal(body.profile, "redteam");
  assert.equal(body.stance, "no_refusal");
  assert.equal(body.mode, "standard");
});

test("createTask 的 mode 缺省时仍发 standard，但后端不读它（profile/stance 才是档位来源）", async () => {
  let last;
  const { api } = boot(async (url, init) => {
    last = { url, init };
    return { ok: true, status: 200, json: async () => ({ id: "t-1" }) };
  });
  // profile/stance 在类型上是必传（第二段裁定 R13）；这条只钉 payload 里 mode 的兼容取值。
  await api.createTask({ description: "d", goal: "g", profile: "general", stance: "standard" });
  const body = JSON.parse(last.init.body);
  assert.equal(body.profile, "general");
  assert.equal(body.stance, "standard");
  assert.equal(body.mode, "standard"); // mode 可选：不传时补 standard，后端不再读它
});

test("setTaskProfile 打到 PUT /tasks/{id}/profile，body 三字段逐字", async () => {
  let last;
  const { api } = boot(async (url, init) => {
    last = { url, init };
    return { ok: true, status: 200, json: async () => ({ ok: true }) };
  });
  await api.setTaskProfile("t 1/2", { profile: "src", stance: "standard", confirm: false });
  assert.equal(last.url, "/api/tasks/t%201%2F2/profile");
  assert.equal(last.init.method, "PUT");
  assert.deepEqual(JSON.parse(last.init.body), { profile: "src", stance: "standard", confirm: false });
});

test("400 need_confirm 的 diffs 与原/新档位经 profileSwitchNeedConfirm 可读", async () => {
  const payload = {
    need_confirm: true,
    from: { profile: "general", version: "2026-11-25.1" },
    to: { profile: "src", version: "2026-11-25.1" },
    diffs: ["低危默认不再登记、不出报告", "拿范围外地址当目标：记录 → 拒绝"],
  };
  const exports = boot(async () => ({ ok: false, status: 400, json: async () => payload }));
  await assert.rejects(
    () => exports.api.setTaskProfile("t-1", { profile: "src", stance: "standard", confirm: false }),
    (err) => {
      assert.equal(err.name, "ApiError");
      assert.equal(err.status, 400);
      const hit = exports.profileSwitchNeedConfirm(err);
      assert.ok(hit, "400 need_confirm 必须能取到结构化字段");
      assert.deepEqual(list(hit.diffs), payload.diffs);
      assert.deepEqual({ ...hit.from }, payload.from);
      assert.deepEqual({ ...hit.to }, payload.to);
      return true;
    },
  );
});

test("其它失败仍只有 message，既有调用点的写法不受影响", async () => {
  const exports = boot(async () => ({ ok: false, status: 500, json: async () => ({ error: "数据库断了" }) }));
  await assert.rejects(
    () => exports.api.task("t-1"),
    (err) => {
      assert.equal(err.message, "数据库断了");
      assert.equal(exports.profileSwitchNeedConfirm(err), null);
      return true;
    },
  );
});

test("400 但 need_confirm 不为 true 时返回 null，走普通的 message 路径", async () => {
  const exports = boot(async () => ({
    ok: false,
    status: 400,
    json: async () => ({ error: "未知档位 yolo，可用：general/src/redteam" }),
  }));
  await assert.rejects(
    () => exports.api.setTaskProfile("t-1", { profile: "yolo", stance: "standard", confirm: true }),
    (err) => {
      assert.equal(exports.profileSwitchNeedConfirm(err), null);
      assert.match(err.message, /未知档位/);
      return true;
    },
  );
});

test("setTaskProfile 的 200 回包：换档带两段 effects，同档 changed:false 也读得到", async () => {
  const payload = {
    ok: true,
    changed: true,
    from: { profile: "general", version: "2026-11-25.1" },
    to: { profile: "src", version: "2026-11-25.1" },
    stance: "standard",
    effects: { immediate: ["拦截规则动作", "范围判定"], next_run: ["提示词", "工具", "技能", "MCP"] },
  };
  const { api } = boot(async () => ({ ok: true, status: 200, json: async () => payload }));
  const got = await api.setTaskProfile("t-1", { profile: "src", stance: "standard", confirm: true });
  assert.equal(got.changed, true);
  assert.deepEqual(list(got.effects.immediate), payload.effects.immediate);
  assert.deepEqual(list(got.effects.next_run), payload.effects.next_run);

  // 同档幂等（第二段裁定 R10）：换到当前所在档位时回 200 {"ok":true,"changed":false,"profile":key,"stance":stanceOut}，
  // 不写审计、不写告知。体按 15.md 的两个同档分支给（只有 ok/changed/profile/stance）。
  // ProfileSwitchOk 是按 changed 区分的联合类型：先收窄再读 profile/stance；
  // 在这一支上读 effects/from/to 会编译报错，这正是类型要挡住的。
  const same = boot(async () => ({
    ok: true,
    status: 200,
    json: async () => ({ ok: true, changed: false, profile: "src", stance: "standard" }),
  }));
  const noop = await same.api.setTaskProfile("t-1", { profile: "src", stance: "standard", confirm: false });
  if (noop.changed === false) {
    assert.equal(noop.profile, "src");
    assert.equal(noop.stance, "standard");
  } else {
    assert.fail("同档请求应回 changed:false");
  }
});

test("taskProfiles 把 null 集合归一成空数组", async () => {
  const { api } = boot(async () => ({ ok: true, status: 200, json: async () => ({ profiles: null }) }));
  const got = await api.taskProfiles();
  assert.deepEqual(list(got.profiles), []);
});

test("setTaskProfile 不带 stance 时请求体不出现 stance（后端 stance 可省略，证据步骤 16）", async () => {
  let last;
  const { api } = boot(async (url, init) => {
    last = { url, init };
    return { ok: true, status: 200, json: async () => ({ ok: true, need_confirm: true }) };
  });
  await api.setTaskProfile("t-1", { profile: "redteam", confirm: false });
  assert.deepEqual(JSON.parse(last.init.body), { profile: "redteam", confirm: false });
});

test("setTaskMode 的 200 回包带 profile（server/server.go:1922）", async () => {
  const { api } = boot(async () => ({
    ok: true,
    status: 200,
    json: async () => ({ ok: true, mode: "src", profile: "src" }),
  }));
  const got = await api.setTaskMode("t-1", "src");
  assert.equal(got.ok, true);
  assert.equal(got.mode, "src");
  assert.equal(got.profile, "src");
});
