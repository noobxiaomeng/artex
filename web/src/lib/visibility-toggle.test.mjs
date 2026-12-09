import {
  mergeVisibility,
  pendingIdsFor,
  planVisibilityToggle,
  rollbackSetting,
  visibilityKey,
  withPendingKey,
  withVisibility,
} from "./visibility-toggle.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// ── 纯函数：状态推进 ──────────────────────────────────────────────────────
test("withVisibility 授予时追加、取消时删除，且不改原数组", () => {
  const base = ["a", "b"];
  const granted = withVisibility(base, "c", true);
  assert.deepEqual(granted, ["a", "b", "c"]);
  assert.deepEqual(base, ["a", "b"], "不能原地改传进来的数组");
  assert.deepEqual(withVisibility(base, "a", true), ["a", "b"], "已授权时不重复追加");
  assert.deepEqual(withVisibility(base, "a", false), ["b"]);
  assert.deepEqual(withVisibility([], 7, true), [7]);
  assert.deepEqual(withVisibility([7, 8], 7, false), [8]);
});

test("visibilityKey 给资源与 agent 编出唯一且不会串味的在途键", () => {
  assert.equal(visibilityKey("skill", "A"), visibilityKey("skill", "A"));
  assert.notEqual(visibilityKey("skill", "A"), visibilityKey("skill", "B"));
  assert.notEqual(visibilityKey(1, "a"), visibilityKey(11, "a"));
  // 用 `:` 拼接时，agent id 自带冒号会和资源前缀串味：server 1 + agent "2:x" 与 server 12 + agent "x"。
  assert.notEqual(visibilityKey(1, "2:x"), visibilityKey(12, "x"));
  assert.notEqual(visibilityKey("a:b", "c"), visibilityKey("a", "b:c"));
});

test("pendingIdsFor 只取该资源下在途的 agent（含冒号的 id 不串）", () => {
  const keys = new Set([visibilityKey("skill", "1"), visibilityKey("skill", "2"), visibilityKey("other", "3")]);
  assert.deepEqual(pendingIdsFor(keys, "skill").sort(), ["1", "2"]);
  assert.deepEqual(pendingIdsFor(keys, "other"), ["3"]);
  assert.deepEqual(pendingIdsFor(keys, "missing"), []);
  // 数字资源：server 1 不能匹配到 server 12。
  const numeric = new Set([visibilityKey(1, "2:x"), visibilityKey(12, "x")]);
  assert.deepEqual(pendingIdsFor(numeric, 1), ["2:x"]);
  assert.deepEqual(pendingIdsFor(numeric, 12), ["x"]);
});

test("mergeVisibility 只在没有在途请求的格子上采信服务端", () => {
  // 服务端还没看到 B 的在途授予；本地乐观值是 [A, B]，B 在途 → 结果要保住 B。
  assert.deepEqual(mergeVisibility(["A"], ["A", "B"], ["B"]), ["A", "B"]);
  // 服务端已撤销 A，A 不在途 → 采信服务端。
  assert.deepEqual(mergeVisibility(["B"], ["A", "B"], ["B"]), ["B"]);
  // 没有在途 → 完全采信服务端。
  assert.deepEqual(mergeVisibility(["A", "B"], ["A"], []), ["A", "B"]);
  // 在途的是「撤销」：本地没有 A，服务端还有 → 保留本地（不要把 A 加回来）。
  assert.deepEqual(mergeVisibility(["A", "B"], ["B"], ["A"]), ["B"]);
});

test("planVisibilityToggle：在途丢弃、否则 next 取反、乐观值跟着 next", () => {
  // 不在途、当前未授权 → 这次是授予，乐观值与发出去的值都必须是 true。
  const grant = planVisibilityToggle(["A"], "B", false);
  assert.equal(grant.skip, false);
  assert.equal(grant.previous, false);
  assert.equal(grant.next, true, "必须发点击后的值（后端是显式 set，发旧值等于这次点击不生效）");
  assert.deepEqual(grant.optimistic, ["A", "B"]);

  // 不在途、当前已授权 → 这次是撤销。
  const revoke = planVisibilityToggle(["A", "B"], "B", false);
  assert.equal(revoke.previous, true);
  assert.equal(revoke.next, false);
  assert.deepEqual(revoke.optimistic, ["A"]);

  // 同一格在途 → 丢弃，next 不产生。
  const skipped = planVisibilityToggle(["A"], "B", true);
  assert.equal(skipped.skip, true);
});

test("withPendingKey 增删在途键且不改原集合", () => {
  const base = new Set(["k1"]);
  const added = withPendingKey(base, "k2", true);
  assert.deepEqual([...added].sort(), ["k1", "k2"]);
  assert.deepEqual([...base], ["k1"], "不能原地改传进来的集合");
  const removed = withPendingKey(added, "k1", false);
  assert.deepEqual([...removed], ["k2"]);
  // 删不存在的键不报错、不改变内容。
  assert.deepEqual([...withPendingKey(base, "nope", false)], ["k1"]);
});

test("rollbackSetting 只在当前值仍是这次写的值时回滚", () => {
  // 这次写的是 true，当前仍是 true → 回滚成 false。
  assert.equal(rollbackSetting(true, true), false);
  assert.equal(rollbackSetting(false, false), true);
  // 连点两次：第一次失败时第二次已把值改成 false，第一次的回滚不能把值翻回去。
  assert.equal(rollbackSetting(false, true), false, "值已被后续点击改掉时不动它");
  assert.equal(rollbackSetting(true, false), true);
});

// ── 源码钉子：页面真的用了上面这些判定 ────────────────────────────────────
const skillsPage = readFileSync(new URL("../app/(main)/system/skills/page.tsx", import.meta.url), "utf8");
const mcpPage = readFileSync(new URL("../app/(main)/system/mcp/page.tsx", import.meta.url), "utf8");
const settingsPage = readFileSync(new URL("../app/(main)/system/settings/page.tsx", import.meta.url), "utf8");

function toggleBody(source, marker) {
  const start = source.indexOf(marker);
  assert.ok(start > 0, `找不到 ${marker}`);
  const end = source.indexOf("\n  }", start);
  assert.ok(end > start, `找不到 ${marker} 的结尾`);
  return source.slice(start, end);
}

function loadBody(source, marker) {
  const start = source.indexOf(marker);
  assert.ok(start > 0, `找不到 ${marker}`);
  const end = source.indexOf("}, []);", start);
  assert.ok(end > start, `找不到 ${marker} 的结尾`);
  return source.slice(start, end);
}

// 重拉回包只能采信「没有在途请求」的格子：写法必须是 mergeVisibility(服务端, 本地, pendingIdsFor(ref, 资源))。
// 直接写 [资源]: ids 会把同资源下另一个 agent 的在途乐观值盖回旧值（本条发现要防的回归）。
const MERGE_REFETCH =
  /mergeVisibility\(ids, v\[[^\]]+\] \?\? \[\], pendingIdsFor\(pendingVisibilityRef\.current, [^)]+\)\)/;

// 两个页面同构：先乐观写、把这一格加进在途集合、发 plan.next、切换失败的 catch 回滚 plan.previous、
// 重拉在自己的 catch 里（重拉失败不回滚已成功的切换）、finally 清在途键。
function assertVisibilityToggle(source, marker, sendCall) {
  const fn = toggleBody(source, marker);
  assert.match(fn, /planVisibilityToggle\(/, "没有用 planVisibilityToggle 决定 next / skip");
  assert.match(fn, /if \(plan\.skip\) return;/, "没有丢弃在途格的连点");
  // 在途判定必须读 ref：同一渲染批次里的连点读到的 state 还没更新，读 state 会漏掉守卫。
  assert.match(
    fn,
    /planVisibilityToggle\([^;]*pendingVisibilityRef\.current\.has\(key\)/,
    "在途判定没有读 ref（同一渲染批次里的连点会漏过守卫）",
  );

  const optimisticIdx = fn.indexOf("planVisibilityToggle(");
  const addIdx = fn.indexOf("withPendingKey(prev, key, true)");
  const sendIdx = fn.indexOf(sendCall);
  assert.ok(addIdx > 0, "没有把这一格加入在途集合（Checkbox 的 disabled 会永远为 false）");
  assert.ok(sendIdx > addIdx, "必须在发请求之前加入在途集合");
  assert.ok(sendIdx > optimisticIdx, "必须先乐观写本地状态再发请求");

  // 乐观写必须写 plan.next：写 plan.previous 等于这次点击什么都不改（后端是显式 set）。
  const optimisticAt = fn.indexOf("withVisibility(v[");
  assert.ok(optimisticAt > 0, "找不到乐观写 visibility 的那一行");
  const optimisticLine = fn.slice(optimisticAt, fn.indexOf(";", optimisticAt));
  assert.match(optimisticLine, /plan\.next/, "乐观写必须写点击后的值（plan.next），不能写点击前的值");

  const catchIdx = fn.indexOf("} catch (e) {", sendIdx);
  assert.ok(catchIdx > sendIdx, "切换请求没有 catch");
  const switchCatch = fn.slice(catchIdx, fn.indexOf("return;", catchIdx));
  assert.match(switchCatch, /withVisibility\([^)]*plan\.previous/, "切换失败必须回滚成点击前的值");

  // 重拉必须在切换的 catch 之后：放在同一个 try 里，重拉失败会把已成功的切换回滚掉。
  const refetchIdx = fn.indexOf("await api.", catchIdx);
  assert.ok(refetchIdx > catchIdx, "重拉必须在切换的 catch 之后");
  assert.match(fn.slice(refetchIdx), /catch/, "重拉要有自己的 catch（失败只提示，不回滚）");
  // 切换已经 200 落地，重拉失败只提示：它的 catch 里不能再回滚。
  assert.doesNotMatch(fn.slice(refetchIdx), /plan\.previous/, "重拉失败不能回滚已经成功的切换");
  // 重拉回包必须过 mergeVisibility：直接写 [资源]: ids 会盖掉同资源下另一个 agent 的在途乐观值。
  assert.match(
    fn.slice(refetchIdx),
    MERGE_REFETCH,
    "重拉回包没有过 mergeVisibility（同资源在途格的乐观值会被盖回旧值）",
  );
  // 重拉失败要提示：静默吞掉的话用户看不到列表刷新失败。
  assert.match(fn.slice(refetchIdx), /toast\.error\(/, "重拉失败没有提示（静默吞掉了错误）");

  assert.match(fn, /finally[\s\S]*withPendingKey\(prev, key, false\)/, "finally 里必须清掉在途键");
}

test("skills 页 toggleVisibility：发 next、先乐观写、在途增删成对、重拉失败不回滚", () => {
  assertVisibilityToggle(
    skillsPage,
    "async function toggleVisibility(skillName: string",
    "await api.toggleSkillVisibility(agentId, skillName, plan.next)",
  );
});

test("mcp 页 toggleVisibility：发 next、先乐观写、在途增删成对、重拉失败不回滚", () => {
  assertVisibilityToggle(
    mcpPage,
    "async function toggleVisibility(serverId: number",
    'await api.toggleVisibility(agentId, "mcp", serverId, plan.next)',
  );
});

// 上面那条「在途判定必须读 ref」只有在 updatePendingVisibility 真的把新集合写进 ref 时才成立：
// 只 setState 的话，同一渲染批次里的连点读 ref 读不到刚加的格，守卫永远不生效。
test("两页的在途集合更新都先写 ref 再写 state", () => {
  for (const [name, source] of [
    ["skills", skillsPage],
    ["mcp", mcpPage],
  ]) {
    const start = source.indexOf("const updatePendingVisibility = (mutate:");
    assert.ok(start > 0, `${name} 页找不到 updatePendingVisibility`);
    const body = source.slice(start, source.indexOf("};", start));
    const refAt = body.indexOf("pendingVisibilityRef.current = mutate(");
    const stateAt = body.indexOf("setPendingVisibility(");
    assert.ok(refAt > 0, `${name} 页的在途集合更新没有写 ref（在途守卫会读不到新加的格）`);
    assert.ok(stateAt > refAt, `${name} 页必须先把结果写进 ref 再交给 setState`);
    assert.match(
      body,
      /setPendingVisibility\(pendingVisibilityRef\.current\)/,
      `${name} 页的 state 必须是写进 ref 的那一份，不能另算一遍`,
    );
  }
});

test("两页的可见性 Checkbox 在在途时禁用", () => {
  assert.match(skillsPage, /disabled=\{[^}]*pendingVisibility[^}]*\}/, "skills 页 Checkbox 没有接在途禁用");
  assert.match(mcpPage, /disabled=\{[^}]*pendingVisibility[^}]*\}/, "mcp 页 Checkbox 没有接在途禁用");
});

test("两页 load() 的整页重拉也过 mergeVisibility，不盖掉在途格的乐观值", () => {
  const skillsLoad = loadBody(skillsPage, "const load = React.useCallback(() => {");
  assert.match(skillsLoad, MERGE_REFETCH, "skills 页 load() 的重拉回包没有过 mergeVisibility");
  const mcpLoad = loadBody(mcpPage, "const load = React.useCallback(() => {");
  assert.match(mcpLoad, MERGE_REFETCH, "mcp 页 load() 的重拉回包没有过 mergeVisibility");
});

function switchAttrs(source, id) {
  const i = source.indexOf(`id="${id}"`);
  assert.ok(i > 0, `找不到 id="${id}" 的 Switch`);
  const end = source.indexOf("/>", i);
  assert.ok(end > i, `找不到 id="${id}" 的 Switch 结尾`);
  return source.slice(i, end);
}

test("settings 页四个开关：乐观写本字段、函数式回滚、saving 锁与 disabled", () => {
  const cases = [
    [
      "const toggleInjectPlanner = (v: boolean) => {",
      "setInjectPlanner(v)",
      "setInjectPlanner(s.constraints_inject_planner !== false)",
    ],
    [
      "const toggleInjectWorker = (v: boolean) => {",
      "setInjectWorker(v)",
      "setInjectWorker(s.constraints_inject_worker !== false)",
    ],
    [
      "const toggleNoaCompaction = (v: boolean) => {",
      "setNoaCompaction(v)",
      "setNoaCompaction(s.noa_compaction !== false)",
    ],
  ];
  for (const [marker, optimistic, fromResponse] of cases) {
    const fn = toggleBody(settingsPage, marker);
    assert.ok(fn.includes(optimistic), `${marker} 的乐观写不是点击后的值（缺 ${optimistic}）`);
    assert.ok(fn.includes(fromResponse), `${marker} 的回包没有只写本字段（缺 ${fromResponse}）`);
    assert.match(fn, /rollbackSetting\(cur, v\)/, `${marker} 的 catch 没用函数式回滚`);
    assert.doesNotMatch(fn, /apply\(s\)/, `${marker} 仍用整份回包覆盖全部字段`);
    assert.match(fn, /setSaving\(true\)/, `${marker} 没有加 saving 锁（与同页其它开关不一致，会与 apply(s) 那侧并发）`);
    assert.match(fn, /finally\(\(\) => setSaving\(false\)\)/, `${marker} 没有释放 saving 锁`);
  }

  const auto = toggleBody(settingsPage, 'const toggleAutoTitle = (key: "task_auto_title_enabled"');
  assert.match(auto, /setter\(value\)/, "toggleAutoTitle 的乐观写不是点击后的值");
  assert.match(auto, /setter\(s\[key\] !== false\)/, "toggleAutoTitle 的回包没有只写本字段");
  assert.match(auto, /rollbackSetting\(cur, value\)/, "toggleAutoTitle 的 catch 没用函数式回滚");
  assert.doesNotMatch(auto, /apply\(s\)/, "toggleAutoTitle 仍用整份回包覆盖全部字段");
  assert.match(auto, /setSaving\(true\)/, "toggleAutoTitle 没有加 saving 锁");
  assert.match(auto, /finally\(\(\) => setSaving\(false\)\)/, "toggleAutoTitle 没有释放 saving 锁");

  // 四个开关的 Switch 必须和同页其它开关一样带 saving 锁，否则能与 apply(s) 那侧同时在飞。
  for (const id of ["inject-planner", "inject-worker", "noa-compaction", "task-auto-title", "chat-auto-title"]) {
    assert.match(switchAttrs(settingsPage, id), /disabled=\{[^}]*saving[^}]*\}/, `id="${id}" 的 Switch 没有 saving 锁`);
  }
});
