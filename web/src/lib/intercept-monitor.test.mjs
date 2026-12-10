import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const page = readFileSync(new URL("../app/(main)/system/intercept/page.tsx", import.meta.url), "utf8");

test("Monitor 出现在执行类拦截清单，并纳入保存集合", () => {
  const exec = page.match(/const SDK_EXEC: Tool\[\] = \[([\s\S]*?)\n\];/);
  assert.ok(exec, "必须有执行类工具清单");
  assert.match(exec[1], /sdkTool\("Monitor",\s*"[^"]+"\)/);
  assert.match(page, /new Set\(\[\.\.\.SDK_EXEC, \.\.\.SDK_WRITE\]\.map\(\(t\) => t\.key\)\)/);
  assert.match(page, /tools: SDK_EXEC/);
});

test("判官卡片有「任务里失败时」下拉：绑定 task_fail_action，缺省显示放行，文案在补充词典里", () => {
  // 2026-12-10 老大定（任务 #30 复盘 R2）：任务里判官失败不再转人工。面板没有组件级测试，只能在源码上钉。
  assert.match(page, /patch\(\{ task_fail_action: v as JudgeConfig\["task_fail_action"\] \}\)/);
  // 旧后端不返回这一项：按后端的默认值（放行）显示。
  assert.match(page, /value=\{cfg\.task_fail_action \?\? "allow"\}/);
  assert.match(page, /label=\{ui\("supplement\.judgeTaskFailAction"\)\}/);
  assert.match(page, /message="supplement\.judgeTaskFailActionHint"/);
  // 判官只管必须裁决的调用：卡片上写明范围（2026-12-10 老大定）。
  assert.match(page, /message="supplement\.judgeScopeNote"/);
  const dictionary = readFileSync(new URL("../i18n/supplement-ui-messages.ts", import.meta.url), "utf8");
  for (const key of ["judgeTaskFailAction", "judgeTaskFailActionHint", "judgeScopeNote"]) {
    assert.match(dictionary, new RegExp(`"supplement\\.${key}": \\[`), `补充词典里缺 ${key}`);
  }
  // 类型与 mock 同步。
  const types = readFileSync(new URL("./types.ts", import.meta.url), "utf8");
  assert.match(types, /task_fail_action\?: "allow" \| "ask" \| "deny"/);
  const mock = readFileSync(new URL("./mock/handler.ts", import.meta.url), "utf8");
  assert.match(mock, /task_fail_action: "allow"/);
});
