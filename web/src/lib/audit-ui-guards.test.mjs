// 这一轮审计修掉的四处界面 / 构建缺陷的回归用例（源码钉子 + 构建入口的纯函数）：
//  - web-misc-6-k3：「清掉 NVD key」只清 key 一格，不拿服务器回包重建整份表单（用户未保存的改动不能被冲掉）
//  - web-misc-6-k4：勾选关联 MCP 失败时以服务器真值为准，不回滚到旧快照；同批并发按 skill 串行
//  - web-misc-6-k5：等待重启的轮询在卡片卸载后不再 reload 别的页面、不再弹超时 toast
//  - x-sdk-patch-k7：build:static 不再用 POSIX 的 `VAR=1 cmd` 前缀（Windows 的 cmd.exe 跑不了）

import { staticBuildInvocation } from "../../scripts/build-static.mjs";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

/** 取一个函数体：从 `const <name> =` / `async function <name>` 起到下一个顶格 `  };` / `  }` 为止。 */
function bodyOf(source, marker) {
  const start = source.indexOf(marker);
  assert.notEqual(start, -1, `找不到 ${marker}`);
  const rest = source.slice(start);
  const end = rest.search(/\n {2}\}[;\n]/);
  return end === -1 ? rest : rest.slice(0, end);
}

test("k3 清掉 NVD key 只清 key 一格：不拿回包重建整份表单，未保存的其它改动留着", () => {
  const card = read("../app/(main)/system/settings/_components/vulnintel-card.tsx");
  const clearKey = bodyOf(card, "const clearKey = async () => {");
  // 回包只用来更新「服务器上已保存的」那份（按钮显隐、dirty 比较），表单只动 key 这一格。
  assert.match(clearKey, /setSaved\(next\);/);
  assert.match(
    clearKey,
    /setForm\(\(f\) => \(f \? \{ \.\.\.f, nvd_api_key: "" \} : vulnIntelSettingsForm\(next\)\)\);/,
  );
  // 反向：不能再用回包整份覆盖表单（那会把同步间隔 / 代理 / 提醒开关 / 阈值一起冲掉）。
  assert.doesNotMatch(clearKey, /setForm\(vulnIntelSettingsForm\(next\)\);/);
});

test("k4 关联 MCP 失败不滚回旧快照：以服务器真值为准重拉，同批并发按 skill 串行", () => {
  const page = read("../app/(main)/system/skills/page.tsx");
  const toggle = bodyOf(page, "async function toggleSkillMcp(");
  // 在途标志：同一个 skill 的上一次请求没回来之前不再发第二次；复选框跟着禁用。
  assert.match(toggle, /if \(mcpInFlight\.current\.has\(skillName\)\) return;/);
  assert.match(toggle, /setMcpBusy\(\(prev\) => \[\.\.\.prev, skillName\]\);/);
  assert.match(page, /disabled=\{mcpBusy\.includes\(selectedSkill\.name\)\}/);
  // next 从最新的勾选值算，不用本次渲染捕获的 detailMcps。
  assert.match(toggle, /const prev = detailMcpsRef\.current;/);
  // 失败分支：重拉服务器真值，不回滚到旧快照。
  assert.match(toggle, /catch \(e\) \{[\s\S]*?load\(\);[\s\S]*?toast\.error/);
  assert.doesNotMatch(toggle, /setDetailMcps\(detailMcps\)/);
});

test("k5 等待重启的轮询带卸载守卫：卡片卸下后不再 reload、不再弹超时 toast", () => {
  const card = read("../app/(main)/system/settings/_components/update-card.tsx");
  // 卸载时置 false 的存活标志。
  assert.match(card, /const aliveRef = React\.useRef\(true\);/);
  assert.match(card, /return \(\) => \{\s*aliveRef\.current = false;\s*\};/);
  const waitStart = card.indexOf("const waitForNewVersion = React.useCallback(");
  assert.notEqual(waitStart, -1, "找不到等待重启的轮询");
  const wait = card.slice(waitStart);
  // 每轮 sleep 之后先判活；reload 与超时 toast 之前再各判一次。
  assert.match(wait, /await sleep\(2000\);\s*\n\s*\/\/[^\n]*\n\s*if \(!aliveRef\.current\) return;/);
  assert.match(
    wait,
    /await sleep\(800\);\s*\n\s*if \(!aliveRef\.current\) return;\s*\n\s*window\.location\.reload\(\);/,
  );
  assert.match(wait, /if \(!aliveRef\.current\) return;\s*\n\s*setRestarting\(false\);/);
});

test("k7 build:static 跨平台：npm 脚本不再带 POSIX 的 VAR=1 前缀，构建入口自己设 NEXT_EXPORT", () => {
  const pkg = JSON.parse(read("../../package.json"));
  assert.equal(pkg.scripts["build:static"], "node scripts/build-static.mjs");
  assert.doesNotMatch(pkg.scripts["build:static"], /^[A-Za-z_][A-Za-z0-9_]*=/);
  // 入口：用当前 Node 起 next build，环境里带 NEXT_EXPORT=1（Windows / Linux 一致）。
  const inv = staticBuildInvocation(["--no-lint"], { PATH: "/bin" });
  assert.equal(inv.command, process.execPath);
  assert.equal(inv.env.NEXT_EXPORT, "1");
  assert.equal(inv.env.PATH, "/bin");
  assert.match(inv.args[0], /next[\\/]dist[\\/]bin[\\/]next$/);
  assert.deepEqual(inv.args.slice(1), ["build", "--no-lint"]);
});
