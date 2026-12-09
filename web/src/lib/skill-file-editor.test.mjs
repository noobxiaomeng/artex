import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// skills 页编辑器的竞态守卫：与漏洞情报的测试同一种加载方式（Node 20 也能跑）。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { createRequestTicket, sameSkillFile, skillFileSaveAllowed } = require("./skill-file-editor.ts");

test("sameSkillFile：skill 与路径都一致才算同一个文件（切走后不再相等）", () => {
  const target = { skill: "clown-src", path: "SKILL.md" };
  assert.equal(sameSkillFile({ skill: "clown-src", path: "SKILL.md" }, target), true);
  // 切到别的文件 / 别的 skill / 回到 skill 本身 / 什么都没选：都不相等。
  assert.equal(sameSkillFile({ skill: "clown-src", path: "README.md" }, target), false);
  assert.equal(sameSkillFile({ skill: "pentest-toolchain", path: "SKILL.md" }, target), false);
  assert.equal(sameSkillFile({ skill: "clown-src", path: null }, target), false);
  assert.equal(sameSkillFile(null, target), false);
  // 选中的是 skill 本身（path=null）时也按同一个口径比。
  const skillTarget = { skill: "clown-src", path: null };
  assert.equal(sameSkillFile({ skill: "clown-src", path: null }, skillTarget), true);
  assert.equal(sameSkillFile({ skill: "clown-src", path: "SKILL.md" }, skillTarget), false);
});

test("skillFileSaveAllowed：缓冲区属于当前文件且不在加载窗口才允许保存", () => {
  const a = { skill: "clown-src", path: "A.md" };
  const b = { skill: "clown-src", path: "B.md" };
  // 正常情况：A 的内容属于 A、当前也选着 A、没在加载 → 可以存。
  assert.equal(skillFileSaveAllowed(a, a, false), true);
  // 关键回归：用户在 A 有未保存改动时切到 B，新内容还没落地（owner 已清空 / 仍是 A）→ 不许存。
  assert.equal(skillFileSaveAllowed(null, b, false), false);
  assert.equal(skillFileSaveAllowed(a, b, false), false);
  // B 读失败：owner 一直是 null（或仍是 A），此时点保存也不能把 A 的内容写进 B。
  assert.equal(skillFileSaveAllowed(null, b, false), false);
  // 加载窗口里一律不许存（新内容还没落地）。
  assert.equal(skillFileSaveAllowed(a, a, true), false);
  // 没选中文件（选的是 skill 本身）不许存。
  assert.equal(skillFileSaveAllowed(null, { skill: "clown-src", path: null }, false), false);
  // 切回 A 且 A 的内容确实重新加载好了 → 又可以存。
  assert.equal(skillFileSaveAllowed(a, a, false), true);
});

test("createRequestTicket：只有最新一次请求的回包能落地（后到响应不会覆盖）", () => {
  const ticket = createRequestTicket();
  const first = ticket.next(); // 点开 A 文件
  const second = ticket.next(); // 马上点开 B 文件
  assert.equal(ticket.isCurrent(second), true);
  // A 的回包后到：已不是最新，必须丢掉（否则 A 的内容写进 B 的编辑框）。
  assert.equal(ticket.isCurrent(first), false);
  // 再切一次，之前那个也不再是最新。
  const third = ticket.next();
  assert.equal(ticket.isCurrent(second), false);
  assert.equal(ticket.isCurrent(third), true);
});

test("skills 页：两个 effect 有 alive 守卫；切文件清 contentOwner；保存按 contentOwner + 加载态把关（源码钉子）", () => {
  const page = readFileSync(new URL("../app/(main)/system/skills/page.tsx", import.meta.url), "utf8");
  // 读文件 effect 的回包只在 alive 时才落地，cleanup 里置 false。
  assert.match(page, /api\.readSkillFile\(target\.skill, target\.path\)/);
  assert.match(page, /if \(!alive\) return;/);
  assert.match(page, /return \(\) => \{ alive = false; \};/);
  // 切文件时立刻清空 contentOwner，加载成功才指回目标文件。
  assert.match(page, /setFileLoading\(true\);\s*setContentOwner\(null\);/);
  assert.match(page, /setContentOwner\(target\);/);
  // 调用明细 effect 同款守卫。
  assert.match(page, /api\s*\.skillUsage\(name, 20\)\s*\.then\(\(calls\) => \{ if \(alive\) setUsageCalls\(calls\); \}\)/);
  // saveFile 按 contentOwner（缓冲区归属）而不是当前 selected 把关，且看加载态。
  assert.match(page, /if \(!skillFileSaveAllowed\(contentOwner, target, fileLoading\)\) \{/);
  assert.match(page, /const target = \{ skill: selected\.skill, path: selected\.path \};/);
  assert.match(page, /if \(!sameSkillFile\(selectedRef\.current, target\)\) \{/);
  assert.match(page, /当前打开的文件已经换了，这次保存已取消/);
  // 保存按钮在加载窗口 / 缓冲区不属于当前文件时禁用（钉 disabled 属性本身，不是别处的同名表达式）。
  assert.match(
    page,
    /disabled=\{\s*!dirty \|\|\s*saving \|\|\s*!skillFileSaveAllowed\(contentOwner, \{ skill: selected\.skill, path: selected\.path \}, fileLoading\)\s*\}/,
  );
});
