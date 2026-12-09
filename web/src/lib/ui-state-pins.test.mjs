import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 这几条都是「组件状态复用 / 请求竞态」类缺陷，没有组件级测试环境（本仓库没有 jsdom 与
// testing-library），只能把关键结构钉在源码上：钉的是「修复必须存在」的那几行，
// 不是格式。撤掉修复这几条就会红。

const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");

test("对话页：交接给 ChatView 的草稿在挂载后清掉，切回同一对话不再重放旧附件", () => {
  const page = read("../app/(main)/chat/page.tsx");
  // pendingByConv 是「新建对话时交接的草稿」，ChatView 以 key={selected.id} 挂载、
  // 用 useState(initial) 在渲染阶段读走。读完必须删，否则切走再切回会重新读到旧值。
  assert.match(
    page,
    /React\.useEffect\(\(\) => \{\s*\n\s*const id = selected\?\.id;\s*\n\s*if \(id == null\) return;/,
    "要有「挂载后清掉该对话的交接草稿」的 effect",
  );
  assert.match(page, /delete next\[id\];/, "清理时要把该对话的条目删掉");
  assert.match(page, /\}, \[selected\?\.id\]\);/, "依赖只放 selected?.id，别的状态变化不该重跑");
  assert.match(page, /initial=\{pendingByConv\[selected\.id\]\}/);
});

test("计划任务页：编辑/新建表单按 editing.id 重挂，不复用上一条计划的表单实例", () => {
  const page = read("../app/(main)/function/schedules/page.tsx");
  // ScheduleForm 的 draft 只在挂载时取 useState(value)，父组件既不给 key 也不同步 value；
  // 编辑卡不关就点另一行「编辑」时组件实例复用，表单还是上一条计划的内容，
  // 保存却按 editing.id 写回 → 把 B 计划覆盖成 A 的数据。
  assert.match(
    page,
    /<ScheduleForm\s*\n\s*key=\{editing\.id \?\? "new"\}/,
    'ScheduleForm 必须带 key={editing.id ?? "new"}，换计划就重挂',
  );
});

test("资产同步页：搜索防抖 + 请求序号 + 只有搜索/维度/页真变了才清勾选", () => {
  const page = read("../app/(main)/function/sync/page.tsx");
  // 每敲一个字符新发一次 load：后端每次 load 新建 MCP 会话（4 次往返、单次最长 60 秒），
  // 旧请求晚到还会无条件覆盖新结果。
  assert.match(page, /const \[debouncedSearch, setDebouncedSearch\] = React\.useState\(""\);/);
  assert.match(page, /setTimeout\(\(\) => setDebouncedSearch\(search\), 300\)/, "搜索要 300ms 防抖");
  assert.match(page, /const seq = \+\+loadSeq\.current;/, "每次 load 领一个序号");
  // 两条分支都要比序号：只给一条加等于没加（另一条仍会覆盖新结果）。
  assert.match(
    page,
    /api\.ssProjects\(page, 50, debouncedSearch\)\.then\(\(r\) => \{\s*\n\s*if \(seq !== loadSeq\.current\) return;/,
    "项目分支回调里序号对不上就不落 state",
  );
  assert.match(
    page,
    /api\.ssTasks\(page, 50, debouncedSearch\)\.then\(\(rows\) => \{\s*\n\s*if \(seq !== loadSeq\.current\) return;/,
    "任务分支回调里序号对不上就不落 state",
  );
  assert.match(page, /api\.ssProjects\(page, 50, debouncedSearch\)/, "load 依赖防抖后的搜索词");
  assert.doesNotMatch(
    page,
    /const load = React\.useCallback\(\(\) => \{\s*\n\s*setLoading\(true\);\s*\n\s*setSelected\(new Set\(\)\);/,
    "load 开头不该清空已勾选",
  );
  assert.match(page, /loadedKey\.current/, "勾选只在「搜索词/维度/页」真的变了时清");
});

test("交付报告向导：就绪度按 200 一批问后端，超上限的 400 不再被吞成空态", () => {
  const builder = read("../components/delivery/report-builder.tsx");
  // 后端 delivery-check 一次最多 500 条，超了直接 400；前端把任务全部漏洞一次性 POST，
  // catch 里又只清空 findings/readiness、不弹 toast，界面落到「没有可交付的漏洞」空态。
  assert.match(builder, /chunkIDs\(ids, DELIVERY_CHECK_BATCH\)/, "ids 要分批调用 deliveryCheck");
  assert.match(builder, /for \(const batch of batches\)/, "逐批合并 items");
  // catch 里必须同时留错误态与 toast：只清空 findings/readiness 就等于把真实原因吞成空态。
  assert.match(
    builder,
    /\.catch\(\(e: unknown\) => \{[\s\S]{0,400}?setLoadError\(`取漏洞交付就绪度失败：\$\{message\}`\);[\s\S]{0,200}?toast\.error\(`取漏洞交付就绪度失败：\$\{message\}`\);/,
    "失败要留错误态并弹 toast，不能静默",
  );
  assert.match(builder, /if \(loadError\)|\{loadError \? \(/, "错误态要渲染出来，别把「超过 500」显示成「没有可交付的漏洞」");
  assert.match(builder, /role="alert"/, "错误态要能被读屏与用户看见");
});
