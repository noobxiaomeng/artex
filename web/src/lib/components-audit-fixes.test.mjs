// 组件层的源码钉子（2026-12-06，审计 B30 工作包）。
//
// 这几条修复都落在 React 组件里，node --test 起不了 .tsx（React 运行时 + 路径别名），
// 所以照 report-backfill.test.mjs / vulnintel-meta.test.mjs 的既有做法：读源码文本做断言。
// 每条用例都对应一处「撤掉修复就必然变红」的代码，够具体到能被变异检查咬住。
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

const explorationGraph = read("../components/exploration-graph.tsx");
const approvalRecords = read("../components/approval-records.tsx");
const findingAutoChat = read("../components/finding-auto-chat.tsx");
const trafficHistory = read("../components/traffic-history.tsx");
const transcript = read("../components/transcript.tsx");
const todoPopover = read("../components/todo-popover.tsx");
const sessionsTab = read("../app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx");

// 把函数体截出来：从 `const <name> = ` 的 `{` 开始按大括号配平截到对应的 `}`。
// 不能用「到下一个 \n  };」——那样截不到时会静默把范围扩大到别的函数里，
// 让「不含 X」这类断言在错误的范围上通过。
function block(source, name) {
  const start = source.indexOf(name);
  assert.ok(start > 0, `找不到 ${name}`);
  const open = source.indexOf("{", start);
  assert.ok(open > start, `找不到 ${name} 的函数体`);
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    const ch = source[i];
    if (ch === "{") depth += 1;
    else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        const body = source.slice(start, i + 1);
        // 首尾都要落在函数定义上，防止配平失败时静默扩大范围。
        assert.ok(body.startsWith(name), "截取范围的首行不对");
        assert.ok(body.trimEnd().endsWith("}"), "截取范围的末行不对");
        return body;
      }
    }
  }
  assert.fail(`找不到 ${name} 的结尾`);
}

// ---- 1. exploration-graph.tsx 里的裸 NUL 字节 -----------------------------------
test("exploration-graph.tsx 不含裸 NUL 字节（分隔符用 \\u0000 转义），否则整份文件被判二进制", () => {
  const raw = readFileSync(new URL("../components/exploration-graph.tsx", import.meta.url));
  assert.equal(raw.includes(0x00), false, "文件里还有裸 NUL 字节，git/file/rg 会把整个文件当二进制");
  // 语义必须等价：分隔符仍然是 NUL，只是写成转义。
  assert.match(explorationGraph, /const key = `\$\{src\}\\u0000\$\{e\.rel\}\\u0000\$\{dst\}`;/);
});

// ---- 2. approval-records.tsx 的筛选切换不能回填搜索框 ---------------------------
test("changeFilter 不回填搜索框：切审批状态 / 判定来源 / 日期时不能清掉刚输入的关键词", () => {
  const body = block(approvalRecords, "const changeFilter = (next: InterceptApprovalFilter) => {");
  assert.doesNotMatch(body, /setSearchText\(/, "changeFilter 里不能碰 searchText（会把防抖未提交的输入清掉）");
  assert.match(body, /setFilter\(next\);/);
});

test("「清除筛选」显式清空搜索框：changeFilter 不再回填，就得由按钮自己重置输入", () => {
  const start = approvalRecords.indexOf('ui("screen.657d9cbf45ec9e")');
  assert.ok(start > 0, "找不到「清除筛选」按钮");
  const button = approvalRecords.slice(approvalRecords.lastIndexOf("<Button", start), start);
  assert.match(button, /setSearchText\(""\)/, "清除筛选必须先清空输入框");
  assert.match(button, /changeFilter\(\{\}\)/, "清除筛选仍要重置筛选条件");
});

// ---- 3. finding-auto-chat.tsx 的 404 判定 --------------------------------------
test("finding-auto-chat 用 errorStatus 判 404，不靠 message 文本（后端 404 体带 error 时 message 被整段替换）", () => {
  assert.match(findingAutoChat, /import \{ api, errorStatus \} from "@\/lib\/api";/);
  const start = findingAutoChat.search(/api\s*\.conversationHistory\(conversation\.id, 0, 200\)/);
  assert.ok(start > 0, "找不到 conversationHistory 调用");
  const end = findingAutoChat.indexOf("}, [conversation, open, storageKey]);", start);
  const body = findingAutoChat.slice(start, end);
  assert.match(body, /if \(errorStatus\(error\) === 404\)/);
  assert.doesNotMatch(body, /error\.message\.includes\("404"\)/);
});

// ---- 4. traffic-history.tsx 的加载失败要露出来 ----------------------------------
test("流量首屏加载失败显示「加载失败」与「重试」，不再永远停在「加载中…」", () => {
  assert.match(trafficHistory, /const \[loadError, setLoadError\] = React\.useState\(""\);/);
  const start = trafficHistory.search(/api\s*\.traffic\(page, size, hostQ, method, queryQ, \{/);
  assert.ok(start > 0, "找不到 traffic 请求");
  const end = trafficHistory.indexOf("if (!taskScoped) {", start);
  const body = trafficHistory.slice(start, end);
  // 成功要清空失败；失败要记下来（已有快照时也只是记，不冲掉快照）。
  assert.match(body, /setTraffic\(r\);\s*setLoadError\(""\);/);
  assert.match(body, /setLoadError\(\(err as Error\)\?\.message \|\| "请求失败"\);/);
  // 空表三态：首屏失败 → 失败 + 重试；无错 → 加载中 / 没有匹配。已有快照时刷新失败继续静默。
  const emptyStart = trafficHistory.indexOf("exchanges.length === 0 && (");
  const emptyEnd = trafficHistory.indexOf("</TableRow>", emptyStart);
  const empty = trafficHistory.slice(emptyStart, emptyEnd);
  assert.match(empty, /\{renderEmptyTableBody\(\)\}/, "空表分支要调用三态渲染函数");
  const fnStart = trafficHistory.indexOf("const renderEmptyTableBody = () => {");
  assert.ok(fnStart > 0, "找不到 renderEmptyTableBody");
  const fnEnd = trafficHistory.indexOf("\n  };", fnStart);
  const fn = trafficHistory.slice(fnStart, fnEnd);
  assert.match(fn, /if \(loadError && traffic === null\)/, "只在还没有快照时才报失败（刷新失败保持静默）");
  assert.match(fn, /ui\("common\.loadingFailed", \{ message: loadError \}\)/);
  assert.match(fn, /setReloadTick\(\(n\) => n \+ 1\)/, "必须给重试入口");
  assert.match(fn, /if \(traffic === null\) return ui\("common\.loading"\);/);
});

test("流量表头在还没有快照时不谎报「已停用 / 共 0 条」", () => {
  // 录制状态：null 时占位「—」，有快照才说录制中 / 已停用。
  assert.match(
    trafficHistory,
    /let recorderLabel = "—";\s*if \(traffic\) recorderLabel = traffic\.enabled \? ui\("traffic\.recording"\) : ui\("traffic\.stopped"\);/,
  );
  assert.match(trafficHistory, /\{recorderLabel\}/);
  // 条数：null 时是占位，不当 0。
  assert.match(trafficHistory, /\{traffic === null \? \(\s*ui\("common\.recordCount", \{ count: "—" \}\)/);
});

// ---- 5. transcript.tsx 的按需拉取失败要能重试 -----------------------------------
test("ToolBlock / MessageBlock 只在整段加载成功时才置 loadedKey（失败后再次展开会重试）", () => {
  // ToolBlock 直接判，MessageBlock 先算 allOk 再判；两处都必须「全部成功才置位」。
  const direct = transcript.match(/if \(parts\.every\(\(p\) => p\.ok\)\) loadedKey\.current = detailKey;/g) ?? [];
  const viaAllOk =
    transcript.match(/const allOk = parts\.every\(\(p\) => p\.ok\);\s*if \(allOk\) loadedKey\.current = detailKey;/g) ??
    [];
  assert.equal(direct.length + viaAllOk.length, 2, "ToolBlock 与 MessageBlock 各要一处成功才置 loadedKey");
  // 不能还有无条件置位的写法。
  assert.doesNotMatch(transcript, /^\s*loadedKey\.current = detailKey;$/m);
});

test("UserRow / AnswerBlock 不再把失败兜底成摘要，而是报错并给手动重试", () => {
  // 失败写 error、不写 full；点重试换 attempt 让 effect 重跑。
  assert.match(transcript, /setError\(translate\("chatUI\.messageLoadFailed"\)\);/);
  assert.match(transcript, /setError\(translate\("chatUI\.answerLoadFailed"\)\);/);
  const retries = transcript.match(/setAttempt\(\(n\) => n \+ 1\)/g) ?? [];
  assert.equal(retries.length, 2, "UserRow 与 AnswerBlock 各要一个重试入口");
  // attempt 必须进 effect 依赖，否则重试按钮点了也不会重跑。
  const attempts =
    transcript.match(/\}, \[inView, step\.seq, getDetail, step\.summary(, inline)?, attempt, translate\]\);/g) ?? [];
  assert.equal(attempts.length, 2, "attempt 要进两处 effect 的依赖数组");
  // 兜底成摘要的老写法必须消失（否则失败会被当成成功、永久截断）。
  assert.doesNotMatch(transcript, /catch\(\(\) => \{\s*if \(live\) setFull\(step\.summary\);/);
});

// ---- 6. todo-popover.tsx 的请求序号守卫 + sessions-tab 的稳定 fetcher -----------
test("TodoPopover 用请求序号守卫：过期响应不覆盖新结果，也不清掉新请求的 loading", () => {
  const start = todoPopover.indexOf("const load = React.useCallback(async () => {");
  assert.ok(start > 0, "找不到 load");
  const end = todoPopover.indexOf("}, [seq, fetchDetail]);", start);
  const body = todoPopover.slice(start, end);
  assert.match(body, /const my = \+\+reqRef\.current;/);
  assert.match(body, /const detail = await fetchDetail\(seq\);\s*if \(my !== reqRef\.current\) return;/);
  assert.match(body, /catch \{\s*if \(my !== reqRef\.current\) return;/);
  assert.match(body, /finally \{(?:\s*\/\/[^\n]*)*\s*if \(my === reqRef\.current\) setLoading\(false\);/);
});

test("sessions-tab 传给 TodoPopover 的 fetchDetail 用 useCallback 稳住，不在 render 里内联箭头", () => {
  assert.match(
    sessionsTab,
    /const todoFetchDetail = React\.useCallback\(\s*\(seq: number\) => api\.activityDetail\(seq, taskId\)\.then\(\(r\) => r\.detail \?\? ""\),\s*\[taskId\],\s*\);/,
  );
  assert.match(sessionsTab, /<TodoPopover seq=\{latestTodoSeq\} fetchDetail=\{todoFetchDetail\} \/>/);
  assert.doesNotMatch(sessionsTab, /<TodoPopover[\s\S]{0,200}?fetchDetail=\{\(seq\) =>/);
});
