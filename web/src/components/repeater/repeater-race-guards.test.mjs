import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 粘贴导入与留档详情都是「异步读回来再 setState」，而输入 / 选择在等待期间还能变。
// 这两处竞态只有源码钉子能钉住（组件依赖 zustand store 与 api，SSR 跑不到 effect）。
const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");

test("粘贴导入：解析在途时输入被禁用，慢返回的旧解析不覆盖当前输入", () => {
  const src = read("./repeater-import-dialog.tsx");
  // 在途时三处输入（Textarea 与格式、协议两个下拉）都禁用，改不出与在途解析不符的输入。
  const disabled = src.match(/disabled=\{parsing\}/g) ?? [];
  assert.ok(disabled.length >= 3, `只有 ${disabled.length} 处 disabled={parsing}，Textarea 与两个下拉都要禁`);

  const parse = src.indexOf("async function parse()");
  assert.ok(parse > 0, "找不到 parse()");
  const end = src.indexOf("function importTab", parse);
  const fn = src.slice(parse, end);
  // 请求序号：发起时取号，await 回来比对；对不上就丢掉（关掉对话框再打开也算一次新的）。
  assert.match(fn, /const seq = \+\+parseSeq\.current/, "parse() 必须自己取一个请求序号");
  // 成功路径上的守卫：不比对就 setParsed 会让慢返回的旧解析覆盖当前输入。
  assert.match(
    fn,
    /const result = await api\.replayParse\(input, \{ format, scheme \}\);\s*if \(seq !== parseSeq\.current\) return;\s*setParsed\(result\);/,
    "成功路径必须在 setParsed 之前比对序号",
  );
  assert.match(fn, /if \(seq === parseSeq\.current\) setParsing\(false\)/, "只有当前这一轮的 finally 才能复位解析中");
  // 重新打开对话框时作废在途的那一轮，并把「解析中」复位。
  const openEffect = src.slice(src.indexOf("React.useEffect(() => {"), parse);
  assert.match(openEffect, /parseSeq\.current \+= 1/, "打开时要把在途解析的序号作废");
  assert.match(openEffect, /setParsing\(false\)/, "打开时要把「解析中」复位");
});

test("留档记录：连点两条时慢返回的旧详情不覆盖新选择", () => {
  const src = read("./repeater-records-sheet.tsx");
  const start = src.indexOf("async function openRecord");
  assert.ok(start > 0, "找不到 openRecord");
  const end = src.indexOf("function loadIntoEditor", start);
  assert.ok(end > start, "找不到 openRecord 结尾");
  const fn = src.slice(start, end);
  // 详情用自己的请求序号：不能复用 load() 的 requestSeq（会把在途列表请求的 loading 卡住）。
  assert.match(fn, /const seq = \+\+detailSeq\.current/, "openRecord 必须自己取一个请求序号");
  assert.match(
    fn,
    /const rec = await api\.replayGet\(record\.id\);\s*if \(seq !== detailSeq\.current\) return;\s*setSelected\(rec\)/,
    "await 回来后必须比对序号，旧详情要丢掉",
  );
  // 序号 ref 要有声明，且不能与 load() 的 requestSeq 共用。
  assert.match(src, /const detailSeq = React\.useRef\(0\)/, "缺少 detailSeq 声明");
  const load = src.slice(src.indexOf("const load = React.useCallback"), start);
  assert.doesNotMatch(load, /detailSeq/, "load() 不能动详情的序号");
  // 「按编号定位进来」那条详情也是异步读的，同样要带序号，不然慢回来会盖掉人点的。
  const focus = src.slice(src.indexOf("focusDone.current = true"), src.indexOf("const load = React.useCallback"));
  assert.match(focus, /const seq = \+\+detailSeq\.current/, "定位详情的请求也要取号");
  assert.match(focus, /if \(seq === detailSeq\.current\) setSelected\(rec\)/, "定位详情回来也要比对序号");
});
