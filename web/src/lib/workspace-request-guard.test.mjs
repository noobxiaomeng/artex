import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// workspace 页的目录加载与文件打开都没有请求序号：先发后到的响应会无条件
// setEntries/setPath、setEdit，界面退回更早点过的目录、或把已打开的文件换成
// 更早那个（连带冲掉未保存编辑态）。这里直接核对组件源码的接线。
const page = readFileSync(new URL("../app/(main)/function/workspace/page.tsx", import.meta.url), "utf8");

test("目录加载有自增序号，旧请求的响应与 finally 都被丢弃", () => {
  assert.match(page, /const loadSeq = React\.useRef\(0\);/, "load 要有请求序号 ref");
  const load = /const load = React\.useCallback\(\n {4}\(p: string\) => \{([\s\S]*?)\n {4}\},\n {4}\[\],\n {2}\);/.exec(
    page,
  );
  assert.ok(load, "找不到 load 的实现");
  const body = load[1];
  assert.match(body, /const seq = \+\+loadSeq\.current;/, "每次 load 先自增序号");
  assert.match(
    body,
    /if \(seq !== loadSeq\.current\) return;[\s\S]*setEntries\(r\.entries\)/,
    "过期的响应不能 setEntries",
  );
  assert.match(
    body,
    /finally\(\(\) => \{\n {10}if \(seq === loadSeq\.current\) setLoading\(false\);/,
    "只有最新一次能关 loading",
  );
});

test("打开文件有自增序号，旧响应不能覆盖已打开的文件", () => {
  assert.match(page, /const openSeq = React\.useRef\(0\);/, "openFile 要有请求序号 ref");
  const open = /const openFile = \(e: WorkspaceEntry\) => \{([\s\S]*?)\n {2}\};/.exec(page);
  assert.ok(open, "找不到 openFile 的实现");
  const body = open[1];
  assert.match(body, /const seq = \+\+openSeq\.current;/, "每次打开先自增序号");
  assert.match(body, /if \(seq !== openSeq\.current\) return;[\s\S]*setEdit\(\{ file: f,/, "过期的响应不能 setEdit");
});
