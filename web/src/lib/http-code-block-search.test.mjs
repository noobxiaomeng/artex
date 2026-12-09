import { countMatches } from "./http-code-block-search.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 报文搜索条（http-code-block.tsx 的「N 处命中」）原来把计数循环写在组件里，
// 循环自然退出时没有 return：命中贴着末尾、needle 比报文长、零命中三种情况
// 调用方都拿到 undefined，React 把它渲染成空串，界面只剩「 处命中」。

test("最后一次命中贴着报文末尾时也要计数", () => {
  // "abcabc" 里找 "abc"：第二次命中结束正好等于 haystack.length，
  // 旧的 while 条件 cursor <= length - needle.length 让循环自然退出，落不到 return。
  assert.equal(countMatches("abcabc", "abc"), 2);
  assert.equal(countMatches("token=abc", "abc"), 1);
});

test("needle 比报文长时返回 0，不返回 undefined", () => {
  assert.equal(countMatches("abc", "abcdef"), 0);
});

test("零命中返回 0，不返回 undefined", () => {
  assert.equal(countMatches("hello world", "zzz"), 0);
});

test("空查询与纯空白查询返回 0", () => {
  assert.equal(countMatches("anything", ""), 0);
  assert.equal(countMatches("anything", "   "), 0);
});

test("大小写不敏感、查询两端空白被裁掉、命中可重叠区间不重复计数", () => {
  assert.equal(countMatches("Token=ABC token=abc", "TOKEN"), 2);
  assert.equal(countMatches("aaaa", "aa"), 2);
});

test("组件里用的是这个实现，没有留一份会返回 undefined 的本地副本", () => {
  const source = readFileSync(new URL("../components/http-code-block.tsx", import.meta.url), "utf8");
  assert.match(source, /import \{ countMatches \} from "@\/lib\/http-code-block-search";/);
  assert.doesNotMatch(source, /^function countMatches\(/m, "组件里不应再有一份本地 countMatches");
});
