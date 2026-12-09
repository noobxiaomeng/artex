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
