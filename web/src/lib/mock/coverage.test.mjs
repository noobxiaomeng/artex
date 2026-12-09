import { assets, coverage } from "./data.ts";
import assert from "node:assert/strict";
import test from "node:test";

// 演示模式的资产覆盖度卡片（overview-tab.tsx 渲染 coverage.by_type）必须与资产页签同源：
// 曾经 by_type 写死成 subdomain/service/endpoint/ip 四类、合计 26，而 assets 实为
// root_domain/subdomain/ip/service/app/endpoint 六类（root_domain 与 app 完全缺失）。

test("by_type 的每一类都来自 assets 的真实构成，不凭空多出也不漏类", () => {
  const expected = new Map();
  for (const asset of assets) expected.set(asset.type, (expected.get(asset.type) ?? 0) + 1);
  const actual = new Map(coverage.by_type.map((row) => [row.type, row.total]));
  assert.deepEqual([...actual.keys()].sort(), [...expected.keys()].sort());
  for (const [type, total] of expected) {
    assert.equal(actual.get(type), total, `${type} 的总数应等于 assets 里该类条数`);
  }
  assert.ok(actual.has("root_domain"), "root_domain 类不能缺失");
  assert.ok(actual.has("app"), "app 类不能缺失");
});

test("by_type 各类 total 之和等于 denominator，tested 之和等于 coverage.tested", () => {
  assert.equal(
    coverage.by_type.reduce((n, row) => n + row.total, 0),
    coverage.denominator,
  );
  assert.equal(coverage.denominator, assets.length);
  assert.equal(
    coverage.by_type.reduce((n, row) => n + row.tested, 0),
    coverage.tested,
  );
  assert.equal(coverage.tested, 11);
  assert.equal(coverage.pct, coverage.tested / coverage.denominator);
});

test("每类的 tested 不超过 total", () => {
  for (const row of coverage.by_type) {
    assert.ok(row.tested >= 0 && row.tested <= row.total, `${row.type}: ${row.tested}/${row.total}`);
  }
});
