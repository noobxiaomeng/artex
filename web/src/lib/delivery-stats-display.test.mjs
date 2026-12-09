import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
require("ts-node").register({ transpileOnly: true, compilerOptions: { module: "CommonJS", moduleResolution: "Node10" } });
const { createAppI18n } = require("../i18n/instance.ts");

// 交付报告的「待评估」展示口径：后端 report/delivery.go 的统计行会印「待评估 N」，
// 预览组件自称「与导出的 Word 同版式」，两处数字必须对得上；交付列表的等级徽标
// 也要能显示待评估。后端 Stats 里空等级已归一到 unassessed，这里钉前端把它印出来。
const preview = readFileSync(new URL("../components/delivery/report-document.tsx", import.meta.url), "utf8");
const listPage = readFileSync(new URL("../app/(main)/function/deliverables/page.tsx", import.meta.url), "utf8");

test("交付预览的统计行在有待评估时印出「待评估 N」", () => {
  assert.match(preview, /doc\.stats\.unassessed/);
  assert.match(preview, /待评估 \$\{doc\.stats\.unassessed\}/);
});

test("交付列表的等级徽标认识 unassessed", async () => {
  assert.match(listPage, /\["unassessed",\s*"fixed\.unassessed"/);
  const i18n = createAppI18n();
  assert.equal(i18n.t("fixed.unassessed"), "待评估");
  await i18n.changeLanguage("en");
  assert.equal(i18n.t("fixed.unassessed"), "Not assessed");
});
