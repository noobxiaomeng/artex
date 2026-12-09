import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

const require = createRequire(import.meta.url);
require("ts-node").register({ transpileOnly: true, compilerOptions: { module: "CommonJS", moduleResolution: "Node10" } });
const { createAppI18n } = require("../i18n/instance.ts");

// 两处只在 .tsx 里、node --test 渲染不到的问题，按源码钉：
// ① 任务范围行「来源」栏要认库里的第四个值 pending（db/schema.sql 的
//    task_scope_source_check），缺键时整栏渲染为空白；
// ② 改密弹窗文案必须说清「旧 token 立即失效」，不能写成「仍有效直至过期」
//    （签名密钥由 passwordHash 派生，改密即换密钥；行为由 server/auth_test.go 的
//    TestAuthChangePasswordIssuesFreshTokenAndRevokesOld 钉住）。
const overview = readFileSync(
  new URL("../app/(main)/function/tasks/detail/_tabs/overview-tab.tsx", import.meta.url),
  "utf8",
);
const dialog = readFileSync(
  new URL("../app/(main)/_components/sidebar/change-password-dialog.tsx", import.meta.url),
  "utf8",
);

test("任务详情：范围来源标签覆盖 pending 且渲染有兜底", async () => {
  // The locale dictionary, rather than a hardcoded Chinese literal, owns the
  // product label. The table must use that key and retain a raw-value fallback.
  assert.match(overview, /pending:\s*ui\("fixed\.pendingAuthorization"\)/);
  const i18n = createAppI18n();
  assert.equal(i18n.t("fixed.pendingAuthorization"), "待授权");
  await i18n.changeLanguage("en");
  assert.equal(i18n.t("fixed.pendingAuthorization"), "Pending authorization");
  assert.match(
    overview,
    /SCOPE_SOURCE_LABELS\(ui\)\[row\.source\]\s*(?:\?\?|\|\|)\s*row\.source/,
    "来源栏必须带兜底（?? / || row.source），否则后端多出第五个值时又渲染成空白",
  );
});

test("改密弹窗：文案说明其他设备会话立即失效", () => {
  assert.doesNotMatch(dialog, /仍有效直至过期/, "旧文案与实现相反：改密后旧 token 立即失效");
  assert.match(dialog, /立即失效/, "文案应说明其他设备上的会话会立即失效");
});
