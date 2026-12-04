import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// PoC 库界面的纯函数层：与重放器的测试同一种加载方式（Node 20 也能跑）。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const {
  POC_CATEGORY_LABEL,
  POC_EMPTY_FILTERS,
  POC_EMPTY_FORM,
  POC_JOB_STATE_LABEL,
  POC_SOURCE_CONVERSATION,
  isPocStats,
  pocActiveFilterCount,
  pocCategoryLabel,
  pocFilterOptions,
  pocFormErrors,
  pocFormFromEntry,
  pocImportJobsOf,
  pocImportRootsOf,
  pocInputFromForm,
  pocImportErrorText,
  pocJobText,
  pocListOf,
  pocListParams,
  pocListQuery,
  pocNeedsReview,
  pocOutcomeText,
  pocRefHref,
  pocSearchIndexText,
  pocSeverity,
} = require("./poc-meta.ts");

const FULL = {
  id: 12,
  key: "nuclei:cve-2021-44228",
  name: "Apache Log4j2 JNDI RCE",
  cve: ["CVE-2021-44228"],
  product: "log4j",
  vuln_type: "rce",
  severity: "critical",
  tags: ["cve2021", "java"],
  description: "JNDI 特性未做防护",
  content: "id: CVE-2021-44228\ninfo:\n  name: x\n",
  refs: ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
  source: "nuclei",
  category: "verify",
  verified: true,
  enabled: false,
  created_at: "2026-11-30T08:00:00Z",
  updated_at: "2026-11-30T08:10:00Z",
};

test("类别与等级的文案：空值有固定的叫法，认不出的值原样显示", () => {
  assert.deepEqual(POC_CATEGORY_LABEL, { "": "未分类", recon: "信息收集", verify: "验证", exploit: "利用" });
  assert.equal(pocCategoryLabel("verify"), "验证");
  assert.equal(pocCategoryLabel(""), "未分类");
  assert.equal(pocCategoryLabel(undefined), "未分类");
  assert.equal(pocCategoryLabel("EXPLOIT"), "利用");
  assert.equal(pocCategoryLabel("whatever"), "未分类");

  assert.deepEqual(pocSeverity("critical").label, "严重");
  assert.equal(pocSeverity("HIGH").key, "high");
  assert.equal(pocSeverity("").label, "未标注");
  assert.equal(pocSeverity(null).label, "未标注");
  // 认不出的等级不丢弃，原样当标签。
  assert.equal(pocSeverity("unknown").label, "unknown");
  assert.equal(pocSeverity("unknown").className, "");
});

test("pocListParams：category 三态与 enabled 两态要分得清，其余空值不发", () => {
  // category 没写 = 不限；写了空串 = 只要未分类的（后端按「有没有这个参数」区分）。
  const all = pocListParams({ limit: 20, offset: 0 });
  assert.equal(all.has("category"), false);
  assert.equal(all.has("enabled"), false);
  assert.equal(all.get("limit"), "20");
  assert.equal(all.get("offset"), "0");

  const uncategorized = pocListParams({ category: "", limit: 20, offset: 0 });
  assert.equal(uncategorized.get("category"), "");

  const verify = pocListParams({ category: "verify", enabled: false, limit: 20, offset: 40 });
  assert.equal(verify.get("category"), "verify");
  assert.equal(verify.get("enabled"), "0");
  assert.equal(verify.get("offset"), "40");
  assert.equal(pocListParams({ enabled: true, limit: 20, offset: 0 }).get("enabled"), "1");

  const text = pocListParams({
    q: "  log4j rce ",
    severity: "high",
    limit: 50,
    offset: 0,
  });
  assert.equal(text.get("q"), "log4j rce");
  assert.equal(text.get("severity"), "high");
  assert.equal(text.has("vuln_type"), false);
  assert.equal(text.has("source"), false);

  // severity / vuln_type / source 也是三态：没写不发；写了空串（或只有空白）就发空值——只要没标注的。
  const unlabelled = pocListParams({ severity: "", vuln_type: "  ", source: "", limit: 20, offset: 0 });
  assert.equal(unlabelled.get("severity"), "");
  assert.equal(unlabelled.get("vuln_type"), "");
  assert.equal(unlabelled.get("source"), "");
});

test("pocListParams：limit / offset 收拢成非负整数，limit 不超过后端的上限 200", () => {
  const params = pocListParams({ limit: 5000, offset: -3 });
  assert.equal(params.get("limit"), "200");
  assert.equal(params.get("offset"), "0");
  // 不给 limit 时用后端的默认值 20。
  assert.equal(pocListParams({ offset: 0 }).get("limit"), "20");
  // 通配符与连接符原样发：后端当普通字符处理。
  assert.equal(pocListParams({ q: "100%_' OR 1=1--", limit: 20, offset: 0 }).get("q"), "100%_' OR 1=1--");
});

test("pocFilterOptions：统计里的键就是筛选值，按条数从多到少，空值排最后并换成指定的叫法", () => {
  const options = pocFilterOptions({ "": 2, high: 9, critical: 9, medium: 4 }, "未标注");
  assert.deepEqual(options, [
    { value: "critical", label: "critical", count: 9 },
    { value: "high", label: "high", count: 9 },
    { value: "medium", label: "medium", count: 4 },
    { value: "", label: "未标注", count: 2 },
  ]);
  // 非数字的计数当 0；没有统计时是空列表。
  assert.deepEqual(pocFilterOptions({ x: "7" }, "未标注"), [{ value: "x", label: "x", count: 0 }]);
  assert.deepEqual(pocFilterOptions(null, "未标注"), []);
});

test("表单与接口载荷互转：列表字段按分隔符切开，正文原样，类别与两个开关跟着走", () => {
  const form = pocFormFromEntry(FULL);
  assert.equal(form.name, FULL.name);
  assert.equal(form.cve, "CVE-2021-44228");
  assert.equal(form.refs, "https://nvd.nist.gov/vuln/detail/CVE-2021-44228");
  assert.equal(form.category, "verify");
  assert.equal(form.verified, true);
  assert.equal(form.enabled, false);
  assert.equal(form.source, "nuclei");

  const input = pocInputFromForm({
    ...POC_EMPTY_FORM,
    name: "  自写 SQL 注入  ",
    cve: "cve-2020-1234, CVE-2019-0001；cve-2020-1234",
    tags: "sqli，注入; injection",
    refs: " https://a.example/x?u=1,2\nhttps://b.example/",
    severity: " High ",
    vuln_type: " SQLi ",
    product: " mysql ",
    description: " 注入点在 id 参数 ",
    content: "  id=1' OR '1'='1  \n",
    source: "",
    category: "exploit",
    verified: true,
    enabled: false,
  });
  assert.deepEqual(input, {
    name: "自写 SQL 注入",
    cve: ["cve-2020-1234", "CVE-2019-0001", "cve-2020-1234"],
    product: "mysql",
    vuln_type: "SQLi",
    severity: "High",
    tags: ["sqli", "注入", "injection"],
    description: "注入点在 id 参数",
    // 正文不做 trim：缩进与结尾换行有意义。大小写的归一化在后端做，前端原样发。
    content: "  id=1' OR '1'='1  \n",
    // 参考链接只按空白切：查询串里的逗号是链接的一部分。
    refs: ["https://a.example/x?u=1,2", "https://b.example/"],
    source: "",
    category: "exploit",
    verified: true,
    enabled: false,
  });
  // 默认表单：未分类、未验证、启用。
  assert.deepEqual(
    { category: POC_EMPTY_FORM.category, verified: POC_EMPTY_FORM.verified, enabled: POC_EMPTY_FORM.enabled },
    { category: "", verified: false, enabled: true },
  );
});

test("pocFormErrors：名称必填且有长度上限；空表单改不动的只有名称", () => {
  assert.equal(pocFormErrors(POC_EMPTY_FORM), "名称不能为空");
  assert.equal(pocFormErrors({ ...POC_EMPTY_FORM, name: "   " }), "名称不能为空");
  assert.equal(pocFormErrors({ ...POC_EMPTY_FORM, name: "x".repeat(301) }), "名称不能超过 300 个字符");
  assert.equal(pocFormErrors({ ...POC_EMPTY_FORM, name: "名".repeat(300) }), "");
  // 正文不填也行：元数据型的条目（只记 CVE 与适用条件）是允许的。
  assert.equal(pocFormErrors({ ...POC_EMPTY_FORM, name: "条目", content: "" }), "");
});

test("导入结果与任务的文案：失败的为 0 时不提，碰到上限要说明没导完", () => {
  assert.equal(pocOutcomeText({ inserted: 3, updated: 1, failed: 2 }), "新增 3，更新 1，失败 2");
  assert.equal(pocOutcomeText({ inserted: 3, updated: 0, failed: 0 }), "新增 3");
  assert.equal(pocOutcomeText({ inserted: 0, updated: 0, failed: 0 }), "没有新增也没有更新");

  const running = pocJobText({
    id: "poc-import-1",
    path: "E:\\pocs",
    state: "running",
    scanned: 12,
    files: 8,
    truncated: false,
    current: "a.yaml",
    started_at: "2026-11-30T08:00:00Z",
    inserted: 5,
    updated: 3,
    failed: 0,
    errors: [],
  });
  assert.equal(running, "已看 12 个文件，解析了 8 个：新增 5，更新 3");

  const done = pocJobText({
    id: "poc-import-1",
    path: "E:\\pocs",
    state: "done",
    scanned: 20,
    files: 20,
    truncated: true,
    started_at: "2026-11-30T08:00:00Z",
    finished_at: "2026-11-30T08:01:00Z",
    inserted: 20,
    updated: 0,
    failed: 0,
    errors: [],
  });
  assert.equal(done, "新增 20；碰到文件数上限，这次没导完");

  const failed = pocJobText({
    id: "poc-import-1",
    path: "E:\\pocs",
    state: "failed",
    scanned: 0,
    files: 0,
    truncated: false,
    error: "打不开根目录",
    started_at: "2026-11-30T08:00:00Z",
    inserted: 0,
    updated: 0,
    failed: 0,
    errors: [],
  });
  assert.equal(failed, "失败：打不开根目录");
  assert.equal(POC_JOB_STATE_LABEL.cancelled, "已取消");
});

test("参考链接只认 http(s)：条目是导入来的不可信素材，别的协议只当文字", () => {
  assert.equal(
    pocRefHref(" https://nvd.nist.gov/vuln/detail/CVE-2021-44228 "),
    "https://nvd.nist.gov/vuln/detail/CVE-2021-44228",
  );
  assert.equal(pocRefHref("http://example.com"), "http://example.com");
  assert.equal(pocRefHref("javascript:alert(1)"), null);
  assert.equal(pocRefHref("JAVASCRIPT:alert(1)"), null);
  assert.equal(pocRefHref("data:text/html,<script>alert(1)</script>"), null);
  assert.equal(pocRefHref("vbscript:msgbox(1)"), null);
  assert.equal(pocRefHref("file:///C:/Windows/win.ini"), null);
  assert.equal(pocRefHref("不是链接"), null);
  assert.equal(pocRefHref(""), null);
});

test("接口形状的防御性读取：兜底的空对象 / 空数组、残缺的条目都不能让页面崩", () => {
  assert.deepEqual(pocListOf(undefined), []);
  assert.deepEqual(pocListOf({}), []);
  assert.deepEqual(pocListOf({ pocs: null }), []);
  // 没有编号或名称的条目丢掉；cve / tags / refs 的 null 统一成 []。
  const list = pocListOf({
    total: 3,
    pocs: [FULL, { id: "x", name: "编号不对" }, { id: 13, name: "没有列表字段", cve: null, tags: null, refs: null }],
  });
  assert.deepEqual(
    list.map((item) => item.id),
    [12, 13],
  );
  assert.deepEqual(list[1].cve, []);
  assert.deepEqual(list[1].tags, []);
  assert.deepEqual(list[1].refs, []);

  assert.equal(isPocStats({ total: 3, enabled: 2 }), true);
  assert.equal(isPocStats({}), false);
  assert.equal(isPocStats(null), false);
  assert.equal(isPocStats({ total: "3" }), false);
});

test("导入任务与根目录的防御性读取：演示兜底回的不是预期形状时当空列表", () => {
  const job = (over = {}) => ({
    id: "poc-import-1",
    path: "E:\\pocs",
    state: "done",
    scanned: 1,
    files: 1,
    truncated: false,
    started_at: "2026-11-30T08:00:00Z",
    inserted: 1,
    updated: 0,
    failed: 0,
    errors: [],
    ...over,
  });
  assert.deepEqual(pocImportJobsOf(undefined), []);
  assert.deepEqual(pocImportJobsOf({}), []);
  assert.deepEqual(pocImportJobsOf({ jobs: null }), []);
  // 编号不是字符串、状态不认识的条目丢掉；errors 的 null 统一成 []。
  const jobs = pocImportJobsOf({
    jobs: [job(), job({ id: 7 }), job({ state: "weird" }), job({ id: "poc-import-2", errors: null })],
  });
  assert.deepEqual(
    jobs.map((item) => item.id),
    ["poc-import-1", "poc-import-2"],
  );
  assert.deepEqual(jobs[1].errors, []);

  assert.deepEqual(pocImportRootsOf(undefined), []);
  assert.deepEqual(pocImportRootsOf({}), []);
  assert.deepEqual(pocImportRootsOf([{ path: "E:\\pocs", exists: true }, { exists: false }, { path: 3 }]), [
    { path: "E:\\pocs", exists: true },
  ]);
  // exists 缺了当不存在：宁可让人去建目录。
  assert.deepEqual(pocImportRootsOf([{ path: "E:\\pocs" }]), [{ path: "E:\\pocs", exists: false }]);
});

test("检索索引的状态文案：走索引 / 全表扫要说给人听", () => {
  assert.equal(pocSearchIndexText("trigram"), "三元组索引");
  assert.equal(pocSearchIndexText("scan"), "全表扫描");
  // 不认识的值按没装上索引说：宁可让人以为慢，不让人以为快。
  assert.equal(pocSearchIndexText(undefined), "全表扫描");
});

test("筛选表单到列表请求：下拉里的 all / none 是占位，类别 none 是「只要未分类的」，页码从 1 起", () => {
  // 什么都没选：只有检索词的原样与分页。
  assert.deepEqual(pocListQuery({ ...POC_EMPTY_FILTERS, q: "  log4j  " }, 1, 20), {
    q: "log4j",
    severity: undefined,
    vuln_type: undefined,
    source: undefined,
    category: undefined,
    enabled: undefined,
    limit: 20,
    offset: 0,
  });
  // 选了具体值；类别 none → 空串；状态 on / off → 布尔；第 3 页每页 50 条。
  assert.deepEqual(
    pocListQuery(
      { q: "", severity: "high", vulnType: "rce", source: "nuclei", category: "none", enabled: "off" },
      3,
      50,
    ),
    {
      q: undefined,
      severity: "high",
      vuln_type: "rce",
      source: "nuclei",
      category: "",
      enabled: false,
      limit: 50,
      offset: 100,
    },
  );
  assert.equal(pocListQuery({ ...POC_EMPTY_FILTERS, category: "exploit", enabled: "on" }, 2, 20).category, "exploit");
  assert.equal(pocListQuery({ ...POC_EMPTY_FILTERS, enabled: "on" }, 2, 20).enabled, true);
  // 严重度 / 类型 / 来源的 none 同理：请求里是空值。
  assert.deepEqual(pocListQuery({ ...POC_EMPTY_FILTERS, severity: "none", vulnType: "none", source: "none" }, 1, 20), {
    q: undefined,
    severity: "",
    vuln_type: "",
    source: "",
    category: undefined,
    enabled: undefined,
    limit: 20,
    offset: 0,
  });
  assert.equal(pocActiveFilterCount({ ...POC_EMPTY_FILTERS, severity: "none", vulnType: "none", source: "none" }), 3);
  // 默认表单没有任何生效的筛选。
  assert.equal(POC_EMPTY_FILTERS.category, "all");
  assert.equal(POC_EMPTY_FILTERS.enabled, "all");
  assert.equal(pocActiveFilterCount(POC_EMPTY_FILTERS), 0);
  assert.equal(pocActiveFilterCount({ ...POC_EMPTY_FILTERS, q: "   " }), 0);
  assert.equal(
    pocActiveFilterCount({ ...POC_EMPTY_FILTERS, q: "x", severity: "high", category: "none", enabled: "off" }),
    4,
  );
  // 检索词只剩空白时不算筛选。
  assert.equal(pocListQuery({ ...POC_EMPTY_FILTERS, q: "  " }, 1, 20).q, undefined);
});

test("目录导入被拒的提示：不把接口字样甩给人看，改成指对话框里的根目录清单", () => {
  assert.equal(
    pocImportErrorText("path 不在允许导入的根目录内（见 GET /api/pocs/import-roots）"),
    "path 不在允许导入的根目录内（见上面「可以导入的根目录」）",
  );
  // 别的提示原样留着。
  assert.equal(
    pocImportErrorText("路径里有符号链接或目录联接（a\\link）：只能导入真实的目录"),
    "路径里有符号链接或目录联接（a\\link）：只能导入真实的目录",
  );
  assert.equal(pocImportErrorText(""), "");
});

test("pocNeedsReview：只有对话入库且还没人工验证的条目才显式标「未验证」", () => {
  // 需求点名 add_poc 存进来的条目要带「未验证」标记；导入的条目默认也都未验证，条条都标就成了噪音。
  const fromChat = { ...FULL, source: "conversation", verified: false };
  assert.equal(POC_SOURCE_CONVERSATION, "conversation");
  assert.equal(pocNeedsReview(fromChat), true);
  // 管理员标了已验证：标记撤掉。
  assert.equal(pocNeedsReview({ ...fromChat, verified: true }), false);
  // 导入的（nuclei）与手工录入的（manual）未验证条目不标。
  assert.equal(pocNeedsReview({ ...fromChat, source: "nuclei" }), false);
  assert.equal(pocNeedsReview({ ...fromChat, source: "manual" }), false);
  assert.equal(pocNeedsReview({ ...fromChat, source: "" }), false);
});
