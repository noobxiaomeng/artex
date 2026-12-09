import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 漏洞情报界面的纯函数层：与 PoC 库的测试同一种加载方式（Node 20 也能跑）。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const {
  VULNINTEL_DEFAULT_HINT_CVSS,
  VULNINTEL_EMPTY_FILTERS,
  VULNINTEL_HINT_CVSS_STEPS,
  VULNINTEL_SYNC_INTERVAL_STEPS,
  isVulnIntelStatus,
  vulnIntelActiveFilterCount,
  vulnIntelCveDetailOf,
  vulnIntelCveListOf,
  vulnIntelCvssText,
  vulnIntelDateText,
  vulnIntelEpssText,
  vulnIntelHintCvssLabel,
  vulnIntelHintCvssText,
  vulnIntelListParams,
  vulnIntelListQuery,
  vulnIntelPocLink,
  vulnIntelProgressPercent,
  vulnIntelProgressText,
  vulnIntelRansomwareText,
  vulnIntelRanges,
  vulnIntelRefLinks,
  vulnIntelRulesText,
  vulnIntelSeverity,
  vulnIntelSettingsForm,
  vulnIntelSettingsOf,
  vulnIntelSettingsPatch,
  vulnIntelSourceText,
  vulnIntelSsvcText,
  vulnIntelStepsWithCurrent,
  vulnIntelSyncIntervalText,
  vulnIntelTimeText,
  vulnIntelTotalOf,
} = require("./vulnintel-meta.ts");

test("等级：NVD 的定性等级优先，没有就按 CVSS 分值带推；都没有是未评分", () => {
  assert.deepEqual(vulnIntelSeverity({ cvss_score: 9.8, cvss_severity: "CRITICAL" }).label, "严重");
  assert.equal(vulnIntelSeverity({ cvss_score: 9.8, cvss_severity: "critical" }).key, "critical");
  // 分值带：v3.1 的分界是 4 / 7 / 9。
  assert.equal(vulnIntelSeverity({ cvss_score: 7.5, cvss_severity: "" }).key, "high");
  assert.equal(vulnIntelSeverity({ cvss_score: 7, cvss_severity: undefined }).label, "高危");
  assert.equal(vulnIntelSeverity({ cvss_score: 6.9 }).key, "medium");
  assert.equal(vulnIntelSeverity({ cvss_score: 4 }).label, "中危");
  assert.equal(vulnIntelSeverity({ cvss_score: 3.9 }).key, "low");
  // 认不出的等级：有分值就按分值带推，没有分值原样显示、不上色。
  assert.equal(vulnIntelSeverity({ cvss_score: 9.1, cvss_severity: "weird" }).key, "critical");
  assert.deepEqual(vulnIntelSeverity({ cvss_score: 0, cvss_severity: "weird" }), {
    key: "weird",
    label: "weird",
    className: "",
  });
  // 没有分值也没有等级。
  assert.deepEqual(vulnIntelSeverity({ cvss_score: 0, cvss_severity: "" }), {
    key: "",
    label: "未评分",
    className: "",
  });
  assert.equal(vulnIntelSeverity({ cvss_score: Number.NaN }).label, "未评分");
  // 四个等级各有配色。
  for (const score of [2, 5, 8, 9.9]) {
    assert.notEqual(vulnIntelSeverity({ cvss_score: score }).className, "", `score ${score}`);
  }
});

test("分值与 EPSS 的文案：一位小数；EPSS 是概率，写成百分比", () => {
  assert.equal(vulnIntelCvssText(9.8), "9.8");
  assert.equal(vulnIntelCvssText(7), "7.0");
  assert.equal(vulnIntelCvssText(0), "—");
  assert.equal(vulnIntelCvssText(undefined), "—");
  assert.equal(vulnIntelCvssText(Number.POSITIVE_INFINITY), "—");

  assert.equal(vulnIntelEpssText(0.9743), "97.4%");
  assert.equal(vulnIntelEpssText(1), "100.0%");
  assert.equal(vulnIntelEpssText(0.00154), "0.15%");
  assert.equal(vulnIntelEpssText(0.00001), "<0.01%");
  assert.equal(vulnIntelEpssText(0), "—");
  assert.equal(vulnIntelEpssText(undefined), "—");
  assert.equal(vulnIntelEpssText(1.5), "—");
});

test("SSVC 与勒索软件利用：只认 NVD / CISA 的那几个取值，其余不显示；SSVC 与 KEV 的文案不重名", () => {
  assert.equal(vulnIntelSsvcText("active"), "SSVC 判定：在野利用");
  assert.equal(vulnIntelSsvcText("POC"), "SSVC 判定：有 PoC");
  assert.equal(vulnIntelSsvcText("none"), "");
  assert.equal(vulnIntelSsvcText(""), "");
  assert.equal(vulnIntelSsvcText(undefined), "");

  assert.equal(vulnIntelRansomwareText("Known"), "已知被勒索软件利用");
  assert.equal(vulnIntelRansomwareText("Unknown"), "");
  assert.equal(vulnIntelRansomwareText(undefined), "");
});

test("版本约束的人话写法：与后端 vulnintel.DescribeRules 同一个写法", () => {
  assert.equal(vulnIntelRulesText([{ op: "any", affected: true }]), "*");
  assert.equal(vulnIntelRulesText([{ op: "exact", version: "8.3.0", affected: true }]), "= 8.3.0");
  assert.equal(
    vulnIntelRulesText([{ op: "range", start: "9.0.0", start_incl: true, end: "9.0.31", affected: true }]),
    "9.0.0 ≤ x < 9.0.31",
  );
  assert.equal(
    vulnIntelRulesText([{ op: "range", start: "1.0", start_incl: true, end: "1.9", end_incl: true, affected: true }]),
    "1.0 ≤ x ≤ 1.9",
  );
  // 只有下沿 / 只有上沿：没写的那头不设界。
  assert.equal(vulnIntelRulesText([{ op: "range", start: "5.0.0", start_incl: false, affected: true }]), "5.0.0 < x");
  assert.equal(vulnIntelRulesText([{ op: "range", end: "4.2.1", end_incl: true, affected: true }]), "x ≤ 4.2.1");
  // 认不出的写法给原文，连原文都没有的写「判不出」。
  assert.equal(
    vulnIntelRulesText([{ op: "unknown", raw: "all versions before 4.2.1", affected: true }]),
    "all versions before 4.2.1",
  );
  assert.equal(vulnIntelRulesText([{ op: "unknown", affected: true }]), "判不出");
  // 明确不受影响的约束前面带前缀（affected 缺省就是 false，与后端的零值同一个意思）。
  assert.equal(vulnIntelRulesText([{ op: "exact", version: "5.1.2" }]), "不受影响: = 5.1.2");
  // 多条用「；」连；没有规则是空串。
  assert.equal(
    vulnIntelRulesText([
      { op: "exact", version: "1.0", affected: true },
      { op: "exact", version: "2.0", affected: true },
    ]),
    "= 1.0；= 2.0",
  );
  assert.equal(vulnIntelRulesText([]), "");
  assert.equal(vulnIntelRulesText(null), "");
  assert.equal(vulnIntelRulesText(undefined), "");
});

test("受影响产品：厂商 产品拼成名字，去重后按名字排；没有规则的丢掉", () => {
  const ranges = vulnIntelRanges([
    {
      source: "cna",
      vendor_key: "apache",
      product_key: "tomcat",
      rules: [{ op: "range", start: "9.0.0", start_incl: true, end: "9.0.31", affected: true }],
    },
    // 与上一条同名同范围：重复，丢掉。
    {
      source: "nvd",
      vendor_key: "apache",
      product_key: "tomcat",
      cpe_uri: "cpe:2.3:a:apache:tomcat",
      rules: [{ op: "range", start: "9.0.0", start_incl: true, end: "9.0.31", affected: true }],
    },
    // 包生态的条目没有厂商：只显示产品名。
    { source: "cna", vendor_key: "", product_key: "spring-boot", rules: [{ op: "any", affected: true }] },
    // 厂商与产品都没有、规则是空的：丢掉。
    { source: "nvd", vendor_key: "", product_key: "", cpe_uri: "cpe:2.3:a:zohocorp:manageengine", rules: [] },
    null,
  ]);
  assert.deepEqual(
    ranges.map((item) => [item.name, item.text, item.source]),
    [
      ["apache tomcat", "9.0.0 ≤ x < 9.0.31", "cna"],
      ["spring-boot", "*", "cna"],
    ],
  );
  // 厂商与产品都没有但有规则：拿 CPE 当名字。
  assert.deepEqual(
    vulnIntelRanges([
      { source: "nvd", vendor_key: "", product_key: "", cpe_uri: "cpe:2.3:a:x:y", rules: [{ op: "any" }] },
    ]),
    [{ name: "cpe:2.3:a:x:y", text: "不受影响: *", source: "nvd" }],
  );
  assert.deepEqual(vulnIntelRanges(null), []);
  assert.deepEqual(vulnIntelRanges(undefined), []);
});

test("筛选表单 → 请求参数：不限的项不发，分页从 1 起，条数收在 1 到 200 之间", () => {
  const form = {
    ...VULNINTEL_EMPTY_FILTERS,
    q: "  log4j ",
    product: "Apache Log4j",
    kevOnly: true,
    minCvss: "7.0",
    days: "30",
    sort: "newest",
  };
  assert.deepEqual(vulnIntelListQuery(form, 2, 50), {
    q: "log4j",
    product: "Apache Log4j",
    kev: true,
    min_cvss: 7,
    days: 30,
    sort: "newest",
    limit: 50,
    offset: 50,
  });
  assert.equal(
    vulnIntelListParams(vulnIntelListQuery(form, 2, 50)).toString(),
    "q=log4j&product=Apache+Log4j&kev=1&min_cvss=7&days=30&sort=newest&limit=50&offset=50",
  );
  // 缺省：优先顺序（KEV → CVSS → EPSS），只带排序与分页。
  assert.equal(
    vulnIntelListParams(vulnIntelListQuery(VULNINTEL_EMPTY_FILTERS, 1, 20)).toString(),
    "sort=priority&limit=20&offset=0",
  );
  // 检索词只剩空白等于没给。
  assert.equal(vulnIntelListQuery({ ...VULNINTEL_EMPTY_FILTERS, q: "   " }, 1, 20).q, undefined);
  assert.equal(vulnIntelListParams(vulnIntelListQuery({ ...VULNINTEL_EMPTY_FILTERS, q: "  " }, 1, 20)).has("q"), false);
  // 页码不是正数当第 1 页；每页条数越界收回界限内（与后端一致）。
  assert.equal(vulnIntelListQuery(VULNINTEL_EMPTY_FILTERS, 0, 20).offset, 0);
  assert.equal(vulnIntelListQuery(VULNINTEL_EMPTY_FILTERS, -3, 20).offset, 0);
  assert.equal(vulnIntelListParams(vulnIntelListQuery(VULNINTEL_EMPTY_FILTERS, 1, 9999)).get("limit"), "200");
  assert.equal(vulnIntelListParams(vulnIntelListQuery(VULNINTEL_EMPTY_FILTERS, 1, 0)).get("limit"), "20");
});

test("生效中的筛选项：排序不算；检索词与产品只剩空白不算", () => {
  assert.equal(vulnIntelActiveFilterCount(VULNINTEL_EMPTY_FILTERS), 0);
  assert.equal(vulnIntelActiveFilterCount({ ...VULNINTEL_EMPTY_FILTERS, q: "   ", product: " ", sort: "newest" }), 0);
  assert.equal(
    vulnIntelActiveFilterCount({
      ...VULNINTEL_EMPTY_FILTERS,
      q: "log4j",
      product: "apache",
      kevOnly: true,
      minCvss: "7.0",
      days: "30",
    }),
    5,
  );
  assert.equal(vulnIntelActiveFilterCount({ ...VULNINTEL_EMPTY_FILTERS, kevOnly: true }), 1);
});

test("全量加载的进度：百分比没有总量就不画；文案是时间窗 + 已取条数", () => {
  assert.equal(vulnIntelProgressPercent(undefined), -1);
  assert.equal(vulnIntelProgressPercent(null), -1);
  assert.equal(vulnIntelProgressPercent({ windows_done: 0, windows_total: 0 }), -1);
  assert.equal(vulnIntelProgressPercent({ windows_done: 0, windows_total: 82 }), 0);
  assert.equal(vulnIntelProgressPercent({ windows_done: 12, windows_total: 82 }), 15);
  // 做完的窗口数不会超过总量；超了也只画到 100。
  assert.equal(vulnIntelProgressPercent({ windows_done: 90, windows_total: 82 }), 100);

  // 日期取的是断点里的 UTC 日期（时间窗都是 UTC 的零点），不看浏览器时区。
  assert.equal(
    vulnIntelProgressText({
      windows_done: 12,
      windows_total: 82,
      records: 63783,
      inserted: 63000,
      window_start: "2016-03-01T00:00:00Z",
    }),
    "12 / 82 个时间窗（取到 2016-03-01），已取 63,783 条、新入库 63,000 条",
  );
  // 一开始就记下的 0 / N：还没有条数，也没有断点。
  assert.equal(
    vulnIntelProgressText({ windows_done: 0, windows_total: 82, records: 0, inserted: 0 }),
    "0 / 82 个时间窗",
  );
  assert.equal(
    vulnIntelProgressText({ windows_done: 1, windows_total: 1, records: 5, inserted: 5 }),
    "1 / 1 个时间窗，已取 5 条、新入库 5 条",
  );
  assert.equal(vulnIntelProgressText(undefined), "");
});

test("三个源各自的文案：全量加载中 / 没跑完等下一轮 / 增量 / 还没同步过 / 此刻正在跑", () => {
  const t = (iso) => `T(${iso})`;
  // 还没有状态行。
  assert.equal(vulnIntelSourceText("nvd", undefined, false, undefined, t), "还没同步过");
  assert.equal(vulnIntelSourceText("kev", undefined, true, "kev", t), "正在同步…");

  // 全量加载：此刻在跑就报进度；不在跑是上一轮失败或被打断，下一轮从断点接着取。
  const loading = {
    source: "nvd",
    phase: "full_load",
    progress: { windows_done: 12, windows_total: 82, records: 63783, inserted: 63000 },
  };
  assert.equal(
    vulnIntelSourceText("nvd", loading, true, "nvd", t),
    "全量加载中：12 / 82 个时间窗，已取 63,783 条、新入库 63,000 条",
  );
  // 这一轮在跑，但跑的是别的源（KEV）：NVD 的全量没在进行。
  assert.equal(
    vulnIntelSourceText("nvd", loading, true, "kev", t),
    "全量加载未完成，下一轮从这里接着取：12 / 82 个时间窗，已取 63,783 条、新入库 63,000 条",
  );
  assert.equal(
    vulnIntelSourceText("nvd", loading, false, undefined, t),
    "全量加载未完成，下一轮从这里接着取：12 / 82 个时间窗，已取 63,783 条、新入库 63,000 条",
  );

  // 增量。
  const incremental = { source: "nvd", phase: "incremental", last_success_at: "2026-12-03T02:10:00Z" };
  assert.equal(
    vulnIntelSourceText("nvd", incremental, false, undefined, t),
    "增量同步 · 上次成功 T(2026-12-03T02:10:00Z)",
  );
  assert.equal(
    vulnIntelSourceText("nvd", incremental, true, "nvd", t),
    "正在增量同步 · 上次成功 T(2026-12-03T02:10:00Z)",
  );
  // 增量的一轮没跑完：断点里带着这一轮的区间。
  const unfinished = {
    ...incremental,
    progress: { mode: "incremental", from: "2026-12-02T00:00:00Z", to: "2026-12-02T12:00:00Z" },
  };
  assert.equal(
    vulnIntelSourceText("nvd", unfinished, false, undefined, t),
    "增量同步未完成，下一轮从这里接着取（2026-12-02 → 2026-12-02） · 上次成功 T(2026-12-03T02:10:00Z)",
  );
  // 从没成功过的增量（只可能出现在没跑完的时候）：不写「上次成功」。
  assert.equal(
    vulnIntelSourceText(
      "nvd",
      { source: "nvd", phase: "incremental", progress: unfinished.progress },
      false,
      undefined,
      t,
    ),
    "增量同步未完成，下一轮从这里接着取（2026-12-02 → 2026-12-02）",
  );

  // KEV / EPSS：只有上次成功时刻。
  const kev = { source: "kev", phase: "idle", last_success_at: "2026-12-03T02:11:00Z" };
  assert.equal(vulnIntelSourceText("kev", kev, false, undefined, t), "上次成功 T(2026-12-03T02:11:00Z)");
  assert.equal(vulnIntelSourceText("kev", kev, true, "kev", t), "正在同步 · 上次成功 T(2026-12-03T02:11:00Z)");
});

test("参考链接：只认 http(s)；按链接去重；不是对象的条目丢掉", () => {
  const nvd = "https://nvd.nist.gov/vuln/detail/CVE-2021-44228";
  assert.deepEqual(
    vulnIntelRefLinks([
      { url: nvd, tags: ["Third Party Advisory", "US Government Resource"] },
      { url: "javascript:alert(1)" },
      { url: "ftp://example.com/x", tags: null },
      { url: nvd, tags: ["duplicate"] },
      { url: "" },
      { url: "http://example.com/a" },
      { url: 42 },
      "https://not-an-object.example",
      null,
    ]),
    [
      { url: nvd, href: nvd, tags: ["Third Party Advisory", "US Government Resource"] },
      { url: "javascript:alert(1)", href: null, tags: [] },
      { url: "ftp://example.com/x", href: null, tags: [] },
      { url: "http://example.com/a", href: "http://example.com/a", tags: [] },
    ],
  );
  assert.deepEqual(vulnIntelRefLinks(null), []);
  assert.deepEqual(vulnIntelRefLinks(undefined), []);
});

test("接口形状的防御性读取：列表丢掉没有编号的条目，数组与数字统一", () => {
  const raw = {
    items: [
      {
        id: "CVE-2021-44228",
        published_at: "2021-12-10T00:00:00Z",
        cvss_score: 9.8,
        cvss_severity: "CRITICAL",
        kev: true,
        products: null,
        cwe: null,
        refs: null,
        constraints: null,
        local_pocs: 2,
      },
      { id: "", cvss_score: 1 },
      { cvss_score: 1 },
      { published_at: "2021-12-10T00:00:00Z", cvss_score: "9.8", kev: "yes", local_pocs: "3" },
      null,
    ],
    total: 57,
  };
  const list = vulnIntelCveListOf(raw);
  // 第 4 条没有编号：丢掉。
  assert.deepEqual(
    list.map((item) => item.id),
    ["CVE-2021-44228"],
  );
  assert.deepEqual(list[0].products, []);
  assert.deepEqual(list[0].cwe, []);
  assert.deepEqual(list[0].refs, []);
  assert.deepEqual(list[0].constraints, []);
  assert.equal(list[0].kev, true);
  assert.equal(list[0].local_pocs, 2);
  // 演示模式的兜底回空数组 / 空对象。
  assert.deepEqual(vulnIntelCveListOf([]), []);
  assert.deepEqual(vulnIntelCveListOf({}), []);
  assert.deepEqual(vulnIntelCveListOf(null), []);
  assert.equal(vulnIntelTotalOf(raw), 57);
  assert.equal(vulnIntelTotalOf({ total: "57" }), 0);
  assert.equal(vulnIntelTotalOf(null), 0);

  // 详情：本地 PoC 只留有编号与名称的；列表字段统一成数组。
  const detail = vulnIntelCveDetailOf({
    id: "CVE-2021-44228",
    summary: "JNDI",
    cvss_score: 10,
    refs: null,
    constraints: null,
    products: null,
    cwe: null,
    local_pocs: [
      {
        cve: "CVE-2021-44228",
        id: 1,
        key: "nuclei:CVE-2021-44228",
        name: "Apache Log4j2 JNDI RCE",
        severity: "critical",
        verified: true,
      },
      { cve: "CVE-2021-44228", id: "x", name: "编号不是数字" },
      { cve: "CVE-2021-44228", id: 2 },
      null,
    ],
  });
  assert.equal(detail.id, "CVE-2021-44228");
  assert.equal(detail.cvss_score, 10);
  assert.deepEqual(detail.refs, []);
  assert.deepEqual(detail.constraints, []);
  assert.deepEqual(detail.products, []);
  assert.deepEqual(
    detail.local_pocs.map((poc) => poc.id),
    [1],
  );
  assert.deepEqual(vulnIntelCveDetailOf({ id: "CVE-1", local_pocs: null }).local_pocs, []);
  // 没有编号的详情当没有这一条。
  assert.equal(vulnIntelCveDetailOf(null), null);
  assert.equal(vulnIntelCveDetailOf({}), null);
  assert.equal(vulnIntelCveDetailOf({ summary: "没有编号" }), null);
});

test("状态与设置的防御性读取：形状不对的当没取到", () => {
  assert.equal(isVulnIntelStatus(null), false);
  assert.equal(isVulnIntelStatus({}), false);
  assert.equal(isVulnIntelStatus({ enabled: true, counts: { total: 3 }, sources: [] }), false);
  assert.equal(isVulnIntelStatus({ enabled: true, running: false, counts: {}, sources: [] }), false);
  assert.equal(isVulnIntelStatus({ enabled: true, running: false, counts: { total: 3 }, sources: "x" }), false);
  assert.equal(isVulnIntelStatus({ enabled: true, running: false, counts: { total: 3 }, sources: [] }), true);

  assert.deepEqual(
    vulnIntelSettingsOf({
      enabled: false,
      sync_interval_minutes: 45,
      nvd_api_key_set: true,
      proxy: "",
      hints_enabled: true,
      hint_min_cvss: 9,
    }),
    {
      enabled: false,
      sync_interval_minutes: 45,
      nvd_api_key_set: true,
      proxy: "",
      hints_enabled: true,
      hint_min_cvss: 9,
    },
  );
  assert.equal(vulnIntelSettingsOf({}), null);
  assert.equal(vulnIntelSettingsOf(null), null);
  assert.equal(vulnIntelSettingsOf({ enabled: true, sync_interval_minutes: "30", nvd_api_key_set: false }), null);
  // 提醒的两个设置是设置卡要用的：缺了任何一项都当没取到，不让卡片拿着 undefined 去保存。
  const full = {
    enabled: true,
    sync_interval_minutes: 30,
    nvd_api_key_set: false,
    hints_enabled: true,
    hint_min_cvss: 9,
  };
  assert.equal(vulnIntelSettingsOf({ ...full, hints_enabled: undefined }), null);
  assert.equal(vulnIntelSettingsOf({ ...full, hint_min_cvss: "9" }), null);
});

test("设置卡的档位与文案：同步间隔、提醒的 CVSS 阈值", () => {
  assert.equal(vulnIntelSyncIntervalText(30), "30 分钟");
  assert.equal(vulnIntelSyncIntervalText(45), "45 分钟");
  assert.equal(vulnIntelSyncIntervalText(60), "1 小时");
  assert.equal(vulnIntelSyncIntervalText(90), "1.5 小时");
  assert.equal(vulnIntelSyncIntervalText(150), "2.5 小时");
  assert.equal(vulnIntelSyncIntervalText(1440), "24 小时");
  assert.equal(vulnIntelHintCvssText(9), "9.0");
  assert.equal(vulnIntelHintCvssText(7.5), "7.5");
  // 「不限」不写成 0.0：这一档看的不是分。
  assert.equal(vulnIntelHintCvssText(0), "0");
  assert.equal(vulnIntelHintCvssLabel(0), "不限（在野利用的与没有分的也提醒）");
  assert.equal(vulnIntelHintCvssLabel(4), "CVSS 4.0 起（中危起）");
  assert.equal(vulnIntelHintCvssLabel(7), "CVSS 7.0 起（高危起）");
  assert.equal(vulnIntelHintCvssLabel(9), "CVSS 9.0 起（严重，缺省）");
  assert.equal(vulnIntelHintCvssLabel(10), "CVSS 10.0 起（只提醒满分的）");
  assert.equal(vulnIntelHintCvssLabel(8.5), "CVSS 8.5 起");
  // 库里存的值不在档位表里（接口改的）：下拉里把它补进去，免得显示成空白。
  assert.deepEqual(vulnIntelStepsWithCurrent(VULNINTEL_HINT_CVSS_STEPS, 7.5), [0, 4, 7, 7.5, 8, 9, 10]);
  assert.deepEqual(vulnIntelStepsWithCurrent(VULNINTEL_HINT_CVSS_STEPS, 9), [0, 4, 7, 8, 9, 10]);
  assert.deepEqual(
    vulnIntelStepsWithCurrent(VULNINTEL_SYNC_INTERVAL_STEPS, 45),
    [10, 15, 30, 45, 60, 180, 360, 720, 1440],
  );
  // 档位的上下限与缺省值和后端一致：同步间隔 10 分钟到 24 小时，阈值缺省 9.0。
  assert.equal(VULNINTEL_SYNC_INTERVAL_STEPS[0], 10);
  assert.equal(VULNINTEL_SYNC_INTERVAL_STEPS.at(-1), 1440);
  assert.equal(VULNINTEL_DEFAULT_HINT_CVSS, 9);
  assert.equal(VULNINTEL_HINT_CVSS_STEPS.at(-1), 10);
});

test("设置卡的表单与补丁：只发改动过的字段；NVD 的 key 只在敲了东西时才发", () => {
  const saved = {
    enabled: true,
    sync_interval_minutes: 30,
    nvd_api_key_set: true,
    proxy: "",
    hints_enabled: true,
    hint_min_cvss: 9,
  };
  // 接口只说 key 设没设；表单里的 nvd_api_key 是管理员这次敲进去的，进来时是空的。
  assert.deepEqual(vulnIntelSettingsForm(saved), {
    enabled: true,
    sync_interval_minutes: 30,
    nvd_api_key: "",
    proxy: "",
    hints_enabled: true,
    hint_min_cvss: 9,
  });
  assert.deepEqual(vulnIntelSettingsPatch(vulnIntelSettingsForm(saved), saved), {});
  assert.deepEqual(
    vulnIntelSettingsPatch(
      {
        ...vulnIntelSettingsForm(saved),
        enabled: false,
        sync_interval_minutes: 60,
        proxy: " http://127.0.0.1:7897 ",
        hints_enabled: false,
        hint_min_cvss: 7.5,
      },
      saved,
    ),
    {
      enabled: false,
      sync_interval_minutes: 60,
      proxy: "http://127.0.0.1:7897",
      hints_enabled: false,
      hint_min_cvss: 7.5,
    },
  );
  // key：敲了才发（去掉首尾空白）；没敲不发——空串在接口那头是「清掉」，清掉要走卡片上单独的按钮。
  assert.deepEqual(vulnIntelSettingsPatch({ ...vulnIntelSettingsForm(saved), nvd_api_key: " abc-123 " }, saved), {
    nvd_api_key: "abc-123",
  });
  assert.deepEqual(vulnIntelSettingsPatch({ ...vulnIntelSettingsForm(saved), nvd_api_key: "   " }, saved), {});
  // 代理：只有空白等于清空；存的就是空串时，空白不算改动。
  assert.deepEqual(vulnIntelSettingsPatch({ ...vulnIntelSettingsForm(saved), proxy: "   " }, saved), {});
  assert.deepEqual(
    vulnIntelSettingsPatch({ ...vulnIntelSettingsForm(saved), proxy: "  " }, { ...saved, proxy: "http://x:1" }),
    { proxy: "" },
  );
});

test("系统设置页的「漏洞情报」卡：挂在「网络与工具」下，搜索「漏洞情报」能搜到；改设置走漏洞情报的接口", () => {
  const page = readFileSync(new URL("../app/(main)/system/settings/page.tsx", import.meta.url), "utf8");
  assert.match(page, /isSettingVisible\("network", t\("settings\.keywords\.vulnIntel"\)\) \? <VulnIntelCard \/> : null/);
  assert.match(page, /import \{ VulnIntelCard \} from "\.\/_components\/vulnintel-card";/);
  const card = readFileSync(
    new URL("../app/(main)/system/settings/_components/vulnintel-card.tsx", import.meta.url),
    "utf8",
  );
  // 补丁只发改动过的字段；保存后以接口回包为准。
  assert.match(card, /api\.saveVulnIntelSettings\(vulnIntelSettingsPatch\(form, saved\)\)/);
  assert.match(card, /api\s*\.vulnintelSettings\(\)/);
  // 清掉 NVD 的 key 是单独一个动作，不混在保存里。
  assert.match(card, /api\.saveVulnIntelSettings\(\{ nvd_api_key: "" \}\)/);
});

test("时间文案：无效的时间是「—」，有效的按本地时区显示", () => {
  assert.equal(vulnIntelTimeText(""), "—");
  assert.equal(vulnIntelTimeText(undefined), "—");
  assert.equal(vulnIntelTimeText(null), "—");
  assert.equal(vulnIntelTimeText("not-a-date"), "—");
  assert.match(vulnIntelTimeText("2026-12-03T02:10:00Z"), /2026/);
  assert.equal(vulnIntelDateText(""), "—");
  assert.equal(vulnIntelDateText("not-a-date"), "—");
  assert.match(vulnIntelDateText("2026-12-03T02:10:00Z"), /2026/);
});

test("本地 PoC 的去处：PoC 库页面按 CVE 编号预填检索词", () => {
  assert.equal(vulnIntelPocLink("CVE-2021-44228"), "/function/pocs?q=CVE-2021-44228");
  assert.equal(vulnIntelPocLink(" CVE-2021-4428 "), "/function/pocs?q=CVE-2021-4428");
  // PoC 库那一头要接住这个参数，链接才不是空的（源码钉子）。
  const page = readFileSync(new URL("../app/(main)/function/pocs/page.tsx", import.meta.url), "utf8");
  assert.match(page, /const searchParams = useSearchParams\(\);/);
  assert.match(page, /<PocsInner initialQuery=\{searchParams\.get\("q"\) \?\? ""\} \/>/);
  // useSearchParams 在静态导出下必须待在 Suspense 里。
  assert.match(page, /<React\.Suspense fallback=\{null\}>\s*<PocsInner/);
  const hook = readFileSync(new URL("../components/pocs/use-pocs.ts", import.meta.url), "utf8");
  assert.match(hook, /export function usePocList\(options: \{ q\?: string \} = \{\}\)/);
  // 进页面时的检索词直接进筛选表单与防抖后的值：不用先取一遍全量、等 300 毫秒再取一遍。
  assert.match(hook, /const initialQ = options\.q\?\.trim\(\) \?\? "";/);
  assert.match(hook, /useState<PocFilterForm>\(\{ \.\.\.POC_EMPTY_FILTERS, q: initialQ \}\)/);
  assert.match(hook, /useState\(initialQ\)/);
});

test("a 档的在野利用标记：发现列表、发现详情、PoC 列表、PoC 详情都挂了同一个徽章（源码钉子）", () => {
  const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");
  // 徽章本体只有一份：收录日期由调用方带进来（标题里看得到）。
  assert.match(
    read("../components/vulnintel/vulnintel-badges.tsx"),
    /export function VulnIntelKEVBadge\(\{ added, className \}/,
  );
  // 接口带出来的三个字段进了类型：发现是 cve / kev / kev_added，PoC 是 kev / kev_added。
  const types = read("../lib/types.ts");
  const finding = /export interface Finding \{[\s\S]*?\n\}/.exec(types)?.[0] ?? "";
  assert.match(finding, /cve\?: string;/);
  assert.match(finding, /kev\?: boolean;/);
  assert.match(finding, /kev_added\?: string;/);
  const poc = /export interface Poc \{[\s\S]*?\n\}/.exec(types)?.[0] ?? "";
  assert.match(poc, /kev\?: boolean;/);
  assert.match(poc, /kev_added\?: string;/);
  // 发现：列表与详情都渲染 finding-cve-badge——没有关联的 CVE 就不渲染，有就用同一个徽章并带收录日期。
  assert.match(
    read("../app/(main)/function/findings/_components/findings-table.tsx"),
    /<FindingCVEBadge finding=\{f\} \/>/,
  );
  assert.match(read("../app/(main)/function/findings/detail/page.tsx"), /<FindingCVEBadge finding=\{finding\} \/>/);
  const badge = read("../components/finding-cve-badge.tsx");
  assert.match(badge, /if \(!finding\.cve\) return null;/);
  assert.match(badge, /<VulnIntelKEVBadge added=\{finding\.kev_added\}/);
  // PoC：列表的 CVE 一格与详情头部，在野利用的才挂徽章。
  assert.match(read("../app/(main)/function/pocs/page.tsx"), /poc\.kev \? <VulnIntelKEVBadge added=\{poc\.kev_added\}/);
  assert.match(
    read("../components/pocs/poc-detail-sheet.tsx"),
    /shown\.kev \? <VulnIntelKEVBadge added=\{shown\.kev_added\}/,
  );
});

test("状态回包的形状不对时报错，不是永远转「读取同步状态…」（源码钉子）", () => {
  const hook = readFileSync(new URL("../components/vulnintel/use-vulnintel.ts", import.meta.url), "utf8");
  // 后端版本不对、或者中间被改了包：接口 200 但字段缺——要说出来，不能清掉错误后继续等。
  assert.match(
    hook,
    /if \(!isVulnIntelStatus\(result\)\) \{(?:\s*\/\/[^\n]*)*\s*setStatus\(null\);\s*setError\("[^"]*形状[^"]*"\);/,
  );
  assert.match(hook, /running = result\.running === true;/);
});

test("漏洞情报页带着 NVD 要求的声明（源码钉子）", () => {
  // NVD 的使用条款：用它的 API 的产品要在应用里醒目地写上这句（nvd.nist.gov/developers/start-here）。
  const page = readFileSync(new URL("../app/(main)/function/vulnintel/page.tsx", import.meta.url), "utf8");
  assert.match(page, /ui\("vulnintel\.nvdNotice"\)/);
  // 英文声明同时保留在中文资源中，满足 NVD 的展示要求。
  const dictionary = readFileSync(new URL("../i18n/vulnintel-ui-messages.ts", import.meta.url), "utf8");
  assert.match(dictionary, /This product uses the NVD API but is not endorsed or certified by the NVD\./);
});
