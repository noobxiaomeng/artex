import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// 演示模式里漏洞情报接口的 mock：与真接口同形状、同样的错误码。与 PoC 库的 mock 测试同一种加载方式。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { mockVulnIntelRoute, resetMockVulnIntel } = require("./vulnintel.ts");
const { vulnIntelCveDetailOf, vulnIntelCveListOf, vulnIntelTotalOf } = require("../vulnintel-meta.ts");

// statusOf：调用抛出的错误的状态码；没抛就返回 undefined。
function statusOf(fn) {
  try {
    fn();
  } catch (error) {
    return error.status;
  }
  return undefined;
}

function call(method, pathAndQuery, body = {}) {
  const [path, qs] = pathAndQuery.split("?");
  const seg = path.split("/").filter(Boolean);
  return mockVulnIntelRoute(method, seg, new URLSearchParams(qs ?? ""), body);
}

const ids = (result) => result.items.map((item) => item.id);

// 缺省顺序（先看哪个）：KEV 在前，其次 CVSS 高的，再其次 EPSS 高的，最后按编号。
const PRIORITY = [
  "CVE-2021-44228",
  "CVE-2024-3400",
  "CVE-2025-31324",
  "CVE-2024-3094",
  "CVE-2022-26134",
  "CVE-2016-4437",
  "CVE-2021-45046",
  "CVE-2023-44487",
  "CVE-2022-25845",
  "CVE-2026-11001",
  "CVE-2026-11002",
  "CVE-2026-11003",
  "CVE-2026-11004",
];

test("列表：缺省按优先顺序，total 是分页前的总数，条目带本地 PoC 的条数、不带参考链接与版本约束", () => {
  resetMockVulnIntel();
  const all = call("GET", "/vulnintel/cves");
  assert.equal(all.total, 13);
  assert.deepEqual(ids(all), PRIORITY);
  // 本地 PoC 只要启用中的：Shiro 那条的 PoC 在 PoC 库的演示数据里是停用的，不算。
  assert.equal(all.items.find((item) => item.id === "CVE-2021-44228").local_pocs, 1);
  assert.equal(all.items.find((item) => item.id === "CVE-2016-4437").local_pocs, 0);
  assert.equal(all.items[0].refs, undefined);
  assert.equal(all.items[0].constraints, undefined);
  // 在野利用的收录日期列表也带（徽章的标题要用它），与真接口同一个形状；KEV 的处置细节同样不带。
  assert.equal(all.items.find((item) => item.id === "CVE-2021-44228").kev_added, "2021-12-10");
  assert.equal(all.items[0].kev_due, undefined);
  assert.equal(all.items[0].kev_required_action, undefined);

  // 分页：total 不变；每页条数超过上限按 200 收。
  const page = call("GET", "/vulnintel/cves?limit=5&offset=10");
  assert.equal(page.total, 13);
  assert.deepEqual(ids(page), PRIORITY.slice(10, 15));
  assert.equal(call("GET", "/vulnintel/cves?limit=9999").items.length, 13);
  // 界面的防御性读取过得去。
  assert.equal(vulnIntelTotalOf(all), 13);
  assert.equal(vulnIntelCveListOf(all).length, 13);
});

test("筛选：只看 KEV、CVSS 下限、最近 N 天、产品、关键词多词 AND 且不分大小写、最新披露", () => {
  resetMockVulnIntel();
  const kev = call("GET", "/vulnintel/cves?kev=1");
  assert.equal(kev.total, 8);
  assert.ok(kev.items.every((item) => item.kev === true));
  assert.equal(call("GET", "/vulnintel/cves?kev=0").total, 13);

  assert.ok(call("GET", "/vulnintel/cves?min_cvss=9.5").items.every((item) => item.cvss_score >= 9.5));
  assert.equal(call("GET", "/vulnintel/cves?min_cvss=9.8").total, 7);

  // 披露时间相对「现在」生成：最近 7 天的只有两条。
  assert.deepEqual(ids(call("GET", "/vulnintel/cves?days=7")), ["CVE-2026-11001", "CVE-2026-11002"]);
  assert.equal(call("GET", "/vulnintel/cves?days=30").total, 3);

  // 关键词：词间 AND，不分大小写；编号也是关键词。
  assert.deepEqual(ids(call("GET", "/vulnintel/cves?q=LOG4J")), ["CVE-2021-44228", "CVE-2021-45046"]);
  // 多个词都要出现（AND），各自不分大小写。
  assert.equal(call("GET", "/vulnintel/cves?q=CONFLUENCE ognl").total, 1);
  assert.equal(call("GET", "/vulnintel/cves?q=log4j confluence").total, 0);
  assert.equal(call("GET", "/vulnintel/cves?q=log4j 不存在的词").total, 0);
  assert.equal(ids(call("GET", "/vulnintel/cves?q=cve-2022-26134"))[0], "CVE-2022-26134");
  // LIKE 的通配符当普通字符。
  assert.equal(call("GET", "/vulnintel/cves?q=%").total, 0);

  // 产品：词元的子集也算（confluence 找得出 atlassian confluence）。
  assert.deepEqual(ids(call("GET", "/vulnintel/cves?product=confluence")), ["CVE-2022-26134"]);
  assert.deepEqual(ids(call("GET", "/vulnintel/cves?product=Apache log4j")), ["CVE-2021-44228", "CVE-2021-45046"]);

  // 最新披露：新的在前。
  assert.deepEqual(ids(call("GET", "/vulnintel/cves?sort=newest&limit=3")), [
    "CVE-2026-11001",
    "CVE-2026-11002",
    "CVE-2026-11003",
  ]);
  // 条件之间是「且」：三年的窗口把 2016 年的 Shiro 与 2021 年的两条挡在外面。
  assert.deepEqual(ids(call("GET", "/vulnintel/cves?kev=1&days=1000&min_cvss=9.8")), [
    "CVE-2024-3400",
    "CVE-2025-31324",
    "CVE-2024-3094",
  ]);
});

test("坏参数与不合法的条件都是 400，不悄悄回空集", () => {
  resetMockVulnIntel();
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?limit=abc")),
    400,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?limit=-1")),
    400,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?offset=1.5")),
    400,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?kev=2")),
    400,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?min_cvss=abc")),
    400,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?min_cvss=11")),
    400,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?days=1.5")),
    400,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?days=-5")),
    400,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves?sort=bogus")),
    400,
  );
});

test("详情：小写编号也认；带参考链接、版本约束与本地 PoC；没有的 404，编号写不全 400", () => {
  resetMockVulnIntel();
  const detail = call("GET", "/vulnintel/cves/cve-2021-44228");
  assert.equal(detail.id, "CVE-2021-44228");
  assert.ok(detail.refs.length > 0);
  assert.ok(detail.constraints.length > 0);
  assert.equal(detail.local_pocs.length, 1);
  assert.equal(detail.local_pocs[0].name, "Apache Log4j2 JNDI RCE");
  assert.equal(vulnIntelCveDetailOf(detail).local_pocs.length, 1);

  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves/CVE-1999-0001")),
    404,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/cves/44228")),
    400,
  );
});

test("状态：三个源都在；立即同步在跑时说在跑哪一步、重复点 409，三步之后回到空闲", () => {
  resetMockVulnIntel();
  let status = call("GET", "/vulnintel/status");
  assert.equal(status.enabled, true);
  assert.equal(status.running, false);
  assert.equal(status.sync_interval_minutes, 30);
  assert.equal(status.nvd_api_key_set, false);
  assert.deepEqual(status.counts, {
    total: 13,
    kev: 8,
    epss_rows: 250000,
    epss_at: status.counts.epss_at,
    search_index: "trigram",
  });
  assert.deepEqual(
    status.sources.map((item) => [item.source, item.phase]),
    [
      ["epss", "idle"],
      ["kev", "idle"],
      ["nvd", "incremental"],
    ],
  );
  assert.ok(status.sources[2].last_success_at);

  // 立即同步：202 即返回；之后每次读状态前进一步。
  assert.deepEqual(call("POST", "/vulnintel/sync"), { started: true });
  status = call("GET", "/vulnintel/status");
  assert.equal(status.running, true);
  assert.equal(status.step, "nvd");
  assert.ok(status.round_started_at);
  assert.equal(
    statusOf(() => call("POST", "/vulnintel/sync")),
    409,
  );
  assert.equal(call("GET", "/vulnintel/status").step, "kev");
  assert.equal(call("GET", "/vulnintel/status").step, "epss");
  status = call("GET", "/vulnintel/status");
  assert.equal(status.running, false);
  assert.equal(status.step, undefined);
  // 三个源都记下了这次成功，错误清掉。
  assert.ok(status.sources.every((item) => item.last_success_at && !item.last_error));
});

test("状态：全量加载中报进度（窗口与已取条数），EPSS 还没取过", () => {
  resetMockVulnIntel({ fullLoad: true });
  const status = call("GET", "/vulnintel/status");
  const nvd = status.sources.find((item) => item.source === "nvd");
  assert.equal(nvd.phase, "full_load");
  assert.equal(nvd.progress.windows_total, 82);
  assert.equal(status.counts.total, 63783);
  assert.equal(status.counts.epss_rows, 0);
  // KEV 与 EPSS 还没同步过：没有成功时刻。
  assert.ok(status.sources.filter((item) => item.source !== "nvd").every((item) => !item.last_success_at));

  // 在跑的全量加载：每读一次状态多做完一个窗口。
  call("POST", "/vulnintel/sync");
  const first = call("GET", "/vulnintel/status").sources.find((item) => item.source === "nvd");
  assert.equal(first.progress.windows_done, 12);
  const second = call("GET", "/vulnintel/status").sources.find((item) => item.source === "nvd");
  assert.equal(second.progress.windows_done, 13);
});

test("设置：只改带了的那几项，NVD 的 key 只说设没设；间隔与代理不合法是 400；停用时立即同步 409", () => {
  resetMockVulnIntel();
  assert.deepEqual(call("GET", "/vulnintel/settings"), {
    enabled: true,
    sync_interval_minutes: 30,
    nvd_api_key_set: false,
    proxy: "",
    hints_enabled: true,
    hint_min_cvss: 9,
  });

  // 改设置会把同步循环踢醒：立刻开始一轮，这一轮里再点立即同步是 409。
  const saved = call("PUT", "/vulnintel/settings", {
    nvd_api_key: "  demo-key-not-a-real-one  ",
    proxy: "http://127.0.0.1:7897",
  });
  assert.deepEqual(saved, {
    enabled: true,
    sync_interval_minutes: 30,
    nvd_api_key_set: true,
    proxy: "http://127.0.0.1:7897",
    hints_enabled: true,
    hint_min_cvss: 9,
  });
  // 回包与状态里都不出现 key 本身。
  assert.equal(JSON.stringify(saved).includes("demo-key"), false);
  assert.equal(JSON.stringify(call("GET", "/vulnintel/status")).includes("demo-key"), false);
  assert.equal(call("GET", "/vulnintel/status").running, true);
  assert.equal(
    statusOf(() => call("POST", "/vulnintel/sync")),
    409,
  );
  call("GET", "/vulnintel/status");
  call("GET", "/vulnintel/status");

  // 间隔与代理的范围（与后端一致）。
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { sync_interval_minutes: 5 })),
    400,
  );
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { sync_interval_minutes: 1441 })),
    400,
  );
  assert.equal(call("PUT", "/vulnintel/settings", { sync_interval_minutes: 1440 }).sync_interval_minutes, 1440);
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { proxy: "127.0.0.1:7897" })),
    400,
  );
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { proxy: "ftp://127.0.0.1:7897" })),
    400,
  );
  assert.equal(
    call("PUT", "/vulnintel/settings", { proxy: "socks5://127.0.0.1:7897" }).proxy,
    "socks5://127.0.0.1:7897",
  );
  // key 给空串是清掉。
  assert.equal(call("PUT", "/vulnintel/settings", { nvd_api_key: "" }).nvd_api_key_set, false);
  // 只改一项：别的项不变。
  assert.equal(call("PUT", "/vulnintel/settings", { sync_interval_minutes: 60 }).proxy, "socks5://127.0.0.1:7897");
  // 类型不对是 400。
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { enabled: "yes" })),
    400,
  );
  // 提醒的两个设置：开关、CVSS 阈值（0–10，0 是不限）；越界或不是数是 400，状态接口也带出来。
  const hinted = call("PUT", "/vulnintel/settings", { hints_enabled: false, hint_min_cvss: 7.5 });
  assert.equal(hinted.hints_enabled, false);
  assert.equal(hinted.hint_min_cvss, 7.5);
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { hint_min_cvss: 11 })),
    400,
  );
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { hint_min_cvss: -1 })),
    400,
  );
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { hint_min_cvss: "9" })),
    400,
  );
  assert.equal(
    statusOf(() => call("PUT", "/vulnintel/settings", { hints_enabled: "no" })),
    400,
  );
  const hintStatus = call("GET", "/vulnintel/status");
  assert.equal(hintStatus.hints_enabled, false);
  assert.equal(hintStatus.hint_min_cvss, 7.5);
  assert.equal(call("PUT", "/vulnintel/settings", { hint_min_cvss: 0 }).hint_min_cvss, 0);

  // 停用：不开新一轮；立即同步 409；状态说已停用。
  assert.equal(call("PUT", "/vulnintel/settings", { enabled: false }).enabled, false);
  assert.equal(call("GET", "/vulnintel/status").running, false);
  assert.equal(call("GET", "/vulnintel/status").enabled, false);
  assert.equal(
    statusOf(() => call("POST", "/vulnintel/sync")),
    409,
  );
  // 从停用打开：立刻开一轮。
  call("PUT", "/vulnintel/settings", { enabled: true });
  assert.equal(call("GET", "/vulnintel/status").running, true);
});

test("方法不对是 405；不知道的路径也是 405（不落到后面的读兜底）", () => {
  resetMockVulnIntel();
  assert.equal(
    statusOf(() => call("POST", "/vulnintel/status")),
    405,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/sync")),
    405,
  );
  assert.equal(
    statusOf(() => call("DELETE", "/vulnintel/settings")),
    405,
  );
  assert.equal(
    statusOf(() => call("GET", "/vulnintel/whatever")),
    405,
  );
});
