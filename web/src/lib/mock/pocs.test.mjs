import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// 演示模式里 PoC 库接口的 mock：与真接口同形状、同样的错误码。与交付 / 作战模式的 mock 测试同一种加载方式。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { mockImportPocUpload, mockPocsRoute, resetMockPocs } = require("./pocs.ts");
const { isPocStats, pocImportJobsOf, pocImportRootsOf, pocListOf } = require("../poc-meta.ts");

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
  return mockPocsRoute(method, seg, new URLSearchParams(qs ?? ""), body);
}

function seedCount() {
  return call("GET", "/pocs?limit=200").total;
}

test("列表：默认不带正文，检索多词 AND 且不分大小写，筛选项与三态的类别、两态的启用各管各的", () => {
  resetMockPocs();
  const all = call("GET", "/pocs");
  // 演示数据有 14 条；默认一页 20 条。
  assert.equal(all.total, 14);
  assert.equal(all.pocs.length, 14);
  assert.equal(all.limit, 20);
  assert.equal(all.offset, 0);
  assert.ok(
    all.pocs.every((item) => item.content === ""),
    "列表不应带正文",
  );
  // 新的在前：按更新时间倒序。
  const times = all.pocs.map((item) => Date.parse(item.updated_at));
  assert.deepEqual(
    times,
    [...times].sort((a, b) => b - a),
  );

  // 分页：total 是分页前的总数。
  const page = call("GET", "/pocs?limit=5&offset=10");
  assert.equal(page.total, 14);
  assert.deepEqual(
    page.pocs.map((item) => item.id),
    all.pocs.slice(10, 15).map((item) => item.id),
  );
  assert.equal(page.limit, 5);
  assert.equal(page.offset, 10);
  // limit 超过后端上限按 200 收；不是整数是 400（与真接口一致）。
  assert.equal(call("GET", "/pocs?limit=9999").limit, 200);
  assert.equal(
    statusOf(() => call("GET", "/pocs?limit=abc")),
    400,
  );

  // 检索：词间 AND，不分大小写，正文、标签、CVE 里出现也算。
  const rce = call("GET", "/pocs?q=rce");
  assert.ok(rce.total >= 3);
  assert.ok(rce.pocs.every((item) => hasWord(item, "rce")));
  const log4j = call("GET", "/pocs?q=LOG4J jndi");
  assert.equal(log4j.total, 1);
  assert.equal(log4j.pocs[0].name, "Apache Log4j2 JNDI RCE");
  assert.equal(call("GET", "/pocs?q=log4j 不存在的词").total, 0);
  const byCve = call("GET", "/pocs?q=cve-2022-26134");
  assert.equal(byCve.total, 1);
  assert.equal(byCve.pocs[0].product, "confluence");

  // 筛选项。
  assert.ok(call("GET", "/pocs?severity=critical").pocs.every((item) => item.severity === "critical"));
  assert.ok(call("GET", "/pocs?vuln_type=sqli").pocs.every((item) => item.vuln_type.includes("sqli")));
  assert.ok(call("GET", "/pocs?source=nuclei").pocs.every((item) => item.source === "nuclei"));
  // 「未标注」筛得中：参数带了但值是空的，就是只要没写这一项的（与真接口同一个约定）。
  const noSeverity = call("GET", "/pocs?severity=");
  assert.ok(noSeverity.total > 0);
  assert.ok(noSeverity.pocs.every((item) => item.severity === ""));
  const noType = call("GET", "/pocs?vuln_type=");
  assert.ok(noType.total > 0);
  assert.ok(noType.pocs.every((item) => item.vuln_type === ""));
  // 来源经接口建的一律记成 manual，按「未标注」筛是空的。
  assert.equal(call("GET", "/pocs?source=").total, 0);
  assert.equal(
    noSeverity.total +
      call("GET", "/pocs?severity=info").total +
      call("GET", "/pocs?severity=low").total +
      call("GET", "/pocs?severity=medium").total +
      call("GET", "/pocs?severity=high").total +
      call("GET", "/pocs?severity=critical").total,
    14,
  );
  assert.ok(call("GET", "/pocs?enabled=0").pocs.every((item) => !item.enabled));
  assert.ok(call("GET", "/pocs?enabled=1").pocs.every((item) => item.enabled));
  assert.equal(
    statusOf(() => call("GET", "/pocs?enabled=maybe")),
    400,
  );

  // 类别三态：没写不限；空串只要未分类的；具体类别只要那一类。
  assert.equal(call("GET", "/pocs").total, 14);
  assert.equal(
    call("GET", "/pocs?category=").total +
      call("GET", "/pocs?category=verify").total +
      call("GET", "/pocs?category=recon").total +
      call("GET", "/pocs?category=exploit").total,
    14,
  );
  assert.ok(call("GET", "/pocs?category=").pocs.every((item) => item.category === ""));
  assert.ok(call("GET", "/pocs?category=exploit").pocs.every((item) => item.category === "exploit"));
  assert.equal(
    statusOf(() => call("GET", "/pocs?category=weapon")),
    400,
  );

  // 形状过得了界面的防御性读取。
  assert.equal(pocListOf(all).length, 14);
});

// hasWord：条目的可检索字段里有没有这个词（列表不带正文，所以另查详情）。
function hasWord(item, word) {
  const full = call("GET", `/pocs/${item.id}`);
  const haystack = [
    full.name,
    full.product,
    full.vuln_type,
    full.severity,
    full.description,
    full.content,
    ...full.cve,
    ...full.tags,
    ...full.refs,
  ]
    .join(" ")
    .toLowerCase();
  return haystack.includes(word.toLowerCase());
}

test("条目读写：新建的校验与冲突、详情带正文、整体替换保留两个开关、快捷开关只动给了的", () => {
  resetMockPocs();
  // 新建：名称必填、类别只认三个值；都没给时未验证、启用、来源 manual。
  assert.equal(
    statusOf(() => call("POST", "/pocs", { name: "  ", content: "x" })),
    400,
  );
  assert.equal(
    statusOf(() => call("POST", "/pocs", { name: "x", category: "weapon" })),
    400,
  );
  const created = call("POST", "/pocs", {
    name: "  自写 SQL 注入  ",
    cve: "CVE-2020-1234, cve-2021-0001",
    product: "mysql",
    vuln_type: "sqli",
    severity: "High",
    tags: ["sqli", "注入"],
    content: "id=1' OR '1'='1",
    refs: ["https://example.com/a"],
    category: " Verify ",
  });
  assert.equal(created.name, "自写 SQL 注入");
  assert.deepEqual(created.cve, ["CVE-2020-1234", "CVE-2021-0001"]);
  assert.equal(created.severity, "high");
  assert.equal(created.category, "verify");
  assert.equal(created.source, "manual");
  assert.equal(created.verified, false);
  assert.equal(created.enabled, true);
  assert.ok(created.id > 0 && created.key.startsWith("manual:"));
  // 同身份（同名称同正文）再建是 409；正文不同就是另一条。
  assert.equal(
    statusOf(() => call("POST", "/pocs", { name: "自写 SQL 注入", content: "id=1' OR '1'='1" })),
    409,
  );
  const other = call("POST", "/pocs", { name: "自写 SQL 注入", content: "另一段正文" });
  assert.ok(other.id > 0 && other.id !== created.id && other.key !== created.key);

  const path = `/pocs/${created.id}`;
  const detail = call("GET", path);
  assert.equal(detail.content, "id=1' OR '1'='1");
  assert.equal(
    statusOf(() => call("GET", "/pocs/999999999")),
    404,
  );
  assert.equal(
    statusOf(() => call("GET", "/pocs/abc")),
    400,
  );

  // 快捷开关：标已验证、停用、改成利用类；都没给 400；不认识的 404。
  const flagged = call("PATCH", path, { verified: true, enabled: false, category: "exploit" });
  assert.equal(flagged.verified, true);
  assert.equal(flagged.enabled, false);
  assert.equal(flagged.category, "exploit");
  assert.equal(
    statusOf(() => call("PATCH", path, {})),
    400,
  );
  assert.equal(
    statusOf(() => call("PATCH", path, { category: "weapon" })),
    400,
  );
  assert.equal(
    statusOf(() => call("PATCH", "/pocs/999999999", { enabled: true })),
    404,
  );
  // 类别给空串是改回未分类。
  assert.equal(call("PATCH", path, { category: "" }).category, "");

  // 整体替换：内容全换、key 不变；enabled / verified 没带就保留（都是人做的决定）。
  const replaced = call("PUT", path, { name: "改过名的条目", content: "新正文", category: "verify" });
  assert.equal(replaced.name, "改过名的条目");
  assert.equal(replaced.content, "新正文");
  assert.equal(replaced.key, created.key);
  assert.equal(replaced.category, "verify");
  assert.equal(replaced.enabled, false);
  assert.equal(replaced.verified, true);
  assert.equal(call("PUT", path, { name: "改过名的条目", content: "新正文", verified: false }).verified, false);
  assert.equal(
    statusOf(() => call("PUT", path, { name: " " })),
    400,
  );
  assert.equal(
    statusOf(() => call("PUT", "/pocs/999999999", { name: "x" })),
    404,
  );

  // 删除：回 deleted；再删 404。
  assert.deepEqual(call("DELETE", path), { deleted: created.id });
  assert.equal(
    statusOf(() => call("DELETE", path)),
    404,
  );
  assert.deepEqual(call("DELETE", `/pocs/${other.id}`), { deleted: other.id });
  assert.equal(seedCount(), 14);
});

test("统计：计数与列表对得上，分组键就是筛选值，演示里报走三元组索引", () => {
  resetMockPocs();
  const stats = call("GET", "/pocs/stats");
  assert.equal(isPocStats(stats), true);
  const all = call("GET", "/pocs?limit=200");
  assert.equal(stats.total, all.total);
  assert.equal(stats.enabled, all.pocs.filter((item) => item.enabled).length);
  assert.equal(stats.verified, all.pocs.filter((item) => item.verified).length);
  assert.equal(stats.with_cve, all.pocs.filter((item) => item.cve.length > 0).length);
  assert.equal(
    Object.values(stats.by_severity).reduce((a, b) => a + b, 0),
    all.total,
  );
  assert.equal(
    Object.values(stats.by_category).reduce((a, b) => a + b, 0),
    all.total,
  );
  assert.equal(stats.by_category[""], all.pocs.filter((item) => item.category === "").length);
  assert.equal(stats.search_index, "trigram");
  // 每个分组键拿去筛都筛得中。
  for (const [severity, count] of Object.entries(stats.by_severity)) {
    assert.equal(call("GET", `/pocs?severity=${encodeURIComponent(severity)}`).total, count);
  }
});

test("导入根目录：报出路径与在不在", () => {
  resetMockPocs();
  const roots = call("GET", "/pocs/import-roots");
  assert.deepEqual(pocImportRootsOf(roots), roots);
  assert.ok(roots.length >= 2);
  assert.ok(roots.some((item) => item.exists) && roots.some((item) => !item.exists));
});

test("上传导入：按文件新增，重复上传是更新；超过 2000 个文件 400", () => {
  resetMockPocs();
  const out = mockImportPocUpload(["log4j.yaml", "notes/gateway.md", "custom.json"]);
  assert.equal(out.inserted, 3);
  assert.equal(out.updated, 0);
  assert.equal(out.failed, 0);
  assert.deepEqual(out.errors, []);
  assert.deepEqual(out.formats, { nuclei: 1, markdown: 1, json: 1 });
  assert.equal(seedCount(), 17);
  const entry = call("GET", "/pocs?q=log4j.yaml");
  assert.equal(entry.pocs.length, 1);
  assert.equal(entry.pocs[0].source, "nuclei");
  assert.equal(entry.pocs[0].enabled, true);
  // 再传一遍：全部是更新，不多出条目；人工决定不被改掉。
  call("PATCH", `/pocs/${entry.pocs[0].id}`, { enabled: false });
  const again = mockImportPocUpload(["log4j.yaml", "notes/gateway.md"]);
  assert.equal(again.inserted, 0);
  assert.equal(again.updated, 2);
  assert.equal(seedCount(), 17);
  assert.equal(call("GET", `/pocs/${entry.pocs[0].id}`).enabled, false);
  assert.equal(
    statusOf(() => mockImportPocUpload([])),
    400,
  );
  assert.equal(
    statusOf(() => mockImportPocUpload(Array.from({ length: 2001 }, (_, i) => `f${i}.yaml`))),
    400,
  );
});

test("目录导入任务：根目录外 400，运行中再发起 409，轮询看得到进度，取消让出位置，结束的能删", () => {
  resetMockPocs();
  const [root, missing] = call("GET", "/pocs/import-roots");
  assert.equal(
    statusOf(() => call("POST", "/pocs/import-dir", {})),
    400,
  );
  assert.equal(
    statusOf(() => call("POST", "/pocs/import-dir", { path: "   " })),
    400,
  );
  assert.equal(
    statusOf(() => call("POST", "/pocs/import-dir", { path: "D:\\别的地方" })),
    400,
  );
  assert.equal(
    statusOf(() => call("POST", "/pocs/import-dir", { path: `${root.path}\\..\\secret` })),
    400,
  );
  // 根目录不存在：请求它也不行。
  assert.equal(
    statusOf(() => call("POST", "/pocs/import-dir", { path: missing.path })),
    400,
  );
  assert.deepEqual(call("GET", "/pocs/import-jobs").jobs, []);

  // 发起：立刻拿到进行中的任务。
  const job = call("POST", "/pocs/import-dir", { path: `${root.path}\\nuclei-templates` });
  assert.equal(job.state, "running");
  assert.match(job.id, /^poc-import-\d+$/);
  assert.equal(job.path, `${root.path}\\nuclei-templates`);
  assert.equal(job.scanned, 0);
  assert.equal(job.files, 0);
  assert.ok(Date.parse(job.started_at));
  assert.equal(job.finished_at, undefined);
  // 同一时间只跑一个。
  assert.equal(
    statusOf(() => call("POST", "/pocs/import-dir", { path: root.path })),
    409,
  );

  // 轮询推进度：看过的、解析的、新增的都在涨；单个任务与列表给的是同一份。
  const mid = call("GET", `/pocs/import-jobs/${job.id}`);
  assert.equal(mid.state, "running");
  assert.ok(mid.scanned > 0 && mid.files > 0 && mid.inserted > 0);
  assert.ok(mid.files <= mid.scanned);
  assert.ok(mid.current, "进行中应报出正在处理的文件");
  const listed = call("GET", "/pocs/import-jobs");
  assert.equal(listed.jobs.length, 1);
  assert.equal(listed.jobs[0].id, job.id);
  assert.equal(pocImportJobsOf(listed).length, 1);

  // 轮询到结束：done、有 finished_at、计数是最终的；库里的条目多出来了。
  let done;
  for (let i = 0; i < 20; i++) {
    done = call("GET", `/pocs/import-jobs/${job.id}`);
    if (done.state !== "running") break;
  }
  assert.equal(done.state, "done");
  assert.ok(done.finished_at);
  assert.equal(done.error, undefined);
  assert.equal(done.inserted, 96);
  assert.equal(done.updated, 8);
  assert.equal(done.failed, 3);
  assert.equal(done.files, done.inserted + done.updated + done.failed);
  assert.equal(done.truncated, false);
  assert.equal(done.errors.length, 3);
  assert.equal(seedCount(), 14 + 96);

  // 取消：在跑的任务立刻标已取消，之后可以再发起；已结束的任务能从列表删掉。
  const second = call("POST", "/pocs/import-dir", { path: root.path });
  assert.equal(second.state, "running");
  const cancelled = call("DELETE", `/pocs/import-jobs/${second.id}`);
  assert.equal(cancelled.state, "cancelled");
  assert.ok(cancelled.finished_at);
  assert.equal(
    statusOf(() => call("POST", "/pocs/import-dir", { path: root.path })),
    undefined,
  );
  // 取消了的任务不再前进。
  const after = call("GET", `/pocs/import-jobs/${second.id}`);
  assert.equal(after.state, "cancelled");
  assert.deepEqual(call("DELETE", `/pocs/import-jobs/${job.id}`), { deleted: job.id });
  assert.equal(
    statusOf(() => call("GET", `/pocs/import-jobs/${job.id}`)),
    404,
  );
  assert.equal(
    statusOf(() => call("DELETE", "/pocs/import-jobs/poc-import-9999")),
    404,
  );
});
