// 演示模式里漏洞情报接口（/api/vulnintel…）的 mock。
// 真实逻辑都在后端（vulnintel 包、db/vulnintel*.go、server/vulnintel_sync.go、server/vulnintel_cves.go）；这里只求
// 响应形状一致、错误码一致，「漏洞情报」页面在演示模式下能点通：条目是一份手写的演示数据（编号是真的，
// 描述、分值、EPSS、KEV 的日期都是示意，不是检索结果），设置与同步只存内存、不落盘。
//
// 不 import ../api：这个文件会经 handler 被 node 测试加载，而 api.ts 依赖浏览器与路径别名。

import type {
  VulnIntelCVE,
  VulnIntelCVEDetail,
  VulnIntelLocalPoc,
  VulnIntelNVDProgress,
  VulnIntelRule,
  VulnIntelSource,
  VulnIntelSourceState,
  VulnIntelStatus,
} from "../types";
import { MockHttpError } from "./delivery-engagement";

const badRequest = (message: string) => new MockHttpError(400, message);
const methodNotAllowed = () => new MockHttpError(405, "Method Not Allowed");

// 与后端一致。
const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 200;
const MAX_DAYS = 3650;
const MAX_QUERY_RUNES = 500;
const MIN_INTERVAL = 10;
const MAX_INTERVAL = 24 * 60;
const PROXY_SCHEMES = ["http:", "https:", "socks5:", "socks5h:"];

// ── 演示数据 ──────────────────────────────────────────────────────────────────

type PocRef = Omit<VulnIntelLocalPoc, "cve">;
type RefSpec = [url: string, tags?: string[]];
type RangeSpec = [source: string, vendor: string, product: string, rules: VulnIntelRule[]];

interface DemoCVE {
  id: string;
  // 披露时间：几天前（相对「现在」生成，演示里「最近 N 天」始终筛得中）。
  daysAgo: number;
  summary: string;
  cvss: number;
  vector: string;
  kevAdded?: string;
  kevDue?: string;
  kevName?: string;
  kevAction?: string;
  ransomware?: "Known" | "Unknown";
  epss?: number;
  ssvc?: "active" | "poc" | "none";
  cwe: string[];
  products: string[];
  refs: RefSpec[];
  ranges: RangeSpec[];
  // 本地 PoC：与 mock/pocs.ts 里的演示条目对应（那边停用的不列）。
  pocs: PocRef[];
}

const LOG4J_POC: PocRef = {
  id: 1,
  key: "nuclei:CVE-2021-44228",
  name: "Apache Log4j2 JNDI RCE",
  severity: "critical",
  verified: true,
};
const CONFLUENCE_POC: PocRef = {
  id: 2,
  key: "nuclei:CVE-2022-26134",
  name: "Confluence OGNL RCE 利用",
  severity: "critical",
  verified: true,
};
const FASTJSON_POC: PocRef = {
  id: 6,
  key: "xray:fastjson-autotype",
  name: "Fastjson 1.2.x 自动类型 RCE",
  severity: "critical",
  verified: false,
};

const nvdRef = (id: string): RefSpec => [
  `https://nvd.nist.gov/vuln/detail/${id}`,
  ["Third Party Advisory", "US Government Resource"],
];
const kevRef: RefSpec = ["https://www.cisa.gov/known-exploited-vulnerabilities-catalog", ["US Government Resource"]];

const range = (start: string, end: string, startIncl = true, endIncl = false): VulnIntelRule => ({
  affected: true,
  op: "range",
  start,
  start_incl: startIncl,
  end,
  end_incl: endIncl,
});
const exact = (version: string, affected = true): VulnIntelRule => ({ affected, op: "exact", version });
const ANY: VulnIntelRule = { affected: true, op: "any" };

const DEMO: DemoCVE[] = [
  {
    id: "CVE-2021-44228",
    daysAgo: 1500,
    summary:
      // biome-ignore lint/suspicious/noTemplateCurlyInString: 描述里的 ${jndi:} 是 Log4j 漏洞的写法，不是 JS 模板字符串。
      "Apache Log4j2 2.0-beta9 到 2.15.0（不含安全版本 2.12.2、2.12.3、2.3.1）的 JNDI 特性没有做防护：配置、日志消息、参数里带 ${jndi:} 的输入会触发远程类加载，可远程执行代码。",
    cvss: 10,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    kevAdded: "2021-12-10",
    kevDue: "2021-12-24",
    kevName: "Apache Log4j2 Remote Code Execution Vulnerability",
    kevAction: "Apply updates per vendor instructions.",
    ransomware: "Known",
    epss: 0.9743,
    ssvc: "active",
    cwe: ["CWE-502", "CWE-917"],
    products: ["apache log4j"],
    refs: [
      nvdRef("CVE-2021-44228"),
      ["https://logging.apache.org/log4j/2.x/security.html", ["Vendor Advisory"]],
      kevRef,
    ],
    ranges: [
      ["nvd", "apache", "log4j", [range("2.0-beta9", "2.12.2"), range("2.13.0", "2.15.0")]],
      ["cna", "apache", "log4j", [range("2.0-beta9", "2.15.0"), exact("2.12.2", false)]],
    ],
    pocs: [LOG4J_POC],
  },
  {
    id: "CVE-2021-45046",
    daysAgo: 1496,
    summary:
      "Apache Log4j 2.15.0 对 CVE-2021-44228 的修复不完整：某些非默认配置下攻击者仍能绕过 JNDI 访问限制，通过 crafted payload 造成拒绝服务。",
    cvss: 9,
    vector: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H",
    kevAdded: "2021-12-16",
    kevDue: "2021-12-30",
    kevName: "Apache Log4j2 2.15.0 JNDI Vulnerability",
    kevAction: "Apply updates per vendor instructions.",
    ransomware: "Known",
    epss: 0.9512,
    ssvc: "active",
    cwe: ["CWE-502", "CWE-917"],
    products: ["apache log4j"],
    refs: [
      nvdRef("CVE-2021-45046"),
      ["https://logging.apache.org/log4j/2.x/security.html", ["Vendor Advisory"]],
      kevRef,
    ],
    ranges: [["nvd", "apache", "log4j", [range("2.0-beta9", "2.16.0")]]],
    pocs: [LOG4J_POC],
  },
  {
    id: "CVE-2022-26134",
    daysAgo: 1300,
    summary:
      "Atlassian Confluence Server 与 Data Center 的 OGNL 注入：未认证的攻击者可在受影响实例上执行任意代码（网页模板注入）。",
    cvss: 9.8,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    kevAdded: "2022-06-02",
    kevDue: "2022-06-16",
    kevName: "Atlassian Confluence Server and Data Center OGNL Injection Vulnerability",
    kevAction: "Apply updates per vendor instructions.",
    ransomware: "Known",
    epss: 0.97991,
    ssvc: "active",
    cwe: ["CWE-917"],
    products: ["atlassian confluence"],
    refs: [
      nvdRef("CVE-2022-26134"),
      ["https://jira.atlassian.com/browse/CONFSERVER-79095", ["Vendor Advisory"]],
      kevRef,
    ],
    ranges: [["nvd", "atlassian", "confluence", [range("", "7.4.17"), range("7.5.0", "7.13.0")]]],
    pocs: [CONFLUENCE_POC],
  },
  {
    id: "CVE-2024-3400",
    daysAgo: 600,
    summary:
      "Palo Alto Networks PAN-OS 的 GlobalProtect 功能里未认证的操作系统命令注入：特制的 SecAOrient 请求头可让攻击者以 root 权限执行任意命令。",
    cvss: 10,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    kevAdded: "2024-04-12",
    kevDue: "2024-05-03",
    kevName: "Palo Alto Networks PAN-OS GlobalProtect OS Command Injection Vulnerability",
    kevAction: "Apply updates per vendor instructions.",
    ransomware: "Unknown",
    epss: 0.9601,
    ssvc: "active",
    cwe: ["CWE-77"],
    products: ["paloaltonetworks globalprotect", "paloaltonetworks pan-os"],
    refs: [
      nvdRef("CVE-2024-3400"),
      ["https://security.paloaltonetworks.com/CVE-2024-3400", ["Vendor Advisory"]],
      kevRef,
    ],
    ranges: [["nvd", "paloaltonetworks", "pan-os", [range("10.2.0", "10.2.9"), range("11.0.0", "11.0.3")]]],
    pocs: [],
  },
  {
    id: "CVE-2025-31324",
    daysAgo: 200,
    summary:
      "SAP NetWeaver Visual Composer Metadata Uploader 没有授权检查：未认证的攻击者可上传恶意可执行文件，造成远程代码执行。",
    cvss: 10,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    kevAdded: "2025-04-28",
    kevDue: "2025-05-19",
    kevName: "SAP NetWeaver Visual Composer Metadata Uploader Missing Authorization Vulnerability",
    kevAction: "Apply updates per vendor instructions.",
    ransomware: "Unknown",
    epss: 0.9402,
    ssvc: "active",
    cwe: ["CWE-862"],
    products: ["sap netweaver visual composer"],
    refs: [nvdRef("CVE-2025-31324"), ["https://me.sap.com/notes/3594142", ["Vendor Advisory"]], kevRef],
    ranges: [["cna", "sap", "netweaver visual composer", [{ affected: true, op: "unknown", raw: "VC 7.50" }]]],
    pocs: [],
  },
  {
    id: "CVE-2024-3094",
    daysAgo: 600,
    summary:
      "XZ Utils 5.6.0 与 5.6.1 的 liblzma 里被植入后门：恶意构建脚本在构建时注入代码，sshd 经 systemd 间接加载 liblzma 后，特定的 SSH 认证请求可绕过认证执行任意命令。",
    cvss: 10,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
    kevAdded: "2024-03-29",
    kevDue: "2024-04-19",
    kevName: "XZ Utils backdoor",
    kevAction: "Apply updates per vendor instructions.",
    ransomware: "Unknown",
    epss: 0.0104,
    ssvc: "poc",
    cwe: ["CWE-506"],
    products: ["xz xz-utils"],
    refs: [nvdRef("CVE-2024-3094"), ["https://openwall.com/lists/oss-security/2024/03/29/4", ["Mailing List"]], kevRef],
    ranges: [["cna", "tukaani", "xz", [range("5.6.0", "5.6.2")]]],
    pocs: [],
  },
  {
    id: "CVE-2023-44487",
    daysAgo: 900,
    summary:
      "HTTP/2 协议的快速重置攻击：客户端反复建立大量流并立即重置，耗尽服务端资源，造成拒绝服务（不需要大带宽）。",
    cvss: 7.5,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
    kevAdded: "2023-10-10",
    kevDue: "2023-10-31",
    kevName: "HTTP/2 Rapid Reset Attack",
    kevAction: "Apply updates per vendor instructions.",
    ransomware: "Unknown",
    epss: 0.0705,
    ssvc: "active",
    cwe: ["CWE-400"],
    products: ["netflix envoy", "cloudflare cloudflared", "apache http server", "nginx nginx"],
    refs: [
      nvdRef("CVE-2023-44487"),
      [
        "https://cloud.google.com/blog/products/identity-security/google-cloud-mitigates-rapid-reset-http2-dos-attack",
        ["Third Party Advisory"],
      ],
      kevRef,
    ],
    ranges: [
      ["nvd", "apache", "http server", [ANY]],
      ["nvd", "nginx", "nginx", [range("1.25.0", "1.25.3")]],
    ],
    pocs: [],
  },
  {
    id: "CVE-2022-25845",
    daysAgo: 1400,
    summary: "Alibaba Fastjson 1.2.83 之前的 autoType 没有关严：攻击者可借 @type 指到危险的类，造成远程代码执行。",
    cvss: 9.8,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    epss: 0.7603,
    ssvc: "poc",
    cwe: ["CWE-502"],
    products: ["alibaba fastjson"],
    refs: [nvdRef("CVE-2022-25845"), ["https://github.com/alibaba/fastjson/issues/4437", ["Issue Tracking"]]],
    ranges: [["nvd", "alibaba", "fastjson", [range("1.2.0", "1.2.83")]]],
    pocs: [FASTJSON_POC],
  },
  {
    id: "CVE-2026-11001",
    daysAgo: 2,
    summary: "演示条目（虚构）：某型号路由器的管理接口没有鉴权，未认证的攻击者可读取配置文件里的凭据。",
    cvss: 9.1,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    epss: 0.0012,
    ssvc: "poc",
    cwe: ["CWE-306", "CWE-522"],
    products: ["fictional-vendor fictional-router"],
    refs: [nvdRef("CVE-2026-11001"), ["https://example.invalid/advisory/11001", ["Vendor Advisory"]]],
    ranges: [["nvd", "fictional-vendor", "fictional-router", [range("1.0.0", "2.4.1")]]],
    pocs: [],
  },
  {
    id: "CVE-2026-11002",
    daysAgo: 6,
    summary: "演示条目（虚构）：某内容管理系统的订单查询参数拼进 SQL，未认证即可union 注入读取整库。",
    cvss: 8.6,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N",
    epss: 0.0008,
    ssvc: "none",
    cwe: ["CWE-89"],
    products: ["fictional-vendor fictional-cms"],
    refs: [nvdRef("CVE-2026-11002")],
    ranges: [["cna", "fictional-vendor", "fictional-cms", [range("3.0", "3.8.4")]]],
    pocs: [],
  },
  {
    id: "CVE-2026-11003",
    daysAgo: 20,
    summary: "演示条目（虚构）：某门户的工单接口只按编号取数、不校验属主，登录用户可以越权读取他人的工单。",
    cvss: 6.5,
    vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
    epss: 0.0002,
    ssvc: "none",
    cwe: ["CWE-639"],
    products: ["fictional-vendor fictional-portal"],
    refs: [nvdRef("CVE-2026-11003")],
    ranges: [["cna", "fictional-vendor", "fictional-portal", [range("", "5.2.0", true, true)]]],
    pocs: [],
  },
  {
    id: "CVE-2026-11004",
    daysAgo: 45,
    summary: "演示条目（虚构）：某服务的错误页把内部路径、数据库版本和堆栈原样返回给访问者。",
    cvss: 5.3,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
    ssvc: "none",
    cwe: ["CWE-209"],
    products: ["fictional-vendor fictional-service"],
    refs: [nvdRef("CVE-2026-11004")],
    ranges: [
      ["cna", "fictional-vendor", "fictional-service", [{ affected: true, op: "unknown", raw: "all versions" }]],
    ],
    pocs: [],
  },
  {
    id: "CVE-2016-4437",
    daysAgo: 3500,
    summary:
      "Apache Shiro 1.2.4 及之前版本的 rememberMe Cookie 用默认的 AES 密钥：攻击者可构造反序列化 payload，未认证即可执行代码。",
    cvss: 9.8,
    vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    kevAdded: "2022-05-04",
    kevDue: "2022-05-25",
    kevName: "Apache Shiro Deserialization Vulnerability",
    kevAction: "Apply updates per vendor instructions.",
    ransomware: "Known",
    epss: 0.9007,
    ssvc: "active",
    cwe: ["CWE-502"],
    products: ["apache shiro"],
    refs: [nvdRef("CVE-2016-4437"), kevRef],
    ranges: [["nvd", "apache", "shiro", [range("", "1.2.5", true, true)]]],
    // PoC 库的演示数据里 Shiro 那条是停用的：停用的不算。
    pocs: [],
  },
];

// ── 内存里的状态 ──────────────────────────────────────────────────────────────

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const STEPS: readonly VulnIntelSource[] = ["nvd", "kev", "epss"];
// 「立即同步」之后几次读状态算在跑：每次读状态前进一步（NVD → KEV → EPSS）。
const RUN_TICKS = STEPS.length;

interface MockVulnIntelState {
  cves: VulnIntelCVE[];
  // 本地 PoC，按 CVE 编号（大写）。
  pocs: Map<string, VulnIntelLocalPoc[]>;
  enabled: boolean;
  intervalMin: number;
  // 只存内存；对外只说设没设。
  apiKey: string;
  proxy: string;
  // 提醒的开关与 CVSS 阈值（同步一轮之后给相关任务排的提醒）。
  hintsEnabled: boolean;
  hintMinCVSS: number;
  running: boolean;
  ticksLeft: number;
  startedAt?: string;
  // NVD 的全量加载做完没有：没做完时库里的条数是加载到一半的数。
  loaded: boolean;
  sources: Record<VulnIntelSource, VulnIntelSourceState>;
}

let state: MockVulnIntelState | null = null;

const iso = (msAgo: number): string => new Date(Date.now() - msAgo).toISOString();

// NVD 的定性等级：按 v3.1 的分值带给（演示数据都在 5 分以上）。
function severityName(score: number): string {
  if (score >= 9) return "CRITICAL";
  if (score >= 7) return "HIGH";
  return "MEDIUM";
}

function buildState(fullLoad: boolean): MockVulnIntelState {
  const pocs = new Map<string, VulnIntelLocalPoc[]>();
  const cves = DEMO.map((d): VulnIntelCVE => {
    pocs.set(
      d.id,
      d.pocs.map((poc) => ({ ...poc, cve: d.id })),
    );
    const published = iso(d.daysAgo * DAY);
    return {
      id: d.id,
      published_at: published,
      last_modified_at: iso(Math.max(d.daysAgo - 3, 0) * DAY + 5 * HOUR),
      status: "Analyzed",
      summary: d.summary,
      cvss_score: d.cvss,
      cvss_severity: severityName(d.cvss),
      cvss_vector: d.vector,
      cwe: d.cwe,
      kev: d.kevAdded !== undefined,
      kev_added: d.kevAdded,
      kev_due: d.kevDue,
      kev_name: d.kevName,
      kev_required_action: d.kevAction,
      kev_ransomware: d.ransomware,
      epss: d.epss,
      ssvc_exploitation: d.ssvc,
      has_exploit_ref: d.kevAdded !== undefined || (d.epss ?? 0) > 0.5,
      first_seen_at: published,
      products: d.products,
      refs: d.refs.map(([url, tags]) => ({ url, tags })),
      constraints: d.ranges.map(([source, vendor, product, rules]) => ({
        source,
        vendor_key: vendor,
        product_key: product,
        cpe_uri: source === "nvd" ? `cpe:2.3:a:${vendor}:${product}` : undefined,
        rules,
      })),
    };
  });
  const progress: VulnIntelNVDProgress | undefined = fullLoad
    ? {
        mode: "full",
        index: 0,
        windows_done: 12,
        windows_total: 82,
        pages: 33,
        records: 63783,
        inserted: 63000,
        window_start: "2016-03-01T00:00:00Z",
      }
    : undefined;
  return {
    cves,
    pocs,
    enabled: true,
    intervalMin: 30,
    apiKey: "",
    proxy: "",
    hintsEnabled: true,
    hintMinCVSS: 9,
    running: false,
    ticksLeft: 0,
    loaded: !fullLoad,
    sources: {
      nvd: fullLoad
        ? { source: "nvd", phase: "full_load", progress }
        : { source: "nvd", phase: "incremental", last_success_at: iso(20 * 60_000) },
      kev: fullLoad
        ? { source: "kev", phase: "idle" }
        : { source: "kev", phase: "idle", last_success_at: iso(2 * HOUR) },
      epss: fullLoad
        ? { source: "epss", phase: "idle" }
        : { source: "epss", phase: "idle", last_success_at: iso(5 * HOUR) },
    },
  };
}

/** 回到初始状态。fullLoad：演示「NVD 全量加载到一半」的样子。 */
export function resetMockVulnIntel(options: { fullLoad?: boolean } = {}): void {
  state = buildState(options.fullLoad === true);
}

function ensure(): MockVulnIntelState {
  if (!state) resetMockVulnIntel();
  return state as MockVulnIntelState;
}

// ── 同步 ──────────────────────────────────────────────────────────────────────

function startRun(s: MockVulnIntelState): void {
  s.running = true;
  s.ticksLeft = RUN_TICKS;
  s.startedAt = iso(0);
}

function stopRun(s: MockVulnIntelState): void {
  s.running = false;
  s.ticksLeft = 0;
  s.startedAt = undefined;
}

function stepOf(s: MockVulnIntelState): VulnIntelSource {
  return STEPS[RUN_TICKS - s.ticksLeft] ?? STEPS[STEPS.length - 1];
}

// 读过一次状态之后前进一步；三步都做完这一轮就结束，三个源各记一次成功。
function advance(s: MockVulnIntelState): void {
  if (!s.running) return;
  const nvd = s.sources.nvd;
  if (stepOf(s) === "nvd" && nvd.phase === "full_load" && nvd.progress) nvd.progress.windows_done += 1;
  s.ticksLeft -= 1;
  if (s.ticksLeft > 0) return;
  const at = iso(0);
  for (const source of STEPS) {
    const st = s.sources[source];
    st.last_success_at = at;
    delete st.last_error;
    if (source === "nvd") {
      st.phase = "incremental";
      st.progress = undefined;
    } else {
      st.phase = "idle";
    }
  }
  s.loaded = true;
  stopRun(s);
}

function statusView(s: MockVulnIntelState): VulnIntelStatus {
  const running = s.running;
  return {
    enabled: s.enabled,
    running,
    ...(running ? { step: stepOf(s), round_started_at: s.startedAt } : {}),
    sync_interval_minutes: s.intervalMin,
    nvd_api_key_set: s.apiKey !== "",
    proxy: s.proxy,
    hints_enabled: s.hintsEnabled,
    hint_min_cvss: s.hintMinCVSS,
    counts: {
      total: s.loaded ? s.cves.length : 63783,
      kev: s.loaded ? s.cves.filter((c) => c.kev).length : 107,
      epss_rows: s.loaded ? 250000 : 0,
      ...(s.sources.epss.last_success_at ? { epss_at: s.sources.epss.last_success_at } : {}),
      search_index: "trigram",
    },
    // 与后端同一个顺序。
    sources: [s.sources.epss, s.sources.kev, s.sources.nvd].map((st) => structuredClone(st)),
  };
}

function settingsView(s: MockVulnIntelState) {
  return {
    enabled: s.enabled,
    sync_interval_minutes: s.intervalMin,
    nvd_api_key_set: s.apiKey !== "",
    proxy: s.proxy,
    hints_enabled: s.hintsEnabled,
    hint_min_cvss: s.hintMinCVSS,
  };
}

function isProxyURL(raw: string): boolean {
  try {
    const u = new URL(raw);
    return u.host !== "" && PROXY_SCHEMES.includes(u.protocol);
  } catch {
    return false;
  }
}

// 只改带了的那几项；全部校验过了才落（后端是一事务写入）。改设置会把同步循环踢醒：开着就立刻跑一轮，关掉就在跑的也停。
function putSettings(s: MockVulnIntelState, b: Record<string, unknown>): unknown {
  const optional = (key: string, type: "boolean" | "string"): boolean => {
    const v = b[key];
    return v === undefined || typeof v === type;
  };
  const minutes = b.sync_interval_minutes;
  const minCVSS = b.hint_min_cvss;
  if (
    !optional("enabled", "boolean") ||
    !optional("nvd_api_key", "string") ||
    !optional("proxy", "string") ||
    !optional("hints_enabled", "boolean") ||
    (minutes !== undefined && (typeof minutes !== "number" || !Number.isInteger(minutes))) ||
    (minCVSS !== undefined && typeof minCVSS !== "number")
  ) {
    throw badRequest("请求格式错误");
  }
  if (minutes !== undefined && (minutes < MIN_INTERVAL || minutes > MAX_INTERVAL)) {
    throw badRequest(`同步间隔要在 ${MIN_INTERVAL} 到 ${MAX_INTERVAL} 分钟之间`);
  }
  if (minCVSS !== undefined && (minCVSS < 0 || minCVSS > 10)) {
    throw badRequest("提醒的 CVSS 阈值要在 0–10 之间");
  }
  const proxy = typeof b.proxy === "string" ? b.proxy.trim() : undefined;
  if (proxy !== undefined && proxy !== "" && !isProxyURL(proxy)) {
    throw badRequest("代理地址不合法（只认 http / https / socks5 / socks5h，且要带主机）");
  }
  if (typeof b.enabled === "boolean") s.enabled = b.enabled;
  if (minutes !== undefined) s.intervalMin = minutes as number;
  if (typeof b.nvd_api_key === "string") s.apiKey = b.nvd_api_key.trim();
  if (proxy !== undefined) s.proxy = proxy;
  if (typeof b.hints_enabled === "boolean") s.hintsEnabled = b.hints_enabled;
  if (minCVSS !== undefined) s.hintMinCVSS = minCVSS;
  if (!s.enabled) stopRun(s);
  else if (!s.running) startRun(s);
  return settingsView(s);
}

// ── 检索 ──────────────────────────────────────────────────────────────────────

function paramInt(q: URLSearchParams, name: string, fallback: number): number {
  const raw = q.get(name) ?? "";
  if (raw === "") return fallback;
  if (!/^\d+$/.test(raw)) throw badRequest(`${name}"${raw}" 不是非负整数`);
  return Number(raw);
}

interface Filter {
  q: string;
  id: string;
  product: string;
  kev: boolean;
  minCvss: number;
  days: number;
  // 解析完了只会是 priority 或 newest；中间态可能是空串（缺省）。
  sort: string;
  limit: number;
  offset: number;
}

function parseFilter(q: URLSearchParams): Filter {
  const f: Filter = {
    q: (q.get("q") ?? "").trim(),
    id: (q.get("cve") ?? "").trim(),
    product: (q.get("product") ?? "").trim(),
    kev: false,
    minCvss: 0,
    days: 0,
    sort: "priority",
    limit: paramInt(q, "limit", DEFAULT_LIMIT),
    offset: paramInt(q, "offset", 0),
  };
  const kev = (q.get("kev") ?? "").trim().toLowerCase();
  if (kev === "1" || kev === "true") f.kev = true;
  else if (kev !== "" && kev !== "0" && kev !== "false") throw badRequest("kev 只认 1 / 0 / true / false");
  const cvss = (q.get("min_cvss") ?? "").trim();
  if (cvss !== "") {
    const n = Number(cvss);
    if (Number.isNaN(n)) throw badRequest(`min_cvss "${cvss}" 不是数字`);
    f.minCvss = n;
  }
  const days = (q.get("days") ?? "").trim();
  if (days !== "") {
    if (!/^-?\d+$/.test(days)) throw badRequest(`days "${days}" 不是整数`);
    f.days = Number(days);
  }
  f.sort = (q.get("sort") ?? "").trim().toLowerCase();
  // 范围越界的由库层判（同样是 400）。
  if (f.sort !== "" && f.sort !== "priority" && f.sort !== "newest") {
    throw badRequest(`排序 "${f.sort}" 不认识（priority 或 newest）`);
  }
  if (f.minCvss < 0 || f.minCvss > 10) throw badRequest("CVSS 下限要在 0–10 之间");
  if (f.days < 0 || f.days > MAX_DAYS) throw badRequest(`天数要在 1–${MAX_DAYS} 之间`);
  if (Array.from(f.q).length > MAX_QUERY_RUNES) throw badRequest(`检索词超过 ${MAX_QUERY_RUNES} 个字符`);
  if (f.id && !/^[A-Za-z0-9-]{1,40}$/.test(f.id)) throw badRequest("CVE 编号里只能有字母、数字和连字符");
  f.limit = Math.min(f.limit <= 0 ? DEFAULT_LIMIT : f.limit, MAX_LIMIT);
  if (f.sort === "") f.sort = "priority";
  return f;
}

const tokens = (s: string): string[] =>
  s
    .toLowerCase()
    .split(/[\s:]+/)
    .filter(Boolean);
const isSubset = (sub: string[], sup: string[]): boolean => sub.every((t) => sup.includes(t));

// 与后端 cveWhere 同一个口径：条件之间是「且」；关键词的每个词都要出现（AND），不分大小写，通配符当普通字符。
function matches(c: VulnIntelCVE, f: Filter, now: number): boolean {
  // 检索列是编号、描述、KEV 的名字与 CWE（与 search_text 同一列）。
  const haystack = [c.id, c.summary ?? "", c.kev_name ?? "", ...(c.cwe ?? [])].join(" ").toLowerCase();
  if (!tokens(f.q).every((t) => haystack.includes(t))) return false;
  if (f.id) {
    const id = c.id.toLowerCase();
    const want = f.id.toLowerCase();
    const hit = /^cve-\d{4}-\d{4,}$/.test(want) ? id === want : id.includes(want);
    if (!hit) return false;
  }
  if (f.product) {
    // 产品键的词元子集判：tomcat 找得出 apache tomcat，反过来也算。
    const want = tokens(f.product);
    if (!(c.products ?? []).some((p) => isSubset(want, tokens(p)) || isSubset(tokens(p), want))) return false;
  }
  if (f.kev && !c.kev) return false;
  if (f.minCvss > 0 && c.cvss_score < f.minCvss) return false;
  if (f.days > 0 && Date.parse(c.published_at) < now - f.days * DAY) return false;
  return true;
}

// 先看哪个：KEV 在前，其次 CVSS 高的，再其次 EPSS 高的，最后按编号。
function byPriority(a: VulnIntelCVE, b: VulnIntelCVE): number {
  return (
    Number(b.kev) - Number(a.kev) ||
    b.cvss_score - a.cvss_score ||
    (b.epss ?? 0) - (a.epss ?? 0) ||
    compareText(a.id, b.id)
  );
}

// 键名的先后用纯字符串比较，不随系统区域变。
function compareText(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

function listResponse(s: MockVulnIntelState, q: URLSearchParams): unknown {
  const f = parseFilter(q);
  const now = Date.now();
  const hits = s.cves.filter((c) => matches(c, f, now));
  if (f.sort === "newest")
    hits.sort((a, b) => Date.parse(b.published_at) - Date.parse(a.published_at) || byPriority(a, b));
  else hits.sort(byPriority);
  const items = hits.slice(f.offset, f.offset + f.limit).map((c) => ({
    // 列表不带参考链接、版本约束与 KEV 的处置细节：详情才带。
    id: c.id,
    published_at: c.published_at,
    last_modified_at: c.last_modified_at,
    status: c.status,
    summary: c.summary,
    cvss_score: c.cvss_score,
    cvss_severity: c.cvss_severity,
    cvss_vector: c.cvss_vector,
    cwe: c.cwe,
    kev: c.kev,
    kev_added: c.kev_added,
    epss: c.epss,
    ssvc_exploitation: c.ssvc_exploitation,
    has_exploit_ref: c.has_exploit_ref,
    first_seen_at: c.first_seen_at,
    products: c.products,
    local_pocs: s.pocs.get(c.id)?.length ?? 0,
  }));
  return { items, total: hits.length };
}

function detail(s: MockVulnIntelState, raw: string): VulnIntelCVEDetail {
  const id = raw.trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(id)) throw badRequest("CVE 编号要写全，如 CVE-2024-3400");
  const cve = s.cves.find((c) => c.id === id);
  if (!cve) throw new MockHttpError(404, "离线漏洞库里没有这条");
  return { ...structuredClone(cve), local_pocs: s.pocs.get(id) ?? [] };
}

// ── 路由 ──────────────────────────────────────────────────────────────────────

/**
 * /api/vulnintel… 的全部路由，由 handler 在 seg[0] === "vulnintel" 时转来（m 是方法，seg 是切好的路径段，q 是 query，b 是请求体）。
 * 回包的形状与状态码照后端的 server/vulnintel_sync.go、server/vulnintel_cves.go。
 */
export function mockVulnIntelRoute(m: string, seg: string[], q: URLSearchParams, b: Record<string, unknown>): unknown {
  const s = ensure();
  const method = m.toUpperCase();
  const only = (allowed: string) => {
    if (method !== allowed) throw methodNotAllowed();
  };

  // seg[0] 是 "vulnintel"（与 mockPocsRoute 同样：handler 把整条路径的各段都传进来）。
  if (seg.length === 2) {
    if (seg[1] === "status") {
      only("GET");
      const view = statusView(s);
      advance(s);
      return view;
    }
    if (seg[1] === "sync") {
      only("POST");
      if (!s.enabled) throw new MockHttpError(409, "漏洞情报已停用，先在设置里打开");
      if (s.running) throw new MockHttpError(409, "正在同步，等这一轮结束再看");
      startRun(s);
      return { started: true };
    }
    if (seg[1] === "settings") {
      if (method === "GET") return settingsView(s);
      only("PUT");
      return putSettings(s, b);
    }
  }
  if (seg[1] === "cves") {
    if (seg.length === 2) {
      only("GET");
      return listResponse(s, q);
    }
    if (seg.length === 3) {
      only("GET");
      return detail(s, seg[2] ?? "");
    }
  }
  throw methodNotAllowed();
}
