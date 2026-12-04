// 漏洞情报界面的纯函数层：CVSS / KEV / EPSS 的文案与配色、版本约束的人话写法、筛选条件的序列化、
// 表单与接口参数的互转、同步进度与阶段的文案、接口形状的防御性读取。无 React、无网络；node 测试直接加载。
//
// 库里的内容（描述、产品名、参考链接、KEV 的处置说明）都是从 NVD / CISA 取来的外部数据：这里不产生任何
// 按 HTML 解释的东西；参考链接只有 http(s) 才是链接。

import type {
  VulnIntelConstraint,
  VulnIntelCVE,
  VulnIntelCVEDetail,
  VulnIntelCVEListItem,
  VulnIntelLocalPoc,
  VulnIntelNVDProgress,
  VulnIntelRef,
  VulnIntelRule,
  VulnIntelSettings,
  VulnIntelSettingsInput,
  VulnIntelSort,
  VulnIntelSource,
  VulnIntelSourceState,
  VulnIntelStatus,
} from "@/lib/types";

import { pocRefHref } from "./poc-meta";

// 读接口给的值：数组可能来成 null，数字与字符串的类型未必对（演示模式的兜底回空对象）。
const listOf = <T>(value: unknown): T[] => (Array.isArray(value) ? (value as T[]) : []);
const num = (value: unknown, fallback = 0): number =>
  typeof value === "number" && Number.isFinite(value) ? value : fallback;
const text = (value: unknown): string => (typeof value === "string" ? value : "");

const intFormat = new Intl.NumberFormat("zh-CN");
const intText = (n: number): string => intFormat.format(n);

// ── 文案 ──────────────────────────────────────────────────────────────────────

export interface VulnIntelSeverityMeta {
  key: string;
  label: string;
  className: string;
}

const SEVERITY_META: Record<string, Omit<VulnIntelSeverityMeta, "key">> = {
  critical: { label: "严重", className: "border-red-500/40 text-red-700 dark:text-red-400" },
  high: { label: "高危", className: "border-orange-500/40 text-orange-700 dark:text-orange-400" },
  medium: { label: "中危", className: "border-amber-500/40 text-amber-700 dark:text-amber-400" },
  low: { label: "低危", className: "border-emerald-500/40 text-emerald-700 dark:text-emerald-400" },
  none: { label: "无", className: "" },
};

// CVSS v3.1 的分值带：0.1–3.9 低、4.0–6.9 中、7.0–8.9 高、9.0–10.0 严重。
function severityBand(score: number): string {
  if (score <= 0) return "";
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

/** 等级的标签与配色：NVD 给的定性等级优先，没有就按分值带推；认不出的等级原样显示、不上色；都没有是「未评分」。 */
export function vulnIntelSeverity(cve: Pick<VulnIntelCVE, "cvss_score" | "cvss_severity">): VulnIntelSeverityMeta {
  const given = (cve.cvss_severity ?? "").trim().toLowerCase();
  const key = Object.hasOwn(SEVERITY_META, given) ? given : severityBand(num(cve.cvss_score));
  if (key) return { key, ...SEVERITY_META[key] };
  return given ? { key: given, label: given, className: "" } : { key: "", label: "未评分", className: "" };
}

/** CVSS 分值：一位小数；没有分值是「—」。 */
export function vulnIntelCvssText(score: number | null | undefined): string {
  return typeof score === "number" && Number.isFinite(score) && score > 0 ? score.toFixed(1) : "—";
}

/** EPSS 是 0–1 的概率：写成百分比。很小的写「<0.01%」，没有的或超出范围的（坏数据）是「—」。 */
export function vulnIntelEpssText(score: number | null | undefined): string {
  if (typeof score !== "number" || !Number.isFinite(score) || score <= 0 || score > 1) return "—";
  const percent = score * 100;
  if (percent < 0.01) return "<0.01%";
  if (percent < 1) return `${percent.toFixed(2)}%`;
  return `${percent.toFixed(1)}%`;
}

// NVD 的 SSVC exploitation 判定（与 KEV 徽章是两个来源，文案上分开说）；none 不显示。
const SSVC_LABEL: Record<string, string> = { active: "SSVC 判定：在野利用", poc: "SSVC 判定：有 PoC" };

export function vulnIntelSsvcText(value: string | null | undefined): string {
  const key = (value ?? "").trim().toLowerCase();
  return Object.hasOwn(SSVC_LABEL, key) ? SSVC_LABEL[key] : "";
}

/** CISA KEV 的「已知被勒索软件利用」：只有 Known 才显示。 */
export function vulnIntelRansomwareText(value: string | null | undefined): string {
  return (value ?? "").trim().toLowerCase() === "known" ? "已知被勒索软件利用" : "";
}

export const VULNINTEL_SOURCE_LABEL: Record<VulnIntelSource, string> = { nvd: "NVD", kev: "CISA KEV", epss: "EPSS" };

// ── 版本约束 ──────────────────────────────────────────────────────────────────

// 与后端 vulnintel.DescribeRules 同一个写法：区间 "9.0.0 ≤ x < 9.0.31"、精确 "= 8.3.0"、任意 "*"；
// 写法认不出的给原文，连原文都没有的写「判不出」。
function ruleText(rule: VulnIntelRule): string {
  switch (rule.op) {
    case "any":
      return "*";
    case "exact":
      return `= ${rule.version ?? ""}`;
    case "range": {
      let s = "";
      if (rule.start) s += rule.start_incl ? ` ${rule.start} ≤` : ` ${rule.start} <`;
      s += " x";
      if (rule.end) s += rule.end_incl ? ` ≤ ${rule.end}` : ` < ${rule.end}`;
      return s.slice(1);
    }
    default: {
      const raw = rule.raw;
      return typeof raw === "string" && raw ? raw : "判不出";
    }
  }
}

/**
 * 一组版本约束写成一行；多条用「；」连，没有规则是空串。
 * affected 在接口里只在为 true 时出现（后端 omitempty）：没写就是明确不受影响，与后端的零值同一个意思。
 */
export function vulnIntelRulesText(rules: VulnIntelRule[] | null | undefined): string {
  return listOf<VulnIntelRule>(rules)
    .filter((rule) => rule && typeof rule === "object")
    .map((rule) => (rule.affected ? ruleText(rule) : `不受影响: ${ruleText(rule)}`))
    .join("；");
}

export interface VulnIntelProductRange {
  name: string;
  text: string;
  source: string;
}

/**
 * 详情里的「受影响产品」：每条约束写成「厂商 产品 → 版本范围」。同名同范围的只留一条（NVD 的 CPE 匹配与 CNA 的
 * affected 常常各给一份），按名字排；没有规则的丢掉。包生态的条目没有厂商，只显示产品名。
 */
export function vulnIntelRanges(constraints: VulnIntelConstraint[] | null | undefined): VulnIntelProductRange[] {
  const seen = new Set<string>();
  const out: VulnIntelProductRange[] = [];
  for (const c of listOf<VulnIntelConstraint>(constraints)) {
    if (!c || typeof c !== "object") continue;
    const name =
      [text(c.vendor_key).trim(), text(c.product_key).trim()].filter(Boolean).join(" ") || text(c.cpe_uri).trim();
    const range = vulnIntelRulesText(c.rules);
    if (!name || !range) continue;
    const key = `${name}\u0000${range}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ name, text: range, source: text(c.source) });
  }
  // 键名的先后用纯字符串比较，不随系统区域变。
  return out.sort((a, b) => compareText(a.name, b.name));
}

function compareText(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

// ── 列表的筛选条件 ────────────────────────────────────────────────────────────

// 与后端一致：列表不给 limit 时取 20 条，一次最多 200 条。
export const VULNINTEL_DEFAULT_LIMIT = 20;
export const VULNINTEL_MAX_LIMIT = 200;
export const VULNINTEL_SORTS: readonly VulnIntelSort[] = ["priority", "newest"];

export const VULNINTEL_SORT_LABEL: Record<VulnIntelSort, string> = {
  // 与后端的缺省排序同口径：KEV 在前，其次 CVSS，再次 EPSS。
  priority: "优先（KEV → CVSS → EPSS）",
  newest: "最新披露",
};

// CVSS 下拉的档位（分值下限）与「最近 N 天」的档位；空串是不限。
export const VULNINTEL_CVSS_STEPS: readonly string[] = ["4.0", "7.0", "9.0"];
export const VULNINTEL_DAYS_STEPS: readonly string[] = ["7", "30", "90", "365"];

export interface VulnIntelListQuery {
  /** 关键词：按空白切词，词间 AND；在描述 / KEV 名称 / CWE 里找，编号也是它（产品要用 product 筛） */
  q?: string;
  product?: string;
  kev?: boolean;
  min_cvss?: number;
  /** 最近 N 天披露的。 */
  days?: number;
  sort: VulnIntelSort;
  limit: number;
  offset: number;
}

/** 把筛选条件序列化成 GET /api/vulnintel/cves 的 query string：不限的项不发。 */
export function vulnIntelListParams(query: VulnIntelListQuery): URLSearchParams {
  const params = new URLSearchParams();
  const textParam = (key: string, value: string | undefined) => {
    const trimmed = (value ?? "").trim();
    if (trimmed) params.set(key, trimmed);
  };
  textParam("q", query.q);
  textParam("product", query.product);
  if (query.kev) params.set("kev", "1");
  if (typeof query.min_cvss === "number" && Number.isFinite(query.min_cvss)) {
    params.set("min_cvss", String(query.min_cvss));
  }
  if (typeof query.days === "number" && Number.isFinite(query.days) && query.days > 0) {
    params.set("days", String(Math.floor(query.days)));
  }
  params.set("sort", query.sort === "newest" ? "newest" : "priority");
  params.set("limit", String(pageNumber(query.limit, VULNINTEL_DEFAULT_LIMIT, VULNINTEL_MAX_LIMIT)));
  params.set("offset", String(pageNumber(query.offset, 0, Number.MAX_SAFE_INTEGER)));
  return params;
}

// 分页参数收拢成非负整数：不是正数就用默认值（offset 的默认值是 0，limit 的不是，所以默认值单独给）。
function pageNumber(value: number | undefined, fallback: number, max: number): number {
  const n = typeof value === "number" && Number.isFinite(value) ? Math.floor(value) : fallback;
  return Math.min(n <= 0 ? fallback : n, max);
}

// ── 筛选表单 ──────────────────────────────────────────────────────────────────

/** 页面筛选栏的表单值：minCvss / days 是 VULNINTEL_CVSS_STEPS / VULNINTEL_DAYS_STEPS 里的值，空串是不限。 */
export interface VulnIntelFilterForm {
  // 检索框里的原文：发请求前再去首尾空白（延迟 300 毫秒，不是每敲一个字发一次）。
  q: string;
  product: string;
  kevOnly: boolean;
  minCvss: string;
  days: string;
  sort: VulnIntelSort;
}

export const VULNINTEL_EMPTY_FILTERS: Readonly<VulnIntelFilterForm> = Object.freeze({
  q: "",
  product: "",
  kevOnly: false,
  minCvss: "",
  days: "",
  sort: "priority",
});

/** 生效中的筛选项个数（检索词与产品只剩空白不算；排序不算）：决定「清空筛选」显不显示。 */
export function vulnIntelActiveFilterCount(form: VulnIntelFilterForm): number {
  return [form.q.trim(), form.product.trim(), form.kevOnly ? "1" : "", form.minCvss, form.days].filter(Boolean).length;
}

/** 筛选表单 → 列表请求的参数。page 从 1 起。 */
export function vulnIntelListQuery(form: VulnIntelFilterForm, page: number, pageSize: number): VulnIntelListQuery {
  const minCvss = form.minCvss ? Number(form.minCvss) : undefined;
  const days = form.days ? Number(form.days) : undefined;
  return {
    q: form.q.trim() || undefined,
    product: form.product.trim() || undefined,
    kev: form.kevOnly || undefined,
    min_cvss: minCvss && Number.isFinite(minCvss) ? minCvss : undefined,
    days: days && Number.isFinite(days) ? days : undefined,
    sort: form.sort === "newest" ? "newest" : "priority",
    limit: pageSize,
    offset: Math.max(Math.floor(page) || 0, 0) <= 1 ? 0 : (Math.floor(page) - 1) * pageSize,
  };
}

// ── 同步状态 ──────────────────────────────────────────────────────────────────

/** 全量加载的进度百分比；没有总量（还没开始、或不是全量）是 -1，不画进度条。 */
export function vulnIntelProgressPercent(progress: VulnIntelNVDProgress | null | undefined): number {
  if (!progress) return -1;
  const total = num(progress.windows_total);
  if (total <= 0) return -1;
  return Math.min(100, Math.round((Math.max(num(progress.windows_done), 0) / total) * 100));
}

// 断点与状态里的时间都是 UTC 的整点：日期直接取 ISO 串的前 10 位，不看浏览器时区。
function isoDate(iso: unknown): string {
  const s = text(iso);
  return /^\d{4}-\d{2}-\d{2}/.test(s) ? s.slice(0, 10) : "";
}

/** 全量加载的一行说明：时间窗做到哪（取到哪一天）+ 已取条数。 */
export function vulnIntelProgressText(progress: VulnIntelNVDProgress | null | undefined): string {
  if (!progress) return "";
  const parts: string[] = [];
  const total = num(progress.windows_total);
  if (total > 0) {
    const reached = isoDate(progress.window_start);
    parts.push(
      `${intText(num(progress.windows_done))} / ${intText(total)} 个时间窗${reached ? `（取到 ${reached}）` : ""}`,
    );
  }
  const records = num(progress.records);
  if (records > 0) parts.push(`已取 ${intText(records)} 条、新入库 ${intText(num(progress.inserted))} 条`);
  return parts.join("，");
}

/**
 * 一个源在状态卡上的一行：NVD 区分全量加载中 / 没跑完等下一轮接着取 / 增量；KEV 与 EPSS 只有上次成功的时刻。
 * running / step 是引擎此刻的状态：只有正在跑的恰好是这一个源时才说「正在」。
 */
export function vulnIntelSourceText(
  source: VulnIntelSource,
  state: VulnIntelSourceState | null | undefined,
  running: boolean,
  step: string | null | undefined,
  timeText: (iso: string) => string,
): string {
  const active = running && step === source;
  const at = state?.last_success_at ? timeText(state.last_success_at) : "";
  const last = at ? `上次成功 ${at}` : "";
  if (source === "nvd" && state?.phase === "full_load") {
    const text = vulnIntelProgressText(state.progress);
    if (active) return `全量加载中：${text}`;
    return `全量加载未完成，下一轮从这里接着取${text ? `：${text}` : ""}`;
  }
  if (source === "nvd" && state?.phase === "incremental" && state.progress?.to) {
    // 增量的一轮没跑完：断点里带着这一轮的区间。
    const range = `${isoDate(state.progress.from)} → ${isoDate(state.progress.to)}`;
    return `增量同步未完成，下一轮从这里接着取（${range}）${last ? ` · ${last}` : ""}`;
  }
  if (source === "nvd" && state?.phase === "incremental") {
    return `${active ? "正在增量同步" : "增量同步"}${last ? ` · ${last}` : ""}`;
  }
  if (active) return last ? `正在同步 · ${last}` : "正在同步…";
  return last || "还没同步过";
}

// ── 不可信素材 ────────────────────────────────────────────────────────────────

export interface VulnIntelRefLink {
  url: string;
  // 只有 http(s) 才有：别的协议（javascript: / data: / file:）不生成链接，只当文字显示。
  href: string | null;
  tags: string[];
}

/** 参考链接：按链接去重；不是对象的条目丢掉。 */
export function vulnIntelRefLinks(refs: VulnIntelRef[] | null | undefined): VulnIntelRefLink[] {
  const seen = new Set<string>();
  const out: VulnIntelRefLink[] = [];
  for (const ref of listOf<VulnIntelRef>(refs)) {
    const url = ref && typeof ref === "object" ? text(ref.url).trim() : "";
    if (!url || seen.has(url)) continue;
    seen.add(url);
    out.push({
      url,
      href: pocRefHref(url),
      tags: listOf<unknown>(ref.tags).filter((tag): tag is string => typeof tag === "string"),
    });
  }
  return out;
}

/** 本地 PoC 的去处：PoC 库页面按 CVE 编号预填检索词。 */
export function vulnIntelPocLink(cve: string): string {
  return `/function/pocs?q=${encodeURIComponent(cve.trim())}`;
}

// ── 接口形状的防御性读取 ──────────────────────────────────────────────────────
// 演示模式的兜底会回空数组或空对象；接口给不全时当空列表，不让页面崩。

/** 时间按本地时区显示；没有的或认不出的是「—」。 */
export function vulnIntelTimeText(iso: string | null | undefined): string {
  return formatTime(iso, (at) => at.toLocaleString("zh-CN", { hour12: false }));
}

/** 只要日期（列表的「披露」列）。 */
export function vulnIntelDateText(iso: string | null | undefined): string {
  return formatTime(iso, (at) => at.toLocaleDateString("zh-CN"));
}

function formatTime(iso: string | null | undefined, format: (at: Date) => string): string {
  if (typeof iso !== "string" || !iso) return "—";
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? "—" : format(at);
}

function cveOf(item: Record<string, unknown>): VulnIntelCVE {
  return {
    ...(item as unknown as VulnIntelCVE),
    cvss_score: num(item.cvss_score),
    kev: item.kev === true,
    products: listOf<string>(item.products),
    cwe: listOf<string>(item.cwe),
    refs: listOf<VulnIntelRef>(item.refs),
    constraints: listOf<VulnIntelConstraint>(item.constraints),
  };
}

/** 列表接口的条目：没有编号的丢掉，数组与数字字段统一。 */
export function vulnIntelCveListOf(value: unknown): VulnIntelCVEListItem[] {
  const raw = (value as { items?: unknown } | null | undefined)?.items;
  return listOf<Partial<VulnIntelCVEListItem>>(raw)
    .filter((item) => item && typeof item === "object" && typeof item.id === "string" && item.id.trim() !== "")
    .map((item) => ({
      ...cveOf(item as unknown as Record<string, unknown>),
      local_pocs: Math.max(num(item.local_pocs), 0),
    }));
}

export function vulnIntelTotalOf(value: unknown): number {
  return num((value as { total?: unknown } | null | undefined)?.total);
}

/** 详情：没有编号的当没有这一条；本地 PoC 只留有编号与名称的。 */
export function vulnIntelCveDetailOf(value: unknown): VulnIntelCVEDetail | null {
  if (!value || typeof value !== "object") return null;
  const item = value as Partial<VulnIntelCVEDetail>;
  if (typeof item.id !== "string" || !item.id.trim()) return null;
  return {
    ...cveOf(item as unknown as Record<string, unknown>),
    local_pocs: listOf<Partial<VulnIntelLocalPoc>>(item.local_pocs)
      .filter((poc) => poc && typeof poc === "object" && typeof poc.id === "number" && typeof poc.name === "string")
      .map((poc) => ({ ...poc, severity: text(poc.severity), verified: poc.verified === true }) as VulnIntelLocalPoc),
  };
}

export function isVulnIntelStatus(value: unknown): value is VulnIntelStatus {
  if (typeof value !== "object" || value === null) return false;
  const v = value as { enabled?: unknown; running?: unknown; counts?: { total?: unknown }; sources?: unknown };
  return (
    typeof v.enabled === "boolean" &&
    typeof v.running === "boolean" &&
    typeof v.counts?.total === "number" &&
    Array.isArray(v.sources)
  );
}

export function vulnIntelSettingsOf(value: unknown): VulnIntelSettings | null {
  if (typeof value !== "object" || value === null) return null;
  const v = value as Partial<VulnIntelSettings>;
  // 提醒的两个设置是设置卡要用的：缺了任何一项都当没取到，不让卡片拿着 undefined 去保存。
  if (
    typeof v.enabled !== "boolean" ||
    typeof v.sync_interval_minutes !== "number" ||
    typeof v.nvd_api_key_set !== "boolean" ||
    typeof v.hints_enabled !== "boolean" ||
    typeof v.hint_min_cvss !== "number"
  ) {
    return null;
  }
  return {
    enabled: v.enabled,
    sync_interval_minutes: v.sync_interval_minutes,
    nvd_api_key_set: v.nvd_api_key_set,
    proxy: text(v.proxy),
    hints_enabled: v.hints_enabled,
    hint_min_cvss: v.hint_min_cvss,
  };
}

// ── 设置卡（系统设置页的「漏洞情报」卡）──────────────────────────────────────

/** 同步间隔能选的几档（分钟）；上下限与后端一致：10 分钟到 24 小时。 */
export const VULNINTEL_SYNC_INTERVAL_STEPS: readonly number[] = [10, 15, 30, 60, 180, 360, 720, 1440];
/** 提醒的 CVSS 阈值能选的几档；0 是「不限」（在野利用的与没有分的本来就不看分）。 */
export const VULNINTEL_HINT_CVSS_STEPS: readonly number[] = [0, 4, 7, 8, 9, 10];
export const VULNINTEL_DEFAULT_HINT_CVSS = 9;

/** 设置卡上的表单：比接口多一样——nvd_api_key 放的是管理员这次敲进去的 key（接口只说设没设；空 = 不改）。 */
export interface VulnIntelSettingsForm {
  enabled: boolean;
  sync_interval_minutes: number;
  nvd_api_key: string;
  proxy: string;
  hints_enabled: boolean;
  hint_min_cvss: number;
}

/** 同步间隔的人话：够一小时且是半小时的整数倍写小时（60 → 1 小时、90 → 1.5 小时），其余写分钟。 */
export function vulnIntelSyncIntervalText(minutes: number): string {
  if (minutes >= 60 && minutes % 30 === 0) {
    const hours = minutes / 60;
    return `${Number.isInteger(hours) ? hours : hours.toFixed(1)} 小时`;
  }
  return `${minutes} 分钟`;
}

/** CVSS 阈值的数字文案：一位小数；0（不限）不写成 0.0。 */
export function vulnIntelHintCvssText(value: number): string {
  return value === 0 ? "0" : value.toFixed(1);
}

/** CVSS 阈值每一档在下拉里的文案；不在档位表里的值（接口改的）只写分数。 */
export function vulnIntelHintCvssLabel(value: number): string {
  if (value === 0) return "不限（在野利用的与没有分的也提醒）";
  const notes: Record<string, string> = {
    "4.0": "中危起",
    "7.0": "高危起",
    "8.0": "高危起",
    "9.0": "严重，缺省",
    "10.0": "只提醒满分的",
  };
  const score = value.toFixed(1);
  const note = notes[score];
  return note ? `CVSS ${score} 起（${note}）` : `CVSS ${score} 起`;
}

/** 下拉的档位：固定几档；库里存的值不在档位表里时补进去（保持升序），免得显示成空白。 */
export function vulnIntelStepsWithCurrent(steps: readonly number[], current: number): number[] {
  if (!Number.isFinite(current) || steps.includes(current)) return [...steps];
  return [...steps, current].sort((a, b) => a - b);
}

export function vulnIntelSettingsForm(settings: VulnIntelSettings): VulnIntelSettingsForm {
  return {
    enabled: settings.enabled,
    sync_interval_minutes: settings.sync_interval_minutes,
    nvd_api_key: "",
    proxy: settings.proxy ?? "",
    hints_enabled: settings.hints_enabled,
    hint_min_cvss: settings.hint_min_cvss,
  };
}

/** 表单 → PUT 的请求体：只发改动过的字段。NVD 的 key 只在敲了东西时才发——空串在接口那头是「清掉」，
 *  清掉走卡片上单独的按钮；代理去掉首尾空白再比。 */
export function vulnIntelSettingsPatch(form: VulnIntelSettingsForm, saved: VulnIntelSettings): VulnIntelSettingsInput {
  const patch: VulnIntelSettingsInput = {};
  if (form.enabled !== saved.enabled) patch.enabled = form.enabled;
  if (form.sync_interval_minutes !== saved.sync_interval_minutes) {
    patch.sync_interval_minutes = form.sync_interval_minutes;
  }
  const proxy = form.proxy.trim();
  if (proxy !== (saved.proxy ?? "")) patch.proxy = proxy;
  const apiKey = form.nvd_api_key.trim();
  if (apiKey !== "") patch.nvd_api_key = apiKey;
  if (form.hints_enabled !== saved.hints_enabled) patch.hints_enabled = form.hints_enabled;
  if (form.hint_min_cvss !== saved.hint_min_cvss) patch.hint_min_cvss = form.hint_min_cvss;
  return patch;
}
