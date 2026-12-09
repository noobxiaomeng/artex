// PoC 库界面的纯函数层：类别 / 等级的文案与配色、筛选条件的序列化、表单与接口载荷的互转、
// 导入结果与任务的文案、接口形状的防御性读取。无 React、无网络；node 测试直接加载。
//
// 条目的内容、描述、参考链接都是导入来的不可信素材：这里不产生任何按 HTML 解释的东西。

import type { UITranslate } from "@/i18n/use-ui-translation";
import type {
  Poc,
  PocCategory,
  PocImportJob,
  PocImportOutcome,
  PocImportRoot,
  PocImportState,
  PocInput,
  PocStats,
} from "@/lib/types";

// ── 文案 ──────────────────────────────────────────────────────────────────────

export const POC_CATEGORIES: readonly PocCategory[] = ["recon", "verify", "exploit"];

/** 类别在界面上的叫法；空串是「未分类」。 */
export const POC_CATEGORY_LABEL: Record<PocCategory, string> = {
  "": "未分类",
  recon: "信息收集",
  verify: "验证",
  exploit: "利用",
};

export function isPocCategory(value: unknown): value is PocCategory {
  return value === "" || (typeof value === "string" && (POC_CATEGORIES as readonly string[]).includes(value));
}

/** 类别在界面上的叫法：不分大小写；认不出的当未分类显示（后端只认这三个值，这里是兜底）。 */
export function pocCategoryLabel(category: string | null | undefined): string {
  const key = (category ?? "").trim().toLowerCase();
  return isPocCategory(key) ? POC_CATEGORY_LABEL[key] : POC_CATEGORY_LABEL[""];
}

export function pocCategoryDisplay(category: string | null | undefined, ui: UITranslate): string {
  const key = (category ?? "").trim().toLowerCase();
  if (key === "recon") return ui("poc.categoryRecon");
  if (key === "verify") return ui("poc.categoryVerify");
  if (key === "exploit") return ui("poc.categoryExploit");
  return ui("poc.categoryUnclassified");
}

/** Agent 在对话里经 add_poc 存进来的条目，来源记成这个值；一律未验证，直到管理员标已验证。 */
export const POC_SOURCE_CONVERSATION = "conversation";

/**
 * 条目要不要在界面上显式标「未验证」：只有对话入库且还没人工验证的才标。导入的条目默认也都未验证，
 * 条条都标就成了噪音——它们没有「已验证」徽章，本身就是未验证。
 */
export function pocNeedsReview(poc: Pick<Poc, "source" | "verified">): boolean {
  return !poc.verified && poc.source === POC_SOURCE_CONVERSATION;
}

export interface SeverityMeta {
  key: string;
  label: string;
  className: string;
}

const SEVERITY_META: Record<string, Omit<SeverityMeta, "key">> = {
  critical: { label: "严重", className: "border-red-500/40 text-red-700 dark:text-red-400" },
  high: { label: "高危", className: "border-orange-500/40 text-orange-700 dark:text-orange-400" },
  medium: { label: "中危", className: "border-amber-500/40 text-amber-700 dark:text-amber-400" },
  low: { label: "低危", className: "border-emerald-500/40 text-emerald-700 dark:text-emerald-400" },
  info: { label: "信息", className: "border-sky-500/40 text-sky-700 dark:text-sky-400" },
};

/** 等级的标签与配色。空值是「未标注」；认不出的等级不丢弃，原样当标签、不上色。 */
export function pocSeverity(severity: string | null | undefined): SeverityMeta {
  const key = (severity ?? "").trim().toLowerCase();
  const meta = SEVERITY_META[key];
  if (meta) return { key, ...meta };
  return key ? { key, label: key, className: "" } : { key: "", label: "未标注", className: "" };
}

export function pocSeverityDisplay(severity: string | null | undefined, ui: UITranslate): SeverityMeta {
  const meta = pocSeverity(severity);
  const keys: Record<string, string> = {
    critical: "fixed.critical",
    high: "fixed.high",
    medium: "fixed.medium",
    low: "fixed.low",
    info: "poc.severityInfo",
  };
  if (meta.key in keys) return { ...meta, label: ui(keys[meta.key]) };
  if (!meta.key) return { ...meta, label: ui("poc.unlabeled") };
  return meta;
}

export const POC_JOB_STATE_LABEL: Record<PocImportState, string> = {
  running: "进行中",
  done: "已完成",
  cancelled: "已取消",
  failed: "失败",
};

export const POC_JOB_STATE_CLASS: Record<PocImportState, string> = {
  running: "border-sky-500/40 text-sky-700 dark:text-sky-400",
  done: "border-emerald-500/40 text-emerald-700 dark:text-emerald-400",
  cancelled: "",
  failed: "border-red-500/40 text-red-700 dark:text-red-400",
};

/** 检索索引的状态：三元组索引 / 全表扫。不认识的值按没装上说——宁可让人以为慢。 */
export function pocSearchIndexText(index: unknown): string {
  return index === "trigram" ? "三元组索引" : "全表扫描";
}

// ── 列表的筛选条件 ────────────────────────────────────────────────────────────

export interface PocListQuery {
  /** 检索词：按空白切词，词间 AND；在名称 / 产品 / 类型 / 描述 / 正文 / CVE / 标签 / 参考链接里找 */
  q?: string;
  // 下面四项都是三态：不给是不限；空串是「只要没写这一项的 / 未分类的」（后端按参数带没带区分）。
  severity?: string;
  vuln_type?: string;
  source?: string;
  category?: PocCategory;
  /** 不给是不限。 */
  enabled?: boolean;
  limit: number;
  offset: number;
}

// 与后端一致：列表不给 limit 时取 20 条，一次最多 200 条。
const POC_DEFAULT_LIMIT = 20;
const POC_MAX_LIMIT = 200;

/** 把筛选条件序列化成 GET /api/pocs 的 query string。 */
export function pocListParams(query: PocListQuery): URLSearchParams {
  const params = new URLSearchParams();
  const text = (key: string, value: string | undefined) => {
    const trimmed = (value ?? "").trim();
    if (trimmed) params.set(key, trimmed);
  };
  // 三态的项：给了就一定发（空值也发），后端按「参数带没带」区分不限与未标注。
  const term = (key: string, value: string | undefined) => {
    if (value !== undefined) params.set(key, value.trim());
  };
  text("q", query.q);
  term("severity", query.severity);
  term("vuln_type", query.vuln_type);
  term("source", query.source);
  if (query.category !== undefined) params.set("category", query.category);
  if (query.enabled !== undefined) params.set("enabled", query.enabled ? "1" : "0");
  params.set("limit", String(pocPageNumber(query.limit, POC_DEFAULT_LIMIT, POC_MAX_LIMIT)));
  params.set("offset", String(pocPageNumber(query.offset, 0, Number.MAX_SAFE_INTEGER)));
  return params;
}

// 分页参数收拢成非负整数：不是正数就用默认值（limit 的默认值不是 0，所以单独给）。
function pocPageNumber(value: number | undefined, fallback: number, max: number): number {
  const n = typeof value === "number" && Number.isFinite(value) ? Math.floor(value) : fallback;
  return Math.min(n <= 0 ? fallback : n, max);
}

// ── 筛选表单 ──────────────────────────────────────────────────────────────────

// 下拉组件不收空串，用这两个值占位：ALL 是不限，NONE 是「只要未标注 / 未分类的」（请求里是空值）。
export const POC_FILTER_ALL = "all";
export const POC_FILTER_NONE = "none";

/**
 * 页面筛选栏的表单值。severity / vulnType / source：空串是不限，NONE 是「只要没标注的」，其余是具体的值；
 * category 与 enabled 的不限用 ALL。
 */
export interface PocFilterForm {
  // 检索框里的原文：发请求前再去首尾空白（延迟 300 毫秒，不是每敲一个字发一次）。
  q: string;
  severity: string;
  vulnType: string;
  source: string;
  category: typeof POC_FILTER_ALL | typeof POC_FILTER_NONE | PocCategory;
  enabled: typeof POC_FILTER_ALL | "on" | "off";
}

export const POC_EMPTY_FILTERS: Readonly<PocFilterForm> = Object.freeze({
  q: "",
  severity: "",
  vulnType: "",
  source: "",
  category: POC_FILTER_ALL,
  enabled: POC_FILTER_ALL,
});

/** 生效中的筛选项个数（检索词只剩空白不算）：决定「清空筛选」显不显示。 */
export function pocActiveFilterCount(form: PocFilterForm): number {
  return [
    form.q.trim(),
    form.severity,
    form.vulnType,
    form.source,
    form.category === POC_FILTER_ALL ? "" : form.category,
    form.enabled === POC_FILTER_ALL ? "" : form.enabled,
  ].filter(Boolean).length;
}

// 严重度 / 类型 / 来源的占位：空串是不限，NONE 是「只要没标注的」（请求里是空串）。
function pocFormTerm(value: string): string | undefined {
  if (value === "") return undefined;
  return value === POC_FILTER_NONE ? "" : value;
}

// 类别的占位：ALL 是不限，NONE 是「只要未分类的」（请求里是空串）。
function pocFormCategory(value: PocFilterForm["category"]): PocCategory | undefined {
  if (value === POC_FILTER_ALL) return undefined;
  return value === POC_FILTER_NONE ? "" : value;
}

/** 筛选表单 → 列表请求的参数。page 从 1 起。 */
export function pocListQuery(form: PocFilterForm, page: number, pageSize: number): PocListQuery {
  return {
    q: form.q.trim() || undefined,
    severity: pocFormTerm(form.severity),
    vuln_type: pocFormTerm(form.vulnType),
    source: pocFormTerm(form.source),
    category: pocFormCategory(form.category),
    enabled: form.enabled === POC_FILTER_ALL ? undefined : form.enabled === "on",
    limit: pageSize,
    offset: Math.max(page - 1, 0) * pageSize,
  };
}

/** 筛选项下拉的选项：统计里的键就是筛选值，按条数从多到少，空值的键换成指定的叫法并排在最后。 */
export function pocFilterOptions(
  counts: Record<string, number> | null | undefined,
  emptyLabel: string,
): Array<{ value: string; label: string; count: number }> {
  if (!counts || typeof counts !== "object") return [];
  const options = Object.entries(counts).map(([value, raw]) => {
    const count = typeof raw === "number" && Number.isFinite(raw) ? raw : 0;
    return { value, label: value || emptyLabel, count };
  });
  // 先按「是不是空值」排（空的在后），再按条数从多到少，最后按键名。
  options.sort((a, b) => (a.value ? 0 : 1) - (b.value ? 0 : 1) || b.count - a.count || compareText(a.value, b.value));
  return options;
}

// 键名的先后用纯字符串比较，不随系统区域变。
function compareText(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

// ── 表单与接口载荷 ────────────────────────────────────────────────────────────

/** 新建 / 编辑对话框的表单：列表字段是没切的文本，类别与两个开关跟着条目走。 */
export interface PocForm {
  name: string;
  cve: string;
  product: string;
  vuln_type: string;
  severity: string;
  tags: string;
  description: string;
  content: string;
  refs: string;
  source: string;
  category: PocCategory;
  verified: boolean;
  enabled: boolean;
}

export const POC_EMPTY_FORM: Readonly<PocForm> = Object.freeze({
  name: "",
  cve: "",
  product: "",
  vuln_type: "",
  severity: "",
  tags: "",
  description: "",
  content: "",
  refs: "",
  source: "",
  category: "",
  verified: false,
  enabled: true,
});

// 与后端 poc.MaxNameRunes 一致。
const POC_MAX_NAME_RUNES = 300;

/** CVE / 标签：空白、中英文的逗号分号都当分隔符，去掉空项。去重与大小写的归一化在后端做。 */
export function pocSplitList(text: string): string[] {
  return text
    .split(/[\s,;，；]+/)
    .map((item) => item.trim())
    .filter(Boolean);
}

export function pocFormFromEntry(poc: Poc): PocForm {
  return {
    name: poc.name,
    cve: (poc.cve ?? []).join(", "),
    product: poc.product,
    vuln_type: poc.vuln_type,
    severity: poc.severity,
    tags: (poc.tags ?? []).join(", "),
    description: poc.description,
    content: poc.content,
    refs: (poc.refs ?? []).join("\n"),
    source: poc.source,
    category: isPocCategory(poc.category) ? poc.category : "",
    verified: poc.verified === true,
    enabled: poc.enabled !== false,
  };
}

/** 表单能看出来的问题；没有就回空串。名称必填且有长度上限，正文可以空（只记元数据的条目是允许的）。 */
export function pocFormErrors(form: PocForm): string {
  const name = form.name.trim();
  if (!name) return "名称不能为空";
  if (Array.from(name).length > POC_MAX_NAME_RUNES) return `名称不能超过 ${POC_MAX_NAME_RUNES} 个字符`;
  return "";
}

/**
 * 表单 → POST / PUT 的载荷。列表字段切开；正文原样（缩进与结尾换行有意义）；
 * 大小写与去重的归一化在后端做，这里只去首尾空白。
 */
export function pocInputFromForm(form: PocForm): PocInput {
  return {
    name: form.name.trim(),
    cve: pocSplitList(form.cve),
    product: form.product.trim(),
    vuln_type: form.vuln_type.trim(),
    severity: form.severity.trim(),
    tags: pocSplitList(form.tags),
    description: form.description.trim(),
    content: form.content,
    // 参考链接只按空白切：查询串里的逗号是链接的一部分。
    refs: form.refs.split(/\s+/).filter(Boolean),
    source: form.source.trim(),
    category: isPocCategory(form.category) ? form.category : "",
    verified: form.verified,
    enabled: form.enabled,
  };
}

// ── 导入结果与任务 ────────────────────────────────────────────────────────────

/** 一次导入的计数：为 0 的不提，全 0 说明白。 */
export function pocOutcomeText(out: Pick<PocImportOutcome, "inserted" | "updated" | "failed">): string {
  const parts: string[] = [];
  if (out.inserted > 0) parts.push(`新增 ${out.inserted}`);
  if (out.updated > 0) parts.push(`更新 ${out.updated}`);
  if (out.failed > 0) parts.push(`失败 ${out.failed}`);
  return parts.length ? parts.join("，") : "没有新增也没有更新";
}

/** 任务的一行说明：进行中报进度，已结束报结果，失败报原因。 */
export function pocJobText(job: PocImportJob): string {
  if (job.state === "running") {
    return `已看 ${job.scanned} 个文件，解析了 ${job.files} 个：${pocOutcomeText(job)}`;
  }
  if (job.state === "failed") {
    // 后端没记原因时也要说一声，不留一句光秃秃的「失败」。
    const reason = job.error?.trim();
    return reason ? `失败：${reason}` : "失败：原因未记录";
  }
  return `${pocOutcomeText(job)}${job.truncated ? "；碰到文件数上限，这次没导完" : ""}`;
}

// ── 不可信素材 ────────────────────────────────────────────────────────────────

/** 参考链接只认 http(s)：别的协议（javascript: / data: / file:）不生成链接，只当文字显示。 */
export function pocRefHref(ref: string | null | undefined): string | null {
  const text = (ref ?? "").trim();
  if (!text) return null;
  try {
    const { protocol } = new URL(text);
    return protocol === "http:" || protocol === "https:" ? text : null;
  } catch {
    return null;
  }
}

/** 目录导入被拒时后端的提示里带着一句接口字样（见 GET /api/pocs/import-roots）；对话框里本来就列着根目录，指过去。 */
export function pocImportErrorText(message: string): string {
  return message.replace("（见 GET /api/pocs/import-roots）", "（见上面「可以导入的根目录」）");
}

// ── 接口形状的防御性读取 ──────────────────────────────────────────────────────
// 演示模式的兜底会回空数组或空对象；接口给不全时当空列表，不让页面崩。

const listOf = <T>(value: unknown): T[] => (Array.isArray(value) ? (value as T[]) : []);

/** 列表接口的条目：没有编号或名称的丢掉，列表字段统一成数组。 */
export function pocListOf(value: unknown): Poc[] {
  const raw = (value as { pocs?: unknown } | null | undefined)?.pocs;
  return listOf<Partial<Poc>>(raw)
    .filter((item) => item && typeof item.id === "number" && typeof item.name === "string")
    .map(
      (item) =>
        ({
          ...item,
          cve: item.cve ?? [],
          tags: item.tags ?? [],
          refs: item.refs ?? [],
        }) as Poc,
    );
}

export function isPocStats(value: unknown): value is PocStats {
  return (
    typeof value === "object" &&
    value !== null &&
    typeof (value as { total?: unknown }).total === "number" &&
    typeof (value as { enabled?: unknown }).enabled === "number"
  );
}

function pocImportStates(value: unknown): value is PocImportState {
  return typeof value === "string" && Object.hasOwn(POC_JOB_STATE_LABEL, value);
}

/** 任务列表：编号不是字符串、状态不认识的丢掉；errors 统一成数组。 */
export function pocImportJobsOf(value: unknown): PocImportJob[] {
  const raw = (value as { jobs?: unknown } | null | undefined)?.jobs;
  return listOf<Partial<PocImportJob>>(raw)
    .filter((item) => item && typeof item.id === "string" && pocImportStates(item.state))
    .map(
      (item) =>
        ({ ...item, errors: item.errors ?? [], scanned: item.scanned ?? 0, files: item.files ?? 0 }) as PocImportJob,
    );
}

/** 导入根目录：没有路径的丢掉；exists 缺了当不存在（宁可让人去建目录）。 */
export function pocImportRootsOf(value: unknown): PocImportRoot[] {
  return listOf<Partial<PocImportRoot>>(value)
    .filter((item) => item && typeof item.path === "string")
    .map((item) => ({ path: item.path as string, exists: item.exists === true }));
}
