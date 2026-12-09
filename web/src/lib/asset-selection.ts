// 资产页「删除已选」的展示层纯函数：把勾选集合写成确认框里能看懂的清单。
// 无 React、无网络；node 测试直接加载。

import type { Asset } from "./types";

const ASSET_KIND_LABEL: Record<string, string> = {
  app: "应用",
  endpoint: "接口",
  ip: "IP",
  root_domain: "根域名",
  service: "服务",
  subdomain: "子域名",
};

/**
 * 一行资产的显示名：挑最能认出它的一项。都空时退回「资产 #id」——确认框不能只报条数，
 * 否则跨页勾选后用户根本看不出要删的是哪些。
 */
export function assetDisplayLabel(asset: Pick<Asset, "id"> & Partial<Asset>): string {
  const candidates = [
    asset.domain,
    asset.root_domain,
    asset.ip,
    asset.url,
    asset.app_name,
    asset.service_name,
    asset.c_segment,
    asset.icp,
  ];
  for (const value of candidates) {
    if (typeof value === "string" && value.trim() !== "") return value.trim();
  }
  return `资产 #${asset.id}`;
}

export interface AssetSelectionPreview {
  /** 确认框里逐条列出的资产名（最多 limit 条）。 */
  shown: string[];
  /** 没列出来的条数；0 表示全都列了。 */
  rest: number;
  /** 「还有 N 条」的文案；全列出来时是空串。 */
  restText: string;
}

/**
 * 删除确认框的资产清单：前 limit 条逐条列出，其余只报条数。
 * labels 里的空项丢掉（调用方查不到的 id 会传进来兜底文案，不会为空）。
 */
export function assetSelectionPreview(labels: readonly string[], limit = 5): AssetSelectionPreview {
  const clean = labels.filter((label) => typeof label === "string" && label.trim() !== "");
  const cap = Number.isFinite(limit) && limit > 0 ? Math.floor(limit) : 5;
  const shown = clean.slice(0, cap);
  const rest = clean.length - shown.length;
  return { shown, rest, restText: rest > 0 ? `…等 ${clean.length} 条` : "" };
}

/** 资产类型的短标签（确认框前缀用）；认不出的原样显示。 */
export function assetKindLabel(type: string | null | undefined): string {
  const key = (type ?? "").trim();
  return ASSET_KIND_LABEL[key] ?? key;
}
