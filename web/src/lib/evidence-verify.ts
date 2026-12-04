import type { EvidenceVerifyMode } from "./types";

// 证据逐字回验（设置页「Agent 行为」）：上报漏洞时把 evidence 里的关键片段逐个到本意图的
// 工具输出与绑定流量里找出处。判定在服务端（agent/evidence_verify.go），这里只收拢档位的口径。

/** 三个档位，下拉里按这个顺序排。 */
export const EVIDENCE_VERIFY_MODES = ["off", "warn", "block"] as const;

/** 服务端回显的档位归到三档之一；缺失或不认识的回落 warn（服务端没设过时回显的也是 warn）。 */
export function evidenceVerifyMode(value: unknown): EvidenceVerifyMode {
  return EVIDENCE_VERIFY_MODES.find((mode) => mode === value) ?? "warn";
}

const LABELS: Record<EvidenceVerifyMode, string> = {
  off: "关闭 · 不核对",
  warn: "仅提示（默认）",
  block: "打回 · 没出处的上报不入库",
};

/** 下拉里显示的字。 */
export function evidenceVerifyLabel(mode: EvidenceVerifyMode): string {
  return LABELS[mode] ?? LABELS.warn;
}
