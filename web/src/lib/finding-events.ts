// 漏洞时间线（漏洞详情页「时间线」页签）：把一条事件（GET /api/exploration/findings/{id}/events）
// 变成界面上的一句话。事件是谁写的、有哪些 kind 见 db/finding_events.go；这里只管显示。
import type { FindingEvent } from "@/lib/types";

/** 一笔事件在界面上的样子：一句话标题、补充说明，以及标记的颜色。 */
export interface FindingEventLine {
  title: string;
  detail: string;
  tone: "neutral" | "green" | "amber" | "red";
}

const actorLabels: Record<string, string> = {
  system: "系统",
  auto_intake: "自动收录裁决",
  auto_review: "自动复核",
  retester: "复测会话",
  user: "人工",
  worker: "执行者",
};

const intakeLabels: Record<string, string> = {
  unevaluated: "未裁决",
  eligible: "可收录",
  rejected: "不收录",
  needs_review: "待人工复核",
};

const verdictLabels: Record<string, string> = {
  reproduced: "仍可复现",
  fixed: "已修复",
  inconclusive: "无法确认",
  not_reproduced: "未复现",
};

const severityLabels: Record<string, string> = { critical: "严重", high: "高危", medium: "中危", low: "低危" };

const verdictTones: Record<string, FindingEventLine["tone"]> = { all: "green", partial: "amber", none: "red" };

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function count(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

/** labeled 在一张「键 → 界面上的字」的表里查；没有这一项就原样写键，不丢信息。 */
function labeled(labels: Record<string, string>, key: string | undefined): string {
  return labels[key ?? ""] ?? key ?? "";
}

/** byActor 是「这笔是谁做的」，接在说明后面；不认识的 actor 原样写。 */
function byActor(actor: string): string {
  return actor ? `（${actorLabels[actor] ?? actor}）` : "";
}

/** evidenceVerified 把「证据回验」那一笔的核对细则（meta）写成一句话。 */
function evidenceVerified(ev: FindingEvent, meta: Record<string, unknown>): FindingEventLine {
  const anchors = count(meta.anchors);
  const matched = count(meta.matched);
  // 结论只认 all / none，其余（partial、没写、不认识的值）都按「部分找到」显示。
  const verdict = ev.to_value === "all" || ev.to_value === "none" ? ev.to_value : "partial";
  const missing = Array.isArray(meta.missing) ? meta.missing.map(text).filter(Boolean) : [];
  let detail = `${anchors - matched} 个关键片段没找到出处。`;
  if (verdict === "all") {
    detail = "evidence 里的关键片段都能在本意图的工具输出或绑定流量里找到原文。";
  } else if (missing.length > 0) {
    detail = `没找到出处的片段：${missing.join("、")}`;
  } else if (verdict === "none") {
    detail = "evidence 里的关键片段在本意图的工具输出与绑定流量里都找不到原文。";
  }
  return {
    title: `证据回验：${matched}/${anchors} 个关键片段有出处`,
    detail,
    tone: verdictTones[verdict],
  };
}

/** findingEventLine 把一笔事件变成一句话。statusLabel 把处置状态的键翻成界面上的字（lib/status.ts）。 */
export function findingEventLine(ev: FindingEvent, statusLabel: (key: string) => string): FindingEventLine {
  const meta = ev.meta;
  switch (ev.kind) {
    case "evidence_verified":
      return evidenceVerified(ev, meta);
    case "status_changed": {
      const to = statusLabel(ev.to_value ?? "");
      return {
        title: ev.from_value ? `处置状态：${statusLabel(ev.from_value)} → ${to}` : `处置状态：${to}`,
        detail: byActor(ev.actor),
        tone: "neutral",
      };
    }
    case "intake_changed":
      return {
        title: `收录裁决：${labeled(intakeLabels, ev.from_value)} → ${labeled(intakeLabels, ev.to_value)}`,
        detail: `${text(meta.reason)}${byActor(ev.actor)}`,
        tone: "neutral",
      };
    case "retest_verdict": {
      const routed = meta.intake_routed === "needs_review" ? "复测未复现，已转入人工复核" : "";
      return {
        title: `复测结论：${labeled(verdictLabels, ev.to_value)}`,
        detail: `${routed}${byActor(ev.actor)}`,
        tone: "neutral",
      };
    }
    case "created": {
      const name = text(meta.name) || text(meta.vulnclass);
      return {
        title: name ? `登记漏洞：${name}` : "登记漏洞",
        detail: `${labeled(severityLabels, ev.to_value)}${byActor(ev.actor)}`,
        tone: "neutral",
      };
    }
    default:
      return {
        title: ev.kind,
        detail: [ev.from_value, ev.to_value].filter(Boolean).join(" → "),
        tone: "neutral",
      };
  }
}
