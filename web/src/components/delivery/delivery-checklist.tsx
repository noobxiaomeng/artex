"use client";

import { CheckIcon } from "lucide-react";

import type { DeliveryFinding } from "@/lib/types";
import { cn } from "@/lib/utils";

const SECTION_SOURCE: Record<string, string> = {
  override: "人工覆盖",
  report: "详细报告",
  reproduction: "结构化复现",
  evidence: "证据原文",
};

export function deliverySourceLabel(source?: string) {
  return source ? (SECTION_SOURCE[source] ?? source) : "待补录";
}

/** 交付就绪清单：能不能进报告、四段内容齐不齐、有没有结构化复现。口径都在后端（交付接口的返回）。 */
export function DeliveryChecklist({ delivery }: { delivery: DeliveryFinding }) {
  const structuredSteps = delivery.reproduction.steps ? delivery.reproduction.steps.steps.length : 0;
  const hasRepro = delivery.reproduction.source === "reproduction" || structuredSteps > 0;
  const items = [
    {
      label: "可进交付报告",
      done: delivery.eligible,
      hint: delivery.ineligible_reason,
    },
    {
      label: "危害 / 描述 / 复现 / 修复 四段齐",
      done: delivery.ready,
      hint: delivery.missing.length > 0 ? `缺：${delivery.missing.join("、")}` : undefined,
    },
    { label: "结构化复现", done: hasRepro, hint: undefined },
  ];
  return (
    <ul className="space-y-1.5">
      {items.map((item) => (
        <li key={item.label} className="flex items-start gap-2 text-xs" title={item.hint}>
          <span
            className={cn(
              "mt-px flex size-4 shrink-0 items-center justify-center rounded-full border",
              item.done
                ? "border-emerald-500/40 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400"
                : "border-border text-muted-foreground/50",
            )}
          >
            {item.done && <CheckIcon className="size-2.5" />}
          </span>
          <span className={cn("leading-5", item.done ? "" : "text-muted-foreground")}>
            {item.label}
            {!item.done && item.hint ? <span className="ml-1 text-[11px] opacity-80">（{item.hint}）</span> : null}
          </span>
        </li>
      ))}
    </ul>
  );
}
