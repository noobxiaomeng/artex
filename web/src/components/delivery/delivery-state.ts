import type { DeliveryFinding } from "@/lib/types";

/** 交付状态三档：四段齐且能进报告 / 能进报告但有缺段 / 进不了报告。口径在后端（交付接口的 eligible / ready）。 */
export function deliveryStateLabel(delivery: DeliveryFinding) {
  if (!delivery.eligible) return "不可交付";
  return delivery.ready ? "可交付" : "待补录";
}
