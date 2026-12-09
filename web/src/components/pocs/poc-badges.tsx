"use client";

import { Badge } from "@/components/ui/badge";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { pocCategoryDisplay, pocNeedsReview, pocSeverityDisplay } from "@/lib/poc-meta";
import type { Poc } from "@/lib/types";
import { cn } from "@/lib/utils";

/** 严重度徽章：未标注不上色；认不出的等级原样显示。 */
export function PocSeverityBadge({ severity, className }: { severity: string; className?: string }) {
  const { ui } = useUITranslation();
  const meta = pocSeverityDisplay(severity, ui);
  return (
    <Badge variant="outline" className={cn("font-normal", meta.className, className)}>
      {meta.label}
    </Badge>
  );
}

/** 类别徽章：信息收集 / 验证 / 利用 / 未分类。利用类上警示色——档位按它决定给不给模型看。 */
export function PocCategoryBadge({ category, className }: { category: string; className?: string }) {
  const { ui } = useUITranslation();
  const label = pocCategoryDisplay(category, ui);
  const isExploit = category.trim().toLowerCase() === "exploit";
  return (
    <Badge
      variant="outline"
      className={cn(
        "font-normal",
        isExploit && "border-red-500/40 text-red-700 dark:text-red-400",
        className,
      )}
    >
      {label}
    </Badge>
  );
}

/**
 * 条目的状态：已验证、未验证、已停用。只有成立时才显示。
 * 「未验证」只给对话入库（add_poc）且还没人工验证的条目——管理员一眼看得出哪些是对话里存进来、还没核过的。
 */
export function PocStateBadges({
  poc,
  className,
}: {
  poc: Pick<Poc, "verified" | "enabled" | "source">;
  className?: string;
}) {
  const { ui } = useUITranslation();
  return (
    <>
      {poc.verified ? (
        <Badge variant="secondary" className={cn("font-normal", className)}>
          {ui("poc.verified")}
        </Badge>
      ) : null}
      {pocNeedsReview(poc) ? (
        <Badge
          variant="outline"
          className={cn("border-amber-500/40 font-normal text-amber-700 dark:text-amber-400", className)}
        >
          {ui("poc.unverified")}
        </Badge>
      ) : null}
      {poc.enabled ? null : (
        <Badge variant="outline" className={cn("font-normal text-muted-foreground", className)}>
          {ui("poc.disabled")}
        </Badge>
      )}
    </>
  );
}
