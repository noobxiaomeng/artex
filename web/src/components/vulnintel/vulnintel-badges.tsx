"use client";

import { Badge } from "@/components/ui/badge";
import type { VulnIntelCVE } from "@/lib/types";
import { cn } from "@/lib/utils";
import { vulnIntelSeverity } from "@/lib/vulnintel-meta";

/** CVSS 等级徽章：未评分不上色；认不出的等级原样显示。 */
export function VulnIntelSeverityBadge({
  cve,
  className,
}: {
  cve: Pick<VulnIntelCVE, "cvss_score" | "cvss_severity">;
  className?: string;
}) {
  const meta = vulnIntelSeverity(cve);
  return (
    <Badge variant="outline" className={cn("font-normal", meta.className, className)}>
      {meta.label}
    </Badge>
  );
}

/**
 * 「在野利用」徽章：只有 CISA 的已知在野利用目录（KEV）里的才有。上警示色——它比 CVSS 分值更能说明先看哪条。
 * added 是目录的收录日期（有就写进标题）。漏洞情报页、发现页、PoC 页共用这一份。
 */
export function VulnIntelKEVBadge({ added, className }: { added?: string; className?: string }) {
  const title = added ? `CISA 已知在野利用目录（KEV）· 收录 ${added}` : "CISA 已知在野利用目录（KEV）";
  return (
    <Badge
      variant="outline"
      title={title}
      className={cn("border-red-500/40 font-normal text-red-700 dark:text-red-400", className)}
    >
      在野利用
    </Badge>
  );
}
