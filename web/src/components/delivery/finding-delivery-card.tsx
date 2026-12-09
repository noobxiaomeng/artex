"use client";

import Link from "next/link";

import { CopyIcon, FileCheck2Icon, FileTextIcon, PencilIcon } from "lucide-react";
import { toast } from "sonner";

import { DeliveryChecklist, deliverySourceLabel } from "@/components/delivery/delivery-checklist";
import { deliveryStateLabel } from "@/components/delivery/delivery-state";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Separator } from "@/components/ui/separator";
import type { DeliveryFinding, FindingDeliveryResponse } from "@/lib/types";
import { copyText } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

const SECTION_LABEL = [
  ["hazard", "危害"],
  ["description", "描述"],
  ["reproduction", "复现"],
  ["remediation", "修复建议"],
] as const;

/** 把五段拼成一段可直接贴走的 Markdown（用当前生效的内容：人工覆盖优先）。 */
export function deliveryMarkdown(delivery: DeliveryFinding) {
  const parts = [`### ${delivery.title}`, ""];
  for (const [key, label] of SECTION_LABEL) {
    const text = delivery[key].text?.trim();
    if (text) parts.push(`**${label}**`, "", text, "");
  }
  return parts.join("\n").trimEnd();
}

async function copySnippet(delivery: DeliveryFinding) {
  if (await copyText(deliveryMarkdown(delivery))) toast.success("已复制交付片段（Markdown）");
  else toast.error("复制失败");
}

/**
 * 漏洞详情右栏的「交付」卡：就绪度清单、每段内容的来源、编辑入口。
 * 数据来自 useFindingDelivery（后端的交付接口 + 结构化复现接口），不在浏览器里另存一份。
 */
export function FindingDeliveryCard({
  data,
  loaded,
  readOnly,
  onEdit,
}: {
  data: FindingDeliveryResponse | null;
  loaded: boolean;
  readOnly?: boolean;
  onEdit: () => void;
}) {
  const delivery = data?.delivery;
  const ready = Boolean(delivery?.ready && delivery?.eligible);

  return (
    <Card className="h-fit">
      <CardHeader className="flex-row items-center justify-between gap-2">
        <CardTitle className="flex items-center gap-1.5 text-sm">
          <FileCheck2Icon className="size-4 text-muted-foreground" />

          <UIText message="supplement.delivery" />
        </CardTitle>
        {delivery ? (
          <Badge
            variant="outline"
            className={
              ready
                ? "border-emerald-500/30 text-emerald-700 dark:text-emerald-400"
                : "border-amber-500/40 text-amber-700 dark:text-amber-400"
            }
          >
            {deliveryStateLabel(delivery)}
          </Badge>
        ) : null}
      </CardHeader>
      <CardContent className="space-y-3">
        {delivery ? (
          <>
            <DeliveryChecklist delivery={delivery} />
            <Separator />
            <dl className="space-y-1 text-xs">
              {SECTION_LABEL.map(([key, label]) => (
                <div key={key} className="flex items-start justify-between gap-3">
                  <dt className="shrink-0 text-muted-foreground">{label}</dt>
                  <dd className="min-w-0 truncate text-right" title={delivery[key].text}>
                    {delivery[key].text ? (
                      <span className="inline-flex max-w-full items-center gap-1">
                        <span className="max-w-[10rem] truncate">{delivery[key].text}</span>
                        <Badge variant="outline" className="h-4 shrink-0 px-1 font-normal text-[10px]">
                          {deliverySourceLabel(delivery[key].source)}
                        </Badge>
                      </span>
                    ) : (
                      <span className="text-amber-600 dark:text-amber-400"><UIText message="supplement.incompleteDelivery" /></span>
                    )}
                  </dd>
                </div>
              ))}
            </dl>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" disabled={readOnly} onClick={onEdit}>
                <PencilIcon data-icon="inline-start" />

                <UIText message="supplement.editDeliveryContent" />
              </Button>
              <Button size="sm" variant="ghost" onClick={() => void copySnippet(delivery)}>
                <CopyIcon data-icon="inline-start" />

                <UIText message="supplement.copyDeliverySnippet" />
              </Button>
            </div>
            <Button asChild size="sm" variant="link" className="h-auto justify-start px-0 text-xs">
              <Link href={`/function/deliverables?finding=${encodeURIComponent(String(delivery.finding_id))}`}>
                <FileTextIcon data-icon="inline-start" />

                <UIText message="supplement.includeInDeliveryReport" />
              </Link>
            </Button>
            <p className="text-[11px] leading-relaxed text-muted-foreground">

              <UIText message="supplement.reportSnapshotHint" />
            </p>
          </>
        ) : (
          <p className="text-xs text-muted-foreground">{loaded ? "读不到交付内容。" : "加载中…"}</p>
        )}
      </CardContent>
    </Card>
  );
}
