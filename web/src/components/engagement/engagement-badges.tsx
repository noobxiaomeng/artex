"use client";

import type { LucideIcon } from "lucide-react";
import {
  ArrowRightIcon,
  Code2Icon,
  CrosshairIcon,
  FileCode2Icon,
  FlagIcon,
  GitCompareIcon,
  ShieldCheckIcon,
  SwordsIcon,
  TrophyIcon,
} from "lucide-react";

import { useUITranslation } from "@/i18n/use-ui-translation";
import { BOX_META, type BoxMeta, CATEGORY_META, EXPOSURE_META } from "@/lib/engagement-meta";
import type { EngagementBox, EngagementCategory, EngagementExposure } from "@/lib/types";
import { cn } from "@/lib/utils";

/** 每个模式的代表图标；未知 key 回退到代码图标。 */
const MODE_ICONS: Record<string, LucideIcon> = {
  src: CrosshairIcon,
  crowdtest: TrophyIcon,
  "code-audit": FileCode2Icon,
  greybox: GitCompareIcon,
  redteam: SwordsIcon,
  ctf: FlagIcon,
  compliance: ShieldCheckIcon,
};

export function ModeIcon({ modeKey, className }: { modeKey: string; className?: string }) {
  const Icon = MODE_ICONS[modeKey] ?? Code2Icon;
  return <Icon className={cn("size-4", className)} />;
}

type BoxLike = Pick<BoxMeta, "label" | "short" | "tone" | "description">;

function BoxBadgeBody({ box, className }: { box: BoxLike; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap",
        box.tone,
        className,
      )}
      title={box.description}
    >
      {box.label}
    </span>
  );
}

export function BoxBadge({ box, className }: { box: EngagementBox; className?: string }) {
  const { ui } = useUITranslation();
  return <BoxBadgeBody box={{ ...BOX_META[box], label: ui(`engagement.box.${box}`), description: ui(`engagement.box.${box}Description`) }} className={className} />;
}

/** 盒型流转：起点 == 终点时只显示一个徽章，避免「白加黑 → 白加黑」这种噪音。 */
export function BoxFlow({ from, to, className }: { from: EngagementBox; to: EngagementBox; className?: string }) {
  const { ui } = useUITranslation();
  if (from === to) {
    return (
      <span className={cn("inline-flex items-center gap-1", className)}>
        <BoxBadge box={from} />
        <span className="text-[10px] text-muted-foreground">{ui("engagement.stable")}</span>
      </span>
    );
  }
  return (
    <span className={cn("inline-flex items-center gap-1", className)}>
      <BoxBadge box={from} />
      <ArrowRightIcon className="size-3 text-muted-foreground" />
      <BoxBadge box={to} />
    </span>
  );
}

export function ExposureBadge({ exposure, className }: { exposure: EngagementExposure; className?: string }) {
  const { ui } = useUITranslation();
  const meta = EXPOSURE_META[exposure];
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap",
        meta.tone,
        className,
      )}
      title={ui(`engagement.exposure.${exposure}Hint`)}
    >
      {ui(`engagement.exposure.${exposure}`)}
    </span>
  );
}

export function CategoryBadge({ category, className }: { category: EngagementCategory; className?: string }) {
  const { ui } = useUITranslation();
  const meta = CATEGORY_META[category];
  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border border-transparent px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap",
        meta.tone,
        className,
      )}
    >
      {ui(`engagement.category.${category}`)}
    </span>
  );
}

/**
 * 模式徽章：图标 + 名称，后面可带当前阶段的短名。任务列表行与任务详情标题旁用。
 * 列表里只有 key 与阶段 id，名称要查模式定义，所以调用方给算好的文字。
 */
export function ModeBadge({
  modeKey,
  modeName,
  stageShort,
  className,
}: {
  modeKey: string;
  modeName: string;
  stageShort?: string;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center gap-1 rounded-md border bg-background px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap",
        className,
      )}
      title={stageShort ? `作战模式：${modeName} · 当前阶段：${stageShort}` : `作战模式：${modeName}`}
    >
      <ModeIcon modeKey={modeKey} className="size-3 shrink-0" />
      <span className="truncate">{modeName}</span>
      {stageShort ? <span className="text-muted-foreground">· {stageShort}</span> : null}
    </span>
  );
}
