"use client";

import * as React from "react";

import Link from "next/link";

import { FileTextIcon, InfoIcon, SparklesIcon, XIcon } from "lucide-react";

import { BoxFlow, CategoryBadge, ExposureBadge, ModeIcon } from "@/components/engagement/engagement-badges";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { BOX_META } from "@/lib/engagement-meta";
import { profileLabel } from "@/lib/task-profile";
import type { EngagementMode } from "@/lib/types";
import { cn } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

// Select 不接受空串当选项值，用这个哨兵表示「不绑定」。
const NONE = "__none__";

/**
 * 新建任务表单里的作战模式选择：一个下拉加一张选中模式的摘要卡。
 * 模式管「怎么打」（阶段路线、闸门、演进），档位管「能做什么」，两者分开；选了模式后由表单把
 * 档位 / Worker 数 / 首个意图预填成模式的默认值，作战简报由后端在建任务时拼进描述，表单不碰描述。
 * 新建任务与任务详情「作战」页签顶部的路线条共用这里的 ModeRoute。
 */
export function EngagementModePicker({
  id = "engagement-mode",
  modes,
  value,
  onChange,
  onApplyTemplate,
}: {
  id?: string;
  modes: EngagementMode[];
  /** 选中的模式 key；空串 = 不绑定。 */
  value: string;
  onChange: (mode: EngagementMode | null) => void;
  /** 「填入默认描述与目标」：把描述 / 目标填成模式的默认模板（会覆盖已填的内容）。 */
  onApplyTemplate?: (mode: EngagementMode) => void;
}) {
  const selected = modes.find((mode) => mode.key === value) ?? null;
  const gateCount = selected ? selected.stages.reduce((sum, stage) => sum + stage.gates.length, 0) : 0;
  const deny = selected ? selected.constraints.filter((item) => item.kind === "deny") : [];

  return (
    <Field>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <FieldLabel htmlFor={id}><UIText message="supplement.engagementModeOptional" /></FieldLabel>
        {selected ? (
          <Button type="button" variant="ghost" size="sm" className="h-7" onClick={() => onChange(null)}>
            <XIcon data-icon="inline-start" />

            <UIText message="screen.bce2377283c245" />
          </Button>
        ) : null}
      </div>
      <Select
        value={selected ? selected.key : NONE}
        onValueChange={(next) => onChange(modes.find((mode) => mode.key === next) ?? null)}
      >
        <SelectTrigger id={id} className="w-full">
          <SelectValue placeholder="不绑定：按标准流程走" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value={NONE}><UIText message="supplement.noEngagementModeOption" /></SelectItem>
          {modes.map((mode) => (
            <SelectItem key={mode.key} value={mode.key}>
              <ModeIcon modeKey={mode.key} className="size-3.5 text-muted-foreground" />
              {mode.name}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      <FieldDescription>

        <UIText message="supplement.engagementModeDescription" />
      </FieldDescription>

      {selected ? (
        <div className="space-y-2.5 rounded-lg border bg-muted/30 p-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="flex size-7 shrink-0 items-center justify-center rounded-md border border-primary/40 bg-primary/10 text-primary">
              <ModeIcon modeKey={selected.key} />
            </span>
            <span className="min-w-0 flex-1 truncate text-sm font-medium">{selected.name}</span>
            <CategoryBadge category={selected.category} />
          </div>
          <p className="text-xs leading-relaxed text-muted-foreground">{selected.tagline}</p>
          <div className="flex flex-wrap items-center gap-1.5">
            <BoxFlow from={selected.entry_box} to={selected.target_box} />
            <ExposureBadge exposure={selected.exposure} className="ml-auto" />
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs">
            <Badge variant="outline" className="gap-1">
              <SparklesIcon className="size-3" />
              {selected.stages.length}  <UIText message="supplement.stagesSuffix" />
            </Badge>
            <Badge variant="outline">{gateCount}  <UIText message="supplement.gatesSuffix" /></Badge>
            <Badge variant="outline">{selected.evolutions.length}  <UIText message="supplement.evolutionsSuffix" /></Badge>
            <span className="text-muted-foreground">

              <UIText message="supplement.defaultTierPrefix" />{profileLabel(selected.profile)}」
              {selected.min_workers ? ` · Worker ≥ ${selected.min_workers}` : ""}
              {selected.seed_first_intent ? " · 创建即下发首个意图" : ""}
            </span>
          </div>
          <ModeRoute mode={selected} />
          {deny.length > 0 ? (
            <ul className="space-y-1 text-xs text-muted-foreground">
              {deny.slice(0, 3).map((constraint) => (
                <li key={constraint.text} className="flex gap-1.5">
                  <span className="mt-1.5 size-1 shrink-0 rounded-full bg-red-500/60" />
                  <span className="line-clamp-1">{constraint.text}</span>
                </li>
              ))}
            </ul>
          ) : null}
          <div className="flex flex-wrap items-center gap-2">
            {onApplyTemplate ? (
              <Button
                type="button"
                size="sm"
                variant="outline"
                className="h-7"
                onClick={() => onApplyTemplate(selected)}
              >
                <FileTextIcon data-icon="inline-start" />

                <UIText message="supplement.applyModeTemplate" />
              </Button>
            ) : null}
            <Button asChild size="sm" variant="ghost" className="h-7">
              <Link href={`/function/modes/detail?key=${encodeURIComponent(selected.key)}`}><UIText message="supplement.viewModeDetails" /></Link>
            </Button>
            <Tooltip>
              <TooltipTrigger asChild>
                <InfoIcon className="size-3.5 text-muted-foreground" />
              </TooltipTrigger>
              <TooltipContent className="max-w-xs">

                <UIText message="supplement.engagementModePrefillHint" />
              </TooltipContent>
            </Tooltip>
          </div>
        </div>
      ) : null}
    </Field>
  );
}

/** 模式路线的紧凑展示：阶段短名 + 盒型着色，用于卡片 / 详情头部。 */
export function ModeRoute({ mode, className }: { mode: EngagementMode; className?: string }) {
  return (
    <div className={cn("flex flex-wrap items-center gap-1", className)}>
      {mode.stages.map((stage, index) => (
        <React.Fragment key={stage.id}>
          {index > 0 ? <span className="text-[10px] text-muted-foreground/60">›</span> : null}
          <span
            className={cn(
              "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium",
              BOX_META[stage.box].tone,
            )}
            title={`${stage.name}：${stage.intent}`}
          >
            {stage.short}
          </span>
        </React.Fragment>
      ))}
    </div>
  );
}
