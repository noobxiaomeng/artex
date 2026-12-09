"use client";

import { Progress } from "@/components/ui/progress";
import {
  type BudgetState,
  budgetCountText,
  budgetDurationText,
  budgetLevel,
  budgetPercent,
  budgetTokenText,
} from "@/lib/budget";
import type { BudgetUsage } from "@/lib/types";
import { UIText } from "@/i18n/ui-text";

// 百分比的颜色跟着位置走：没过线是灰的，过了提醒线转琥珀，用尽转红。
const LEVEL_TEXT: Record<BudgetState, string> = {
  ok: "text-muted-foreground",
  warn: "text-amber-600 dark:text-amber-400",
  exhausted: "text-red-600 dark:text-red-400",
};

interface BudgetRowProps {
  name: string;
  used: number;
  limit: number;
  // 这个维度数字的写法：token 用万 / 亿，调用数千分位，时长按分钟。
  format: (n: number) => string;
}

// 预算的一行：已用 / 上限、百分比、进度条；没设上限时只写已用多少，不出百分比与进度条。
function BudgetRow({ name, used, limit, format }: BudgetRowProps) {
  const percent = budgetPercent(used, limit);
  return (
    <div className="flex flex-col gap-1">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 text-sm">
        <span className="tabular-nums">
          <span className="text-muted-foreground">{name} </span>
          <span className="font-medium">
            {limit > 0 ? `${format(used)} / ${format(limit)}` : `${format(used)}（未设预算）`}
          </span>
        </span>
        {limit > 0 && (
          <span className={`font-medium text-xs tabular-nums ${LEVEL_TEXT[budgetLevel(used, limit)]}`}>{percent}%</span>
        )}
      </div>
      {limit > 0 && <Progress value={percent} className="h-1.5" />}
    </div>
  );
}

interface BudgetRowsProps {
  usage: BudgetUsage;
  // 到这一刻为止任务已经用了多少秒（任务结束后停在完成时刻）。
  elapsedSeconds: number;
}

// 任务概览页「LLM Token 用量」卡片里的预算块：任务级的 token / 调用数 / 时长三行，末尾一句意图级上限。
// 任务级一项上限都没设时由调用方决定不渲染。
export function BudgetRows({ usage, elapsedSeconds }: BudgetRowsProps) {
  return (
    <div className="flex flex-col gap-2.5 border-b pb-3">
      <BudgetRow name="token" used={usage.spent_tokens} limit={usage.task_budget_tokens} format={budgetTokenText} />
      <BudgetRow name="调用" used={usage.spent_calls} limit={usage.task_budget_calls} format={budgetCountText} />
      {usage.timeout_seconds > 0 && (
        <BudgetRow name="时长" used={elapsedSeconds} limit={usage.timeout_seconds} format={budgetDurationText} />
      )}
      {(usage.intent_budget_tokens > 0 || usage.intent_budget_calls > 0) && (
        <p className="text-muted-foreground text-xs">

          <UIText message="supplement.perIntentLimit" />
          {usage.intent_budget_tokens > 0 ? `${budgetTokenText(usage.intent_budget_tokens)} token` : "token 不限"} /{" "}
          {usage.intent_budget_calls > 0 ? `${budgetCountText(usage.intent_budget_calls)} 次` : "调用不限"}
        </p>
      )}
    </div>
  );
}
