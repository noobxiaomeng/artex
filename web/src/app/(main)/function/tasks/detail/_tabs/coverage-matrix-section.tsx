"use client";

import * as React from "react";

import { RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import {
  COVERAGE_STATUS_CLASS,
  COVERAGE_STATUSES,
  type CoverageMatrixData,
  coverageDimensionRows,
} from "@/lib/coverage-matrix";
import { cn } from "@/lib/utils";

const STATUS_KEYS = {
  untested: "coverage.untested",
  open: "coverage.open",
  running: "coverage.running",
  done: "coverage.done",
  zero_yield: "coverage.zeroYield",
  finding: "coverage.finding",
} as const;
const ASSET_KEYS: Record<string, string> = {
  company: "coverage.company",
  root_domain: "coverage.rootDomain",
  subdomain: "coverage.subdomain",
  service: "coverage.service",
  app: "coverage.app",
  endpoint: "coverage.endpoint",
};
const REASON_KEYS: Record<string, string> = {
  completed: "coverage.reason.completed",
  max_turns: "coverage.reason.maxTurns",
  timeout: "coverage.reason.timeout",
  budget: "coverage.reason.budget",
  task_settling: "coverage.reason.taskSettling",
  task_done: "coverage.reason.taskDone",
  killed: "coverage.reason.killed",
  refused: "coverage.reason.refused",
  llm_quota_exhausted: "coverage.reason.llmQuotaExhausted",
  model_error: "coverage.reason.modelError",
};

/** 覆盖页签下方的「维度覆盖」区块：资产 × 打法各格的状态计数、未测缺口排名、最近的终态反思。
 *  数据一次取自 /tasks/{id}/coverage-matrix；覆盖图那边的请求互不依赖，两边并行。 */
export function CoverageMatrixSection({ taskId }: { taskId: string }) {
  const { ui } = useUITranslation();
  const [data, setData] = React.useState<CoverageMatrixData | null>(null);
  const [error, setError] = React.useState("");
  const [reloads, setReloads] = React.useState(0);

  // 刷新计数只用来让这个 effect 再跑一次（按钮唯一的职责就是重新取数），所以必须出现在依赖里。
  // biome-ignore lint/correctness/useExhaustiveDependencies: reloads 是重新取数的触发器，effect 里不读它的值
  React.useEffect(() => {
    let alive = true;
    api.taskCoverageMatrix(taskId).then(
      (got) => {
        if (alive) {
          setData(got);
          setError("");
        }
      },
      (err: unknown) => {
        if (alive) setError(err instanceof Error ? err.message : String(err));
      },
    );
    return () => {
      alive = false;
    };
  }, [taskId, reloads]);

  const rows = data ? coverageDimensionRows(data) : [];
  const gaps = data?.top_gaps ?? [];
  const reflections = data?.reflections ?? [];

  let headline = ui("coverage.loading");
  if (data) {
    headline = data.enabled
      ? ui("coverage.headline", { assets: data.assets, tested: data.tested, running: data.in_progress, untested: data.untested_assets })
      : ui("coverage.disabled");
  }

  return (
    <Card>
      <CardContent className="space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-sm">{ui("coverage.title")}</h3>
            <p className="text-muted-foreground text-xs">{headline}</p>
          </div>
          <Button variant="outline" size="sm" onClick={() => setReloads((n) => n + 1)}>
            <RefreshCw /> {ui("metrics.refresh")}
          </Button>
        </div>
        {error ? <p className="text-destructive text-xs">{error}</p> : null}
        {data?.enabled ? (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-muted-foreground text-xs">
                  <th className="py-1 pr-4 font-medium">{ui("coverage.dimension")}</th>
                  {COVERAGE_STATUSES.map((status) => (
                    <th key={status} className={cn("py-1 pr-4 text-right font-medium", COVERAGE_STATUS_CLASS[status])}>
                      {ui(STATUS_KEYS[status])}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((row) => (
                  <tr key={row.dimension} className="border-border border-t">
                    <td className="py-1 pr-4">{row.label}</td>
                    {COVERAGE_STATUSES.map((status) => (
                      <td
                        key={status}
                        className={cn(
                          "py-1 pr-4 text-right tabular-nums",
                          row[status] === 0 ? "text-muted-foreground/50" : COVERAGE_STATUS_CLASS[status],
                        )}
                      >
                        {row[status]}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
        {gaps.length > 0 ? (
          <div className="space-y-1">
            <h4 className="font-medium text-sm">{ui("coverage.gaps")}</h4>
            <ul className="space-y-0.5 text-muted-foreground text-xs">
              {gaps.map((gap) => (
                <li key={`${gap.asset_type}:${gap.dimension}`}>
                  {ui("coverage.gap", {
                    dimension: gap.label,
                    asset: ASSET_KEYS[gap.asset_type] ? ui(ASSET_KEYS[gap.asset_type]) : gap.asset_type,
                    count: gap.untested,
                  })}
                  {gap.samples?.length ? `: ${gap.samples.join(", ")}` : ""}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        {reflections.length > 0 ? (
          <div className="space-y-1">
            <h4 className="font-medium text-sm">{ui("coverage.reflections")}</h4>
            <ul className="space-y-1 text-xs">
              {reflections.map((r) => (
                <li key={r.intent_id}>
                  #{r.intent_id} {r.label ?? (r.dimension === "other" ? ui("coverage.other") : r.dimension)} · {r.state}
                  {r.reason ? ` (${REASON_KEYS[r.reason] ? ui(REASON_KEYS[r.reason]) : r.reason})` : ""}: {r.lesson}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
        <p className="text-muted-foreground text-xs">{data?.note ?? ui("coverage.defaultNote")}</p>
      </CardContent>
    </Card>
  );
}
