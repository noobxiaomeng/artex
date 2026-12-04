"use client";

import * as React from "react";

import { RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { api } from "@/lib/api";
import {
  COVERAGE_STATUS_CLASS,
  COVERAGE_STATUS_LABEL,
  COVERAGE_STATUSES,
  type CoverageMatrixData,
  coverageDimensionRows,
  coverageHeadline,
  gapText,
  reflectionLine,
} from "@/lib/coverage-matrix";
import { cn } from "@/lib/utils";

const DEFAULT_NOTE = "未测不等于有漏洞，只说明还没有人去看；零产出 = 跑过但什么都没留下。";

/** 覆盖页签下方的「维度覆盖」区块：资产 × 打法各格的状态计数、未测缺口排名、最近的终态反思。
 *  数据一次取自 /tasks/{id}/coverage-matrix；覆盖图那边的请求互不依赖，两边并行。 */
export function CoverageMatrixSection({ taskId }: { taskId: string }) {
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

  let headline = "加载中…";
  if (data) {
    headline = data.enabled ? coverageHeadline(data) : "资产覆盖度功能已关闭，矩阵不计算；终态反思照常记录。";
  }

  return (
    <Card>
      <CardContent className="space-y-4 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="font-semibold text-sm">维度覆盖（资产 × 打法）</h3>
            <p className="text-muted-foreground text-xs">{headline}</p>
          </div>
          <Button variant="outline" size="sm" onClick={() => setReloads((n) => n + 1)}>
            <RefreshCw /> 刷新
          </Button>
        </div>
        {error ? <p className="text-destructive text-xs">{error}</p> : null}
        {data?.enabled ? (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-muted-foreground text-xs">
                  <th className="py-1 pr-4 font-medium">维度</th>
                  {COVERAGE_STATUSES.map((status) => (
                    <th key={status} className={cn("py-1 pr-4 text-right font-medium", COVERAGE_STATUS_CLASS[status])}>
                      {COVERAGE_STATUS_LABEL[status]}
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
            <h4 className="font-medium text-sm">最该补的缺口（未测数 × 资产类型权重 × 维度权重）</h4>
            <ul className="space-y-0.5 text-muted-foreground text-xs">
              {gaps.map((gap) => (
                <li key={`${gap.asset_type}:${gap.dimension}`}>{gapText(gap)}</li>
              ))}
            </ul>
          </div>
        ) : null}
        {reflections.length > 0 ? (
          <div className="space-y-1">
            <h4 className="font-medium text-sm">最近的终态反思（引擎在意图结束时自动沉淀，不调模型）</h4>
            <ul className="space-y-1 text-xs">
              {reflections.map((r) => (
                <li key={r.intent_id}>{reflectionLine(r)}</li>
              ))}
            </ul>
          </div>
        ) : null}
        <p className="text-muted-foreground text-xs">{data?.note ?? DEFAULT_NOTE}</p>
      </CardContent>
    </Card>
  );
}
