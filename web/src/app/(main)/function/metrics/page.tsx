"use client";

import * as React from "react";

import {
  Bar,
  BarChart,
  CartesianGrid,
  Tooltip as RechartsTooltip,
  XAxis,
  YAxis,
} from "recharts";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import { type ChartConfig, ChartContainer, ChartTooltip, ChartTooltipContent } from "@/components/ui/chart";
import { Progress } from "@/components/ui/progress";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import type { FindingMetricRow, FindingMetrics } from "@/lib/types";

// ── 图表配置：intake 三态固定配色（与发现页徽章语义一致）──────────────────────

const intakeChartConfig = (ui: UITranslate) => ({
  eligible: { label: ui("metrics.eligible"), color: "hsl(160 60% 45%)" },
  rejected: { label: ui("metrics.rejected"), color: "hsl(0 72% 55%)" },
  needs_review: { label: ui("metrics.needsReview"), color: "hsl(38 92% 55%)" },
}) satisfies ChartConfig;

const funnelLabels = (ui: UITranslate): Record<string, string> => ({
  eligible: ui("metrics.eligible"),
  rejected: ui("metrics.rejected"),
  needs_review: ui("metrics.needsReview"),
  unevaluated: ui("metrics.unevaluated"),
});

const periods = (ui: UITranslate) => [
  { v: "0", label: ui("metrics.all") },
  { v: "7", label: ui("metrics.days", { count: 7 }) },
  { v: "30", label: ui("metrics.days", { count: 30 }) },
] as const;

// ── helpers ──────────────────────────────────────────────────────────────────

function funnelCount(m: FindingMetrics | null, dim: string): number {
  return m?.intake_funnel?.find((r) => r.dim === dim)?.count ?? 0;
}

function pct(n: number, total: number): number {
  if (total <= 0) return 0;
  return Math.round((n / total) * 100);
}

/** 接受率口径与后端一致：eligible / (eligible + rejected)。分母 0 时无意义。 */
function acceptanceRate(m: FindingMetrics | null): number | null {
  const el = funnelCount(m, "eligible");
  const rj = funnelCount(m, "rejected");
  if (el + rj === 0) return null;
  return el / (el + rj);
}

function intakeRateLabel(m: FindingMetrics | null): string {
  const rate = acceptanceRate(m);
  return rate === null ? "—" : `${(rate * 100).toFixed(1)}%`;
}

/** 空维度兜底：mock/新库下端点可能返回空切片，图表区显示占位而不是空白。 */
function hasRows(rows: FindingMetricRow[] | undefined): boolean {
  return (rows?.length ?? 0) > 0;
}

// ── 子组件 ───────────────────────────────────────────────────────────────────

function IntakeSliceChart({
  title,
  rows,
  emptyHint,
  ui,
}: {
  title: string;
  rows: FindingMetricRow[] | undefined;
  emptyHint: string;
  ui: UITranslate;
}) {
  const data = (rows ?? []).map((r) => ({
    dim: r.dim === "" ? ui("metrics.unknown") : r.dim,
    eligible: r.eligible ?? 0,
    rejected: r.rejected ?? 0,
    needs_review: r.needs_review ?? 0,
  }));
  return (
    <Card className="p-4">
      <div className="mb-3 text-xs font-semibold">{title}</div>
      {!hasRows(rows) ? (
        <div className="flex items-center justify-center text-xs text-muted-foreground" style={{ minHeight: 160 }}>
          {emptyHint}
        </div>
      ) : (
        <ChartContainer config={intakeChartConfig(ui)} className="h-[180px] w-full">
          <BarChart data={data} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} maxBarSize={32}>
            <CartesianGrid vertical={false} />
            <XAxis dataKey="dim" tickLine={false} axisLine={false} tick={{ fontSize: 10 }} tickMargin={6} />
            <YAxis tickLine={false} axisLine={false} tick={{ fontSize: 10 }} width={36} allowDecimals={false} />
            <RechartsTooltip cursor={false} content={<ChartTooltipContent />} />
            <Bar dataKey="eligible" stackId="1" fill="var(--color-eligible)" />
            <Bar dataKey="rejected" stackId="1" fill="var(--color-rejected)" />
            <Bar dataKey="needs_review" stackId="1" fill="var(--color-needs_review)" radius={[4, 4, 0, 0]} />
          </BarChart>
        </ChartContainer>
      )}
    </Card>
  );
}

function Dim2Table({
  title,
  headA,
  headB,
  rows,
  emptyHint,
  ui,
}: {
  title: string;
  headA: string;
  headB: string;
  rows: FindingMetricRow[] | undefined;
  emptyHint: string;
  ui: UITranslate;
}) {
  return (
    <Card className="gap-2 p-4">
      <div className="text-xs font-semibold">{title}</div>
      <CardContent className="p-0">
        {!hasRows(rows) ? (
          <div className="py-6 text-center text-xs text-muted-foreground">{emptyHint}</div>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="h-8 text-[11px]">{headA}</TableHead>
                <TableHead className="h-8 text-[11px]">{headB}</TableHead>
                <TableHead className="h-8 text-right text-[11px]">{ui("metrics.count")}</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {(rows ?? []).slice(0, 10).map((r) => (
                <TableRow key={`${r.dim}/${r.dim2 ?? ""}`}>
                  <TableCell className="py-1.5 text-xs">{r.dim}</TableCell>
                  <TableCell className="py-1.5">
                    <Badge variant={r.dim2 === "rejected" ? "destructive" : "secondary"} className="text-[10px]">
                      {r.dim2 ?? "—"}
                    </Badge>
                  </TableCell>
                  <TableCell className="py-1.5 text-right font-mono text-xs tabular-nums">{r.count}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

// ── 页面 ─────────────────────────────────────────────────────────────────────

export default function FindingMetricsPage() {
  const { ui } = useUITranslation();
  const [metrics, setMetrics] = React.useState<FindingMetrics | null>(null);
  const [days, setDays] = React.useState("0");
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);

  const load = React.useCallback(async (d: string) => {
    setLoading(true);
    setError(null);
    try {
      const m = await api.findingMetrics(d === "0" ? undefined : Number(d));
      setMetrics(m);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    load(days);
  }, [days, load]);

  const total = metrics?.totals?.findings ?? 0;
  const eligible = funnelCount(metrics, "eligible");
  const rejected = funnelCount(metrics, "rejected");
  const needsReview = funnelCount(metrics, "needs_review");
  const unevaluated = funnelCount(metrics, "unevaluated");

  const kpis = [
    { label: ui("metrics.total"), value: total, hint: metrics ? (days === "0" ? ui("metrics.allTime") : ui("metrics.recentDays", { count: days })) : "" },
    { label: ui("metrics.eligible"), value: eligible, hint: `${pct(eligible, total)}%` },
    { label: ui("metrics.rejected"), value: rejected, hint: `${pct(rejected, total)}%` },
    { label: ui("metrics.needsReview"), value: needsReview, hint: needsReview > 0 ? ui("metrics.manualBacklog") : ui("metrics.clear") },
    { label: ui("metrics.unevaluated"), value: unevaluated, hint: unevaluated > 0 ? ui("metrics.waiting") : ui("metrics.noBacklog") },
    { label: ui("metrics.acceptanceRate"), labelOnly: true, value: null, hint: "eligible / (eligible + rejected)" },
  ];

  const funnel = [
    { dim: "eligible", count: eligible, color: "hsl(160 60% 45%)" },
    { dim: "rejected", count: rejected, color: "hsl(0 72% 55%)" },
    { dim: "needs_review", count: needsReview, color: "hsl(38 92% 55%)" },
    { dim: "unevaluated", count: unevaluated, color: "hsl(215 16% 55%)" },
  ];

  return (
    <div className="flex flex-col gap-4 p-4 lg:p-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold tracking-tight">{ui("metrics.title")}</h1>
          <p className="text-xs text-muted-foreground">{ui("metrics.description")}</p>
        </div>
        <div className="flex items-center gap-2">
          <ToggleGroup
            type="single"
            value={days}
            onValueChange={(v) => {
              if (v) setDays(v);
            }}
            variant="outline"
          >
            {periods(ui).map(({ v, label }) => (
              <ToggleGroupItem key={v} value={v} aria-label={ui("metrics.timeWindow", { period: label })}>
                {label}
              </ToggleGroupItem>
            ))}
          </ToggleGroup>
          <Button variant="outline" size="sm" onClick={() => load(days)} disabled={loading}>
            {loading ? ui("metrics.refreshing") : ui("metrics.refresh")}
          </Button>
        </div>
      </div>

      {error ? (
        <Card className="p-4 text-sm text-destructive">
          {ui("metrics.loadFailed")}{error}
          <Button variant="outline" size="sm" className="ml-3" onClick={() => load(days)}>
            {ui("metrics.retry")}
          </Button>
        </Card>
      ) : null}

      {/* ── KPI 行 ── */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {kpis.map((k) => (
          <Card key={k.label} className="gap-1 py-4">
            <CardHeader className="pb-0">
              <div className="text-[10px] text-muted-foreground">{k.label}</div>
              {k.value === null ? (
                <div className="text-2xl font-semibold tabular-nums">{loading ? "…" : intakeRateLabel(metrics)}</div>
              ) : (
                <div className="text-2xl font-semibold tabular-nums">{loading ? "…" : k.value}</div>
              )}
            </CardHeader>
            <CardContent className="text-[10px] text-muted-foreground">{k.hint}</CardContent>
          </Card>
        ))}
      </div>

      {/* ── 收录漏斗 ── */}
      <Card className="gap-3 p-4">
        <div className="text-xs font-semibold">{ui("metrics.funnel")}</div>
        <CardContent className="flex flex-col gap-2.5 p-0">
          {funnel.map((f) => (
            <div key={f.dim} className="flex items-center gap-3">
              <div className="w-16 shrink-0 text-xs text-muted-foreground">{funnelLabels(ui)[f.dim]}</div>
              <Progress value={pct(f.count, total)} className="h-2.5" />
              <div className="w-14 shrink-0 text-right font-mono text-xs tabular-nums">{f.count}</div>
              <div className="w-10 shrink-0 text-right text-[10px] text-muted-foreground">{pct(f.count, total)}%</div>
            </div>
          ))}
        </CardContent>
      </Card>

      {/* ── 维度切片（vulnclass / severity / model / task_mode）── */}
      <div className="grid gap-3 lg:grid-cols-2">
        <IntakeSliceChart ui={ui} title={ui("metrics.byVulnClass")} rows={metrics?.by_vulnclass} emptyHint={ui("metrics.noVulnClass")} />
        <IntakeSliceChart ui={ui} title={ui("metrics.bySeverity")} rows={metrics?.by_severity} emptyHint={ui("metrics.noSeverity")} />
        <IntakeSliceChart
          ui={ui}
          title={ui("metrics.byModel")}
          rows={metrics?.by_model}
          emptyHint={ui("metrics.noModel")}
        />
        <IntakeSliceChart
          ui={ui}
          title={ui("metrics.byTaskMode")}
          rows={metrics?.by_task_mode}
          emptyHint={ui("metrics.noTaskMode")}
        />
      </div>

      {/* ── 闸门遥测 / 平台真值 / 单任务 ── */}
      <div className="grid gap-3 lg:grid-cols-3">
        <Dim2Table ui={ui} title={ui("metrics.gateTop")} headA={ui("metrics.gate")} headB={ui("metrics.action")} rows={metrics?.gate_top} emptyHint={ui("metrics.noGate")} />
        <Dim2Table
          ui={ui}
          title={ui("metrics.submissions")}
          headA={ui("metrics.platform")}
          headB={ui("metrics.result")}
          rows={metrics?.submission_stats}
          emptyHint={ui("metrics.noSubmissions")}
        />
        <Dim2Table
          ui={ui}
          title={ui("metrics.perTask")}
          headA={ui("metrics.taskId")}
          headB="—"
          rows={metrics?.per_task}
          emptyHint={ui("metrics.noTaskData")}
        />
      </div>
    </div>
  );
}
