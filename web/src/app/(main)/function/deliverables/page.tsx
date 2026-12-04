"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";

import { EyeIcon, FileDownIcon, FileTextIcon, Loader2Icon, PlusIcon, SparklesIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { ReportBuilder } from "@/components/delivery/report-builder";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api } from "@/lib/api";
import type { ReportListResponse, ReportRecord } from "@/lib/types";

const PAGE_SIZE = 50;
// 列表一次取回来的上限；超出部分只提示总数。
const MAX_REPORTS = 500;

const SEVERITY_LABEL: Array<[string, string, string]> = [
  ["critical", "严重", "border-red-500/40 text-red-700 dark:text-red-400"],
  ["high", "高危", "border-orange-500/40 text-orange-700 dark:text-orange-400"],
  ["medium", "中危", "border-amber-500/40 text-amber-700 dark:text-amber-400"],
  ["low", "低危", "border-emerald-500/40 text-emerald-700 dark:text-emerald-400"],
];

function fmtTime(iso: string): string {
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? iso : at.toLocaleString("zh-CN", { hour12: false });
}

function errMsg(error: unknown): string {
  return (error as Error).message;
}

// 接口给不全时当空列表（演示模式的兜底会回空数组或空对象）。
function reportListOf(result: Partial<ReportListResponse> | null | undefined): ReportRecord[] {
  return Array.isArray(result?.reports) ? result.reports.filter((item) => item && typeof item.id === "string") : [];
}

function ReportRow({
  record,
  busyKey,
  onDownload,
  onDelete,
}: {
  record: ReportRecord;
  busyKey: string | null;
  onDownload: (record: ReportRecord, format: "docx" | "md") => void;
  onDelete: (record: ReportRecord) => void;
}) {
  const previewHref = `/function/deliverables/report?id=${encodeURIComponent(record.id)}`;
  return (
    <TableRow>
      <TableCell className="pl-4">
        <div className="flex max-w-[22rem] flex-col">
          <Link href={previewHref} className="truncate font-medium hover:underline" title={record.title}>
            {record.title}
          </Link>
          <span className="truncate text-[11px] text-muted-foreground">
            #{record.id}
            {record.client ? ` · ${record.client}` : ""}
            {record.include_overview ? " · 带概览" : ""}
            {record.include_detailed ? " · 带详细报告" : ""}
          </span>
        </div>
      </TableCell>
      <TableCell className="max-w-[14rem] truncate text-xs text-muted-foreground">
        {record.task_id ? (
          <Link href={`/function/tasks/detail?id=${record.task_id}`} className="hover:underline">
            任务 #{record.task_id}
          </Link>
        ) : (
          "—"
        )}
      </TableCell>
      <TableCell>
        <span className="flex flex-wrap items-center gap-1 text-xs tabular-nums">
          <span>{record.finding_count} 个</span>
          {record.incomplete > 0 ? (
            <Badge variant="outline" className="h-4 px-1 text-[10px] font-normal text-amber-700 dark:text-amber-400">
              {record.incomplete} 待补录
            </Badge>
          ) : null}
          {SEVERITY_LABEL.filter(([key]) => (record.stats[key] ?? 0) > 0).map(([key, label, cls]) => (
            <Badge key={key} variant="outline" className={`h-4 px-1 text-[10px] font-normal ${cls}`}>
              {label} {record.stats[key]}
            </Badge>
          ))}
        </span>
      </TableCell>
      <TableCell className="text-xs whitespace-nowrap text-muted-foreground">{fmtTime(record.created_at)}</TableCell>
      <TableCell className="pr-4 text-right">
        <div className="flex items-center justify-end gap-0.5">
          <Button asChild size="icon-sm" variant="ghost" aria-label="预览报告" title="预览">
            <Link href={previewHref}>
              <EyeIcon />
            </Link>
          </Button>
          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            aria-label="导出 Word"
            title="导出 Word"
            disabled={busyKey !== null}
            onClick={() => onDownload(record, "docx")}
          >
            {busyKey === `${record.id}:docx` ? <Loader2Icon className="animate-spin" /> : <FileDownIcon />}
          </Button>
          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            aria-label="下载 Markdown"
            title="下载 Markdown"
            disabled={busyKey !== null}
            onClick={() => onDownload(record, "md")}
          >
            {busyKey === `${record.id}:md` ? <Loader2Icon className="animate-spin" /> : <FileTextIcon />}
          </Button>
          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            aria-label="删除报告"
            title="删除报告"
            onClick={() => onDelete(record)}
          >
            <Trash2Icon />
          </Button>
        </div>
      </TableCell>
    </TableRow>
  );
}

/** 「报告记录」卡的表体：读失败 / 加载中 / 还没有报告 / 列表。 */
function ReportRecords({
  error,
  loading,
  reports,
  total,
  busyKey,
  onRetry,
  onCreate,
  onDownload,
  onDelete,
}: {
  error: string;
  loading: boolean;
  reports: ReportRecord[];
  total: number;
  busyKey: string | null;
  onRetry: () => void;
  onCreate: () => void;
  onDownload: (record: ReportRecord, format: "docx" | "md") => void;
  onDelete: (record: ReportRecord) => void;
}) {
  if (error) {
    return (
      <div className="mx-4 flex flex-col items-center justify-center gap-3 rounded-lg border border-destructive/40 py-12 text-sm text-destructive">
        读报告记录失败：{error}
        <Button size="sm" variant="outline" onClick={onRetry}>
          重试
        </Button>
      </div>
    );
  }
  if (loading) {
    return (
      <div className="mx-4 flex items-center justify-center gap-2 py-16 text-sm text-muted-foreground">
        <Loader2Icon className="size-4 animate-spin" /> 加载中…
      </div>
    );
  }
  if (reports.length === 0) {
    return (
      <div className="mx-4 flex flex-col items-center justify-center gap-3 rounded-lg border border-dashed py-16 text-center text-sm text-muted-foreground">
        <FileTextIcon className="size-8 opacity-40" />
        还没有报告。选一个任务、勾上已确认的漏洞就能生成。
        <Button size="sm" onClick={onCreate}>
          生成交付报告
        </Button>
      </div>
    );
  }
  return (
    <>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className="pl-4">报告</TableHead>
            <TableHead>任务</TableHead>
            <TableHead>漏洞</TableHead>
            <TableHead>生成时间</TableHead>
            <TableHead className="pr-4 text-right">操作</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {reports.map((record) => (
            <ReportRow key={record.id} record={record} busyKey={busyKey} onDownload={onDownload} onDelete={onDelete} />
          ))}
        </TableBody>
      </Table>
      {total > reports.length ? (
        <div className="border-t py-3 text-center text-xs text-muted-foreground">
          只列出最近 {reports.length} 份，共 {total} 份。
        </div>
      ) : null}
    </>
  );
}

/**
 * 交付报告页：生成过的报告都在这里。每份是生成时冻结的快照，存在后端（report_records），
 * 预览、导出 Word、下载 Markdown 都从快照出。深链：?task=<id>&new=1 直接打开向导并预选任务；?finding=<id> 预选那条漏洞。
 */
function DeliverablesInner() {
  const searchParams = useSearchParams();
  const router = useRouter();
  const openNew = searchParams.get("new") === "1";
  const taskParam = searchParams.get("task");
  const findingParam = searchParams.get("finding");
  const [reports, setReports] = React.useState<ReportRecord[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [builderOpen, setBuilderOpen] = React.useState(false);
  const [presetTask, setPresetTask] = React.useState<string | undefined>();
  const [presetFinding, setPresetFinding] = React.useState<string | undefined>();
  const [pendingDelete, setPendingDelete] = React.useState<ReportRecord | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [busyKey, setBusyKey] = React.useState<string | null>(null);
  const reloadSeq = React.useRef(0);

  const load = React.useCallback(async () => {
    const mine = ++reloadSeq.current;
    try {
      const first = await api.reports({ limit: PAGE_SIZE, offset: 0 });
      const all = [...reportListOf(first)];
      const total = Number(first?.total) || all.length;
      // 统计卡要数全量，所以把剩下的页也取回来；列表记录不带快照，很轻。
      while (all.length < total && all.length < MAX_REPORTS) {
        const more = await api.reports({ limit: PAGE_SIZE, offset: all.length });
        const page = reportListOf(more);
        if (page.length === 0) break;
        all.push(...page);
      }
      if (mine !== reloadSeq.current) return;
      setReports(all);
      setTotal(total);
      setError("");
    } catch (err) {
      if (mine === reloadSeq.current) setError(errMsg(err));
    } finally {
      if (mine === reloadSeq.current) setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  // 深链处理完就把参数从地址栏抹掉，免得刷新一次又弹出向导。
  React.useEffect(() => {
    if (!openNew && !findingParam) return;
    setPresetTask(taskParam ?? undefined);
    setPresetFinding(findingParam ?? undefined);
    setBuilderOpen(true);
    router.replace("/function/deliverables", { scroll: false });
  }, [findingParam, openNew, router, taskParam]);

  const stats = React.useMemo(() => {
    const tasks = new Set(reports.map((item) => item.task_id).filter(Boolean));
    const findings = reports.reduce((sum, item) => sum + item.finding_count, 0);
    return { reports: total, tasks: tasks.size, findings };
  }, [reports, total]);

  function openBuilder() {
    setPresetTask(undefined);
    setPresetFinding(undefined);
    setBuilderOpen(true);
  }

  async function download(record: ReportRecord, format: "docx" | "md") {
    setBusyKey(`${record.id}:${format}`);
    try {
      await api.downloadReport(record.id, format);
      toast.success(format === "docx" ? "Word 报告已下载" : "Markdown 已下载");
    } catch (err) {
      toast.error(`下载失败：${errMsg(err)}`);
    } finally {
      setBusyKey(null);
    }
  }

  async function confirmDelete() {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await api.deleteReport(pendingDelete.id);
      toast.success("报告已删除");
      setPendingDelete(null);
      await load();
    } catch (err) {
      toast.error(`删除失败：${errMsg(err)}`);
    } finally {
      setDeleting(false);
    }
  }

  return (
    <div className="flex flex-1 flex-col gap-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold tracking-tight">交付报告</h1>
          <p className="text-muted-foreground text-sm">
            每个漏洞固定五段：标题 / 危害 / 描述 / 复现 / 修复建议。报告是生成时的快照，预览与导出都从快照出。
          </p>
        </div>
        <Button type="button" size="sm" onClick={openBuilder}>
          <SparklesIcon data-icon="inline-start" />
          生成交付报告
        </Button>
      </div>

      <div className="grid grid-cols-3 gap-2">
        {[
          { label: "已生成报告", value: stats.reports },
          { label: "覆盖任务", value: stats.tasks },
          { label: "导出漏洞", value: stats.findings },
        ].map((item) => (
          <Card key={item.label} className="py-0">
            <CardContent className="flex items-center gap-2.5 px-3.5 py-3">
              <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-muted">
                <FileTextIcon className="size-4 text-muted-foreground" />
              </span>
              <div className="min-w-0">
                <div className="text-lg leading-none font-semibold tabular-nums">{item.value}</div>
                <div className="mt-1 text-[11px] text-muted-foreground">{item.label}</div>
              </div>
            </CardContent>
          </Card>
        ))}
      </div>

      <Card>
        <CardHeader className="flex flex-row flex-wrap items-center justify-between gap-2">
          <div>
            <CardTitle className="text-sm">报告记录</CardTitle>
            <CardDescription>点「预览」检查版式，确认无误后导出 Word 或下载 Markdown。</CardDescription>
          </div>
          <Button size="sm" variant="outline" onClick={openBuilder}>
            <PlusIcon data-icon="inline-start" />
            新建报告
          </Button>
        </CardHeader>
        <CardContent className="px-0">
          <ReportRecords
            error={error}
            loading={loading}
            reports={reports}
            total={total}
            busyKey={busyKey}
            onRetry={() => void load()}
            onCreate={openBuilder}
            onDownload={(record, format) => void download(record, format)}
            onDelete={setPendingDelete}
          />
        </CardContent>
      </Card>

      <ReportBuilder
        open={builderOpen}
        onOpenChange={(next) => {
          setBuilderOpen(next);
          if (!next) {
            setPresetTask(undefined);
            setPresetFinding(undefined);
          }
        }}
        presetTaskId={presetTask}
        presetFindingId={presetFinding}
      />

      <AlertDialog open={pendingDelete !== null} onOpenChange={(next) => !next && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>删除报告「{pendingDelete?.title}」？</AlertDialogTitle>
            <AlertDialogDescription>
              报告快照会从列表移除，漏洞本身不受影响；已经导出的 Word / Markdown 文件不受影响。
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>取消</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(event) => {
                event.preventDefault();
                void confirmDelete();
              }}
            >
              {deleting ? "删除中…" : "删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function DeliverablesPage() {
  return (
    <React.Suspense fallback={null}>
      <DeliverablesInner />
    </React.Suspense>
  );
}
