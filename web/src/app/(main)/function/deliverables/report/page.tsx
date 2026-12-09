"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, DownloadIcon, FileDownIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { ReportDocument } from "@/components/delivery/report-document";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useUITranslation } from "@/i18n/use-ui-translation";
import { api, errorStatus } from "@/lib/api";
import type { DeliveryDoc, ReportDetail, ReportRecord } from "@/lib/types";

function errMsg(error: unknown): string {
  return (error as Error).message;
}

// 报告记录与冻结快照：接口给不全就当没读到（演示模式的兜底会回空对象）。
function reportDetailOf(result: Partial<ReportDetail> | null | undefined): ReportDetail | null {
  if (!result?.record || !result?.doc) return null;
  const record = result.record as Partial<ReportRecord>;
  const doc = result.doc as Partial<DeliveryDoc>;
  if (typeof record.id !== "string" || !Array.isArray(doc.findings)) return null;
  return result as ReportDetail;
}

function fmtTime(iso: string, locale: string): string {
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? iso : at.toLocaleString(locale, { hour12: false });
}

/**
 * 报告预览：读后端冻结的快照，排成与导出的 Word 同一个版式；确认无误后导出 Word 或下载 Markdown。
 * 预览只读——要改内容得回漏洞详情改交付内容，再重新生成。
 */
function ReportPreviewInner() {
  const { ui, liveUI, i18n } = useUITranslation();
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const [detail, setDetail] = React.useState<ReportDetail | null>(null);
  // 读不到报告时的原因；空串表示还在读。
  const [notice, setNotice] = React.useState("");
  const [busy, setBusy] = React.useState<"docx" | "md" | null>(null);
  const loadSeq = React.useRef(0);

  React.useEffect(() => {
    const mine = ++loadSeq.current;
    setDetail(null);
    setNotice("");
    if (!id) {
      setNotice(liveUI("fixed.reportIdRequired"));
      return;
    }
    api
      .reportRecord(id)
      .then((result) => {
        if (mine !== loadSeq.current) return;
        const detail = reportDetailOf(result);
        if (detail) setDetail(detail);
        else setNotice(liveUI("fixed.reportNotFound", { id }));
      })
      .catch((err) => {
        if (mine !== loadSeq.current) return;
        setNotice(errorStatus(err) === 404 ? liveUI("fixed.reportNotFound", { id }) : liveUI("fixed.reportLoadFailed", { message: errMsg(err) }));
      });
  }, [id, liveUI]);

  async function download(format: "docx" | "md") {
    if (!detail) return;
    setBusy(format);
    try {
      await api.downloadReport(detail.record.id, format);
      toast.success(liveUI(format === "docx" ? "fixed.wordDownloaded" : "fixed.markdownDownloaded"));
    } catch (err) {
      toast.error(liveUI("fixed.downloadFailed", { message: errMsg(err) }));
    } finally {
      setBusy(null);
    }
  }

  if (!detail) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-sm text-muted-foreground">{notice || ui("common.loading")}</p>
        <Button asChild variant="outline" size="sm">
          <Link href="/function/deliverables">
            <ArrowLeftIcon data-icon="inline-start" />
            {ui("fixed.backToReports")}
          </Link>
        </Button>
      </div>
    );
  }

  const { record, doc } = detail;
  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button asChild variant="ghost" size="icon" className="size-7" aria-label={ui("fixed.backToReports")}>
          <Link href="/function/deliverables">
            <ArrowLeftIcon />
          </Link>
        </Button>
        <div className="min-w-0 flex-1">
          <h1 className="truncate text-sm font-semibold" title={record.title}>
            {record.title}
          </h1>
          <p className="truncate text-xs text-muted-foreground">
            {ui("fixed.reportSnapshotMeta", {
              count: record.finding_count,
              time: fmtTime(record.created_at, i18n.resolvedLanguage ?? "zh-CN"),
            })}
          </p>
        </div>
        {record.incomplete > 0 ? (
          <Badge
            variant="outline"
            className="border-amber-500/40 text-amber-700 dark:text-amber-400"
            title={ui("fixed.incompleteHelp")}
          >
            {ui("fixed.incompleteCount", { count: record.incomplete })}
          </Badge>
        ) : null}
        <Button type="button" size="sm" variant="outline" disabled={busy !== null} onClick={() => void download("md")}>
          {busy === "md" ? <Loader2Icon className="animate-spin" /> : <DownloadIcon data-icon="inline-start" />}
          {ui("fixed.downloadMarkdown")}
        </Button>
        <Button type="button" size="sm" disabled={busy !== null} onClick={() => void download("docx")}>
          {busy === "docx" ? <Loader2Icon className="animate-spin" /> : <FileDownIcon data-icon="inline-start" />}
          {ui("fixed.exportWord")}
        </Button>
      </div>
      <div className="flex-1 overflow-x-auto">
        <ReportDocument doc={doc} />
      </div>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function ReportPreviewPage() {
  return (
    <React.Suspense fallback={null}>
      <ReportPreviewInner />
    </React.Suspense>
  );
}
