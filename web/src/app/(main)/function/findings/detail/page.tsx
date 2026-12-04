"use client";

import * as React from "react";

import Link from "next/link";
import { useSearchParams } from "next/navigation";

import { ArrowLeftIcon, ArrowUpRightIcon, BotIcon, FileTextIcon, Loader2Icon, PencilIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { FindingDeliveryCard } from "@/components/delivery/finding-delivery-card";
import { FindingDeliveryEditor } from "@/components/delivery/finding-delivery-editor";
import { FindingReproSection } from "@/components/delivery/finding-repro-section";
import { hasReproduction, useFindingDelivery } from "@/components/delivery/use-finding-delivery";
import { FindingAutoChat } from "@/components/finding-auto-chat";
import { FindingCVEBadge } from "@/components/finding-cve-badge";
import { FindingReproductionPanel } from "@/components/finding-reproduction-panel";
import { FindingRetestPanel } from "@/components/finding-retest-panel";
import { FindingTimeline } from "@/components/finding-timeline";
import { FindingTrafficPanel } from "@/components/finding-traffic-panel";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger } from "@/components/ui/select";
import { Separator } from "@/components/ui/separator";
import { SidebarTrigger } from "@/components/ui/sidebar";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { Finding, FindingReportStatus, FindingStatus, Severity } from "@/lib/types";

import { FindingLineageView } from "./lineage";

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low"];
const FINDING_STATUSES: FindingStatus[] = [
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
];

function fmtTime(ts: string) {
  return new Date(ts).toLocaleString("zh-CN");
}

function usesStructuredReproduction(report: string) {
  return (
    /^##\s+(?:复现步骤|测试过程|复现过程)\s*$/im.test(report) && /^\s*(?:###\s*)?步骤\s*\d+[.、:：)）]/im.test(report)
  );
}

// 「复现过程」卡在还没有结构化复现时的占位：读完了就是空的，没读完是加载中。
function EmptyReproduction({ loaded }: { loaded: boolean }) {
  return (
    <div className="rounded-md border border-dashed px-3 py-6 text-center text-sm text-muted-foreground">
      {loaded
        ? "还没有结构化复现步骤。可点「编辑」补录，或让 Agent 在作业期用 set_finding_reproduction 记录。"
        : "加载中…"}
    </div>
  );
}

// 上一次报告补写的结果一行。
function lastRunOutcome(run: NonNullable<FindingReportStatus["last_run"]>) {
  if (run.timed_out) return "超时结束，报告可能没写出来";
  if (run.report_changed) return "详细报告已更新";
  return "没有写出新的报告";
}

// FieldRow is one label/value line in the right-hand status panel.
function FieldRow({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex items-start justify-between gap-3 py-2.5">
      <span className="shrink-0 pt-0.5 text-xs text-muted-foreground">{label}</span>
      <div className="flex min-w-0 flex-col items-end gap-1 text-right text-sm">{children}</div>
    </div>
  );
}

function FindingDetailInner() {
  const searchParams = useSearchParams();
  const id = searchParams.get("id") ?? "";
  const contextTaskId = searchParams.get("context_task") ?? "";
  const backHref = contextTaskId ? `/function/tasks/detail?id=${contextTaskId}&tab=findings` : "/function/findings";
  const [finding, setFinding] = React.useState<Finding | null>(null);
  const [loaded, setLoaded] = React.useState(false);
  const [tab, setTab] = React.useState("overview");
  const [reportGenerating, setReportGenerating] = React.useState(false);
  const [intakeRunning, setIntakeRunning] = React.useState(false);
  const [cvss4Vector, setCvss4Vector] = React.useState("");
  const [cvss4Saving, setCvss4Saving] = React.useState(false);
  const [exportingMd, setExportingMd] = React.useState(false);
  // 导出默认脱敏；自己拿去复测、要原始报文时再关掉。
  const [exportRedacted, setExportRedacted] = React.useState(true);
  const [autoChatOpen, setAutoChatOpen] = React.useState(false);
  const [reportChatOpen, setReportChatOpen] = React.useState(false);
  const [deliveryEditOpen, setDeliveryEditOpen] = React.useState(false);
  const [reportStatus, setReportStatus] = React.useState<FindingReportStatus | null>(null);
  const title = finding?.name || finding?.vulnclass || "未分类";
  const reportButtonText = finding?.report ? "重新生成步骤与报告" : "生成步骤与报告";
  // 交付内容（五段 + 就绪度）与结构化复现：左栏「复现过程」、右栏「交付」卡、编辑对话框共用。
  const delivery = useFindingDelivery(id || null, contextTaskId || undefined);
  // 补写状态轮询的序号：重新触发或离开页面时，旧的那一轮不再说话。
  const reportPollSeq = React.useRef(0);

  const load = React.useCallback(() => {
    if (!id) {
      setLoaded(true);
      return;
    }
    api
      .getFinding(id, contextTaskId || undefined)
      .then((f) => setFinding(f))
      .catch(() => setFinding(null))
      .finally(() => setLoaded(true));
  }, [contextTaskId, id]);
  React.useEffect(() => {
    load();
  }, [load]);
  React.useEffect(() => {
    setCvss4Vector(finding?.cvss4_vector ?? "");
  }, [finding?.cvss4_vector]);

  const saveCVSS4Vector = React.useCallback(async () => {
    if (!finding?.finding_id || finding.inherited || cvss4Saving) return;
    setCvss4Saving(true);
    try {
      const updated = await api.updateFinding(finding.finding_id, { cvss4_vector: cvss4Vector.trim() });
      setFinding(updated);
      toast.success(cvss4Vector.trim() ? "CVSS 4.0 向量已校验并保存" : "CVSS 4.0 评分已清除");
    } catch (e) {
      toast.error("CVSS 4.0 更新失败：" + (e as Error).message);
    } finally {
      setCvss4Saving(false);
    }
  }, [cvss4Saving, cvss4Vector, finding]);

  const changeSeverity = React.useCallback(
    async (next: Severity) => {
      if (!finding || finding.inherited || next === finding.severity) return;
      const prev = finding.severity;
      setFinding({ ...finding, severity: next });
      try {
        const updated = await api.setFindingSeverity(id, next);
        setFinding(updated);
        toast.success(`严重等级已改为「${statusMeta("severity", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, severity: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  const changeStatus = React.useCallback(
    async (next: FindingStatus) => {
      if (!finding || finding.inherited || next === finding.status) return;
      const prev = finding.status;
      setFinding({ ...finding, status: next });
      try {
        const updated = await api.setFindingStatus(id, next);
        setFinding(updated);
        toast.success(`处理状态已改为「${statusMeta("finding", next).label}」`);
      } catch (e) {
        setFinding((cur) => (cur ? { ...cur, status: prev } : cur));
        toast.error("更新失败：" + (e as Error).message);
      }
    },
    [finding, id],
  );

  // 进页面读一次补写现状（上一次补写的结果、是不是正在补写）。
  const refreshReportStatus = React.useCallback(async () => {
    if (!id) return;
    try {
      setReportStatus(await api.findingReportStatus(id, contextTaskId || undefined));
    } catch {
      // 读不到就不显示，不影响别的
    }
  }, [contextTaskId, id]);
  React.useEffect(() => {
    void refreshReportStatus();
  }, [refreshReportStatus]);
  React.useEffect(() => () => {
    reportPollSeq.current += 1;
  }, []);

  // 补写期间每 3 秒看一次状态；结束后刷新页面数据，并把这一次的结果如实告诉人。
  // 上限约 16 分钟：后端对一次补写的时限是 15 分钟。
  const pollReportStatus = React.useCallback(async () => {
    const mine = ++reportPollSeq.current;
    for (let round = 0; round < 330; round += 1) {
      if (round > 0) await new Promise((resolve) => setTimeout(resolve, 3000));
      if (mine !== reportPollSeq.current) return;
      try {
        const status = await api.findingReportStatus(id, contextTaskId || undefined);
        if (mine !== reportPollSeq.current) return;
        setReportStatus(status);
        if (status.regenerating) continue;
        void load();
        const last = status.last_run;
        if (last?.timed_out) toast.warning("这次补写超时结束，详细报告可能还没写出来");
        else if (last?.report_changed) toast.success("详细报告已更新");
        else toast.info("这次补写没有写出新的详细报告");
        return;
      } catch {
        // 读状态失败：下一轮再试
      }
    }
  }, [contextTaskId, id, load]);

  const generateReport = React.useCallback(async () => {
    if (!finding || finding.inherited || reportGenerating) return;
    setReportGenerating(true);
    try {
      await api.generateFindingReport(id);
      toast.success("已唤起报告撰写 Agent，正在补写…");
      await pollReportStatus();
    } catch (e) {
      toast.error(`触发补写失败：${(e as Error).message}`);
    } finally {
      setReportGenerating(false);
    }
  }, [finding, id, pollReportStatus, reportGenerating]);

  if (!finding) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-10 text-center">
        <p className="text-muted-foreground">{loaded ? `未找到发现 ${id}` : "加载中…"}</p>
        {loaded && (
          <Button asChild variant="outline">
            <Link href={backHref}>
              <ArrowLeftIcon /> 返回发现列表
            </Link>
          </Button>
        )}
      </div>
    );
  }

  const structuredReproduction = usesStructuredReproduction(finding.report || "");
  const regenerating = reportGenerating || Boolean(reportStatus?.regenerating);

  return (
    <>
      <Tabs value={tab} onValueChange={setTab} className="flex flex-1 flex-col gap-0">
      {/* Sticky header */}
      <header className="sticky top-0 z-10 flex flex-col gap-2 border-b bg-background/95 px-4 py-2.5 backdrop-blur lg:px-6">
        <div className="flex flex-wrap items-center gap-2">
          <SidebarTrigger className="-ml-1" />
          <Button asChild variant="ghost" size="icon" className="size-7">
            <Link href={backHref}>
              <ArrowLeftIcon />
            </Link>
          </Button>
          <ShieldAlertIcon className="size-4 text-muted-foreground" />
          {finding.case_id ? (
            <Button asChild variant="outline" size="sm">
              <Link
                href={`/function/findings/case?id=${finding.case_id}${contextTaskId ? `&context_task=${contextTaskId}` : ""}`}
              >
                所属漏洞文件夹
              </Link>
            </Button>
          ) : null}
          <h1 className="max-w-md truncate text-sm font-semibold" title={title}>
            {title}
          </h1>
          <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">#{finding.id}</code>
          <Separator orientation="vertical" className="mx-1 h-4" />
          <StatusBadge domain="severity" value={finding.severity} dot />
          <StatusBadge domain="finding" value={finding.status} dot />
          <FindingCVEBadge finding={finding} />
          {finding.intake_status ? (
            <Badge
              variant="outline"
              className={
                finding.intake_status === "rejected"
                  ? "border-red-300 text-red-600"
                  : finding.intake_status === "eligible"
                    ? "border-emerald-300 text-emerald-600"
                    : finding.intake_status === "unevaluated"
                      ? "border-muted-foreground/30 text-muted-foreground"
                      : "border-amber-300 text-amber-600"
              }
              title={finding.intake_reason || (finding.intake_status === "unevaluated" ? "尚未裁决：点「SRC 裁决」触发（任务需已配置 SRC 平台规则）" : undefined)}
            >
              SRC 收录：{finding.intake_status === "rejected" ? "不收录" : finding.intake_status === "eligible" ? "可提交" : finding.intake_status === "unevaluated" ? "未裁决" : "待复核"}
            </Badge>
          ) : null}
          {!finding.inherited && finding.finding_id ? (
            <Button
              variant="outline"
              size="sm"
              disabled={intakeRunning}
              title="按本任务 SRC 收录规则重新裁决这条漏洞是否值得提交（异步，稍后刷新查看）"
              onClick={async () => {
                setIntakeRunning(true);
                const before = finding.intake_status ?? "";
                try {
                  await api.intakeFinding(finding.finding_id!);
                  toast.success("SRC 收录裁决已触发，结果出来会自动刷新");
                  // 轮询：裁决是一次 LLM 调用（通常 10~30s），每 3s 刷新一次，
                  // 最多 10 次；状态变化即停并提示，用户无需手动刷新。
                  for (let i = 0; i < 10; i++) {
                    await new Promise((res) => setTimeout(res, 3000));
                    try {
                      const f = await api.getFinding(String(finding.finding_id!), contextTaskId || undefined);
                      if (f.intake_status && f.intake_status !== before) {
                        setFinding(f);
                        const label = f.intake_status === "eligible" ? "可提交" : f.intake_status === "rejected" ? "不收录" : f.intake_status === "needs_review" ? "待复核" : f.intake_status;
                        toast.success(`SRC 收录裁决完成：${label}${f.intake_reason ? `（${f.intake_reason.slice(0, 80)}）` : ""}`);
                        break;
                      }
                    } catch {
                      // 轮询失败忽略，下轮重试
                    }
                  }
                } catch (e) {
                  toast.error(`触发失败：${(e as Error).message}`);
                } finally {
                  setIntakeRunning(false);
                }
              }}
            >
              {intakeRunning ? <Spinner /> : null}SRC 裁决
            </Button>
          ) : null}
          <Button variant="outline" size="sm" onClick={() => setAutoChatOpen(true)} title="在当前页面打开 Auto Agent 对话">
            <BotIcon data-icon="inline-start" />
            询问 Auto Agent
          </Button>
          {!finding.inherited ? (
            <Button variant="outline" size="sm" onClick={() => setReportChatOpen(true)} title="打开当前漏洞报告撰写对话">
              <FileTextIcon data-icon="inline-start" />
              调整报告
            </Button>
          ) : null}
          {finding.finding_id ? (
            <>
              <Label className="flex items-center gap-1.5 font-normal text-xs text-muted-foreground">
                <Switch checked={exportRedacted} onCheckedChange={setExportRedacted} aria-label="导出时脱敏" />
                导出脱敏
              </Label>
              <Button
                variant="outline"
                size="sm"
                disabled={exportingMd}
                title={
                  exportRedacted
                    ? "下载本发现的完整 Markdown（概述/证据/详细报告/流量证据/SRC 收录裁决）。Cookie、令牌等凭据会替换成占位符；要原始报文请关掉「导出脱敏」"
                    : "下载本发现的完整 Markdown，按原文带出（含 Cookie、令牌等凭据）"
                }
                onClick={async () => {
                  if (!finding.finding_id) return;
                  setExportingMd(true);
                  try {
                    await api.exportFindingMarkdown(finding.finding_id, { redact: exportRedacted });
                    toast.success(exportRedacted ? "已开始下载 Markdown（已脱敏）" : "已开始下载 Markdown（原文）");
                  } catch (e) {
                    toast.error(`导出失败：${(e as Error).message}`);
                  } finally {
                    setExportingMd(false);
                  }
                }}
              >
                {exportingMd ? <Spinner /> : null}导出 MD
              </Button>
            </>
          ) : null}
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline">来源任务 #{finding.source_task_id} · 只读</Badge>
          )}
        </div>
        <TabsList>
          <TabsTrigger value="overview">概览</TabsTrigger>
          <TabsTrigger value="lineage">链路图</TabsTrigger>
          <TabsTrigger value="timeline">时间线</TabsTrigger>
        </TabsList>
      </header>

      {/* Tab content */}
      <div className="flex-1 p-4 lg:p-6">
        {/* 概览：左（摘要 + 证据）/ 右（状态区） */}
        <TabsContent value="overview" className="mt-0">
          <div className="grid gap-4 lg:grid-cols-3">
            {/* 左栏 */}
            <div className="flex flex-col gap-4 lg:col-span-2">
              <Card>
                <CardHeader>
                  <CardTitle className="text-sm">摘要</CardTitle>
                </CardHeader>
                <CardContent>
                  <p className="text-sm leading-relaxed whitespace-pre-wrap">{finding.summary || "（无摘要）"}</p>
                </CardContent>
              </Card>
              {/* 结构化复现：入口 / 前置条件 / 分步的请求、响应、预期与证明点，每步挂回真实流量包。 */}
              <Card>
                <CardHeader className="flex-row items-center justify-between">
                  <CardTitle className="text-sm">复现过程</CardTitle>
                  {!finding.inherited ? (
                    <Button type="button" size="sm" variant="outline" onClick={() => setDeliveryEditOpen(true)}>
                      <PencilIcon data-icon="inline-start" />
                      编辑
                    </Button>
                  ) : null}
                </CardHeader>
                <CardContent>
                  {hasReproduction(delivery.reproduction) ? (
                    <FindingReproSection
                      finding={finding}
                      contextTask={contextTaskId || undefined}
                      reproduction={delivery.reproduction}
                    />
                  ) : (
                    <EmptyReproduction loaded={delivery.loaded} />
                  )}
                </CardContent>
              </Card>
              {structuredReproduction ? (
                <FindingReproductionPanel finding={finding} contextTask={contextTaskId || undefined} />
              ) : (
                <>
                  <Card>
                    <CardHeader>
                      <CardTitle className="text-sm">证据 / PoC</CardTitle>
                    </CardHeader>
                    <CardContent>
                      {finding.evidence ? (
                        <pre className="max-h-[46vh] overflow-auto rounded-md bg-muted px-3 py-2 font-mono text-xs whitespace-pre-wrap">
                          {finding.evidence}
                        </pre>
                      ) : (
                        <p className="text-sm text-muted-foreground">（无证据）</p>
                      )}
                    </CardContent>
                  </Card>
                  <FindingTrafficPanel
                    key={`traffic:${id}`}
                    findingId={id}
                    contextTask={contextTaskId || undefined}
                    readOnly={finding.inherited}
                    onChanged={load}
                  />
                  <Card>
                    <CardHeader className="flex-row items-center justify-between">
                      <CardTitle className="flex items-center gap-2 text-sm">
                        详细报告
                        {regenerating ? (
                          <Badge variant="outline" className="text-[10px] font-normal">
                            补写中
                          </Badge>
                        ) : null}
                      </CardTitle>
                      <div className="flex flex-wrap items-center justify-end gap-2">
                        {finding.report && <CopyButton text={finding.report} successMessage="已复制详细报告" />}
                        {!finding.inherited ? (
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => void generateReport()}
                            disabled={regenerating}
                            title="由报告撰写 Agent 生成，不使用 Auto Agent；补写状态会在这里如实显示"
                          >
                            {regenerating ? (
                              <Loader2Icon data-icon="inline-start" className="animate-spin" />
                            ) : (
                              <FileTextIcon data-icon="inline-start" />
                            )}
                            {regenerating ? "补写中…" : reportButtonText}
                          </Button>
                        ) : null}
                      </div>
                    </CardHeader>
                    <CardContent>
                      {finding.report_stale ? (
                        <Alert>
                          <AlertDescription>证据或 CVSS 4.0 评分已变更，详细报告待更新。</AlertDescription>
                        </Alert>
                      ) : null}
                      {reportStatus?.last_run ? (
                        <p className="mb-2 text-[11px] text-muted-foreground">
                          上次补写 {fmtTime(reportStatus.last_run.started_at)}：{lastRunOutcome(reportStatus.last_run)}
                        </p>
                      ) : null}
                      {finding.report ? (
                        <Markdown text={finding.report} />
                      ) : (
                        <p className="text-sm text-muted-foreground">暂无详细报告。</p>
                      )}
                    </CardContent>
                  </Card>
                </>
              )}
            </div>

            {/* 右栏：状态区 */}
            <div className="flex min-w-0 flex-col gap-4 lg:sticky lg:top-24 lg:self-start">
              <Card className="h-fit">
                <CardHeader>
                  <CardTitle className="text-sm">状态</CardTitle>
                </CardHeader>
                <CardContent className="divide-y">
                  {/* 漏洞 ID */}
                  <FieldRow label="漏洞 ID">
                    <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                      #{finding.id}
                    </code>
                  </FieldRow>

                  {/* 严重等级 */}
                  <FieldRow label="严重等级">
                    {finding.inherited ? (
                      <StatusBadge domain="severity" value={finding.severity} dot />
                    ) : (
                      <Select value={finding.severity} onValueChange={(v) => changeSeverity(v as Severity)}>
                        <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                          <StatusBadge domain="severity" value={finding.severity} dot />
                        </SelectTrigger>
                        <SelectContent position="popper" align="end">
                          <SelectGroup>
                            {SEVERITIES.map((sv) => (
                              <SelectItem key={sv} value={sv}>
                                {statusMeta("severity", sv).label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    )}
                  </FieldRow>

                  {/* CVSS 4.0 是独立技术评分；不替代 SRC/人工严重等级。 */}
                  <FieldRow label="CVSS 4.0">
                    <div className="flex w-full max-w-sm flex-col items-end gap-2">
                      {finding.cvss4_score != null ? (
                        <div className="flex flex-wrap items-center justify-end gap-2">
                          <Badge variant="outline">{finding.cvss4_score.toFixed(1)} / 10.0</Badge>
                          {finding.cvss4_nomenclature ? (
                            <span className="text-xs text-muted-foreground">{finding.cvss4_nomenclature}</span>
                          ) : null}
                        </div>
                      ) : (
                        <span className="text-xs text-muted-foreground">未评分</span>
                      )}
                      {finding.cvss4_vector ? (
                        <code className="max-w-full break-all rounded bg-muted px-1.5 py-1 text-left font-mono text-[11px]">
                          {finding.cvss4_vector}
                        </code>
                      ) : null}
                      {!finding.inherited && finding.finding_id ? (
                        <>
                          <Input
                            value={cvss4Vector}
                            onChange={(event) => setCvss4Vector(event.target.value)}
                            placeholder="CVSS:4.0/AV:N/AC:L/..."
                            aria-label="CVSS 4.0 向量"
                            className="h-8 font-mono text-xs"
                          />
                          <Button
                            size="sm"
                            variant="outline"
                            disabled={cvss4Saving || cvss4Vector.trim() === (finding.cvss4_vector ?? "")}
                            onClick={() => void saveCVSS4Vector()}
                          >
                            {cvss4Saving ? <Spinner /> : null}校验并保存
                          </Button>
                          <span className="text-right text-[11px] text-muted-foreground">
                            服务端校验向量并计算分数；此评分不改变上方 SRC 严重等级。
                          </span>
                        </>
                      ) : null}
                    </div>
                  </FieldRow>

                  {/* 处理状态 */}
                  <FieldRow label="处理状态">
                    {finding.inherited ? (
                      <StatusBadge domain="finding" value={finding.status} dot />
                    ) : (
                      <Select value={finding.status} onValueChange={(v) => changeStatus(v as FindingStatus)}>
                        <SelectTrigger size="sm" className="h-7 w-auto border-none px-1 shadow-none focus-visible:ring-0">
                          <StatusBadge domain="finding" value={finding.status} dot />
                        </SelectTrigger>
                        <SelectContent position="popper" align="end">
                          <SelectGroup>
                            {FINDING_STATUSES.map((st) => (
                              <SelectItem key={st} value={st}>
                                {statusMeta("finding", st).label}
                              </SelectItem>
                            ))}
                          </SelectGroup>
                        </SelectContent>
                      </Select>
                    )}
                  </FieldRow>

                  {/* 漏洞类型 */}
                  <FieldRow label="漏洞类型">
                    {finding.vulnclass ? (
                      <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{finding.vulnclass}</code>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </FieldRow>

                  {/* 涉及资产 */}
                  <FieldRow label="涉及资产">
                    {finding.assets && finding.assets.length > 0 ? (
                      <div className="flex flex-wrap justify-end gap-1">
                        {finding.assets.map((a) => (
                          <code
                            key={a.id}
                            className="max-w-[16rem] truncate rounded bg-muted px-1.5 py-0.5 font-mono text-xs"
                            title={`${a.type} · ${a.label}`}
                          >
                            {a.label}
                          </code>
                        ))}
                      </div>
                    ) : (
                      <span className="text-muted-foreground">—</span>
                    )}
                  </FieldRow>

                  {/* 所属任务 */}
                  <FieldRow label="所属任务">
                    {finding.task_id ? (
                      <Link
                        href={`/function/tasks/detail?id=${finding.task_id}`}
                        className="inline-flex max-w-[16rem] items-center gap-1 text-primary hover:underline"
                        title={finding.task_description}
                      >
                        <span className="truncate">{finding.task_description || `#${finding.task_id}`}</span>
                        <ArrowUpRightIcon className="size-3 shrink-0" />
                      </Link>
                    ) : (
                      <span className="text-muted-foreground">—（任务已删除）</span>
                    )}
                  </FieldRow>

                  {/* 发现时间 */}
                  <FieldRow label="发现时间">
                    <span className="tabular-nums">{fmtTime(finding.ts)}</span>
                  </FieldRow>
                </CardContent>
              </Card>
              <FindingDeliveryCard
                data={delivery.data}
                loaded={delivery.loaded}
                readOnly={finding.inherited}
                onEdit={() => setDeliveryEditOpen(true)}
              />
              <FindingRetestPanel
                key={`retest:${id}`}
                findingId={id}
                readOnly={finding.inherited}
                onCompleted={load}
              />
            </div>
          </div>
        </TabsContent>

        {/* 链路图：从任务初始节点回溯到本漏洞节点的攻击链路 */}
        <TabsContent value="lineage" className="mt-0">
          <FindingLineageView findingId={finding.id} />
        </TabsContent>

        {/* 时间线：证据回验、复测结论、处置状态的变化，按发生的顺序 */}
        <TabsContent value="timeline" className="mt-0">
          <FindingTimeline findingId={finding.id} />
        </TabsContent>
      </div>
      </Tabs>
      <FindingAutoChat
        findingId={finding.id}
        findingTitle={title}
        open={autoChatOpen}
        onOpenChange={setAutoChatOpen}
      />
      <FindingAutoChat
        findingId={finding.id}
        findingTitle={title}
        agentKey="reporter"
        agentLabel="报告撰写 Agent"
        promptPlaceholder="描述要如何调整漏洞报告…"
        modal
        initialConversationId={finding.report_conversation_id}
        open={reportChatOpen}
        onOpenChange={setReportChatOpen}
      />
      <FindingDeliveryEditor
        findingId={id}
        open={deliveryEditOpen}
        onOpenChange={setDeliveryEditOpen}
        data={delivery.data}
        reproduction={delivery.reproduction}
        onSaved={() => {
          void delivery.reload();
          load();
        }}
      />
    </>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function FindingDetailPage() {
  return (
    <React.Suspense fallback={null}>
      <FindingDetailInner />
    </React.Suspense>
  );
}
