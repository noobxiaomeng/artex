"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import { FileTextIcon, Loader2Icon, SparklesIcon } from "lucide-react";
import { toast } from "sonner";

import { deliveryStateLabel } from "@/components/delivery/delivery-state";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { statusMeta } from "@/lib/status";
import type { DeliveryFinding, DeliveryProblem, Finding, Task } from "@/lib/types";
import { cn } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const DELIVERY_CHECK_BATCH = 200;

function chunkIDs<T>(ids: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < ids.length; i += size) out.push(ids.slice(i, i + size));
  return out;
}

// 接口给不全时当空列表（演示模式的兜底会回空对象）。
function listOf<T>(value: T[] | null | undefined): T[] {
  return Array.isArray(value) ? value : [];
}

/**
 * 生成交付报告：选任务、勾漏洞、填标题与委托方，后端按固定五段（标题 / 危害 / 描述 / 复现 / 修复建议）
 * 排成文档并把这份快照存成一条报告记录。能不能进报告、四段齐不齐都由后端判（交付接口）。
 */
export function ReportBuilder({
  open,
  onOpenChange,
  presetTaskId,
  presetFindingId,
  onGenerated,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  presetTaskId?: string;
  // 从漏洞详情「带进交付报告」进来时预先勾上这一条。
  presetFindingId?: string;
  onGenerated?: () => void;
}) {
  const router = useRouter();
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [taskId, setTaskId] = React.useState("");
  const [showAll, setShowAll] = React.useState(false);
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [readiness, setReadiness] = React.useState<Map<string, DeliveryFinding>>(() => new Map());
  const [loading, setLoading] = React.useState(false);
  const [selected, setSelected] = React.useState<Set<string>>(() => new Set());
  const [title, setTitle] = React.useState("");
  const [client, setClient] = React.useState("");
  const [allowIncomplete, setAllowIncomplete] = React.useState(false);
  const [includeDetailed, setIncludeDetailed] = React.useState(true);
  const [includeOverview, setIncludeOverview] = React.useState(true);
  const [generating, setGenerating] = React.useState(false);
  const [problems, setProblems] = React.useState<DeliveryProblem[]>([]);
  const [loadError, setLoadError] = React.useState("");
  const loadSeq = React.useRef(0);

  const task = tasks.find((item) => item.id === taskId) ?? null;

  // 打开时取任务列表，并按带进来的任务 / 漏洞预选。
  React.useEffect(() => {
    if (!open) return;
    setShowAll(false);
    setTitle("");
    setClient("");
    setAllowIncomplete(false);
    setProblems([]);
    let alive = true;
    void (async () => {
      try {
        // 只带了一条漏洞、没说任务：按这条漏洞反查它属于哪个任务。
        const [result, found] = await Promise.all([
          api.tasks(),
          presetFindingId && !presetTaskId ? api.getFinding(presetFindingId).catch(() => null) : Promise.resolve(null),
        ]);
        if (!alive) return;
        setTasks(result.tasks);
        const wanted = presetTaskId ?? found?.task_id ?? "";
        setTaskId(result.tasks.some((item) => item.id === wanted) ? wanted : "");
      } catch {
        if (alive) setTasks([]);
      }
    })();
    return () => {
      alive = false;
    };
  }, [open, presetFindingId, presetTaskId]);

  // 选了任务就取它的漏洞，并向后端问一遍每条的交付就绪度。
  React.useEffect(() => {
    if (!open || !taskId) {
      setFindings([]);
      setReadiness(new Map());
      setSelected(new Set());
      setLoadError("");
      return;
    }
    const mine = ++loadSeq.current;
    let alive = true;
    setLoading(true);
    setLoadError("");
    api
      .findings(taskId)
      .then(async (list) => {
        const ids = list.map((item) => item.finding_id ?? item.id).filter(Boolean);
        let items: DeliveryFinding[] = [];
        const batches = chunkIDs(ids, DELIVERY_CHECK_BATCH);
        for (const batch of batches) {
          if (!alive || mine !== loadSeq.current) return;
          const res = await api.deliveryCheck(batch, taskId);
          items = items.concat(listOf<DeliveryFinding>(res?.items));
        }
        if (!alive || mine !== loadSeq.current) return;
        const byId = new Map<string, DeliveryFinding>();
        for (const item of items) byId.set(String(item.finding_id), item);
        setFindings(list);
        setReadiness(byId);
        // 默认勾上能进报告且四段齐的；从漏洞详情带进来的那一条也勾上。
        setSelected(
          new Set(
            list
              .filter((item) => {
                if (item.finding_id != null && String(item.finding_id) === presetFindingId) return true;
                const state = byId.get(String(item.finding_id ?? item.id));
                return Boolean(state?.eligible && state?.ready);
              })
              .map((item) => item.id),
          ),
        );
      })
      .catch((e: unknown) => {
        if (!alive || mine !== loadSeq.current) return;
        const message = (e as Error)?.message || "未知错误";
        setFindings([]);
        setReadiness(new Map());
        setLoadError(`取漏洞交付就绪度失败：${message}`);
        toast.error(`取漏洞交付就绪度失败：${message}`);
      })
      .finally(() => {
        if (!alive || mine !== loadSeq.current) return;
        setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [open, presetFindingId, taskId]);

  const rows = React.useMemo(
    () =>
      [...findings].sort(
        (left, right) =>
          (SEVERITY_ORDER[left.severity] ?? 9) - (SEVERITY_ORDER[right.severity] ?? 9) ||
          Number(left.finding_id ?? 0) - Number(right.finding_id ?? 0),
      ),
    [findings],
  );
  const stateOf = (finding: Finding) => readiness.get(String(finding.finding_id ?? finding.id));
  const visible = rows.filter((finding) => showAll || stateOf(finding)?.eligible);
  const allSelected = visible.length > 0 && visible.every((finding) => selected.has(finding.id));
  const notReady = visible.filter(
    (finding) => selected.has(finding.id) && stateOf(finding)?.eligible && !stateOf(finding)?.ready,
  );

  function toggleAll(next: boolean) {
    setSelected((prev) => {
      const updated = new Set(prev);
      for (const finding of visible) {
        if (next) updated.add(finding.id);
        else updated.delete(finding.id);
      }
      return updated;
    });
  }

  async function generate() {
    if (!task) {
      toast.error("请先选择任务");
      return;
    }
    const picked = findings.filter((finding) => selected.has(finding.id));
    if (picked.length === 0) {
      toast.error("至少勾选一个漏洞");
      return;
    }
    setGenerating(true);
    setProblems([]);
    try {
      const result = await api.createReport({
        // 真后端的任务编号是数字字符串；演示模式的是 "t-acme-web" 这类，原样传给 mock。
        task_id: Number.isFinite(Number(task.id)) ? Number(task.id) : task.id,
        finding_ids: picked.map((finding) => finding.finding_id ?? finding.id),
        title: title.trim() || undefined,
        client: client.trim() || undefined,
        allow_incomplete: allowIncomplete,
        include_detailed: includeDetailed,
        include_overview: includeOverview,
      });
      const recordId = result?.record?.id;
      if (typeof recordId !== "string") throw new Error("接口没有返回报告记录");
      onGenerated?.();
      onOpenChange(false);
      toast.success(`报告已生成：${result.record.title}`);
      router.push(`/function/deliverables/report?id=${encodeURIComponent(recordId)}`);
    } catch (error) {
      // 被后端拦下时错误对象带着逐条原因（真接口是 ApiError，演示模式是同样带 body 的 MockHttpError）。
      const body = (error as { body?: { problems?: DeliveryProblem[] } | null }).body;
      if (body?.problems?.length) {
        setProblems(body.problems);
        toast.error(
          body.problems.length > 1 ? `有 ${body.problems.length} 个漏洞还不能进报告` : "有 1 个漏洞还不能进报告",
        );
      } else {
        toast.error(`生成失败：${(error as Error).message}`);
      }
    } finally {
      setGenerating(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[90vh] overflow-y-auto sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <FileTextIcon className="size-4" />

            <UIText message="supplement.generateDeliveryReport" />
          </DialogTitle>
          <DialogDescription>

            <UIText message="supplement.deliveryReportDescription" />
          </DialogDescription>
        </DialogHeader>

        <div className="flex flex-col gap-3">
          {loadError ? (
            <Alert variant="destructive" role="alert">
              <AlertDescription>{loadError}</AlertDescription>
            </Alert>
          ) : null}
          <FieldGroup>
            <Field>
              <FieldLabel><UIText message="screen.5253040db8643c" /></FieldLabel>
              <Select value={taskId} onValueChange={setTaskId}>
                <SelectTrigger className="w-full">
                  <SelectValue placeholder="选择要出报告的任务" />
                </SelectTrigger>
                <SelectContent>
                  {tasks.map((item) => (
                    <SelectItem key={item.id} value={item.id}>
                      {item.name || item.description || `#${item.id}`}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            <div className="grid gap-3 sm:grid-cols-2">
              <Field>
                <FieldLabel><UIText message="supplement.reportTitle" /></FieldLabel>
                <Input
                  value={title}
                  onChange={(event) => setTitle(event.target.value)}
                  placeholder={
                    task
                      ? `${task.name || task.description || `任务 #${task.id}`} 漏洞报告`
                      : "留空则用「任务名 漏洞报告」"
                  }
                />
              </Field>
              <Field>
                <FieldLabel><UIText message="supplement.clientOptional" /></FieldLabel>
                <Input
                  value={client}
                  onChange={(event) => setClient(event.target.value)}
                  placeholder="例如：某某科技有限公司"
                />
              </Field>
            </div>
            <div className="flex flex-wrap gap-x-6 gap-y-2">
              <label htmlFor="report-include-overview" className="flex items-center gap-1.5 text-sm">
                <Switch id="report-include-overview" checked={includeOverview} onCheckedChange={setIncludeOverview} />

                <UIText message="supplement.includeOverviewStats" />
              </label>
              <label htmlFor="report-include-detailed" className="flex items-center gap-1.5 text-sm">
                <Switch id="report-include-detailed" checked={includeDetailed} onCheckedChange={setIncludeDetailed} /><UIText message="supplement.includeAgentDetailedReport" />
              </label>
              <label htmlFor="report-allow-incomplete" className="flex items-center gap-1.5 text-sm">
                <Switch id="report-allow-incomplete" checked={allowIncomplete} onCheckedChange={setAllowIncomplete} />

                <UIText message="supplement.allowIncompleteFindings" />
              </label>
            </div>
          </FieldGroup>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm font-medium"><UIText message="screen.60ca9f88d3eac3" /></span>
            <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
              {visible.length}  <UIText message="screen.f004f1d84cf962" />
            </Badge>
            <div className="ml-auto flex items-center gap-3">
              <label htmlFor="report-show-all" className="flex items-center gap-1.5 text-xs text-muted-foreground">
                <Switch id="report-show-all" checked={showAll} onCheckedChange={setShowAll} />

                <UIText message="supplement.showIneligibleFindings" />
              </label>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="h-7"
                onClick={() => toggleAll(!allSelected)}
                disabled={visible.length === 0}
              >
                {allSelected ? "取消全选" : "全选"}
              </Button>
            </div>
          </div>

          {problems.length > 0 ? (
            <Alert variant="destructive">
              <AlertTitle><UIText message="supplement.findingsNotReadyTitle" /></AlertTitle>
              <AlertDescription>
                <ul className="ml-4 list-disc space-y-0.5">
                  {problems.map((problem) => (
                    <li key={problem.finding_id}>
                      {problem.title}：{problem.reason}
                      {problem.missing && problem.missing.length > 0 ? `（缺：${problem.missing.join("、")}）` : ""}
                    </li>
                  ))}
                </ul>

                <UIText message="supplement.findingsNotReadyHint" />
              </AlertDescription>
            </Alert>
          ) : null}
          {notReady.length > 0 && !allowIncomplete ? (
            <p className="text-xs text-muted-foreground">

              <UIText message="supplement.selectionContainsPrefix" /> {notReady.length}  <UIText message="supplement.selectionIncompleteSuffix" />
            </p>
          ) : null}

          <FindingPicker
            hasTask={taskId !== ""}
            loading={loading}
            rows={visible}
            selected={selected}
            stateOf={stateOf}
            onToggle={(id, checked) =>
              setSelected((prev) => {
                const next = new Set(prev);
                if (checked) next.add(id);
                else next.delete(id);
                return next;
              })
            }
          />
        </div>

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>

            <UIText message="screen.2cd0f3be8738a8" />
          </Button>
          <Button type="button" onClick={() => void generate()} disabled={generating || !taskId || selected.size === 0}>
            {generating ? <Loader2Icon className="animate-spin" /> : <SparklesIcon />}
            {generating ? "生成中" : `生成报告（${selected.size} 个漏洞）`}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function readinessBadgeClass(state: DeliveryFinding) {
  if (!state.eligible) return "border-border text-muted-foreground";
  if (state.ready) return "border-emerald-500/30 text-emerald-700 dark:text-emerald-400";
  return "border-amber-500/40 text-amber-700 dark:text-amber-400";
}

function findingLabel(finding: Finding) {
  if (finding.name) return finding.name;
  if (finding.vulnclass) return finding.vulnclass;
  return "未分类";
}

function FindingRow({
  finding,
  state,
  checked,
  onToggle,
}: {
  finding: Finding;
  state: DeliveryFinding | undefined;
  checked: boolean;
  onToggle: (id: string, checked: boolean) => void;
}) {
  const deliverable = Boolean(state?.eligible);
  return (
    <label
      htmlFor={`export-finding-${finding.id}`}
      className={cn(
        "flex items-start gap-2.5 px-3 py-2.5 transition-colors",
        deliverable ? "cursor-pointer hover:bg-muted/40" : "opacity-60",
        checked && deliverable && "bg-primary/5",
      )}
    >
      <Checkbox
        id={`export-finding-${finding.id}`}
        checked={checked}
        disabled={!deliverable}
        className="mt-0.5"
        onCheckedChange={(value) => onToggle(finding.id, value === true)}
      />
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="truncate text-sm font-medium">{findingLabel(finding)}</span>
          <code className="text-[10px] text-muted-foreground">#{finding.finding_id ?? finding.id}</code>
          <span className="ml-auto flex shrink-0 items-center gap-1">
            {state ? (
              <Badge variant="outline" className={cn("h-5 px-1.5 text-[10px] font-normal", readinessBadgeClass(state))}>
                {deliveryStateLabel(state)}
              </Badge>
            ) : null}
            <StatusBadge domain="severity" value={finding.severity} dot />
          </span>
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground">
          <span>{statusMeta("finding", finding.status).label}</span>
          {state?.missing && state.missing.length > 0 ? <span><UIText message="supplement.missingLabel" />{state.missing.join("、")}</span> : null}
          {!deliverable && state?.ineligible_reason ? <span>{state.ineligible_reason}</span> : null}
        </div>
      </div>
    </label>
  );
}

/** 向导里的漏洞清单：没选任务 / 加载中 / 没有可交付的 / 列表，四态。 */
function FindingPicker({
  hasTask,
  loading,
  rows,
  selected,
  stateOf,
  onToggle,
}: {
  hasTask: boolean;
  loading: boolean;
  rows: Finding[];
  selected: Set<string>;
  stateOf: (finding: Finding) => DeliveryFinding | undefined;
  onToggle: (id: string, checked: boolean) => void;
}) {
  if (!hasTask) {
    return (
      <div className="flex min-h-[12rem] items-center justify-center rounded-lg border border-dashed text-sm text-muted-foreground">

        <UIText message="supplement.selectTaskFirst" />
      </div>
    );
  }
  if (loading) {
    return (
      <div className="flex min-h-[12rem] items-center justify-center rounded-lg border border-dashed text-sm text-muted-foreground">
        <Spinner className="mr-2" />  <UIText message="supplement.loadingFindings" />
      </div>
    );
  }
  if (rows.length === 0) {
    return (
      <div className="flex min-h-[12rem] flex-col items-center justify-center gap-2 rounded-lg border border-dashed text-center text-sm text-muted-foreground">
        <FileTextIcon className="size-6 opacity-40" />

        <UIText message="supplement.noDeliverableFindings" />
      </div>
    );
  }
  return (
    <ScrollArea className="max-h-[46vh] rounded-lg border">
      <div className="divide-y">
        {rows.map((finding) => (
          <FindingRow
            key={finding.id}
            finding={finding}
            state={stateOf(finding)}
            checked={selected.has(finding.id)}
            onToggle={onToggle}
          />
        ))}
      </div>
    </ScrollArea>
  );
}
