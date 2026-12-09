"use client";

import * as React from "react";

import Link from "next/link";

import {
  CheckIcon,
  ChevronRightIcon,
  CircleIcon,
  GitCompareArrowsIcon,
  LightbulbIcon,
  Loader2Icon,
  RefreshCwIcon,
  ShieldCheckIcon,
  TargetIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { BoxBadge, CategoryBadge, ModeIcon } from "@/components/engagement/engagement-badges";
import { ModeRoute } from "@/components/engagement/engagement-mode-picker";
import { useEngagementModes } from "@/components/engagement/use-engagement-modes";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Progress } from "@/components/ui/progress";
import { Separator } from "@/components/ui/separator";
import { api, errorStatus } from "@/lib/api";
import {
  BOX_META,
  BOX_ORDER,
  boxRank,
  countGates,
  evolutionEffect,
  GATE_KIND_LABEL,
  GATE_VERDICT_LABEL,
  type GateVerdict,
  gateEditable,
  gateSource,
  gateToggleValue,
  gateVerdict,
  isTaskEngagement,
  STAGE_STATUS_CLASS,
  STAGE_STATUS_LABEL,
  type StageStatus,
  stageHint,
  stageStatus,
} from "@/lib/engagement-meta";
import type {
  EngagementBox,
  EngagementEvolution,
  EngagementGateState,
  EngagementMode,
  EngagementProgress,
  TaskEngagement,
} from "@/lib/types";
import { cn } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

// 作战状态每 15 秒刷新一次：每次读取后端都会按任务数据现算一遍进度。
const POLL_SECONDS = 15;
const TERMINAL = new Set(["done", "failed", "timeout"]);

function fmtTime(iso: string): string {
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? iso : at.toLocaleString("zh-CN", { hour12: false });
}

function errMsg(error: unknown): string {
  return (error as Error).message;
}

function stageNodeClass(status: StageStatus): string {
  if (status === "done") return "border-emerald-500/40 bg-emerald-500/15 text-emerald-600 dark:text-emerald-400";
  if (status === "active") return "border-primary bg-primary text-primary-foreground";
  return "bg-background text-muted-foreground";
}

function verdictClass(verdict: GateVerdict): string {
  if (verdict === "vetoed")
    return "h-4 border-amber-500/40 bg-amber-500/15 px-1 text-[10px] text-amber-700 dark:text-amber-400";
  if (verdict === "waiting") return "h-4 px-1 text-[10px] text-muted-foreground";
  return "h-4 border-emerald-500/30 bg-emerald-500/15 px-1 text-[10px] text-emerald-700 dark:text-emerald-400";
}

/** 轨道节点的底色：任务现在的盒型用盒型自己的配色，越过的是实底，没到的是虚线。 */
function trackNodeClass(item: EngagementBox, current: EngagementBox): string {
  if (item === current) return BOX_META[item].tone;
  if (boxRank(item) < boxRank(current)) return "border-border bg-muted/50 text-muted-foreground";
  return "border-dashed border-border text-muted-foreground/60";
}

/** 阶段条上每个闸门那一小节：过了是绿的，没过的审批类是琥珀色（它不阻塞），其余灰。 */
function gateBarClass(passed: boolean, kind: string): string {
  if (passed) return "bg-emerald-500";
  return kind === "approval" ? "bg-amber-400/50" : "bg-muted";
}

/** 盒型轨道上的一个节点：任务现在的盒型高亮，已越过的实底，其后的虚线；目标盒型带「目标」二字。 */
function TrackNode({ item, current, target }: { item: EngagementBox; current: EngagementBox; target: EngagementBox }) {
  return (
    <>
      <span className={cn("rounded-md border px-1.5 py-0.5 text-[10px] font-medium", trackNodeClass(item, current))}>
        {BOX_META[item].short}
      </span>
      {item === target ? <span className="text-[9px] text-muted-foreground"><UIText message="screen.repeaterDestination" /></span> : null}
    </>
  );
}

function BoxTrack({ current, target }: { current: EngagementBox; target: EngagementBox }) {
  return (
    <div className="flex flex-wrap items-center gap-1">
      {BOX_ORDER.map((item, index) => (
        <React.Fragment key={item}>
          {index > 0 ? <ChevronRightIcon className="size-3 text-muted-foreground/50" /> : null}
          <TrackNode item={item} current={current} target={target} />
        </React.Fragment>
      ))}
    </div>
  );
}

function StageRail({
  mode,
  progress,
  focus,
  onFocus,
}: {
  mode: EngagementMode;
  progress: EngagementProgress;
  focus: string;
  onFocus: (stageId: string) => void;
}) {
  return (
    <div className="no-scrollbar -mx-1 flex gap-1 overflow-x-auto px-1 pb-1">
      {mode.stages.map((stage, index) => {
        const record = progress.stages.find((item) => item.id === stage.id);
        const status = record ? stageStatus(record, progress.current_index, index) : "pending";
        const focused = stage.id === focus;
        return (
          <button
            key={stage.id}
            type="button"
            onClick={() => onFocus(stage.id)}
            className={cn(
              "flex min-w-[7.5rem] flex-col gap-1 rounded-lg border px-2.5 py-2 text-left transition-colors",
              focused ? "border-primary/60 bg-primary/5" : "border-border hover:bg-muted/40",
            )}
          >
            <div className="flex items-center gap-1.5">
              <span
                className={cn(
                  "flex size-5 shrink-0 items-center justify-center rounded-full border text-[10px] font-semibold",
                  stageNodeClass(status),
                )}
              >
                {status === "done" ? <CheckIcon className="size-3" /> : index + 1}
              </span>
              <span className="truncate text-xs font-medium">{stage.short}</span>
              <BoxBadge box={stage.box} className="ml-auto px-1 py-0 text-[9px]" />
            </div>
            <div className="flex items-center gap-1 text-[10px] text-muted-foreground">
              <span className="tabular-nums">

                <UIText message="supplement.gatesSuffix" /> {record?.passed ?? 0}/{record?.blocking ?? 0}
              </span>
              <span className="text-muted-foreground/40">·</span>
              <span>{STAGE_STATUS_LABEL[status]}</span>
            </div>
            <div className="flex gap-0.5">
              {stage.gates.map((gate) => {
                const gateState = record?.gates.find((item) => item.id === gate.id);
                return (
                  <span
                    key={gate.id}
                    className={cn("h-0.5 flex-1 rounded-full", gateBarClass(Boolean(gateState?.passed), gate.kind))}
                  />
                );
              })}
            </div>
          </button>
        );
      })}
    </div>
  );
}

/** 闸门下面的说明：这个状态是什么意思、能做什么。 */
function gateNotes(gate: EngagementGateState, verdict: GateVerdict): string[] {
  const notes: string[] = [];
  if (verdict === "vetoed") notes.push("已人工取消：数据满足了也不算过。");
  if (verdict === "signal" && !gate.manual) notes.push("按任务数据自动通过。");
  if (verdict === "signal" && gate.manual) notes.push("已按任务数据通过；取消勾选表示人工取消这个闸门。");
  if (verdict === "manual") notes.push("撤回勾选后回到按数据判定。");
  if (verdict === "waiting" && !gate.manual && gate.when) notes.push("等任务数据满足条件。");
  if (gate.kind === "approval") notes.push("审批类：只认人工，不阻塞阶段推进。");
  return notes;
}

function GateRow({
  taskId,
  gate,
  busy,
  onToggle,
  onRestore,
}: {
  taskId: string;
  gate: EngagementGateState;
  busy: boolean;
  onToggle: (gate: EngagementGateState, checked: boolean) => void;
  onRestore: (gate: EngagementGateState) => void;
}) {
  const verdict = gateVerdict(gate);
  const editable = gateEditable(gate);
  const domId = `engagement-gate-${taskId}-${gate.id}`;
  const notes = gateNotes(gate, verdict);
  return (
    <li className={cn("flex items-start gap-2.5 rounded-lg border p-2.5", !editable && "bg-muted/30")}>
      <Checkbox
        id={domId}
        checked={gate.passed}
        disabled={!editable || busy}
        onCheckedChange={(value) => onToggle(gate, value === true)}
        className="mt-0.5"
      />
      <div className="min-w-0 flex-1">
        <label htmlFor={domId} className="flex flex-wrap items-center gap-1.5 text-xs font-medium">
          {gate.label}
          <Badge variant="outline" className="h-4 px-1 text-[10px]">
            {GATE_KIND_LABEL[gate.kind]}
          </Badge>
          <Badge variant={gate.manual ? "secondary" : "outline"} className="h-4 px-1 text-[10px]">
            {gateSource(gate)}
          </Badge>
          <Badge variant="outline" className={verdictClass(verdict)}>
            {GATE_VERDICT_LABEL[verdict]}
          </Badge>
        </label>
        <p className="mt-0.5 text-[11px] leading-relaxed text-muted-foreground">{gate.criterion}</p>
        {gate.when ? (
          <code className="mt-1 inline-block rounded bg-muted px-1 py-0.5 text-[10px] text-muted-foreground">
            {gate.when}
          </code>
        ) : null}
        {notes.map((note) => (
          <p key={note} className="mt-1 text-[11px] leading-relaxed text-muted-foreground">
            {note}
          </p>
        ))}
        {verdict === "vetoed" ? (
          <button
            type="button"
            className="mt-1 text-[11px] underline underline-offset-2 disabled:text-muted-foreground/50"
            disabled={busy}
            onClick={() => onRestore(gate)}
          >

            <UIText message="supplement.restoreGateDataVerdict" />
          </button>
        ) : null}
      </div>
    </li>
  );
}

function EvolutionSuggestion({
  rule,
  mode,
  modeByName,
  onAdopt,
}: {
  rule: EngagementEvolution;
  mode: EngagementMode;
  modeByName: (key: string) => EngagementMode | undefined;
  onAdopt: (rule: EngagementEvolution) => void;
}) {
  const targetMode = rule.to_mode ? modeByName(rule.to_mode) : undefined;
  const targetStage = rule.to_stage ? mode.stages.find((stage) => stage.id === rule.to_stage) : undefined;
  return (
    <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3">
      <div className="flex flex-wrap items-center gap-1.5">
        <ZapIcon className="size-3.5 text-amber-600 dark:text-amber-400" />
        <span className="text-xs font-medium">{rule.trigger}</span>
        <Badge variant={rule.action === "auto" ? "default" : "outline"} className="h-5 px-1.5 text-[10px]">
          {rule.action === "auto" ? "可自动演进" : "建议演进"}
        </Badge>
      </div>
      <div className="mt-1.5 flex flex-wrap items-center gap-1 text-[11px]">
        {rule.to_box ? <BoxBadge box={rule.to_box} /> : null}
        {targetStage ? <span className="text-muted-foreground"><UIText message="supplement.stageArrow" /> {targetStage.name}</span> : null}
        {targetMode ? (
          <span className="inline-flex items-center gap-1 rounded-md border bg-background px-1.5 py-0.5">
            <ModeIcon modeKey={targetMode.key} className="size-3" />

            <UIText message="supplement.suggestSwitchToPrefix" />{targetMode.name}」
          </span>
        ) : null}
      </div>
      <p className="mt-1.5 text-[11px] leading-relaxed text-muted-foreground">{rule.rationale}</p>
      <div className="mt-1.5 flex flex-wrap gap-1">
        {rule.signals.map((signal) => (
          <span
            key={signal}
            className="rounded border bg-background/60 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
          >
            {signal}
          </span>
        ))}
      </div>
      <Button type="button" size="sm" variant="outline" className="mt-2 h-7" onClick={() => onAdopt(rule)}>
        <GitCompareArrowsIcon data-icon="inline-start" />

        <UIText message="supplement.adoptEvolution" />
      </Button>
    </div>
  );
}

function UnboundMode() {
  return (
    <Card className="mx-auto mt-6 max-w-3xl">
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <TargetIcon className="size-4" />

          <UIText message="supplement.taskNoEngagementMode" />
        </CardTitle>
      </CardHeader>
      <CardContent className="space-y-4">
        <p className="text-sm leading-relaxed text-muted-foreground">

          <UIText message="supplement.taskNoEngagementModeDescription" />
        </p>
        <Button asChild variant="outline" size="sm">
          <Link href="/function/modes"><UIText message="supplement.browseModeLibrary" /></Link>
        </Button>
      </CardContent>
    </Card>
  );
}

function SignalRow({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="flex items-center justify-between py-1 text-xs">
      <span className="text-muted-foreground">{label}</span>
      <span className="tabular-nums">{value}</span>
    </div>
  );
}

/**
 * 任务的「作战」页签：阶段路线、闸门通过情况、演进建议与采纳记录。
 * 状态只在后端（task_engagements + 每次读取现算的进度）：这里只做展示、人工确认闸门、采纳演进；
 * 没有「手动推进阶段」「更换模式」——当前阶段由闸门决定，模式建任务时定型。
 */
export function EngagementTab({ taskId, taskStatus }: { taskId: string; taskStatus?: string }) {
  const { modes } = useEngagementModes();
  const [state, setState] = React.useState<TaskEngagement | null>(null);
  const [unbound, setUnbound] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [reloadError, setReloadError] = React.useState("");
  const [reloading, setReloading] = React.useState(false);
  const [focus, setFocus] = React.useState("");
  const [busyGate, setBusyGate] = React.useState<string | null>(null);
  const [pendingEvolution, setPendingEvolution] = React.useState<EngagementEvolution | null>(null);
  const [adopting, setAdopting] = React.useState(false);
  const loadSeq = React.useRef(0);
  const terminal = taskStatus !== undefined && TERMINAL.has(taskStatus);

  const load = React.useCallback(
    async (quiet: boolean) => {
      const mine = ++loadSeq.current;
      if (!quiet) setReloading(true);
      try {
        const result = await api.taskEngagement(taskId);
        if (mine !== loadSeq.current) return;
        // 给的不是一份完整的作战状态（演示模式的兜底、后端换了形状）：当读失败处理，不让它进状态。
        if (!isTaskEngagement(result)) throw new Error("接口返回的作战状态不完整");
        setState(result);
        setUnbound(false);
        setReloadError("");
        // 第一次读到的阶段作为默认焦点；之后刷新不抢用户正在看的阶段。
        setFocus((current) => current || result.progress.current_stage);
      } catch (error) {
        if (mine !== loadSeq.current) return;
        if (errorStatus(error) === 404) setUnbound(true);
        else setReloadError(errMsg(error));
      } finally {
        if (mine === loadSeq.current) setLoaded(true);
        if (!quiet) setReloading(false);
      }
    },
    [taskId],
  );

  React.useEffect(() => {
    setState(null);
    setUnbound(false);
    setFocus("");
    void load(false);
  }, [load]);

  // 任务还在跑就定时刷新；到终态后不再轮询（人工确认 / 采纳后仍会立刻重取）。
  React.useEffect(() => {
    if (terminal) return;
    const timer = setInterval(() => void load(true), POLL_SECONDS * 1000);
    return () => clearInterval(timer);
  }, [load, terminal]);

  const mode = React.useMemo(() => modes.find((item) => item.key === state?.mode), [modes, state?.mode]);
  const modeByName = React.useCallback((key: string) => modes.find((item) => item.key === key), [modes]);
  const modeName = React.useCallback((key: string) => modeByName(key)?.name ?? key, [modeByName]);

  // 写接口返回刷新后的作战状态；给的不完整（演示模式的兜底）就重新读一次，不让它进状态。
  function applyState(result: unknown) {
    // 这次写入比还在路上的轮询新：作废它们（轮询读的是写之前的状态，晚一步回来会把刚做的人工确认盖掉）。
    ++loadSeq.current;
    if (isTaskEngagement(result)) setState(result);
    else void load(false);
  }

  async function sendGate(gate: EngagementGateState, passed: boolean | null) {
    setBusyGate(gate.id);
    try {
      applyState(await api.setEngagementGate(taskId, gate.id, passed));
      if (passed === true) toast.success(`已确认闸门「${gate.label}」`);
      else if (passed === null) toast.success(`已撤回「${gate.label}」的人工记录，回到按数据判定`);
      else toast.success(`已人工取消闸门「${gate.label}」：数据满足也不算过`);
    } catch (error) {
      toast.error(`操作失败：${errMsg(error)}`);
    } finally {
      setBusyGate(null);
    }
  }

  async function adopt() {
    if (!pendingEvolution) return;
    setAdopting(true);
    try {
      applyState(await api.adoptEngagementEvolution(taskId, pendingEvolution.id));
      if (pendingEvolution.to_stage) setFocus(pendingEvolution.to_stage);
      toast.success(`已采纳演进「${pendingEvolution.trigger}」`);
      setPendingEvolution(null);
    } catch (error) {
      toast.error(`采纳失败：${errMsg(error)}`);
    } finally {
      setAdopting(false);
    }
  }

  if (!state || !mode) {
    if (!loaded) {
      return (
        <div className="flex items-center justify-center gap-2 py-16 text-sm text-muted-foreground">
          <Loader2Icon className="size-4 animate-spin" />  <UIText message="supplement.loadingEngagementState" />
        </div>
      );
    }
    if (unbound) return <UnboundMode />;
    return (
      <div className="flex flex-col items-center justify-center gap-3 py-16 text-center text-sm text-destructive">
        {reloadError ? `读作战状态失败：${reloadError}` : `模式定义「${state?.mode ?? ""}」读不到`}
        <Button size="sm" variant="outline" onClick={() => void load(false)}>

          <UIText message="screen.b8784c8dd5636f" />
        </Button>
      </div>
    );
  }

  const { progress } = state;
  const gates = countGates(progress);
  const currentIndex = Math.min(progress.current_index, mode.stages.length - 1);
  const currentStageDef = mode.stages[currentIndex];
  const currentRecord = progress.stages[currentIndex];
  const focusedIndex = mode.stages.findIndex((stage) => stage.id === focus);
  const viewIndex = focusedIndex >= 0 ? focusedIndex : currentIndex;
  const focusedDef = mode.stages[viewIndex];
  const focusedRecord = progress.stages[viewIndex];
  const focusedStatus = focusedRecord ? stageStatus(focusedRecord, progress.current_index, viewIndex) : "pending";
  const nextStageDef = mode.stages[currentIndex + 1];
  const hint = stageHint(progress);
  const adopted = state.evolutions.filter((rule) => rule.adopted_at);
  const suggestions = state.evolutions.filter((rule) => !rule.adopted_at);
  const signals = progress.signals;
  // 任务现在的盒型：按最近一条带 to_box 的已采纳演进算，没有就是模式的起步盒型。
  const currentBox = [...adopted].reverse().find((rule) => rule.to_box)?.to_box ?? mode.entry_box;

  return (
    <div className="flex flex-col gap-4">
      {/* 顶部：模式 + 盒型轨道 + 进度 */}
      <Card className="gap-0 py-0">
        <CardContent className="flex flex-col gap-3 px-4 py-4 lg:px-5">
          <div className="flex flex-wrap items-start gap-3">
            <span className="flex size-10 shrink-0 items-center justify-center rounded-lg border bg-muted">
              <ModeIcon modeKey={mode.key} className="size-5" />
            </span>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-sm font-semibold">{mode.name}</span>
                <CategoryBadge category={mode.category} />
                <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
                  {adopted.length > 0 ? `已采纳 ${adopted.length} 条演进` : "按起始路线推进"}
                </Badge>
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-2">
                <BoxTrack current={currentBox} target={mode.target_box} />
                <span className="text-[11px] text-muted-foreground">{mode.tagline}</span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="button" size="sm" variant="outline" disabled={reloading} onClick={() => void load(false)}>
                {reloading ? (
                  <Loader2Icon className="animate-spin" data-icon="inline-start" />
                ) : (
                  <RefreshCwIcon data-icon="inline-start" />
                )}

                <UIText message="supplement.reevaluate" />
              </Button>
              <Button asChild size="sm" variant="ghost">
                <Link href={`/function/modes/detail?key=${encodeURIComponent(mode.key)}`}><UIText message="supplement.modeDetails" /></Link>
              </Button>
            </div>
          </div>

          {reloadError ? (
            <div className="rounded-md border border-amber-500/40 px-2.5 py-2 text-xs text-amber-700 dark:text-amber-400">

              <UIText message="supplement.lastRefreshFailedPrefix" />{reloadError}<UIText message="supplement.lastRefreshFailedSuffix" />
            </div>
          ) : null}

          <div className="flex items-center gap-3">
            <Progress value={gates.percent} className="h-1.5 flex-1" aria-label="闸门进度" />
            <span className="shrink-0 text-xs tabular-nums text-muted-foreground">

              <UIText message="supplement.gateProgress" /> {gates.percent}%（{gates.passed}/{gates.total}）
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
            <span className="flex items-center gap-1">
              <TargetIcon className="size-3" />

              <UIText message="supplement.currentStageLabel" />
              <span className="font-medium text-foreground">{currentStageDef.name}</span>
            </span>
            {currentRecord ? (
              <span className="flex items-center gap-1">
                <ShieldCheckIcon className="size-3" />
                {currentRecord.blocking}  <UIText message="supplement.blockingGatesPassedSuffix" /> {currentRecord.passed}
              </span>
            ) : null}
            {nextStageDef ? <span><UIText message="supplement.nextStageLabel" />{nextStageDef.name}</span> : <span><UIText message="supplement.lastStageReached" /></span>}
          </div>

          {hint ? (
            <div
              className={cn(
                "flex items-start gap-2 rounded-md border px-2.5 py-2 text-xs",
                progress.all_done
                  ? "border-emerald-500/30 bg-emerald-500/5 text-emerald-800 dark:text-emerald-300"
                  : "border-blue-500/20 bg-blue-500/5",
              )}
            >
              <LightbulbIcon className="mt-0.5 size-3.5 shrink-0 text-blue-600 dark:text-blue-400" />
              <span className="leading-relaxed">{hint}</span>
            </div>
          ) : null}

          <StageRail mode={mode} progress={progress} focus={focusedDef.id} onFocus={setFocus} />
        </CardContent>
      </Card>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_23rem]">
        {/* 左：阶段详情 + 闸门 */}
        <div className="flex min-w-0 flex-col gap-4">
          <Card className="gap-0 py-0">
            <CardHeader className="flex flex-row flex-wrap items-center gap-2 px-4 pt-4 pb-2">
              <div className="flex min-w-0 flex-1 flex-wrap items-center gap-1.5">
                <CardTitle className="text-sm">{focusedDef.name}</CardTitle>
                <BoxBadge box={focusedDef.box} />
                <span
                  className={cn("rounded px-1.5 py-0.5 text-[10px] font-medium", STAGE_STATUS_CLASS[focusedStatus])}
                >
                  {focusedStatus === "active" ? "当前阶段" : STAGE_STATUS_LABEL[focusedStatus]}
                </span>
                <span className="text-[11px] text-muted-foreground"><UIText message="supplement.budget" /> {focusedDef.budget}%</span>
              </div>
              {focusedDef.id !== currentStageDef.id ? (
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  className="h-7"
                  onClick={() => setFocus(currentStageDef.id)}
                >

                  <UIText message="supplement.backToCurrentStage" />
                </Button>
              ) : null}
            </CardHeader>
            <CardContent className="flex flex-col gap-3 px-4 py-3">
              <p className="text-xs leading-relaxed text-muted-foreground">{focusedDef.intent}</p>
              <div className="flex flex-wrap gap-1">
                {focusedDef.actions.map((action) => (
                  <span
                    key={action}
                    className="rounded border bg-muted/40 px-1.5 py-0.5 text-[10px] text-muted-foreground"
                  >
                    {action}
                  </span>
                ))}
              </div>
              <Separator />
              <div className="flex items-center justify-between">
                <span className="text-xs font-medium"><UIText message="supplement.gateChecks" /></span>
                {focusedRecord ? (
                  <span className="text-[11px] tabular-nums text-muted-foreground">
                    {focusedRecord.passed}/{focusedRecord.blocking}  <UIText message="supplement.blockingGatesPassedCount" />
                  </span>
                ) : null}
              </div>
              <ul className="space-y-2">
                {focusedRecord && focusedRecord.gates.length > 0 ? (
                  focusedRecord.gates.map((gate) => (
                    <GateRow
                      key={gate.id}
                      taskId={taskId}
                      gate={gate}
                      busy={busyGate !== null}
                      onToggle={(target, checked) => void sendGate(target, gateToggleValue(target, checked))}
                      onRestore={(target) => void sendGate(target, null)}
                    />
                  ))
                ) : (
                  <li className="text-xs text-muted-foreground"><UIText message="supplement.stageHasNoGates" /></li>
                )}
              </ul>
              <div className="flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">

                <UIText message="supplement.deliverablesLabel" />{focusedDef.deliverables.join("、")}
              </div>
            </CardContent>
          </Card>

          {/* 演进记录 */}
          <Card className="gap-0 py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <GitCompareArrowsIcon className="size-4" />

                <UIText message="supplement.evolutionHistory" />
              </CardTitle>
            </CardHeader>
            <CardContent className="px-4 py-3">
              {adopted.length === 0 ? (
                <p className="py-2 text-xs text-muted-foreground">

                  <UIText message="supplement.evolutionHistoryEmpty" />
                </p>
              ) : (
                <ol className="space-y-3">
                  {adopted.map((rule) => (
                    <li key={rule.id} className="flex gap-3">
                      <span className="mt-1 flex size-6 shrink-0 items-center justify-center rounded-full border bg-background">
                        <CircleIcon className="size-2.5 fill-primary text-primary" />
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs font-medium">{rule.trigger}</span>
                          <span className="ml-auto text-[10px] tabular-nums text-muted-foreground">
                            {rule.adopted_at ? fmtTime(rule.adopted_at) : ""}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1 text-[11px] text-muted-foreground">
                          {rule.to_box ? (
                            <>

                              <UIText message="supplement.boxArrow" />
                              <BoxBadge box={rule.to_box} className="px-1 py-0 text-[9px]" />
                            </>
                          ) : null}
                          {rule.to_stage
                            ? `阶段 → ${mode.stages.find((stage) => stage.id === rule.to_stage)?.name ?? rule.to_stage}`
                            : ""}
                          {rule.to_mode ? `建议转「${modeName(rule.to_mode)}」（本任务没换模式）` : ""}
                        </div>
                      </div>
                    </li>
                  ))}
                </ol>
              )}
            </CardContent>
          </Card>
        </div>

        {/* 右：演进建议 + 判定依据 + 路线 */}
        <div className="flex min-w-0 flex-col gap-4">
          <Card className="gap-0 py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <ZapIcon className="size-4 text-amber-500" />

                <UIText message="supplement.evolutionSuggestions" />
              </CardTitle>
            </CardHeader>
            <CardContent className="flex flex-col gap-2 px-4 py-3">
              {suggestions.length === 0 ? (
                <p className="py-2 text-xs text-muted-foreground"><UIText message="supplement.noPendingEvolutionRules" /></p>
              ) : (
                suggestions.map((rule) => (
                  <EvolutionSuggestion
                    key={rule.id}
                    rule={rule}
                    mode={mode}
                    modeByName={modeByName}
                    onAdopt={setPendingEvolution}
                  />
                ))
              )}
            </CardContent>
          </Card>

          <Card className="gap-0 py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="flex items-center gap-1.5 text-sm">
                <ShieldCheckIcon className="size-4" />

                <UIText message="supplement.verdictBasisTaskData" />
              </CardTitle>
            </CardHeader>
            <CardContent className="px-4 py-3">
              <SignalRow label="资产" value={signals.assets} />
              <SignalRow label="事实" value={signals.facts} />
              <SignalRow label="发现" value={signals.findings} />
              <SignalRow label="已确认" value={signals.confirmed} />
              <SignalRow label="带证据" value={signals.evidenced} />
              <SignalRow label="已出报告" value={signals.reported} />
              <SignalRow label="意图（完成 / 总数）" value={`${signals.intent_done}/${signals.intents}`} />
              <SignalRow label="目标达成" value={`${signals.goals_met}/${signals.goals_total}`} />
              <SignalRow label="SRC 分诊完成" value={signals.src_triage_done ? "是" : "否"} />
              <SignalRow label="任务已到终态" value={signals.task_terminal ? "是" : "否"} />
            </CardContent>
          </Card>

          <Card className="gap-0 py-0">
            <CardHeader className="px-4 pt-4 pb-2">
              <CardTitle className="text-sm"><UIText message="supplement.route" /></CardTitle>
            </CardHeader>
            <CardContent className="space-y-2 px-4 py-3">
              <ModeRoute mode={mode} />
              <p className="text-[11px] leading-relaxed text-muted-foreground">

                <UIText message="supplement.routeDescription" />
              </p>
            </CardContent>
          </Card>
        </div>
      </div>

      {/* 采纳演进确认 */}
      <Dialog open={pendingEvolution !== null} onOpenChange={(open) => !open && setPendingEvolution(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle><UIText message="supplement.adoptEvolutionLabel" />{pendingEvolution?.trigger}</DialogTitle>
            <DialogDescription>
              {pendingEvolution ? evolutionEffect(pendingEvolution, mode, modeName) : ""}
            </DialogDescription>
          </DialogHeader>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={adopting} onClick={() => setPendingEvolution(null)}>

              <UIText message="screen.2cd0f3be8738a8" />
            </Button>
            <Button type="button" disabled={adopting} onClick={() => void adopt()}>
              {adopting ? <Loader2Icon className="animate-spin" data-icon="inline-start" /> : null}
              {adopting ? "采纳中…" : "确认采纳"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
