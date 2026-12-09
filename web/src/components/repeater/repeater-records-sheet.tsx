"use client";

import * as React from "react";

import { RefreshCwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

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
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect, NativeSelectOption } from "@/components/ui/native-select";
import { Separator } from "@/components/ui/separator";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { api } from "@/lib/api";
import type { ReplayListItem, ReplayRecord } from "@/lib/types";
import { cn } from "@/lib/utils";

import { type BulkChoice, bulkDeleteReady, initialBulkChoice } from "./repeater-bulk-delete";
import {
  formatBytes,
  formatRecordTime,
  recordStatusLabel,
  recordToRawResponse,
  shortUrl,
  tabSeedFromRecord,
} from "./repeater-replay";
import { useRepeaterStore } from "./repeater-store";
import { RepeaterTextPane } from "./repeater-text-pane";
import { UIText } from "@/i18n/ui-text";

// 记录列表只拉最新一批，避免历史记录过多拖慢首屏；要看更早的用编号区间过滤。
const RECORD_LIMIT = 50;

type Scope = "task" | "all";

function statusTone(status: number): string {
  if (status >= 500) return "text-rose-600 dark:text-rose-400";
  if (status >= 400) return "text-amber-600 dark:text-amber-400";
  if (status >= 300) return "text-sky-600 dark:text-sky-400";
  if (status >= 200) return "text-emerald-600 dark:text-emerald-400";
  return "text-muted-foreground";
}

/**
 * 留档记录面板：列出请求重发留下的记录（默认只看当前标签页归属的任务），点一条看请求与响应，
 * 可以载入编辑器重发、复制、删除。列表布局与交互参照 zym200422/ARTEX 的回放页。
 */
// 父组件在每次留档后调 refresh()，面板开着时列表就跟着更新（不走「靠计数器触发副作用」那套）。
export type RepeaterRecordsHandle = { refresh: () => void };

export function RepeaterRecordsSheet({
  ref,
  open,
  onOpenChange,
  taskId,
  focusRecordId,
}: {
  ref?: React.Ref<RepeaterRecordsHandle>;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  // 当前标签页的归属任务；面板默认按它过滤。
  taskId?: string;
  // 从别处定位过来时要看的那一条留档：打开时按它的编号过滤并展开详情。
  focusRecordId?: number;
}) {
  const createTab = useRepeaterStore((state) => state.createTab);
  const [scope, setScope] = React.useState<Scope>("all");
  const [idFilter, setIdFilter] = React.useState("");
  const [records, setRecords] = React.useState<ReplayListItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(false);
  const [checked, setChecked] = React.useState<Set<number>>(() => new Set());
  const [selected, setSelected] = React.useState<ReplayRecord | null>(null);
  const [pendingDelete, setPendingDelete] = React.useState<{ id: number; url: string } | null>(null);
  const [bulkOpen, setBulkOpen] = React.useState(false);
  // 打开对话框时才定默认范围；没有可默认的（没勾选、没填编号）就是 null——不选、确认按钮禁用。
  // 绝不默认成「清空这个任务的留档」（最不可恢复的一档）。
  const [bulkChoice, setBulkChoice] = React.useState<BulkChoice | null>(null);
  const [bulkTaskTyped, setBulkTaskTyped] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const requestSeq = React.useRef(0);
  // 详情单独取号：与列表的 requestSeq 分开，免得读详情把在途列表请求的 loading 卡住。
  const detailSeq = React.useRef(0);
  const focusDone = React.useRef(false);
  const filterTask = scope === "task" ? taskId : undefined;

  // 每次打开：范围跟着当前标签页走（有归属任务就看这个任务），清掉勾选与详情；带编号进来的就按编号过滤。
  React.useEffect(() => {
    if (!open) return;
    setScope(taskId ? "task" : "all");
    setIdFilter(focusRecordId ? String(focusRecordId) : "");
    setChecked(new Set());
    setSelected(null);
    focusDone.current = false;
  }, [open, taskId, focusRecordId]);

  // 定位进来的那一条：列表取回来后展开它的详情。每次打开只做一次，之后人点别的不再被拉回来。
  React.useEffect(() => {
    if (!open || !focusRecordId || focusDone.current || loading || records.length === 0) return;
    const target = records.find((item) => item.id === focusRecordId);
    if (!target) return;
    focusDone.current = true;
    // 与 openRecord 同一个序号：定位的详情还在路上时点了别的，慢回来的这条不能覆盖。
    const seq = ++detailSeq.current;
    api
      .replayGet(target.id)
      .then((rec) => {
        if (seq === detailSeq.current) setSelected(rec);
      })
      .catch(() => {
        // 读不到这一条的详情就不展开；列表里仍能看到它，点一下会再试。
      });
  }, [open, focusRecordId, loading, records]);

  const load = React.useCallback(async () => {
    const seq = ++requestSeq.current;
    setLoading(true);
    try {
      const result = await api.replayList({
        taskId: filterTask,
        ids: idFilter.trim() || undefined,
        limit: RECORD_LIMIT,
      });
      if (seq !== requestSeq.current) return;
      const items = result.items ?? [];
      setRecords(items);
      setTotal(result.total);
      setSelected((current) => (current && items.some((item) => item.id === current.id) ? current : null));
    } catch (error) {
      toast.error(`加载留档失败：${(error as Error).message}`);
    } finally {
      if (seq === requestSeq.current) setLoading(false);
    }
  }, [filterTask, idFilter]);

  React.useEffect(() => {
    if (open) void load();
  }, [open, load]);
  React.useImperativeHandle(ref, () => ({ refresh: () => void load() }), [load]);

  async function openRecord(record: ReplayListItem) {
    // 连点两条时先发的那条可能后回来：只认最后一次点的。
    const seq = ++detailSeq.current;
    try {
      const rec = await api.replayGet(record.id);
      if (seq !== detailSeq.current) return;
      setSelected(rec);
    } catch (error) {
      if (seq !== detailSeq.current) return;
      toast.error(`读取留档失败：${(error as Error).message}`);
    }
  }

  function loadIntoEditor(record: ReplayRecord) {
    createTab(tabSeedFromRecord(record, record.task_id));
    if (record.redacted) {
      toast.info("已载入到新标签页。留档里的凭据已遮掉（[REDACTED]），发送前请补回。");
    } else {
      toast.success("已载入到新标签页");
    }
    onOpenChange(false);
  }

  async function remove(record: { id: number }) {
    setBusy(true);
    try {
      await api.replayDelete(record.id);
      toast.success("留档记录已删除");
      setPendingDelete(null);
      await load();
    } catch (error) {
      toast.error(`删除失败：${(error as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  // 批量删除：按勾选的编号、当前编号区间、或当前归属任务；后端不接受「什么都不指定」（等于清空全部）。
  // 没选范围（bulkChoice 为 null）时不发请求。
  async function bulkRemove() {
    if (!bulkChoice) return;
    setBusy(true);
    try {
      let result: { deleted: number };
      if (bulkChoice === "selected") {
        result = await api.replayDeleteMany({ ids: [...checked] });
      } else if (bulkChoice === "range") {
        result = await api.replayDeleteMany({ ids_range: idFilter.trim() });
      } else {
        result = await api.replayDeleteMany({ task_id: taskId });
      }
      toast.success(`已删除 ${result.deleted} 条留档记录`);
      setChecked(new Set());
      setBulkOpen(false);
      await load();
    } catch (error) {
      toast.error(`批量删除失败：${(error as Error).message}`);
    } finally {
      setBusy(false);
    }
  }

  const allChecked = records.length > 0 && records.every((record) => checked.has(record.id));
  const selectedRequest = selected ? (tabSeedFromRecord(selected).rawRequest ?? "") : "";

  return (
    <>
      <Sheet open={open} onOpenChange={onOpenChange}>
        <SheetContent side="right" className="w-[min(92vw,560px)] max-w-none gap-0 p-0">
          <SheetHeader className="border-b px-4 py-3">
            <SheetTitle className="flex items-center gap-2">

              <UIText message="supplement.records" />
              {total > 0 ? <span className="text-muted-foreground text-sm font-normal">· {total}</span> : null}
              <Button
                variant="ghost"
                size="icon-sm"
                className="ml-auto"
                aria-label="刷新留档记录"
                disabled={loading}
                onClick={() => void load()}
              >
                <RefreshCwIcon className={cn("size-3.5", loading && "animate-spin")} />
              </Button>
            </SheetTitle>
            <SheetDescription>

              <UIText message="supplement.recordsDescriptionPrefix" /> {RECORD_LIMIT}  <UIText message="screen.a2e6dacd32869b" />
            </SheetDescription>
            <div className="mt-2 flex gap-2">
              <NativeSelect
                aria-label="范围"
                className="h-8 w-48 shrink-0 text-xs"
                value={scope}
                onChange={(event) => setScope(event.target.value === "task" ? "task" : "all")}
              >
                <NativeSelectOption value="task"><UIText message="supplement.currentTabTask" /></NativeSelectOption>
                <NativeSelectOption value="all"><UIText message="screen.6ff947356394e3" /></NativeSelectOption>
              </NativeSelect>
              <Input
                aria-label="编号过滤"
                value={idFilter}
                onChange={(event) => setIdFilter(event.target.value)}
                placeholder="编号 12 或 12-19"
                className="h-8 font-mono text-xs"
              />
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-2 text-xs">
              <label htmlFor="repeater-records-all" className="flex items-center gap-1.5">
                <Checkbox
                  id="repeater-records-all"
                  checked={allChecked}
                  onCheckedChange={(value) =>
                    setChecked(value === true ? new Set(records.map((record) => record.id)) : new Set())
                  }
                  disabled={records.length === 0}
                />

                <UIText message="screen.3a5040b68abf75" />
              </label>
              <span className="text-muted-foreground tabular-nums">
                {checked.size > 0 ? `已选 ${checked.size} 条` : ""}
              </span>
              {scope === "task" && !taskId ? (
                <span className="text-muted-foreground"><UIText message="supplement.noOwningTaskAllRecords" /></span>
              ) : null}
              <Button
                variant="outline"
                size="sm"
                className="ml-auto h-7"
                disabled={records.length === 0}
                onClick={() => {
                  // 默认只选「勾选」「编号区间」两档里第一个可用的；都没有就不选（确认按钮禁用）。
                  // 「清空这个任务的留档」必须由人显式点选。
                  setBulkChoice(initialBulkChoice(checked.size, idFilter, taskId));
                  setBulkTaskTyped("");
                  setBulkOpen(true);
                }}
              >
                <Trash2Icon className="size-3.5" />

                <UIText message="supplement.deleteEllipsis" />
              </Button>
            </div>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col overflow-y-auto">
            {records.length === 0 ? (
              <p className="text-muted-foreground px-4 py-8 text-center text-xs">
                {loading ? "加载中…" : "暂无留档记录。"}
              </p>
            ) : (
              records.map((record, index) => (
                <React.Fragment key={record.id}>
                  {index > 0 ? <Separator /> : null}
                  <div className={cn("group flex items-start", selected?.id === record.id && "bg-accent")}>
                    <Checkbox
                      className="mt-3 ml-3 shrink-0"
                      checked={checked.has(record.id)}
                      onCheckedChange={(value) =>
                        setChecked((prev) => {
                          const next = new Set(prev);
                          if (value === true) next.add(record.id);
                          else next.delete(record.id);
                          return next;
                        })
                      }
                      aria-label={`选择留档记录 ${record.id}`}
                    />
                    <button
                      type="button"
                      className="min-w-0 flex-1 px-2 py-2.5 text-left transition-colors hover:bg-accent focus-visible:bg-accent focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none"
                      onClick={() => void openRecord(record)}
                    >
                      <div className="flex items-center gap-1.5">
                        <span className="rounded bg-muted px-1 font-mono text-[10px] font-semibold tabular-nums">
                          #{record.id}
                        </span>
                        <span className="font-mono text-[10px] font-semibold">{record.method}</span>
                        <span className={cn("font-mono text-xs font-semibold tabular-nums", statusTone(record.status))}>
                          {recordStatusLabel(record.status)}
                        </span>
                        {record.task_id ? (
                          <Badge variant="secondary" className="font-mono text-[10px]">

                            <UIText message="screen.e5b1cc0dc459e5" />{record.task_id}
                          </Badge>
                        ) : null}
                        {record.redacted ? <Badge variant="outline"><UIText message="supplement.redacted" /></Badge> : null}
                        <span className="text-muted-foreground ml-auto shrink-0 text-[10px] tabular-nums">
                          {formatRecordTime(record.created_at)}
                        </span>
                      </div>
                      <span className="mt-0.5 block break-all font-mono text-xs leading-4">{shortUrl(record.url)}</span>
                      {record.error ? (
                        <span className="mt-0.5 block truncate text-[10px] text-amber-600">{record.error}</span>
                      ) : null}
                    </button>
                    <Button
                      variant="ghost"
                      size="icon"
                      className="mt-1.5 mr-1 size-7 shrink-0 text-muted-foreground opacity-0 group-hover:opacity-100 focus-visible:opacity-100"
                      aria-label={`删除留档记录 ${record.id}`}
                      onClick={() => setPendingDelete(record)}
                    >
                      <Trash2Icon className="size-3.5" />
                    </Button>
                  </div>
                </React.Fragment>
              ))
            )}
            {total > records.length ? (
              <p className="text-muted-foreground px-4 py-2 text-center text-xs">

                <UIText message="supplement.showingLatestPrefix" /> {records.length} / {total}  <UIText message="supplement.showingLatestSuffix" />
              </p>
            ) : null}
            {selected ? (
              <div className="flex flex-col gap-2 border-t bg-background p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] font-semibold tabular-nums">
                    #{selected.id}
                  </span>
                  <Badge variant="secondary" className="font-mono">
                    {selected.method}
                  </Badge>
                  <span className={cn("font-mono text-xs font-semibold tabular-nums", statusTone(selected.status))}>
                    {recordStatusLabel(selected.status)}
                  </span>
                  {selected.task_id ? (
                    <Badge variant="outline" className="font-mono text-[10px]">

                      <UIText message="screen.e5b1cc0dc459e5" />{selected.task_id}
                    </Badge>
                  ) : null}
                  {selected.redacted ? <Badge variant="outline"><UIText message="supplement.redacted" /></Badge> : null}
                  <span className="text-muted-foreground ml-auto text-xs tabular-nums">
                    {selected.duration_ms} ms · {formatBytes(selected.resp_len)}
                    {selected.resp_body_truncated ? " · 正文已截断" : ""}
                  </span>
                </div>
                <span className="break-all font-mono text-xs">{shortUrl(selected.url)}</span>
                {selected.error ? <p className="text-amber-600 text-xs">{selected.error}</p> : null}
                <div className="flex flex-wrap gap-2">
                  <Button size="sm" onClick={() => loadIntoEditor(selected)}>

                    <UIText message="supplement.loadIntoEditor" />
                  </Button>
                  <Button size="sm" variant="ghost" onClick={() => setPendingDelete(selected)}>
                    <Trash2Icon className="size-3.5" />

                    <UIText message="screen.2f9daa828907b9" />
                  </Button>
                </div>
                {/* 定高容器里要压掉面板自带的最小高度，否则正文会溢出压到下一块上。 */}
                <div className="flex h-56 flex-col">
                  <RepeaterTextPane
                    id="repeater-record-request"
                    label="请求"
                    value={selectedRequest}
                    panelClassName="min-h-0"
                  />
                </div>
                <div className="flex h-56 flex-col">
                  <RepeaterTextPane
                    id="repeater-record-response"
                    label="响应"
                    value={recordToRawResponse(selected)}
                    panelClassName="min-h-0"
                  />
                </div>
              </div>
            ) : null}
          </div>
        </SheetContent>
      </Sheet>

      <Dialog open={bulkOpen} onOpenChange={(next) => !busy && setBulkOpen(next)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle><UIText message="supplement.deleteRecords" /></DialogTitle>
            <DialogDescription><UIText message="supplement.deleteRecordsDescription" /></DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <label className="flex cursor-pointer items-start gap-2 rounded-lg border p-3 hover:bg-muted/40">
              <input
                type="radio"
                name="repeater-records-bulk"
                className="mt-1"
                checked={bulkChoice === "selected"}
                disabled={checked.size === 0}
                onChange={() => setBulkChoice("selected")}
              />
              <span className="min-w-0 flex-1">
                <span className="block text-sm font-medium"><UIText message="supplement.deleteSelectedPrefix" /> {checked.size}  <UIText message="screen.f004f1d84cf962" /></span>
                <span className="text-muted-foreground block text-xs">

                  <UIText message="supplement.idsLabel" />{[...checked].sort((a, b) => a - b).join("、") || "（未勾选）"}
                </span>
              </span>
            </label>
            <label className="flex cursor-pointer items-start gap-2 rounded-lg border p-3 hover:bg-muted/40">
              <input
                type="radio"
                name="repeater-records-bulk"
                className="mt-1"
                checked={bulkChoice === "range"}
                disabled={!idFilter.trim()}
                onChange={() => setBulkChoice("range")}
              />
              <span className="min-w-0 flex-1">
                <span className="block text-sm font-medium"><UIText message="supplement.deleteIdRange" /></span>
                <span className="text-muted-foreground block text-xs">
                  {idFilter.trim() ? `编号 ${idFilter.trim()}` : "（先在上方填写编号或编号区间）"}
                </span>
              </span>
            </label>
            <label className="flex cursor-pointer items-start gap-2 rounded-lg border border-red-500/30 bg-red-500/5 p-3">
              <input
                type="radio"
                name="repeater-records-bulk"
                className="mt-1"
                checked={bulkChoice === "task"}
                disabled={!taskId}
                onChange={() => setBulkChoice("task")}
              />
              <span className="min-w-0 flex-1">
                <span className="block text-sm font-medium text-red-600 dark:text-red-400"><UIText message="supplement.clearTaskRecords" /></span>
                <span className="text-muted-foreground block text-xs">
                  {taskId ? `任务 #${taskId} 的全部留档，此操作不可撤销` : "（当前标签页没有归属任务）"}
                </span>
              </span>
            </label>
            {bulkChoice === "task" && taskId ? (
              <div className="space-y-1 rounded-lg border border-red-500/30 bg-red-500/5 p-3">
                <label
                  htmlFor="repeater-records-bulk-task-confirm"
                  className="block font-medium text-red-600 text-sm dark:text-red-400"
                >

                  <UIText message="supplement.retypeTaskIdPrefix" />{taskId}  <UIText message="supplement.retypeTaskIdSuffix" />
                </label>
                <Input
                  id="repeater-records-bulk-task-confirm"
                  aria-label="确认任务号"
                  className="h-8 font-mono text-xs"
                  value={bulkTaskTyped}
                  onChange={(event) => setBulkTaskTyped(event.target.value)}
                  placeholder={`输入 ${taskId}`}
                />
              </div>
            ) : null}
          </div>
          <DialogFooter>
            <Button type="button" variant="outline" disabled={busy} onClick={() => setBulkOpen(false)}>

              <UIText message="screen.2cd0f3be8738a8" />
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={busy || !bulkDeleteReady(bulkChoice, checked.size, idFilter, taskId, bulkTaskTyped)}
              onClick={() => void bulkRemove()}
            >
              <Trash2Icon className="size-3.5" />
              {busy ? "删除中…" : "确认删除"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={pendingDelete !== null} onOpenChange={(next) => !next && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle><UIText message="supplement.deleteThisRecordConfirm" /></AlertDialogTitle>
            <AlertDialogDescription>

              <UIText message="supplement.permanentlyDeleteRecordPrefix" />{pendingDelete?.id}（{pendingDelete ? shortUrl(pendingDelete.url) : ""}

              <UIText message="supplement.permanentlyDeleteRecordSuffix" />
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}><UIText message="screen.2cd0f3be8738a8" /></AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={busy}
              onClick={(event) => {
                event.preventDefault();
                if (pendingDelete) void remove(pendingDelete);
              }}
            >
              {busy ? "删除中…" : "删除"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
