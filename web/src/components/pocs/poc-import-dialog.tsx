"use client";

import * as React from "react";

import { FolderInputIcon, Loader2Icon, UploadIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { usePocImportJobs } from "@/components/pocs/use-poc-import-jobs";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { api, errorStatus } from "@/lib/api";
import {
  POC_JOB_STATE_CLASS,
  POC_JOB_STATE_LABEL,
  pocImportErrorText,
  pocImportRootsOf,
  pocJobText,
  pocOutcomeText,
} from "@/lib/poc-meta";
import type { PocImportJob, PocImportOutcome, PocImportRoot } from "@/lib/types";
import { cn } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

// 与后端一致：一次上传最多 2000 个文件、单个文件 8 MiB。
const MAX_UPLOAD_FILES = 2000;
const MAX_FILE_MIB = 8;
// 逐文件的错误清单默认只露前几条，免得把对话框撑满。
const ERRORS_SHOWN = 5;

function fmtTime(iso: string): string {
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? iso : at.toLocaleString("zh-CN", { hour12: false });
}

/**
 * 导入对话框，只在打开时挂载。两条路：浏览器上传一批文件（同步，立刻出结果）；
 * 导入服务器上的一个目录（异步任务，轮询进度，可以取消）。目录只能落在配置好的根目录里。
 */
export function PocImportDialog({
  onOpenChange,
  onImported,
}: {
  onOpenChange: (open: boolean) => void;
  // 库里的条目变了（外层要重取列表与统计）。
  onImported: () => void;
}) {
  const [files, setFiles] = React.useState<File[]>([]);
  const [uploading, setUploading] = React.useState(false);
  const [uploadOutcome, setUploadOutcome] = React.useState<PocImportOutcome | null>(null);
  const [roots, setRoots] = React.useState<PocImportRoot[] | null>(null);
  const [dir, setDir] = React.useState("");
  const [starting, setStarting] = React.useState(false);
  const [expanded, setExpanded] = React.useState<Record<string, boolean>>({});
  const { jobs, running, error: jobsError, reload } = usePocImportJobs();
  // 只提示「这次看着它跑完」的任务：本对话框发起的，或者轮询时见过它在跑的。打开对话框之前就结束的不提示。
  const expected = React.useRef<Set<string>>(new Set());

  React.useEffect(() => {
    let finished = false;
    for (const job of jobs) {
      if (job.state === "running") {
        expected.current.add(job.id);
      } else if (expected.current.delete(job.id)) {
        finished = true;
        if (job.state === "done") toast.success(`目录导入完成：${pocJobText(job)}`);
        else if (job.state === "failed") toast.error(`目录导入失败：${job.error || "原因未记录"}`);
        else toast.info(`目录导入已取消：${pocJobText(job)}`);
      }
    }
    if (finished) onImportedRef.current();
  }, [jobs]);

  const onImportedRef = React.useRef(onImported);
  onImportedRef.current = onImported;

  React.useEffect(() => {
    let alive = true;
    api
      .pocImportRoots()
      .then((raw) => {
        if (alive) setRoots(pocImportRootsOf(raw));
      })
      .catch(() => {
        // 取不到就当没有可点的根目录：路径框照样可以手填。
        if (alive) setRoots([]);
      });
    return () => {
      alive = false;
    };
  }, []);

  async function runUpload() {
    if (files.length === 0) {
      toast.error("请先选择要导入的文件");
      return;
    }
    if (files.length > MAX_UPLOAD_FILES) {
      toast.error(`一次最多上传 ${MAX_UPLOAD_FILES} 个文件，更多的用目录导入`);
      return;
    }
    setUploading(true);
    setUploadOutcome(null);
    try {
      const outcome = await api.importPocFiles(files);
      setUploadOutcome(outcome);
      toast.success(`导入完成：${pocOutcomeText(outcome)}`);
      setFiles([]);
      onImported();
    } catch (err) {
      toast.error(`导入失败：${(err as Error).message}`);
    } finally {
      setUploading(false);
    }
  }

  async function runDir() {
    const path = dir.trim();
    if (!path) {
      toast.error("请填服务器上的目录（或点下面的根目录）");
      return;
    }
    setStarting(true);
    try {
      const job = await api.importPocDir(path);
      expected.current.add(job.id);
      toast.success("已开始导入，进度见下面的任务列表");
      reload();
    } catch (err) {
      // 409 是已有任务在跑、400 是路径不在根目录里：后端的说明直接给人看，只把「见某个接口」换成指下面的根目录清单。
      toast.error(pocImportErrorText((err as Error).message));
      if (errorStatus(err) === 409) reload();
    } finally {
      setStarting(false);
    }
  }

  // DELETE：在跑的任务是取消，已结束的是从列表里删掉（后端按状态区分）。
  async function dismissJob(job: PocImportJob) {
    try {
      await api.cancelPocImportJob(job.id);
      reload();
    } catch (err) {
      toast.error(`操作失败：${(err as Error).message}`);
    }
  }

  const liveRoots = roots?.filter((item) => item.exists) ?? [];
  const missingRoots = roots?.filter((item) => !item.exists) ?? [];
  const uploadErrors = uploadOutcome?.errors ?? [];

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] flex-col sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle><UIText message="supplement.importPocMaterial" /></DialogTitle>
          <DialogDescription>

            <UIText message="supplement.importPocDescription" />
          </DialogDescription>
        </DialogHeader>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto pr-1">
          <section className="space-y-2 rounded-lg border p-3">
            <h3 className="flex items-center gap-2 font-medium text-sm">
              <UploadIcon className="size-4 text-muted-foreground" />

              <UIText message="screen.bb5caa9c59767e" />
            </h3>
            <Input
              type="file"
              multiple
              className="cursor-pointer file:mr-3 file:rounded-md file:border-0 file:bg-muted file:px-2.5 file:py-1 file:text-xs hover:file:bg-muted/70"
              onChange={(event) => setFiles(Array.from(event.target.files ?? []))}
              disabled={uploading}
            />
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-muted-foreground text-xs">
                {files.length
                  ? `已选 ${files.length} 个文件`
                  : `可一次选多个；一次最多 ${MAX_UPLOAD_FILES} 个，单个不超过 ${MAX_FILE_MIB} MiB`}
              </span>
              <Button size="sm" onClick={runUpload} disabled={uploading || files.length === 0}>
                {uploading && <Loader2Icon data-icon="inline-start" />}

                <UIText message="supplement.startImport" />
              </Button>
            </div>
            {uploadOutcome ? (
              <div className="rounded-lg border bg-muted/30 p-3 text-xs">
                <div className="font-medium">{pocOutcomeText(uploadOutcome)}</div>
                {uploadOutcome.formats && Object.keys(uploadOutcome.formats).length > 0 ? (
                  <div className="mt-1 text-muted-foreground">

                    <UIText message="supplement.detectedFormatsLabel" />
                    {Object.entries(uploadOutcome.formats)
                      .map(([format, count]) => `${format} ${count}`)
                      .join(" · ")}
                  </div>
                ) : null}
                {uploadErrors.length > 0 ? (
                  <ul className="mt-2 max-h-28 space-y-0.5 overflow-y-auto text-destructive">
                    {uploadErrors.map((item) => (
                      <li key={`${item.file}:${item.error}`} className="truncate" title={`${item.file}: ${item.error}`}>
                        {item.file}: {item.error}
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            ) : null}
          </section>

          <section className="space-y-2 rounded-lg border p-3">
            <h3 className="flex items-center gap-2 font-medium text-sm">
              <FolderInputIcon className="size-4 text-muted-foreground" />

              <UIText message="supplement.importServerDirectory" />
            </h3>
            <div className="space-y-1.5">
              <Label htmlFor="poc-import-dir"><UIText message="supplement.directoryPathHint" /></Label>
              <Input
                id="poc-import-dir"
                value={dir}
                onChange={(event) => setDir(event.target.value)}
                placeholder={liveRoots[0]?.path ?? "如 E:\\ARTEX\\pocs\\nuclei-templates"}
                className="font-mono text-xs"
                disabled={starting}
                onKeyDown={(event) => {
                  if (event.key === "Enter") void runDir();
                }}
              />
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-muted-foreground text-xs"><UIText message="supplement.importableRootsLabel" /></span>
              {roots === null ? <Loader2Icon className="size-3.5 animate-spin text-muted-foreground" /> : null}
              {roots !== null && liveRoots.length === 0 ? (
                <span className="text-muted-foreground text-xs">

                  <UIText message="supplement.noImportRoots" />
                </span>
              ) : null}
              {liveRoots.map((root) => (
                <button
                  key={root.path}
                  type="button"
                  className={cn(
                    "rounded-md border px-2 py-0.5 font-mono text-xs hover:bg-muted",
                    dir.trim() === root.path && "bg-muted",
                  )}
                  onClick={() => setDir(root.path)}
                  disabled={starting}
                >
                  {root.path}
                </button>
              ))}
            </div>
            {missingRoots.length > 0 ? (
              <p className="text-muted-foreground text-xs">

                <UIText message="supplement.missingImportRootsLabel" />
                {missingRoots.map((root) => (
                  <span key={root.path} className="ml-1 font-mono">
                    {root.path}
                  </span>
                ))}
              </p>
            ) : null}
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground text-xs">
                {running
                  ? "已有任务在跑：等它结束，或先在下面取消"
                  : "一次最多 20000 个文件；跳过隐藏文件、版本库与依赖目录、图片压缩包、密钥证书"}
              </span>
              <Button size="sm" onClick={runDir} disabled={starting || running || dir.trim() === ""}>
                {starting && <Loader2Icon data-icon="inline-start" />}

                <UIText message="supplement.startImport" />
              </Button>
            </div>
          </section>

          <section className="space-y-1 rounded-lg border p-3">
            <h3 className="font-medium text-sm"><UIText message="supplement.directoryImportJobs" /></h3>
            <p className="text-muted-foreground text-xs">

              <UIText message="supplement.directoryImportJobsHint" />
            </p>
            {jobsError ? <p className="text-destructive text-xs"><UIText message="supplement.loadJobsFailed" />{jobsError}</p> : null}
            {jobs.length === 0 ? (
              <p className="py-2 text-center text-muted-foreground text-xs"><UIText message="supplement.noDirectoryImportJobs" /></p>
            ) : (
              <ul className="divide-y">
                {jobs.map((job) => {
                  const errors = job.errors ?? [];
                  const showAll = expanded[job.id];
                  const shownErrors = showAll ? errors : errors.slice(0, ERRORS_SHOWN);
                  return (
                    <li key={job.id} className="py-2">
                      <div className="flex items-start gap-2">
                        <span
                          className={cn(
                            "shrink-0 rounded-full border px-2 py-0.5 text-xs",
                            POC_JOB_STATE_CLASS[job.state],
                          )}
                        >
                          {POC_JOB_STATE_LABEL[job.state]}
                        </span>
                        <div className="min-w-0 flex-1">
                          <div className="truncate font-mono text-xs" title={job.path}>
                            {job.path}
                          </div>
                          <div className="mt-0.5 text-xs">{pocJobText(job)}</div>
                          {job.state === "running" && job.current ? (
                            <div className="truncate text-muted-foreground text-xs" title={job.current}>

                              <UIText message="supplement.processingLabel" />{job.current}
                            </div>
                          ) : null}
                          <div className="text-[11px] text-muted-foreground tabular-nums">
                            {fmtTime(job.started_at)}
                            {job.finished_at ? ` → ${fmtTime(job.finished_at)}` : ""}
                            {job.scanned > 0 ? ` · 看过 ${job.scanned} 个文件` : ""}
                          </div>
                          {shownErrors.length > 0 ? (
                            <ul className="mt-1 space-y-0.5 text-destructive text-xs">
                              {shownErrors.map((item) => (
                                <li
                                  key={`${item.file}:${item.error}`}
                                  className="truncate"
                                  title={`${item.file}: ${item.error}`}
                                >
                                  {item.file}: {item.error}
                                </li>
                              ))}
                            </ul>
                          ) : null}
                          {errors.length > ERRORS_SHOWN ? (
                            <button
                              type="button"
                              className="mt-0.5 text-muted-foreground text-xs underline underline-offset-2 hover:no-underline"
                              onClick={() => setExpanded((prev) => ({ ...prev, [job.id]: !showAll }))}
                            >
                              {showAll ? "收起" : `还有 ${errors.length - ERRORS_SHOWN} 条，全部显示`}
                            </button>
                          ) : null}
                        </div>
                        {job.state === "running" ? (
                          <Button size="xs" variant="outline" onClick={() => void dismissJob(job)}>

                            <UIText message="screen.2cd0f3be8738a8" />
                          </Button>
                        ) : (
                          <Button
                            size="icon-xs"
                            variant="ghost"
                            aria-label="从列表里删掉"
                            title="从列表里删掉"
                            onClick={() => void dismissJob(job)}
                          >
                            <XIcon />
                          </Button>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        </div>

        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>

            <UIText message="screen.3fd47edce45b36" />
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
