"use client";

import * as React from "react";

import Link from "next/link";

import { CheckIcon, CopyIcon, ExternalLinkIcon, Link2Icon, TerminalIcon } from "lucide-react";
import { toast } from "sonner";

import { HttpCodeBlock } from "@/components/http-code-block";
import { TrafficEvidenceViewer } from "@/components/traffic-evidence-viewer";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { normalizeBurpRequest, normalizeBurpResponse } from "@/lib/burp-format";
import type { Finding, FindingReproduction, ReproductionStep } from "@/lib/types";
import { copyText } from "@/lib/utils";
import { UIText } from "@/i18n/ui-text";

/**
 * 结构化复现（后端 finding_reproductions 表里的那一份）：入口点 / 前置条件 / 每步说明 + 请求 + 响应 + 证明点，
 * 每一步挂回它绑定的真实流量包与留档记录。布局照同事的版本，数据换成后端接口。
 * 漏洞详情与报告预览共用：详情页能点开流量包、能复制；报告预览走 plain 版式，跟导出的 Word 一致。
 */
export function FindingReproSection({
  finding,
  contextTask,
  reproduction,
}: {
  finding: Finding;
  contextTask?: string;
  reproduction: FindingReproduction;
}) {
  const [previewBinding, setPreviewBinding] = React.useState<string | null>(null);
  const steps = Array.isArray(reproduction.steps) ? reproduction.steps : [];
  const entryPoint = reproduction.entry_point ?? "";

  // Burp 报文需要 Host 兜底：优先入口点地址的主机，其次第一个资产 label 里的主机。
  const fallbackHost = React.useMemo(() => {
    for (const candidate of [entryPoint, ...(finding.assets ?? []).map((item) => item.label ?? "")]) {
      const m = /https?:\/\/([^/\s]+)/i.exec(candidate);
      if (m) return m[1];
    }
    return undefined;
  }, [entryPoint, finding.assets]);
  const bound = steps.filter((step) => step.traffic).length;

  return (
    <>
      <ReproSteps
        reproduction={reproduction}
        fallbackHost={fallbackHost}
        replayTaskId={finding.task_id}
        copyable
        sourceLabel={reproduction.source === "manual" ? "人工补录" : "作业期记录"}
        summary={`${steps.length} 个步骤${bound > 0 ? ` · ${bound} 步绑定了真实流量包` : ""}`}
        onPreview={(step) => setPreviewBinding(step.traffic?.binding_id ?? null)}
      />
      {previewBinding && (
        <TrafficEvidenceViewer
          findingId={finding.id}
          bindingId={previewBinding}
          contextTask={contextTask}
          onClose={() => setPreviewBinding(null)}
        />
      )}
    </>
  );
}

/**
 * 结构化复现的展示主体。plain 是报告预览用的版式：不带边框卡片、不带留档链接，逐行对应 Word 里的段落
 * （report 包 docx_render.go 的 steps）。报告是冻结的快照，所以不给 sourceLabel / summary。
 */
export function ReproSteps({
  reproduction,
  fallbackHost,
  replayTaskId,
  copyable = false,
  plain = false,
  sourceLabel,
  summary,
  onPreview,
}: {
  reproduction: FindingReproduction;
  fallbackHost?: string;
  // 给了就在带留档的步骤上显示「重放 #编号」并链到重放器。
  replayTaskId?: string;
  copyable?: boolean;
  plain?: boolean;
  sourceLabel?: string;
  summary?: string;
  onPreview?: (step: ReproductionStep) => void;
}) {
  const [copiedStep, setCopiedStep] = React.useState<number | null>(null);
  const steps = Array.isArray(reproduction.steps) ? reproduction.steps : [];
  const entryPoint = (reproduction.entry_point ?? "").trim();
  const prerequisites = Array.isArray(reproduction.prerequisites) ? reproduction.prerequisites : [];

  async function copyStep(index: number, request: string, response: string) {
    const text = [`步骤 ${index + 1}`, "", "请求：", request.trim(), "", "响应：", response.trim()].join("\n");
    if (await copyText(text)) {
      setCopiedStep(index);
      toast.success(`已复制步骤 ${index + 1}`);
      setTimeout(() => setCopiedStep(null), 1500);
    } else {
      toast.error("复制失败");
    }
  }

  if (plain) {
    return (
      <div className="space-y-1.5 leading-relaxed">
        {entryPoint &&
          (/^https?:\/\//i.test(entryPoint) ? (
            <>
              <p><UIText message="supplement.visit" /></p>
              <p className="break-all">{entryPoint}</p>
            </>
          ) : (
            <p className="break-all"><UIText message="supplement.entryPointLabel" />{entryPoint}</p>
          ))}
        {prerequisites.length > 0 && <p><UIText message="supplement.prerequisitesLabel" />{prerequisites.join("；")}</p>}
        {steps.map((step, index) => (
          <ReproStepCard
            // biome-ignore lint/suspicious/noArrayIndexKey: 步骤没有稳定的编号，顺序就是它的身份
            key={`${reproduction.finding_id ?? ""}-step-${index + 1}`}
            plain
            step={step}
            index={index}
          />
        ))}
      </div>
    );
  }

  return (
    <div className="min-w-0 space-y-3">
      {sourceLabel !== undefined || summary !== undefined ? (
        <div className="flex flex-wrap items-center gap-2">
          {sourceLabel && (
            <Badge variant="outline" className="h-5 px-1.5 text-[10px]">
              {sourceLabel}
            </Badge>
          )}
          {summary && <span className="text-[11px] text-muted-foreground">{summary}</span>}
        </div>
      ) : null}

      {(entryPoint !== "" || prerequisites.length > 0) && (
        <div className="rounded-md border bg-muted/30 px-3 py-2.5 text-sm">
          {entryPoint && (
            <p className="break-words">
              <span className="text-muted-foreground"><UIText message="supplement.entryPointLabel" /></span>
              <code className="rounded bg-background px-1.5 py-0.5 font-mono text-xs break-all">{entryPoint}</code>
            </p>
          )}
          {prerequisites.length > 0 && (
            <div className="mt-1.5">
              <span className="text-sm text-muted-foreground"><UIText message="supplement.prerequisitesLabel" /></span>
              <ul className="ml-5 mt-0.5 list-disc text-sm leading-relaxed">
                {prerequisites.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}

      {steps.map((step, index) => (
        <ReproStepCard
          // biome-ignore lint/suspicious/noArrayIndexKey: 步骤没有稳定的编号，顺序就是它的身份
          key={`${reproduction.finding_id ?? ""}-step-${index + 1}`}
          step={step}
          index={index}
          fallbackHost={fallbackHost}
          replayTaskId={replayTaskId}
          copied={copiedStep === index}
          onCopy={copyable ? () => void copyStep(index, step.request ?? "", step.response ?? "") : undefined}
          onPreview={step.traffic && onPreview ? () => onPreview(step) : undefined}
        />
      ))}
    </div>
  );
}

/** 这一步挂的真实证据在哪：已绑定的流量、请求重发留档。与 Word 里的那行说明同一口径。 */
function stepRefNote(step: ReproductionStep) {
  const notes: string[] = [];
  if (step.traffic_id) notes.push(`已绑定流量 ${step.traffic_id}`);
  if (step.replay_id) notes.push(`请求重发留档 #${step.replay_id}`);
  return notes.join("，");
}

function ReproStepCard({
  step,
  index,
  plain = false,
  fallbackHost,
  replayTaskId,
  copied = false,
  onCopy,
  onPreview,
}: {
  step: ReproductionStep;
  index: number;
  plain?: boolean;
  fallbackHost?: string;
  replayTaskId?: string;
  copied?: boolean;
  onCopy?: () => void;
  onPreview?: () => void;
}) {
  const request = step.request ?? "";
  const response = step.response ?? "";
  const refNote = stepRefNote(step);

  if (plain) {
    return (
      <div className="mt-3 space-y-1">
        <p>

          <UIText message="screen.4ec7d4554df93e" /> {index + 1}
          {step.expected ? `：${step.expected}` : ""}
        </p>
        {step.proves && <p className="text-slate-500"><UIText message="supplement.proofLabel" />{step.proves}</p>}
        {refNote && <p className="text-slate-500">（{refNote}）</p>}
        {request.trim() && (
          <>
            <p><UIText message="supplement.requestLabel" /></p>
            <pre className="m-0 overflow-x-auto whitespace-pre-wrap rounded bg-slate-100 p-2 font-mono text-xs leading-relaxed break-words">
              {request}
            </pre>
          </>
        )}
        {response.trim() && (
          <>
            <p><UIText message="supplement.responseLabel" /></p>
            <pre className="m-0 overflow-x-auto whitespace-pre-wrap rounded bg-slate-100 p-2 font-mono text-xs leading-relaxed break-words">
              {response}
            </pre>
          </>
        )}
      </div>
    );
  }

  return (
    <div className="rounded-lg border">
      <div className="flex flex-wrap items-start gap-2 border-b px-3 py-2">
        <span className="shrink-0 rounded bg-primary/10 px-1.5 py-0.5 font-semibold text-primary text-xs tabular-nums">

          <UIText message="screen.4ec7d4554df93e" /> {index + 1}
        </span>
        {step.replay && (
          <Link
            href={`/function/repeater?task=${replayTaskId ?? ""}&record=${step.replay.id}`}
            className="inline-flex shrink-0 items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-emerald-700 hover:underline dark:text-emerald-400"
            title={`在重放器里查看这条留档：${step.replay.method} ${step.replay.url}`}
          >

            <UIText message="supplement.replayHash" />{step.replay.id}
            <span className="font-sans font-normal">
              {step.replay.method} · {step.replay.status}
            </span>
          </Link>
        )}
        <div className="min-w-0 flex-1">
          {step.expected && <p className="text-sm leading-relaxed break-words">{step.expected}</p>}
          {step.proves && (
            <p className="mt-0.5 flex items-start gap-1 text-[11px] leading-relaxed text-muted-foreground">
              <CheckIcon className="mt-0.5 size-3 shrink-0 text-emerald-600 dark:text-emerald-400" />

              <UIText message="supplement.proofLabel" />{step.proves}
            </p>
          )}
        </div>
        {onCopy !== undefined || onPreview !== undefined ? (
          <div className="flex shrink-0 items-center gap-1">
            {onPreview && (
              <Button type="button" size="sm" variant="outline" className="h-7" onClick={onPreview}>
                <Link2Icon data-icon="inline-start" />

                <UIText message="supplement.rawPacket" />
              </Button>
            )}
            {onCopy && (
              <Button
                type="button"
                size="icon-sm"
                variant="ghost"
                aria-label="复制本步报文"
                title="复制本步报文"
                onClick={onCopy}
              >
                {copied ? <CheckIcon /> : <CopyIcon />}
              </Button>
            )}
          </div>
        ) : null}
      </div>
      <div className="space-y-2 px-3 py-2.5">
        {request.trim() ? (
          <div>
            <div className="mb-1 flex items-center gap-1.5 font-medium text-[11px] text-muted-foreground">
              <TerminalIcon className="size-3" />

              <UIText message="screen.393e1241552b18" />
            </div>
            <HttpCodeBlock raw={normalizeBurpRequest(request, fallbackHost)} />
          </div>
        ) : (
          <p className="text-xs text-muted-foreground">
            {step.traffic ? "请求在绑定的流量包里" : "（未记录逐字请求）"}
          </p>
        )}
        {response.trim() ? (
          <div>
            <div className="mb-1 font-medium text-[11px] text-muted-foreground"><UIText message="screen.3b1f210d39e388" /></div>
            <HttpCodeBlock raw={normalizeBurpResponse(response)} />
          </div>
        ) : (
          <div className="flex items-center gap-2 text-xs text-muted-foreground">

            <UIText message="supplement.responseNotInlined" />
            {onPreview && (
              <button
                type="button"
                className="inline-flex items-center gap-1 underline underline-offset-2 hover:text-foreground"
                onClick={onPreview}
              >
                <ExternalLinkIcon className="size-3" />

                <UIText message="supplement.viewLinkedTraffic" />
              </button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
