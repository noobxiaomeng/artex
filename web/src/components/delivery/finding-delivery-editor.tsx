"use client";

import * as React from "react";

import { PencilIcon, PlusIcon, RotateCcwIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field";
import { Input } from "@/components/ui/input";
import { Separator } from "@/components/ui/separator";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { FindingDeliveryResponse, FindingReproduction, ReproductionStep } from "@/lib/types";

type SectionKey = "hazard" | "description" | "reproduction" | "remediation";

const SECTION_LABEL: Record<SectionKey, string> = {
  hazard: "危害",
  description: "描述",
  reproduction: "复现",
  remediation: "修复建议",
};

// 步骤草稿：能改的是文字；绑定关系（流量包 / 留档）原样带回后端，不在对话框里改。
type StepDraft = {
  expected: string;
  proves: string;
  request: string;
  response: string;
  traffic_id?: string;
  replay_id?: number;
  bound?: string;
};

function draftStep(step: ReproductionStep): StepDraft {
  return {
    expected: step.expected ?? "",
    proves: step.proves,
    request: step.request ?? "",
    response: step.response ?? "",
    traffic_id: step.traffic ? step.traffic.binding_id : step.traffic_id,
    replay_id: step.replay ? step.replay.id : step.replay_id,
    bound: step.traffic ? `流量包 ${step.traffic.method} ${step.traffic.url}` : undefined,
  };
}

function emptyStep(): StepDraft {
  return { expected: "", proves: "", request: "", response: "" };
}

function hasContent(step: StepDraft) {
  return [step.expected, step.proves, step.request, step.response].some((text) => text.trim() !== "");
}

function linesToArray(text: string) {
  return text
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean);
}

/**
 * 编辑交付内容：五段（标题 / 危害 / 描述 / 复现 / 修复建议）是人工覆盖，结构化复现是另一份记录。
 * 保存后立即影响详情页与之后生成的报告（报告用的是生成时的快照）。
 */
export function FindingDeliveryEditor({
  findingId,
  open,
  onOpenChange,
  data,
  reproduction,
  onSaved,
}: {
  findingId: string;
  open: boolean;
  onOpenChange: (open: boolean) => void;
  data: FindingDeliveryResponse | null;
  reproduction: FindingReproduction | null;
  onSaved: () => void;
}) {
  const [title, setTitle] = React.useState("");
  const [sections, setSections] = React.useState<Record<SectionKey, string>>({
    hazard: "",
    description: "",
    reproduction: "",
    remediation: "",
  });
  const [entryPoint, setEntryPoint] = React.useState("");
  const [prerequisites, setPrerequisites] = React.useState("");
  const [steps, setSteps] = React.useState<StepDraft[]>([]);
  const [saving, setSaving] = React.useState(false);

  // 每次打开都从服务端的现状起稿：有人工覆盖用覆盖，否则用推导出来的内容。
  React.useEffect(() => {
    if (!open) return;
    const delivery = data?.delivery;
    const override = data?.override;
    setTitle(override?.title ?? delivery?.title ?? "");
    const next = {} as Record<SectionKey, string>;
    for (const key of Object.keys(SECTION_LABEL) as SectionKey[]) {
      next[key] = override?.[key] ?? delivery?.[key]?.text ?? "";
    }
    setSections(next);
    setEntryPoint(reproduction?.entry_point ?? "");
    setPrerequisites((reproduction?.prerequisites ?? []).join("\n"));
    const existing = reproduction?.steps ?? [];
    setSteps(existing.length > 0 ? existing.map(draftStep) : [emptyStep()]);
  }, [open, data, reproduction]);

  function updateSection(key: SectionKey, value: string) {
    setSections((current) => ({ ...current, [key]: value }));
  }

  function updateStep(index: number, patch: Partial<StepDraft>) {
    setSteps((current) => current.map((step, i) => (i === index ? { ...step, ...patch } : step)));
  }

  async function save() {
    if (saving) return;
    setSaving(true);
    try {
      await api.setFindingDelivery(findingId, {
        title: title.trim(),
        hazard: sections.hazard,
        description: sections.description,
        reproduction: sections.reproduction,
        remediation: sections.remediation,
      });
      const kept = steps.filter(hasContent);
      const keptLines = linesToArray(prerequisites);
      // 原本有结构化复现、或这次填了内容，才写那一份；都没有就不凭空建一条空的。
      if (reproduction || kept.length > 0 || entryPoint.trim() || keptLines.length > 0) {
        await api.setFindingReproduction(findingId, {
          entry_point: entryPoint.trim(),
          prerequisites: keptLines,
          steps: kept.map((step) => ({
            expected: step.expected.trim(),
            proves: step.proves.trim(),
            request: step.request,
            response: step.response,
            ...(step.traffic_id ? { traffic_id: step.traffic_id } : {}),
            ...(step.replay_id ? { replay_id: step.replay_id } : {}),
          })),
        });
      }
      toast.success("交付内容已保存");
      onOpenChange(false);
      onSaved();
    } catch (e) {
      toast.error(`保存失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function resetOverride() {
    if (saving) return;
    setSaving(true);
    try {
      await api.clearFindingDelivery(findingId);
      toast.success("已恢复为自动推导的内容");
      onOpenChange(false);
      onSaved();
    } catch (e) {
      toast.error(`恢复失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  async function deleteReproduction() {
    if (saving) return;
    setSaving(true);
    try {
      await api.deleteFindingReproduction(findingId);
      toast.success("已删除结构化复现");
      onOpenChange(false);
      onSaved();
    } catch (e) {
      toast.error(`删除失败：${(e as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[92vh] overflow-y-auto sm:max-w-4xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2">
            <PencilIcon className="size-4" />
            编辑交付内容
          </DialogTitle>
          <DialogDescription>
            五段内容会进入漏洞详情与交付报告；留空的段回到自动推导的内容，五段全空就是撤销人工覆盖。
          </DialogDescription>
        </DialogHeader>

        <FieldGroup>
          <Field>
            <FieldLabel>漏洞标题</FieldLabel>
            <Input value={title} onChange={(event) => setTitle(event.target.value)} placeholder="留空则用漏洞名" />
          </Field>
          {(Object.keys(SECTION_LABEL) as SectionKey[]).map((key) => (
            <Field key={key}>
              <FieldLabel>{SECTION_LABEL[key]}（支持 Markdown）</FieldLabel>
              <Textarea
                className="min-h-20"
                value={sections[key]}
                onChange={(event) => updateSection(key, event.target.value)}
              />
            </Field>
          ))}

          <Separator />
          <div className="flex items-center justify-between">
            <div className="text-sm font-medium">结构化复现步骤</div>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setSteps((current) => [...current, emptyStep()])}
            >
              <PlusIcon data-icon="inline-start" />
              添加步骤
            </Button>
          </div>
          <Field>
            <FieldLabel>入口点</FieldLabel>
            <Input
              value={entryPoint}
              onChange={(event) => setEntryPoint(event.target.value)}
              placeholder="例如：https://target/search?q="
              className="font-mono text-xs"
            />
          </Field>
          <Field>
            <FieldLabel>前置条件（一行一条）</FieldLabel>
            <Textarea
              className="min-h-16"
              value={prerequisites}
              onChange={(event) => setPrerequisites(event.target.value)}
              placeholder="例如：持有普通用户 Token"
            />
          </Field>

          {steps.map((step, index) => (
            // biome-ignore lint/suspicious/noArrayIndexKey: 步骤没有稳定编号
            <div key={index} className="rounded-lg border p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold">
                  步骤 {index + 1}
                  {step.bound ? (
                    <span className="ml-2 font-normal font-mono text-[10px] text-muted-foreground">
                      已绑定 {step.bound}
                    </span>
                  ) : null}
                </span>
                <Button
                  type="button"
                  size="icon-sm"
                  variant="ghost"
                  aria-label={`删除步骤 ${index + 1}`}
                  onClick={() => setSteps((current) => current.filter((_, i) => i !== index))}
                >
                  <Trash2Icon />
                </Button>
              </div>
              <div className="mt-2 grid gap-2">
                <div className="grid gap-2 sm:grid-cols-2">
                  <Field>
                    <FieldLabel className="text-xs">这一步做什么 / 预期结果</FieldLabel>
                    <Input
                      value={step.expected}
                      onChange={(event) => updateStep(index, { expected: event.target.value })}
                    />
                  </Field>
                  <Field>
                    <FieldLabel className="text-xs">证明什么</FieldLabel>
                    <Input
                      value={step.proves}
                      onChange={(event) => updateStep(index, { proves: event.target.value })}
                    />
                  </Field>
                </div>
                <Field>
                  <FieldLabel className="text-xs">请求报文（逐字）</FieldLabel>
                  <Textarea
                    className="min-h-24 font-mono text-xs"
                    value={step.request}
                    onChange={(event) => updateStep(index, { request: event.target.value })}
                    placeholder={"GET /path HTTP/1.1\nHost: target"}
                  />
                </Field>
                <Field>
                  <FieldLabel className="text-xs">响应报文</FieldLabel>
                  <Textarea
                    className="min-h-24 font-mono text-xs"
                    value={step.response}
                    onChange={(event) => updateStep(index, { response: event.target.value })}
                    placeholder={"HTTP/1.1 200 OK\n..."}
                  />
                </Field>
              </div>
            </div>
          ))}
          <FieldDescription>报告生成时按「复现」那一段排版；结构化步骤用于详情页的分步展示与就绪度。</FieldDescription>
        </FieldGroup>

        <DialogFooter className="sm:justify-between">
          <div className="flex flex-wrap gap-2">
            {data?.override ? (
              <Button type="button" variant="ghost" disabled={saving} onClick={() => void resetOverride()}>
                <RotateCcwIcon data-icon="inline-start" />
                撤销人工覆盖
              </Button>
            ) : null}
            {reproduction ? (
              <Button type="button" variant="ghost" disabled={saving} onClick={() => void deleteReproduction()}>
                <Trash2Icon data-icon="inline-start" />
                删除结构化复现
              </Button>
            ) : null}
          </div>
          <div className="flex gap-2">
            <Button type="button" variant="outline" disabled={saving} onClick={() => onOpenChange(false)}>
              取消
            </Button>
            <Button type="button" disabled={saving} onClick={() => void save()}>
              {saving ? "保存中…" : "保存"}
            </Button>
          </div>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
