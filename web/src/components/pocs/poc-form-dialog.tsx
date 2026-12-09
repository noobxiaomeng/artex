"use client";

import * as React from "react";

import { Loader2Icon } from "lucide-react";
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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import {
  POC_CATEGORIES,
  POC_CATEGORY_LABEL,
  POC_EMPTY_FORM,
  type PocForm,
  pocFormErrors,
  pocFormFromEntry,
  pocInputFromForm,
  pocSeverity,
} from "@/lib/poc-meta";
import type { Poc } from "@/lib/types";
import { UIText } from "@/i18n/ui-text";

// 严重度照 nuclei 的写法。库里出现的别的等级编辑时也原样列出来，不逼人改掉。
const SEVERITIES = ["critical", "high", "medium", "low", "info"];
// 下拉组件不收空串：未标注 / 未分类用这两个值占位。
const NONE = "none";

/**
 * 新建 / 编辑 PoC 的对话框，只在打开时挂载。
 * 编辑时先按编号取全量条目：列表接口不带正文，拿列表行直接去存会把正文抹掉。
 */
export function PocFormDialog({
  pocId,
  onOpenChange,
  onSaved,
}: {
  // null 是新建。
  pocId: number | null;
  onOpenChange: (open: boolean) => void;
  onSaved: (entry: Poc, created: boolean) => void;
}) {
  const [form, setForm] = React.useState<PocForm>(() => ({ ...POC_EMPTY_FORM }));
  const [loading, setLoading] = React.useState(pocId !== null);
  const [loadError, setLoadError] = React.useState("");
  const [saving, setSaving] = React.useState(false);
  // 名称这一项的问题写在输入框下面：只弹一个会消失的提示，容易以为点了没反应。
  const [nameError, setNameError] = React.useState("");
  const nameRef = React.useRef<HTMLInputElement>(null);

  React.useEffect(() => {
    if (pocId === null) return;
    let alive = true;
    api
      .poc(pocId)
      .then((entry) => {
        if (alive) setForm(pocFormFromEntry(entry));
      })
      .catch((err: unknown) => {
        if (alive) setLoadError((err as Error).message);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [pocId]);

  const set = <K extends keyof PocForm>(key: K, value: PocForm[K]) => setForm((prev) => ({ ...prev, [key]: value }));

  async function submit() {
    const problem = pocFormErrors(form);
    if (problem) {
      setNameError(problem);
      nameRef.current?.focus();
      toast.error(problem);
      return;
    }
    setSaving(true);
    try {
      const input = pocInputFromForm(form);
      const created = pocId === null;
      const entry = created ? await api.createPoc(input) : await api.updatePoc(pocId, input);
      toast.success(created ? `已新建「${entry.name}」` : `已保存「${entry.name}」`);
      onOpenChange(false);
      onSaved(entry, created);
    } catch (err) {
      // 后端的校验原文（名称、类别、同身份已存在）直接给人看。
      toast.error(`保存失败：${(err as Error).message}`);
    } finally {
      setSaving(false);
    }
  }

  const severity = form.severity.trim().toLowerCase();
  const severityOptions = severity && !SEVERITIES.includes(severity) ? [severity, ...SEVERITIES] : SEVERITIES;

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[90vh] flex-col sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{pocId === null ? "新增 PoC" : "编辑 PoC"}</DialogTitle>
          <DialogDescription>

            <UIText message="supplement.pocBodyDescription" />
          </DialogDescription>
        </DialogHeader>
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-16 text-muted-foreground text-sm">
            <Loader2Icon className="size-4 animate-spin" />  <UIText message="supplement.loadingEntry" />
          </div>
        ) : null}
        {!loading && loadError ? (
          <div className="flex flex-col items-center justify-center gap-3 rounded-lg border border-destructive/40 py-12 text-destructive text-sm">

            <UIText message="supplement.loadEntryFailed" />{loadError}
            <Button size="sm" variant="outline" onClick={() => onOpenChange(false)}>

              <UIText message="screen.3fd47edce45b36" />
            </Button>
          </div>
        ) : null}
        {!loading && !loadError ? (
          <div className="min-h-0 flex-1 space-y-3 overflow-y-auto pr-1">
            <div className="space-y-1.5">
              <Label htmlFor="poc-name"><UIText message="supplement.nameRequired" /></Label>
              <Input
                ref={nameRef}
                id="poc-name"
                value={form.name}
                onChange={(event) => {
                  set("name", event.target.value);
                  setNameError("");
                }}
                placeholder="如 Apache Log4j2 JNDI RCE"
                maxLength={600}
                aria-invalid={nameError ? true : undefined}
                aria-describedby={nameError ? "poc-name-error" : undefined}
              />
              {nameError ? (
                <p id="poc-name-error" role="alert" className="text-destructive text-xs">
                  {nameError}
                </p>
              ) : null}
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="space-y-1.5">
                <Label htmlFor="poc-cve"><UIText message="supplement.cveSeparated" /></Label>
                <Input
                  id="poc-cve"
                  value={form.cve}
                  onChange={(event) => set("cve", event.target.value)}
                  placeholder="CVE-2021-44228"
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="poc-product"><UIText message="supplement.productComponent" /></Label>
                <Input
                  id="poc-product"
                  value={form.product}
                  onChange={(event) => set("product", event.target.value)}
                  placeholder="log4j / weblogic / thinkphp"
                />
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="poc-type"><UIText message="screen.5600494fad709b" /></Label>
                <Input
                  id="poc-type"
                  value={form.vuln_type}
                  onChange={(event) => set("vuln_type", event.target.value)}
                  placeholder="rce / sqli / ssrf / upload"
                  className="font-mono"
                />
              </div>
              <div className="space-y-1.5">
                <Label><UIText message="screen.367839ef9f8c2f" /></Label>
                <Select
                  value={severity || NONE}
                  onValueChange={(value) => set("severity", value === NONE ? "" : value)}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={NONE}><UIText message="supplement.unlabeled" /></SelectItem>
                    {severityOptions.map((item) => {
                      const meta = pocSeverity(item);
                      return (
                        <SelectItem key={item} value={item}>
                          {meta.key ? `${meta.label}（${item}）` : item}
                        </SelectItem>
                      );
                    })}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label><UIText message="screen.0d12cbd6562bfb" /></Label>
                <Select
                  value={form.category || NONE}
                  onValueChange={(value) => set("category", value === NONE ? "" : (value as PocForm["category"]))}
                >
                  <SelectTrigger className="w-full">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value={NONE}>{POC_CATEGORY_LABEL[""]}</SelectItem>
                    {POC_CATEGORIES.map((item) => (
                      <SelectItem key={item} value={item}>
                        {POC_CATEGORY_LABEL[item]}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label htmlFor="poc-source"><UIText message="screen.a488e93d69cc12" /></Label>
                <Input
                  id="poc-source"
                  value={form.source}
                  onChange={(event) => set("source", event.target.value)}
                  placeholder="manual（不填就是这个）"
                />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="poc-tags"><UIText message="supplement.tagsCommaSeparated" /></Label>
              <Input
                id="poc-tags"
                value={form.tags}
                onChange={(event) => set("tags", event.target.value)}
                placeholder="log4j, rce, java"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="poc-desc"><UIText message="supplement.descriptionApplicability" /></Label>
              <Textarea
                id="poc-desc"
                value={form.description}
                onChange={(event) => set("description", event.target.value)}
                placeholder="命中特征、前置条件、影响版本、验证要点……"
                className="max-h-32 min-h-16"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="poc-refs"><UIText message="supplement.referencesSeparated" /></Label>
              <Textarea
                id="poc-refs"
                value={form.refs}
                onChange={(event) => set("refs", event.target.value)}
                placeholder="https://…"
                className="max-h-24 min-h-14 font-mono text-xs"
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="poc-content"><UIText message="screen.d661c3d96d53eb" /></Label>
              <Textarea
                id="poc-content"
                value={form.content}
                onChange={(event) => set("content", event.target.value)}
                placeholder={"GET /path HTTP/1.1\nHost: {{target}}\n\n或 curl / python / nuclei 模板……"}
                className="max-h-[42vh] min-h-[200px] font-mono text-xs"
                spellCheck={false}
              />
              <p className="text-muted-foreground text-xs">

                <UIText message="supplement.pocBodyOptionalHint" />
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-6">
              <div className="flex items-center gap-2 text-sm">
                <Switch id="poc-enabled" checked={form.enabled} onCheckedChange={(value) => set("enabled", value)} />
                <Label htmlFor="poc-enabled"><UIText message="screen.f4f0ead1116b5b" /></Label>
              </div>
              <div className="flex items-center gap-2 text-sm">
                <Switch id="poc-verified" checked={form.verified} onCheckedChange={(value) => set("verified", value)} />
                <Label htmlFor="poc-verified"><UIText message="screen.0a1b6f1b57f519" /></Label>
              </div>
            </div>
            <p className="text-muted-foreground text-xs">

              <UIText message="supplement.pocFlagsManualHint" />
            </p>
          </div>
        ) : null}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)} disabled={saving}>

            <UIText message="screen.2cd0f3be8738a8" />
          </Button>
          <Button onClick={submit} disabled={loading || !!loadError || saving}>
            {saving && <Loader2Icon data-icon="inline-start" />}
            {pocId === null ? "创建" : "保存"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
