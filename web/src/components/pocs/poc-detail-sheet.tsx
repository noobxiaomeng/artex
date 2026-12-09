"use client";

import * as React from "react";

import { ExternalLinkIcon, Loader2Icon, PencilIcon, Trash2Icon } from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { PocCategoryBadge, PocSeverityBadge, PocStateBadges } from "@/components/pocs/poc-badges";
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
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { VulnIntelKEVBadge } from "@/components/vulnintel/vulnintel-badges";
import { api } from "@/lib/api";
import { isPocCategory, POC_CATEGORIES, POC_CATEGORY_LABEL, pocCategoryLabel, pocRefHref } from "@/lib/poc-meta";
import type { Poc, PocFlags } from "@/lib/types";
import { UIText } from "@/i18n/ui-text";

const NONE = "none";

function fmtTime(iso: string): string {
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? iso : at.toLocaleString("zh-CN", { hour12: false });
}

type BusyField = "enabled" | "verified" | "category";

/**
 * 一条 PoC 的详情抽屉，只在打开时挂载。传进来的 poc 是列表行（不带正文），进来后按编号取全量条目。
 * 正文、描述、参考链接都是导入来的不可信素材：一律当纯文本显示；参考链接只有 http(s) 才是链接。
 */
export function PocDetailSheet({
  poc,
  onOpenChange,
  onChanged,
  onEdit,
}: {
  poc: Poc;
  onOpenChange: (open: boolean) => void;
  // 改过开关或类别之后（外层要重取列表与统计）。
  onChanged: () => void;
  // 带着全量条目去编辑。
  onEdit: (entry: Poc) => void;
}) {
  const [detail, setDetail] = React.useState<Poc | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [busy, setBusy] = React.useState<BusyField | null>(null);
  const [confirmDelete, setConfirmDelete] = React.useState(false);
  const [deleting, setDeleting] = React.useState(false);
  const contentRef = React.useRef<HTMLDivElement>(null);

  // 抽屉打开时把焦点放到关闭按钮上。默认落在第一个可聚焦的元素上，而读取正文期间它是「删除」——
  // 一打开就停在删除按钮上，回车一下就弹出删除确认。
  function focusClose(event: Event) {
    event.preventDefault();
    contentRef.current?.querySelector<HTMLElement>("[data-slot='sheet-close']")?.focus();
  }

  React.useEffect(() => {
    let alive = true;
    api
      .poc(poc.id)
      .then((entry) => {
        if (alive) setDetail(entry);
      })
      .catch((err: unknown) => {
        if (alive) setError((err as Error).message);
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [poc.id]);

  // 读取之前先拿列表行顶着显示标题与徽章。
  const shown = detail ?? poc;

  async function patch(field: BusyField, flags: PocFlags, done: string) {
    setBusy(field);
    try {
      const next = await api.patchPoc(poc.id, flags);
      setDetail(next);
      toast.success(done);
      onChanged();
    } catch (err) {
      toast.error(`保存失败：${(err as Error).message}`);
    } finally {
      setBusy(null);
    }
  }

  async function remove() {
    setDeleting(true);
    try {
      await api.deletePoc(poc.id);
      toast.success(`已删除「${shown.name}」`);
      onOpenChange(false);
      onChanged();
    } catch (err) {
      toast.error(`删除失败：${(err as Error).message}`);
    } finally {
      setDeleting(false);
    }
  }

  const refs = shown.refs ?? [];
  const tags = shown.tags ?? [];
  const cve = shown.cve ?? [];

  return (
    <Sheet open onOpenChange={onOpenChange}>
      <SheetContent
        ref={contentRef}
        onOpenAutoFocus={focusClose}
        className="w-full! max-w-none! gap-0 p-0 sm:w-[46rem]! sm:max-w-[46rem]!"
      >
        <SheetHeader className="border-b pr-12">
          <SheetTitle className="break-all pr-4">{shown.name}</SheetTitle>
          <SheetDescription className="flex flex-wrap items-center gap-1.5">
            <PocSeverityBadge severity={shown.severity} />
            <PocCategoryBadge category={shown.category} />
            {shown.kev ? <VulnIntelKEVBadge added={shown.kev_added} /> : null}
            {shown.source ? <span className="rounded-full border px-2 py-0.5 text-xs">{shown.source}</span> : null}
            <PocStateBadges poc={shown} />
          </SheetDescription>
        </SheetHeader>

        {loading ? (
          <div className="flex flex-1 items-center justify-center gap-2 text-muted-foreground text-sm">
            <Loader2Icon className="size-4 animate-spin" />  <UIText message="supplement.loadingBody" />
          </div>
        ) : null}
        {!loading && error ? (
          <div className="m-4 flex flex-col items-center justify-center gap-3 rounded-lg border border-destructive/40 py-12 text-destructive text-sm">

            <UIText message="supplement.loadEntryFailed" />{error}
          </div>
        ) : null}
        {!loading && !error ? (
          <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-4">
            <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-sm">
              <dt className="text-muted-foreground">CVE</dt>
              <dd className="break-all font-mono text-xs">{cve.length ? cve.join("，") : "—"}</dd>
              <dt className="text-muted-foreground"><UIText message="supplement.productType" /></dt>
              <dd>
                {shown.product || "—"}
                {shown.vuln_type ? <span className="ml-2 font-mono text-xs">{shown.vuln_type}</span> : null}
              </dd>
              <dt className="text-muted-foreground"><UIText message="screen.1d0fd5f9336d91" /></dt>
              <dd className="flex flex-wrap gap-1">
                {tags.length
                  ? tags.map((tag) => (
                      <span key={tag} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                        {tag}
                      </span>
                    ))
                  : "—"}
              </dd>
              <dt className="text-muted-foreground"><UIText message="supplement.identity" /></dt>
              <dd className="truncate font-mono text-muted-foreground text-xs" title={shown.key}>
                {shown.key}
              </dd>
              <dt className="text-muted-foreground"><UIText message="screen.8b6ff498515bcc" /></dt>
              <dd className="text-muted-foreground text-xs tabular-nums">

                <UIText message="screen.cde2cd071d25bb" /> {fmtTime(shown.created_at)}  <UIText message="supplement.updatedSuffix" /> {fmtTime(shown.updated_at)}
              </dd>
            </dl>

            {shown.description ? (
              <section>
                <h3 className="mb-1 text-muted-foreground text-xs"><UIText message="supplement.descriptionApplicability" /></h3>
                <p className="whitespace-pre-wrap break-words text-sm leading-relaxed">{shown.description}</p>
              </section>
            ) : null}

            {refs.length ? (
              <section>
                <h3 className="mb-1 text-muted-foreground text-xs"><UIText message="supplement.references" /></h3>
                <ul className="space-y-1">
                  {refs.map((ref) => {
                    const href = pocRefHref(ref);
                    return (
                      <li key={ref} className="break-all text-xs">
                        {href ? (
                          <a
                            href={href}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="text-primary underline underline-offset-2 hover:no-underline"
                          >
                            {ref}
                            <ExternalLinkIcon data-icon="inline-end" className="size-3" />
                          </a>
                        ) : (
                          <span className="text-muted-foreground">{ref}</span>
                        )}
                      </li>
                    );
                  })}
                </ul>
              </section>
            ) : null}

            <section>
              <div className="mb-1 flex items-center justify-between gap-2">
                <h3 className="text-muted-foreground text-xs"><UIText message="supplement.bodyRawTextNote" /></h3>
                <CopyButton text={shown.content} successMessage="已复制正文" size="xs" />
              </div>
              <pre className="max-h-[42vh] overflow-auto whitespace-pre-wrap break-all rounded-lg border bg-muted/40 p-3 font-mono text-xs leading-relaxed">
                {shown.content || "（没有正文：只记了元数据）"}
              </pre>
            </section>

            <section className="space-y-3 rounded-lg border p-3">
              <h3 className="text-muted-foreground text-xs"><UIText message="supplement.quickTogglesHint" /></h3>
              <div className="flex flex-wrap items-center gap-6">
                <div className="flex items-center gap-2 text-sm">
                  <Switch
                    id="poc-detail-enabled"
                    checked={shown.enabled}
                    disabled={busy !== null}
                    onCheckedChange={(value) => void patch("enabled", { enabled: value }, value ? "已启用" : "已停用")}
                  />
                  <Label htmlFor="poc-detail-enabled"><UIText message="screen.f4f0ead1116b5b" /></Label>
                </div>
                <div className="flex items-center gap-2 text-sm">
                  <Switch
                    id="poc-detail-verified"
                    checked={shown.verified}
                    disabled={busy !== null}
                    onCheckedChange={(value) =>
                      void patch("verified", { verified: value }, value ? "已标为已验证" : "已取消已验证")
                    }
                  />
                  <Label htmlFor="poc-detail-verified"><UIText message="screen.0a1b6f1b57f519" /></Label>
                </div>
              </div>
              <div className="flex items-center gap-2">
                <Label htmlFor="poc-detail-category" className="text-sm">

                  <UIText message="screen.0d12cbd6562bfb" />
                </Label>
                <Select
                  value={isPocCategory(shown.category) && shown.category ? shown.category : NONE}
                  disabled={busy !== null}
                  onValueChange={(value) =>
                    void patch(
                      "category",
                      { category: value === NONE ? "" : (value as PocFlags["category"]) },
                      `类别已改为${pocCategoryLabel(value === NONE ? "" : value)}`,
                    )
                  }
                >
                  <SelectTrigger id="poc-detail-category" size="sm" className="w-36">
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
              <p className="text-muted-foreground text-xs">

                <UIText message="supplement.pocFlagsHint" />
              </p>
            </section>
          </div>
        ) : null}

        <SheetFooter className="flex-row flex-wrap items-center justify-end gap-2 border-t">
          <Button variant="outline" size="sm" disabled={!detail} onClick={() => detail && onEdit(detail)}>
            <PencilIcon data-icon="inline-start" />

            <UIText message="screen.051836569928a9" />
          </Button>
          <Button variant="destructive" size="sm" onClick={() => setConfirmDelete(true)}>
            <Trash2Icon data-icon="inline-start" />

            <UIText message="screen.2f9daa828907b9" />
          </Button>
        </SheetFooter>

        <AlertDialog open={confirmDelete} onOpenChange={setConfirmDelete}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle><UIText message="supplement.deletePocPrefix" />{shown.name}」？</AlertDialogTitle>
              <AlertDialogDescription>

                <UIText message="supplement.deletePocDescription" />
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={deleting}><UIText message="screen.2cd0f3be8738a8" /></AlertDialogCancel>
              <AlertDialogAction
                disabled={deleting}
                onClick={(event) => {
                  event.preventDefault();
                  void remove();
                }}
              >
                {deleting ? "删除中…" : "删除"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </SheetContent>
    </Sheet>
  );
}
