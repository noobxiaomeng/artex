"use client";

import * as React from "react";

import { useSearchParams } from "next/navigation";

import { FolderInputIcon, Loader2Icon, PencilIcon, PlusIcon, SearchIcon, Trash2Icon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { PocCategoryBadge, PocSeverityBadge, PocStateBadges } from "@/components/pocs/poc-badges";
import { PocDetailSheet } from "@/components/pocs/poc-detail-sheet";
import { PocFormDialog } from "@/components/pocs/poc-form-dialog";
import { PocImportDialog } from "@/components/pocs/poc-import-dialog";
import { usePocList } from "@/components/pocs/use-pocs";
import { TablePagination } from "@/components/table-pagination";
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
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { VulnIntelKEVBadge } from "@/components/vulnintel/vulnintel-badges";
import { type UITranslate, useUITranslation } from "@/i18n/use-ui-translation";
import { api } from "@/lib/api";
import {
  POC_CATEGORIES,
  POC_FILTER_ALL,
  POC_FILTER_NONE,
  type PocFilterForm,
  pocCategoryDisplay,
  pocFilterOptions,
  pocSeverityDisplay,
} from "@/lib/poc-meta";
import type { Poc } from "@/lib/types";
import { cn } from "@/lib/utils";

// 每页条数的选项；后端一次最多 200 条。
const PAGE_SIZES = [20, 50, 100, 200];

type FilterSelect = "severity" | "vulnType" | "source";

// 三个从统计里取选项的下拉：筛选项在表单里的名字 → 统计里对应的分组。
const STAT_GROUP: Record<FilterSelect, "by_severity" | "by_vuln_type" | "by_source"> = {
  severity: "by_severity",
  vulnType: "by_vuln_type",
  source: "by_source",
};

function fmtTime(iso: string, ui: UITranslate): string {
  const at = new Date(iso);
  return Number.isNaN(at.getTime()) ? iso : at.toLocaleString(ui("screen.91610255157661"), { hour12: false });
}

/** 筛选项下拉：选中的值要是已经不在统计里了（比如那一类条目被删光），也照样列出来，不让下拉显示成空白。 */
function optionsWithCurrent(
  options: Array<{ value: string; count: number }>,
  current: string,
): Array<{ value: string; count: number }> {
  if (current === "") return options;
  const key = current === POC_FILTER_NONE ? "" : current;
  if (options.some((item) => item.value === key)) return options;
  return [{ value: key, count: 0 }, ...options];
}

function FilterSelectBox({
  value,
  onChange,
  options,
  allLabel,
  emptyLabel,
  labelOf,
  showCounts,
  width,
}: {
  value: string;
  onChange: (value: string) => void;
  options: Array<{ value: string; count: number }>;
  allLabel: string;
  emptyLabel: string;
  labelOf: (value: string) => string;
  // 统计没取到时不显示条数（不拿 0 冒充）。
  showCounts: boolean;
  width: string;
}) {
  return (
    <Select value={value || POC_FILTER_ALL} onValueChange={(next) => onChange(next === POC_FILTER_ALL ? "" : next)}>
      <SelectTrigger size="sm" className={width} aria-label={allLabel}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value={POC_FILTER_ALL}>{allLabel}</SelectItem>
        {options.map((item) => (
          <SelectItem key={item.value} value={item.value || POC_FILTER_NONE}>
            {item.value ? labelOf(item.value) : emptyLabel}
            {showCounts ? ` ${item.count}` : ""}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function PocRow({
  poc,
  busy,
  onOpen,
  onEdit,
  onDelete,
  onToggle,
}: {
  poc: Poc;
  busy: boolean;
  onOpen: (poc: Poc) => void;
  onEdit: (poc: Poc) => void;
  onDelete: (poc: Poc) => void;
  onToggle: (poc: Poc, enabled: boolean) => void;
}) {
  const { ui } = useUITranslation();
  // 名称列最宽 20rem：再宽的话，名称下面带着长身份键时整张表在 1440 宽的窗口里会横向溢出，「操作」列被裁掉一截。
  return (
    <TableRow className="cursor-pointer" onClick={() => onOpen(poc)}>
      <TableCell className="max-w-[20rem] pl-4">
        <div className="flex items-center gap-1.5">
          <span className="min-w-0 truncate font-medium" title={poc.name}>
            {poc.name}
          </span>
          <PocStateBadges poc={poc} className="h-4 px-1 text-[10px]" />
        </div>
        <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
          {poc.description || (poc.tags?.length ? poc.tags.join(", ") : poc.key)}
        </div>
      </TableCell>
      <TableCell className="max-w-[11rem] text-xs">
        {/* 徽章排在编号前面：编号多的时候占满整格，排在后面会被截掉。 */}
        <div className="flex items-center gap-1">
          {poc.kev ? <VulnIntelKEVBadge added={poc.kev_added} className="h-4 shrink-0 px-1 text-[10px]" /> : null}
          <span className="truncate font-mono">{poc.cve?.length ? poc.cve.join(", ") : "—"}</span>
        </div>
      </TableCell>
      <TableCell className="max-w-[10rem] text-xs">
        <div className="truncate">{poc.product || "—"}</div>
        {poc.vuln_type ? <div className="truncate font-mono text-muted-foreground">{poc.vuln_type}</div> : null}
      </TableCell>
      <TableCell>
        <PocSeverityBadge severity={poc.severity} />
      </TableCell>
      <TableCell>
        <PocCategoryBadge category={poc.category} />
      </TableCell>
      <TableCell className="max-w-[8rem] truncate text-xs">{poc.source || "—"}</TableCell>
      <TableCell className="whitespace-nowrap text-muted-foreground text-xs tabular-nums">
        {fmtTime(poc.updated_at, ui)}
      </TableCell>
      <TableCell onClick={(event) => event.stopPropagation()}>
        <Switch
          checked={poc.enabled}
          disabled={busy}
          aria-label={ui(poc.enabled ? "poc.disableEntry" : "poc.enableEntry", { name: poc.name })}
          onCheckedChange={(value) => onToggle(poc, value)}
        />
      </TableCell>
      <TableCell className="pr-4" onClick={(event) => event.stopPropagation()}>
        <div className="flex items-center justify-end gap-0.5">
          <Button size="icon-sm" variant="ghost" aria-label={ui("poc.edit")} title={ui("poc.edit")} onClick={() => onEdit(poc)}>
            <PencilIcon />
          </Button>
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label={ui("poc.delete")}
            title={ui("poc.delete")}
            className="text-muted-foreground hover:text-destructive"
            onClick={() => onDelete(poc)}
          >
            <Trash2Icon />
          </Button>
        </div>
      </TableCell>
    </TableRow>
  );
}

type RowHandlers = {
  busy: boolean;
  onOpen: (poc: Poc) => void;
  onEdit: (poc: Poc) => void;
  onDelete: (poc: Poc) => void;
  onToggle: (poc: Poc, enabled: boolean) => void;
};

/** 列表卡的表体：第一轮加载 / 读失败 / 空 / 列表。翻页与改筛选时上一批条目还留着，只压暗。 */
function PocListBody({
  loading,
  error,
  pocs,
  emptyText,
  onRetry,
  busy,
  onOpen,
  onEdit,
  onDelete,
  onToggle,
}: RowHandlers & {
  loading: boolean;
  error: string;
  pocs: Poc[];
  emptyText: string;
  onRetry: () => void;
}) {
  const { ui } = useUITranslation();
  if (loading && pocs.length === 0 && !error) {
    return (
      <div className="flex items-center justify-center gap-2 py-16 text-muted-foreground text-sm">
        <Loader2Icon className="size-4 animate-spin" /> {ui("common.loading")}
      </div>
    );
  }
  if (error) {
    return (
      <div className="m-4 flex flex-col items-center justify-center gap-3 rounded-lg border border-destructive/40 py-12 text-destructive text-sm">
        {ui("poc.loadFailed", { message: error })}
        <Button size="sm" variant="outline" onClick={onRetry}>
          {ui("common.retry")}
        </Button>
      </div>
    );
  }
  if (pocs.length === 0) {
    return (
      <div className="m-4 flex flex-col items-center justify-center gap-3 rounded-lg border border-dashed py-16 text-center text-muted-foreground text-sm">
        {emptyText}
      </div>
    );
  }
  return (
    <div className="min-h-0 flex-1 overflow-auto" aria-busy={loading}>
      <Table className={cn(loading && "opacity-60")}>
        <TableHeader className="sticky top-0 z-10 bg-card">
          <TableRow>
            <TableHead className="pl-4">{ui("poc.name")}</TableHead>
            <TableHead>CVE</TableHead>
            <TableHead>{ui("poc.productType")}</TableHead>
            <TableHead>{ui("poc.severity")}</TableHead>
            <TableHead>{ui("poc.category")}</TableHead>
            <TableHead>{ui("poc.source")}</TableHead>
            <TableHead>{ui("poc.updatedAt")}</TableHead>
            <TableHead>{ui("poc.enabled")}</TableHead>
            <TableHead className="pr-4 text-right">{ui("poc.actions")}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {pocs.map((poc) => (
            <PocRow
              key={poc.id}
              poc={poc}
              busy={busy}
              onOpen={onOpen}
              onEdit={onEdit}
              onDelete={onDelete}
              onToggle={onToggle}
            />
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

/**
 * PoC 库：条目的浏览、检索、增删改与导入。列表接口不带正文，正文在详情抽屉里按编号取。
 * 条目的名称、描述、正文、参考链接都是导入来的不可信素材，一律当纯文本显示。
 * initialQuery 是 ?q= 里的检索词（漏洞情报的详情抽屉链过来时带 CVE 编号）：进页面就按它筛，检索框里也填上。
 */
function PocsInner({ initialQuery }: { initialQuery: string }) {
  const { ui, i18n } = useUITranslation();
  const list = usePocList({ q: initialQuery });
  const { filters, stats, pocs, total, loading, error } = list;
  const [selected, setSelected] = React.useState<Poc | null>(null);
  // null 是关着；"new" 是新建；其余是带着全量条目去编辑。
  const [formTarget, setFormTarget] = React.useState<Poc | "new" | null>(null);
  const [importOpen, setImportOpen] = React.useState(false);
  const [pendingDelete, setPendingDelete] = React.useState<Poc | null>(null);
  const [deleting, setDeleting] = React.useState(false);
  const [busyId, setBusyId] = React.useState<number | null>(null);

  async function toggleEnabled(poc: Poc, enabled: boolean) {
    setBusyId(poc.id);
    try {
      await api.patchPoc(poc.id, { enabled });
      toast.success(ui(enabled ? "poc.enabledToast" : "poc.disabledToast", { name: poc.name }));
      list.reload();
    } catch (err) {
      toast.error(ui("poc.saveFailed", { message: (err as Error).message }));
    } finally {
      setBusyId(null);
    }
  }

  async function confirmDelete() {
    if (!pendingDelete) return;
    setDeleting(true);
    try {
      await api.deletePoc(pendingDelete.id);
      toast.success(ui("poc.deletedToast", { name: pendingDelete.name }));
      setPendingDelete(null);
      list.reload();
    } catch (err) {
      toast.error(ui("poc.deleteFailed", { message: (err as Error).message }));
    } finally {
      setDeleting(false);
    }
  }

  // 从统计里取选项的三个下拉：选项是统计里的键（空值的键显示成「未标注」），选中的值不在了也照样列着。
  const fromStats = (key: FilterSelect) =>
    optionsWithCurrent(pocFilterOptions(stats ? stats[STAT_GROUP[key]] : null, ui("poc.unlabeled")), filters[key]);
  const severityOptions = fromStats("severity");
  const vulnTypeOptions = fromStats("vulnType");
  const sourceOptions = fromStats("source");
  const categoryCount = (category: string) => stats?.by_category[category] ?? 0;

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
            {ui("poc.title")}{stats ? <Badge variant="secondary">{stats.total}</Badge> : null}
          </h1>
          <p className="text-muted-foreground text-sm">{ui("poc.description")}</p>
          {stats ? (
            <p className="mt-1 text-muted-foreground text-xs">
              {ui("poc.searchIndex", {
                index: ui(stats.search_index === "trigram" ? "poc.indexTrigram" : "poc.indexScan"),
              })}
              {stats.search_index === "trigram" ? "" : ui("poc.indexFallback")}
            </p>
          ) : null}
        </div>
        <div className="flex items-center gap-2">
          <Button size="sm" variant="outline" onClick={() => setImportOpen(true)}>
            <FolderInputIcon data-icon="inline-start" />
            {ui("poc.import")}
          </Button>
          <Button size="sm" onClick={() => setFormTarget("new")}>
            <PlusIcon data-icon="inline-start" />
            {ui("poc.new")}
          </Button>
        </div>
      </div>

      <div className="grid grid-cols-2 gap-2 lg:grid-cols-4">
        {[
          { label: ui("poc.total"), value: stats?.total },
          { label: ui("poc.enabled"), value: stats?.enabled },
          { label: ui("poc.verified"), value: stats?.verified },
          { label: ui("poc.withCVE"), value: stats?.with_cve },
        ].map((item) => (
          <Card key={item.label} className="py-0">
            <CardContent className="px-3.5 py-3">
              <div className="font-semibold text-lg tabular-nums leading-none">{item.value ?? "—"}</div>
              <div className="mt-1 text-[11px] text-muted-foreground">{item.label}</div>
            </CardContent>
          </Card>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[14rem] max-w-sm flex-1">
          <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={filters.q}
            onChange={(event) => list.setFilter("q", event.target.value)}
            placeholder={ui("poc.searchPlaceholder")}
            className="h-8 pl-8"
            aria-label={ui("poc.searchLabel")}
          />
        </div>
        <FilterSelectBox
          value={filters.severity}
          onChange={(value) => list.setFilter("severity", value)}
          options={severityOptions}
          allLabel={ui("poc.allSeverities")}
          emptyLabel={ui("poc.unlabeled")}
          labelOf={(value) => pocSeverityDisplay(value, ui).label}
          showCounts={stats !== null}
          width="w-36"
        />
        <Select
          value={filters.category}
          onValueChange={(value) => list.setFilter("category", value as PocFilterForm["category"])}
        >
          <SelectTrigger size="sm" className="w-32" aria-label={ui("poc.category")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={POC_FILTER_ALL}>{ui("poc.allCategories")}</SelectItem>
            <SelectItem value={POC_FILTER_NONE}>
              {pocCategoryDisplay("", ui)}
              {stats ? ` ${categoryCount("")}` : ""}
            </SelectItem>
            {POC_CATEGORIES.map((item) => (
              <SelectItem key={item} value={item}>
                {pocCategoryDisplay(item, ui)}
                {stats ? ` ${categoryCount(item)}` : ""}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <FilterSelectBox
          value={filters.vulnType}
          onChange={(value) => list.setFilter("vulnType", value)}
          options={vulnTypeOptions}
          allLabel={ui("poc.allTypes")}
          emptyLabel={ui("poc.unlabeled")}
          labelOf={(value) => value}
          showCounts={stats !== null}
          width="w-40"
        />
        <FilterSelectBox
          value={filters.source}
          onChange={(value) => list.setFilter("source", value)}
          options={sourceOptions}
          allLabel={ui("poc.allSources")}
          emptyLabel={ui("poc.unlabeled")}
          labelOf={(value) => value}
          showCounts={stats !== null}
          width="w-36"
        />
        <Select
          value={filters.enabled}
          onValueChange={(value) => list.setFilter("enabled", value as PocFilterForm["enabled"])}
        >
          <SelectTrigger size="sm" className="w-28" aria-label={ui("poc.status")}>
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={POC_FILTER_ALL}>{ui("poc.allStatuses")}</SelectItem>
            <SelectItem value="on">{ui("poc.onlyEnabled")}</SelectItem>
            <SelectItem value="off">{ui("poc.onlyDisabled")}</SelectItem>
          </SelectContent>
        </Select>
        {list.activeFilters > 0 ? (
          <Button size="sm" variant="ghost" onClick={list.clearFilters}>
            <XIcon data-icon="inline-start" />
            {ui("poc.clearFilters")}
          </Button>
        ) : null}
      </div>

      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
        <PocListBody
          loading={loading}
          error={error}
          pocs={pocs}
          emptyText={ui(total === 0 && list.activeFilters === 0 ? "poc.emptyLibrary" : "poc.emptyFiltered")}
          onRetry={list.reload}
          busy={busyId !== null}
          onOpen={setSelected}
          onEdit={setFormTarget}
          onDelete={setPendingDelete}
          onToggle={(entry, value) => void toggleEnabled(entry, value)}
        />
        <TablePagination
          page={list.page}
          pageSize={list.pageSize}
          total={total}
          onPageChange={list.setPage}
          onPageSizeChange={list.setPageSize}
          pageSizeOptions={PAGE_SIZES}
        />
      </Card>

      {selected ? (
        <PocDetailSheet
          poc={selected}
          onOpenChange={(open) => {
            if (!open) setSelected(null);
          }}
          onChanged={list.reload}
          onEdit={(entry) => {
            setSelected(null);
            setFormTarget(entry);
          }}
        />
      ) : null}

      {formTarget !== null ? (
        <PocFormDialog
          pocId={formTarget === "new" ? null : formTarget.id}
          onOpenChange={(open) => {
            if (!open) setFormTarget(null);
          }}
          onSaved={list.reload}
        />
      ) : null}

      {importOpen ? <PocImportDialog onOpenChange={setImportOpen} onImported={list.reload} /> : null}

      <AlertDialog open={pendingDelete !== null} onOpenChange={(open) => !open && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{ui("poc.deleteTitle", { name: pendingDelete?.name })}</AlertDialogTitle>
            <AlertDialogDescription>{ui("poc.deleteDescription")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={deleting}>{ui("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              disabled={deleting}
              onClick={(event) => {
                event.preventDefault();
                void confirmDelete();
              }}
            >
              {ui(deleting ? "poc.deleting" : "poc.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

// useSearchParams must sit under a Suspense boundary for static export.
export default function PocsPage() {
  const searchParams = useSearchParams();
  return (
    <React.Suspense fallback={null}>
      <PocsInner initialQuery={searchParams.get("q") ?? ""} />
    </React.Suspense>
  );
}
