"use client";

import * as React from "react";

import { ChevronRightIcon, Loader2Icon, SearchIcon, XIcon } from "lucide-react";

import { TablePagination } from "@/components/table-pagination";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { useVulnIntelList, useVulnIntelStatus } from "@/components/vulnintel/use-vulnintel";
import { VulnIntelKEVBadge, VulnIntelSeverityBadge } from "@/components/vulnintel/vulnintel-badges";
import { VulnIntelDetailSheet } from "@/components/vulnintel/vulnintel-detail-sheet";
import { VulnIntelStatusCard } from "@/components/vulnintel/vulnintel-status-card";
import { pocSearchIndexText } from "@/lib/poc-meta";
import type { VulnIntelCVEListItem } from "@/lib/types";
import { cn } from "@/lib/utils";
import {
  VULNINTEL_CVSS_STEPS,
  VULNINTEL_DAYS_STEPS,
  VULNINTEL_SORT_LABEL,
  VULNINTEL_SORTS,
  type VulnIntelFilterForm,
  vulnIntelCvssText,
  vulnIntelDateText,
  vulnIntelEpssText,
} from "@/lib/vulnintel-meta";

// 每页条数的选项；后端一次最多 200 条。
const PAGE_SIZES = [20, 50, 100, 200];
// 受影响产品一列最多显示几个，其余折成「+N」（悬停看全部）。
const MAX_PRODUCT_NAMES = 3;
// 下拉组件不收空串，用它占位「不限」。
const ALL = "all";

function CveRow({ cve, onOpen }: { cve: VulnIntelCVEListItem; onOpen: (cve: VulnIntelCVEListItem) => void }) {
  const products = cve.products ?? [];
  // 编号列最宽 13rem：再宽的话整张表在 1440 宽的窗口里会横向溢出。
  return (
    <TableRow className="cursor-pointer" onClick={() => onOpen(cve)}>
      <TableCell className="max-w-[13rem] pl-4">
        <div className="flex items-center gap-1.5">
          <span className="min-w-0 truncate font-medium font-mono text-xs" translate="no" title={cve.id}>
            {cve.id}
          </span>
          {cve.kev ? <VulnIntelKEVBadge className="h-4 px-1 text-[10px]" /> : null}
        </div>
        <div className="mt-0.5 truncate text-[11px] text-muted-foreground" title={cve.summary}>
          {cve.summary || "（没有描述）"}
        </div>
      </TableCell>
      <TableCell className="whitespace-nowrap text-muted-foreground text-xs tabular-nums">
        {vulnIntelDateText(cve.published_at)}
      </TableCell>
      <TableCell>
        <div className="flex items-center gap-1.5">
          <span className="font-semibold text-sm tabular-nums">{vulnIntelCvssText(cve.cvss_score)}</span>
          <VulnIntelSeverityBadge cve={cve} />
        </div>
      </TableCell>
      <TableCell className="text-xs tabular-nums">{vulnIntelEpssText(cve.epss)}</TableCell>
      <TableCell className="max-w-[12rem] text-xs">
        {products.length ? (
          <div className="truncate" title={products.join("、")}>
            {products.slice(0, MAX_PRODUCT_NAMES).join("、")}
            {products.length > MAX_PRODUCT_NAMES ? ` +${products.length - MAX_PRODUCT_NAMES}` : ""}
          </div>
        ) : (
          "—"
        )}
      </TableCell>
      <TableCell>
        {cve.local_pocs > 0 ? (
          <Badge variant="secondary" className="font-normal tabular-nums">
            {cve.local_pocs} 条
          </Badge>
        ) : (
          <span className="text-muted-foreground">—</span>
        )}
      </TableCell>
      <TableCell className="pr-4" onClick={(event) => event.stopPropagation()}>
        <Button
          size="icon-sm"
          variant="ghost"
          aria-label={`查看 ${cve.id} 的详情`}
          title="详情"
          onClick={() => onOpen(cve)}
        >
          <ChevronRightIcon />
        </Button>
      </TableCell>
    </TableRow>
  );
}

/** 列表卡的表体：第一轮加载 / 读失败 / 空 / 列表。翻页与改筛选时上一批条目还留着，只压暗。 */
function CveListBody({
  loading,
  error,
  cves,
  emptyText,
  onRetry,
  onOpen,
}: {
  loading: boolean;
  error: string;
  cves: VulnIntelCVEListItem[];
  emptyText: string;
  onRetry: () => void;
  onOpen: (cve: VulnIntelCVEListItem) => void;
}) {
  if (loading && cves.length === 0 && !error) {
    return (
      <div className="flex items-center justify-center gap-2 py-16 text-muted-foreground text-sm">
        <Loader2Icon className="size-4 animate-spin" /> 加载中…
      </div>
    );
  }
  if (error) {
    return (
      <div className="m-4 flex flex-col items-center justify-center gap-3 rounded-lg border border-destructive/40 py-12 text-destructive text-sm">
        检索失败：{error}
        <Button size="sm" variant="outline" onClick={onRetry}>
          重试
        </Button>
      </div>
    );
  }
  if (cves.length === 0) {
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
            <TableHead className="pl-4">CVE</TableHead>
            <TableHead>披露</TableHead>
            <TableHead>CVSS</TableHead>
            <TableHead>EPSS</TableHead>
            <TableHead>受影响产品</TableHead>
            <TableHead>本地 PoC</TableHead>
            <TableHead className="sr-only">详情</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {cves.map((cve) => (
            <CveRow key={cve.id} cve={cve} onOpen={onOpen} />
          ))}
        </TableBody>
      </Table>
    </div>
  );
}

/** 空列表的话：库是空的（还没全量加载过）与「筛选没命中」是两回事，话说得不一样。 */
function emptyText(libraryTotal: number | null | undefined, activeFilters: number): string {
  if (libraryTotal === 0 && activeFilters === 0) {
    return "库还是空的。打开上面状态卡的「同步」后约 20 秒开始首次全量加载（没有 NVD key 大约 40 分钟），进度看那张卡。";
  }
  if (activeFilters > 0) return "没有符合条件的 CVE。换个关键词，或点「清空筛选」。";
  return "库里没有条目。";
}

/**
 * 漏洞情报：离线漏洞库（NVD 的 CVE、CISA 的在野利用目录、EPSS 评分）的检索与同步状态。
 * 点一行打开详情抽屉。描述、产品名、参考链接都是外部数据，一律当纯文本显示。
 */
export default function VulnIntelPage() {
  const list = useVulnIntelList();
  const { filters, cves, total, loading, error } = list;
  const statusState = useVulnIntelStatus();
  const { status, error: statusError, reload: reloadStatus } = statusState;
  const [selected, setSelected] = React.useState<VulnIntelCVEListItem | null>(null);

  // 库里的条数变了（全量加载在推进、增量同步带进新条目）就重取列表：不然要等下次改筛选才看得到新条目。
  const libraryTotal = status === null ? undefined : status.counts.total;
  const seenTotal = React.useRef<number | null | undefined>(undefined);
  // biome-ignore lint/correctness/useExhaustiveDependencies: list.reload 是稳定的「重取」出口；只在库里的条数变了的时候重取列表。
  React.useEffect(() => {
    if (seenTotal.current === undefined) {
      // 第一次拿到条数：列表自己已经在取了。
      seenTotal.current = libraryTotal;
      return;
    }
    if (libraryTotal !== seenTotal.current) {
      seenTotal.current = libraryTotal;
      list.reload();
    }
  }, [libraryTotal]);

  const tiles = [
    { label: "库内 CVE", value: libraryTotal },
    { label: "其中在野利用（KEV）", value: status === null ? undefined : status.counts.kev },
    { label: "EPSS 评分条数", value: status === null ? undefined : status.counts.epss_rows },
  ];

  return (
    <div className="flex flex-1 flex-col gap-4">
      <div>
        <h1 className="flex items-center gap-2 font-semibold text-xl tracking-tight">
          漏洞情报{status ? <Badge variant="secondary">{status.counts.total}</Badge> : null}
        </h1>
        <p className="text-muted-foreground text-sm">
          离线漏洞库：NVD 的 CVE、CISA 的已知在野利用目录（KEV）、EPSS 的利用概率评分。按产品、CVE
          编号、关键词检索，点一行看描述、受影响版本与参考链接。命中不等于目标有漏洞，版本范围要自己对； 缺省顺序（KEV →
          CVSS → EPSS）只是「先看哪个」。Agent 的检索工具（search_cve）查的是同一份库， search_poc
          的结果会标出在野利用的条目。
        </p>
        {/* NVD 的使用条款要求用它的 API 的产品在应用里醒目地写上这句（nvd.nist.gov/developers/start-here）。 */}
        <p className="text-muted-foreground text-xs">
          本产品使用 NVD API 的数据，但未经 NVD 认可或认证。 This product uses the NVD API but is not endorsed or
          certified by the NVD.
        </p>
        {status ? (
          <p className="mt-1 text-muted-foreground text-xs">
            检索索引：{pocSearchIndexText(status.counts.search_index)}
            {status.counts.search_index === "trigram" ? "" : "（三元组索引没装上：检索结果相同，库大的时候会慢）"}
          </p>
        ) : null}
      </div>

      <div className="grid grid-cols-2 gap-2 lg:grid-cols-3">
        {tiles.map((item) => (
          <Card key={item.label} className="py-0">
            <CardContent className="px-3.5 py-3">
              <div className="font-semibold text-lg tabular-nums leading-none">
                {item.value === undefined ? "—" : item.value.toLocaleString("zh-CN")}
              </div>
              <div className="mt-1 text-[11px] text-muted-foreground">{item.label}</div>
            </CardContent>
          </Card>
        ))}
      </div>

      <VulnIntelStatusCard status={status} error={statusError} onReload={reloadStatus} />

      <div className="flex flex-wrap items-center gap-2">
        <div className="relative min-w-[14rem] max-w-sm flex-1">
          <SearchIcon className="absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            value={filters.q}
            onChange={(event) => list.setFilter("q", event.target.value)}
            placeholder="关键词：CVE 编号 / 描述 / CWE…"
            className="h-8 pl-8"
            aria-label="检索 CVE"
          />
        </div>
        <Input
          value={filters.product}
          onChange={(event) => list.setFilter("product", event.target.value)}
          placeholder="产品：tomcat…"
          className="h-8 w-44"
          aria-label="产品"
        />
        <div className="flex items-center gap-2">
          <Switch
            id="vulnintel-kev-only"
            checked={filters.kevOnly}
            onCheckedChange={(value) => list.setFilter("kevOnly", value)}
          />
          <Label htmlFor="vulnintel-kev-only" className="text-sm">
            只看在野利用
          </Label>
        </div>
        <Select
          value={filters.minCvss || ALL}
          onValueChange={(value) => list.setFilter("minCvss", value === ALL ? "" : value)}
        >
          <SelectTrigger size="sm" className="w-32" aria-label="CVSS 下限">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>全部 CVSS</SelectItem>
            {VULNINTEL_CVSS_STEPS.map((step) => (
              <SelectItem key={step} value={step}>
                CVSS ≥ {step}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={filters.days || ALL}
          onValueChange={(value) => list.setFilter("days", value === ALL ? "" : value)}
        >
          <SelectTrigger size="sm" className="w-32" aria-label="披露时间">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value={ALL}>全部时间</SelectItem>
            {VULNINTEL_DAYS_STEPS.map((days) => (
              <SelectItem key={days} value={days}>
                最近 {days} 天
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <Select
          value={filters.sort}
          onValueChange={(value) => list.setFilter("sort", value as VulnIntelFilterForm["sort"])}
        >
          <SelectTrigger size="sm" className="w-56" aria-label="排序">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {VULNINTEL_SORTS.map((sort) => (
              <SelectItem key={sort} value={sort}>
                {VULNINTEL_SORT_LABEL[sort]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {list.activeFilters > 0 ? (
          <Button size="sm" variant="ghost" onClick={list.clearFilters}>
            <XIcon data-icon="inline-start" />
            清空筛选
          </Button>
        ) : null}
      </div>

      <Card className="flex min-h-0 flex-1 flex-col overflow-hidden py-0">
        <CveListBody
          loading={loading}
          error={error}
          cves={cves}
          emptyText={emptyText(libraryTotal, list.activeFilters)}
          onRetry={list.reload}
          onOpen={setSelected}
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
        <VulnIntelDetailSheet
          cve={selected}
          onOpenChange={(open) => {
            if (!open) setSelected(null);
          }}
        />
      ) : null}
    </div>
  );
}
