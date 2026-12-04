"use client";

import * as React from "react";

import { api } from "@/lib/api";
import {
  isPocStats,
  POC_EMPTY_FILTERS,
  type PocFilterForm,
  pocActiveFilterCount,
  pocListOf,
  pocListParams,
  pocListQuery,
} from "@/lib/poc-meta";
import type { Poc, PocStats } from "@/lib/types";

// 检索框停下多久才发请求：不是每敲一个字发一次。
const SEARCH_DEBOUNCE_MS = 300;

export interface PocListState {
  /** 筛选栏的表单值；改任何一项都回到第 1 页。 */
  filters: PocFilterForm;
  setFilter: <K extends keyof PocFilterForm>(key: K, value: PocFilterForm[K]) => void;
  clearFilters: () => void;
  activeFilters: number;
  page: number;
  setPage: (page: number) => void;
  pageSize: number;
  setPageSize: (size: number) => void;
  pocs: Poc[];
  total: number;
  stats: PocStats | null;
  // 有请求在路上。翻页、改筛选时上一批条目还留着（页面只把它压暗），第一轮才是整块的加载态。
  loading: boolean;
  error: string;
  // 改过条目（新建、删除、改开关、导入）之后重新取列表与统计。
  reload: () => void;
}

function errMsg(error: unknown): string {
  return (error as Error).message;
}

/**
 * PoC 库页面的数据层：列表按筛选条件与分页取（列表接口不带正文），统计单独取、只在改过条目之后重取。
 * 请求带序号，回来得晚的那一次直接丢掉，免得旧筛选的结果盖掉新的。
 * options.q 是进页面时就带上的检索词（别的页面链过来时在 ?q= 里给）：只在挂载时读一次。
 */
export function usePocList(options: { q?: string } = {}): PocListState {
  const initialQ = options.q?.trim() ?? "";
  const [filters, setFilters] = React.useState<PocFilterForm>({ ...POC_EMPTY_FILTERS, q: initialQ });
  const [debouncedQ, setDebouncedQ] = React.useState(initialQ);
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSizeState] = React.useState(20);
  const [pocs, setPocs] = React.useState<Poc[]>([]);
  const [total, setTotal] = React.useState(0);
  const [stats, setStats] = React.useState<PocStats | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [reloadKey, setReloadKey] = React.useState(0);
  const listSeq = React.useRef(0);
  const statsSeq = React.useRef(0);

  const { severity, vulnType, source, category, enabled } = filters;

  React.useEffect(() => {
    const timer = setTimeout(() => setDebouncedQ(filters.q.trim()), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [filters.q]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is an explicit "reload after mutation" trigger.
  React.useEffect(() => {
    const mine = ++listSeq.current;
    setLoading(true);
    api
      .pocs(
        pocListParams(pocListQuery({ q: debouncedQ, severity, vulnType, source, category, enabled }, page, pageSize)),
      )
      .then((result) => {
        if (mine !== listSeq.current) return;
        setPocs(pocListOf(result));
        setTotal(Number(result?.total) || 0);
        setError("");
      })
      .catch((err: unknown) => {
        if (mine !== listSeq.current) return;
        setError(errMsg(err));
      })
      .finally(() => {
        if (mine === listSeq.current) setLoading(false);
      });
  }, [category, debouncedQ, enabled, page, pageSize, reloadKey, severity, source, vulnType]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: same explicit reload trigger as the list.
  React.useEffect(() => {
    const mine = ++statsSeq.current;
    api
      .pocStats()
      .then((result) => {
        if (mine === statsSeq.current) setStats(isPocStats(result) ? result : null);
      })
      .catch(() => {
        // 统计取不到不影响列表：顶上的卡片显示 0。
        if (mine === statsSeq.current) setStats(null);
      });
  }, [reloadKey]);

  const setFilter = <K extends keyof PocFilterForm>(key: K, value: PocFilterForm[K]) => {
    setFilters((prev) => ({ ...prev, [key]: value }));
    setPage(1);
  };
  const clearFilters = () => {
    setFilters({ ...POC_EMPTY_FILTERS });
    setPage(1);
  };
  const setPageSize = (size: number) => {
    setPageSizeState(size);
    setPage(1);
  };
  const reload = () => setReloadKey((key) => key + 1);

  return {
    filters,
    setFilter,
    clearFilters,
    activeFilters: pocActiveFilterCount(filters),
    page,
    setPage,
    pageSize,
    setPageSize,
    pocs,
    total,
    stats,
    loading,
    error,
    reload,
  };
}
