"use client";

import * as React from "react";

import { api } from "@/lib/api";
import type { VulnIntelCVEListItem, VulnIntelStatus } from "@/lib/types";
import {
  isVulnIntelStatus,
  VULNINTEL_EMPTY_FILTERS,
  type VulnIntelFilterForm,
  vulnIntelActiveFilterCount,
  vulnIntelCveListOf,
  vulnIntelListParams,
  vulnIntelListQuery,
} from "@/lib/vulnintel-meta";

// 检索框停下多久才发请求：不是每敲一个字发一次。
const SEARCH_DEBOUNCE_MS = 300;
// 状态卡重取的间隔：同步在跑时看得勤一些；空闲时也定时看一眼（到了间隔它会自己开一轮）。
const RUNNING_POLL_MS = 5000;
const IDLE_POLL_MS = 60000;

function errMsg(error: unknown): string {
  return (error as Error).message;
}

export interface VulnIntelListState {
  /** 筛选栏的表单值；改任何一项都回到第 1 页。 */
  filters: VulnIntelFilterForm;
  setFilter: <K extends keyof VulnIntelFilterForm>(key: K, value: VulnIntelFilterForm[K]) => void;
  clearFilters: () => void;
  activeFilters: number;
  page: number;
  setPage: (page: number) => void;
  pageSize: number;
  setPageSize: (size: number) => void;
  cves: VulnIntelCVEListItem[];
  total: number;
  // 有请求在路上。翻页、改筛选时上一批条目还留着（页面只把它压暗），第一轮才是整块的加载态。
  loading: boolean;
  error: string;
  // 改过任何会影响列表的东西之后重新取（这里没有写操作，留给同步之后刷新用）。
  reload: () => void;
}

/**
 * 漏洞情报页面的列表：按筛选条件与分页取。请求带序号，回来得晚的那一次直接丢掉，免得旧筛选的结果盖掉新的。
 */
export function useVulnIntelList(): VulnIntelListState {
  const [filters, setFilters] = React.useState<VulnIntelFilterForm>({ ...VULNINTEL_EMPTY_FILTERS });
  const [debouncedQ, setDebouncedQ] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [pageSize, setPageSizeState] = React.useState(20);
  const [cves, setCves] = React.useState<VulnIntelCVEListItem[]>([]);
  const [total, setTotal] = React.useState(0);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState("");
  const [reloadKey, setReloadKey] = React.useState(0);
  const listSeq = React.useRef(0);

  const { product, kevOnly, minCvss, days, sort } = filters;

  React.useEffect(() => {
    const timer = setTimeout(() => setDebouncedQ(filters.q.trim()), SEARCH_DEBOUNCE_MS);
    return () => clearTimeout(timer);
  }, [filters.q]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is an explicit "refetch" trigger.
  React.useEffect(() => {
    const mine = ++listSeq.current;
    setLoading(true);
    api
      .vulnintelCves(
        vulnIntelListParams(
          vulnIntelListQuery({ q: debouncedQ, product, kevOnly, minCvss, days, sort }, page, pageSize),
        ),
      )
      .then((result) => {
        if (mine !== listSeq.current) return;
        setCves(vulnIntelCveListOf(result));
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
  }, [debouncedQ, days, kevOnly, minCvss, page, pageSize, product, reloadKey, sort]);

  const setFilter = <K extends keyof VulnIntelFilterForm>(key: K, value: VulnIntelFilterForm[K]) => {
    setFilters((prev) => ({ ...prev, [key]: value }));
    setPage(1);
  };
  const clearFilters = () => {
    setFilters({ ...VULNINTEL_EMPTY_FILTERS });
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
    activeFilters: vulnIntelActiveFilterCount(filters),
    page,
    setPage,
    pageSize,
    setPageSize,
    cves,
    total,
    loading,
    error,
    reload,
  };
}

export interface VulnIntelStatusState {
  status: VulnIntelStatus | null;
  // 状态读不到时的原因（列表不受影响）。
  error: string;
  // 手动同步、改开关之后立刻重取。
  reload: () => void;
}

/**
 * 状态卡的数据层：进来取一次，之后定时重取——同步在跑时每 5 秒，空闲时每 60 秒（页面切到后台就按空闲的节奏）。
 * 每次重取都重启定时器，所以 reload 之后不会和上一次的定时器叠在一起。
 */
export function useVulnIntelStatus(): VulnIntelStatusState {
  const [status, setStatus] = React.useState<VulnIntelStatus | null>(null);
  const [error, setError] = React.useState("");
  const [reloadKey, setReloadKey] = React.useState(0);

  // biome-ignore lint/correctness/useExhaustiveDependencies: reloadKey is an explicit "refetch now" trigger.
  React.useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let running = false;
    const fetchStatus = async () => {
      try {
        const result = await api.vulnintelStatus();
        if (!alive) return;
        if (!isVulnIntelStatus(result)) {
          // 接口 200 但字段缺（后端版本不对、或者中间被改了包）：说出来。清掉错误继续等的话，状态卡会
          // 一直转「读取同步状态…」，排障时看不出是哪一层坏了。
          setStatus(null);
          setError("同步状态的回包不是预期的形状：后端版本或接口与前端不一致");
        } else {
          running = result.running === true;
          setStatus(result);
          setError("");
        }
      } catch (err: unknown) {
        if (!alive) return;
        setError(errMsg(err));
      } finally {
        if (alive) {
          const hidden = typeof document !== "undefined" && document.visibilityState === "hidden";
          timer = setTimeout(fetchStatus, running && !hidden ? RUNNING_POLL_MS : IDLE_POLL_MS);
        }
      }
    };
    void fetchStatus();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [reloadKey]);

  const reload = () => setReloadKey((key) => key + 1);
  return { status, error, reload };
}
