"use client";

import { useCallback, useEffect, useMemo } from "react";

import { useRouter } from "next/navigation";

import { isPrefetchFresh, type PrefetchCandidate, planPrefetch } from "./nav-prefetch-plan";

// 侧边栏预取。外网链路一个来回 0.25 秒、下行只有一百多 KB/s：等点了再去取这一页的路由数据和脚本，
// 第一次进每个页面都要等一两秒。所以鼠标移上去 / 键盘聚焦就先取；页面加载完之后，再按侧边栏的顺序
// 把各入口挨个取好——一次只取一个、中间留间隔，尽量不跟当前页面的接口请求抢带宽。

// 同一个地址取过一次之后，新鲜期内（见 nav-prefetch-plan）再悬停不重复取。
const prefetchedAt = new Map<string, number>();
// 空闲预热时两个入口之间的间隔。
const WARMUP_GAP_MS = 2000;
// 页面 load 之后先等这么久再开始预热，让首屏自己的请求先走完。
const WARMUP_DELAY_MS = 1500;

type Prefetcher = { prefetch: (href: string) => void };

function prefetchRoute(router: Prefetcher, url: string): void {
  if (isPrefetchFresh(prefetchedAt.get(url), Date.now())) {
    return;
  }
  prefetchedAt.set(url, Date.now());
  router.prefetch(url);
}

// 省流量或 2G 这类很慢的网络：只做悬停预取，不做空闲预热。
function isSlowOrMetered(): boolean {
  const connection = (navigator as Navigator & { connection?: { saveData?: boolean; effectiveType?: string } })
    .connection;
  if (!connection) {
    return false;
  }
  return connection.saveData === true || /(^|-)2g$/.test(connection.effectiveType ?? "");
}

/** 给链接用的预取函数：鼠标移上去、键盘聚焦时调。 */
export function usePrefetchOnDemand(): (url: string) => void {
  const router = useRouter();
  return useCallback((url: string) => prefetchRoute(router, url), [router]);
}

/** 页面加载完之后，按顺序把入口逐个预取好。 */
export function usePrefetchWarmup(candidates: PrefetchCandidate[], currentPathname: string): void {
  const router = useRouter();
  const plan = useMemo(() => planPrefetch(candidates, currentPathname), [candidates, currentPathname]);

  useEffect(() => {
    if (isSlowOrMetered() || plan.length === 0) {
      return;
    }
    let cancelled = false;
    let index = 0;
    let timer: number | undefined;
    const step = () => {
      if (cancelled) {
        return;
      }
      prefetchRoute(router, plan[index]);
      index += 1;
      if (index < plan.length) {
        timer = window.setTimeout(step, WARMUP_GAP_MS);
      }
    };
    const start = () => {
      timer = window.setTimeout(step, WARMUP_DELAY_MS);
    };
    if (document.readyState === "complete") {
      start();
    } else {
      window.addEventListener("load", start, { once: true });
    }
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
      window.removeEventListener("load", start);
    };
  }, [router, plan]);
}
