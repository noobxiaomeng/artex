export type PrefetchCandidate = {
  url: string;
  disabled?: boolean;
  newTab?: boolean;
};

// 同一个地址隔多久之内不重复取：比客户端路由缓存对静态路由的新鲜期（5 分钟）略短。
export const REPREFETCH_INTERVAL_MS = 4 * 60 * 1000;

function normalize(url: string): string {
  return url.length > 1 && url.endsWith("/") ? url.slice(0, -1) : url;
}

// 把侧边栏的入口整理成空闲预取的顺序：去掉不可用的、在新标签页打开的、重复的，以及当前所在的页面；顺序照给出的顺序。
export function planPrefetch(candidates: PrefetchCandidate[], currentPathname: string): string[] {
  const current = normalize(currentPathname);
  const plan: string[] = [];
  for (const candidate of candidates) {
    if (candidate.disabled || candidate.newTab) {
      continue;
    }
    const url = normalize(candidate.url);
    if (url === current || plan.includes(url)) {
      continue;
    }
    plan.push(url);
  }
  return plan;
}

export function isPrefetchFresh(takenAt: number | undefined, now: number): boolean {
  return takenAt !== undefined && now - takenAt < REPREFETCH_INTERVAL_MS;
}
