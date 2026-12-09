// 待审列表的计数口径。服务端列表按 db.PendingInterceptListCap（200）封顶，同时回
// total（精确全量，走 count(*)）与 truncated（total > 返回条数）。界面上的「待审批」
// 数量必须用 total —— 用列表长度当总数时，超过 200 条就与侧栏徽标（/pending/summary
// 的精确计数）长期不一致，被截掉的最老待审行也从「待处理」区块里无声消失。
export interface InterceptPendingPage<T> {
  items: T[];
  count: number;
  truncated: boolean;
}

export function normalizePendingPage<T>(
  res: { pending?: T[] | null; total?: number; truncated?: boolean } | null | undefined,
): InterceptPendingPage<T> {
  const items = res?.pending ?? [];
  const count = typeof res?.total === "number" ? res.total : items.length;
  return {
    items,
    count,
    truncated: typeof res?.truncated === "boolean" ? res.truncated : count > items.length,
  };
}
