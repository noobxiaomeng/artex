// 分页器的纯函数层：把「页码 + 每页条数 + total（可能是有界估算）+ 是否精确」算成
// 组件要渲染的那几段文字与页数。无 React、无网络；node 测试直接加载。
//
// 有界估算的来源：审批分页接口（db/intercept.go 的 interceptPageCountCap）数到阈值就停，
// 超过阈值时 total 等于阈值、total_exact=false。调用方必须把它传下来，否则用户会把
// 「5000」当成精确总数、以为最后一页就是全部。不传 totalExact 时一切与改造前一致。

export const PAGINATION_ESTIMATE_HINT = "记录数超过上限，只显示下限；缩小筛选范围可以看到准确数量";

export interface PaginationSummaryInput {
  page: number; // 1-based
  pageSize: number;
  total: number; // 有界计数：估算时等于阈值
  totalExact?: boolean; // 不传按精确处理（旧行为）
}

export interface PaginationSummary {
  totalPages: number;
  safePage: number;
  from: number;
  to: number;
  totalText: string; // "共 12 条" | "共 5000+ 条" | "共 0 条"
  rangeText: string; // "1–10 / 共 12 条"；total 为 0 时为空串
  estimated: boolean;
  hint: string; // 精确时为空串
}

// 页数按阈值算：估算时 total 已经是阈值，向上取整得到的就是「至少还有这么多页」，
// 不会凭空多出精确的页数。
export function paginationSummary({ page, pageSize, total, totalExact }: PaginationSummaryInput): PaginationSummary {
  const estimated = totalExact === false;
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  const safePage = Math.min(Math.max(1, page), totalPages);
  const from = total === 0 ? 0 : (safePage - 1) * pageSize + 1;
  const to = Math.min(safePage * pageSize, total);
  // 估算时给总数与「当前页末条」都带 +：末页的 5000 只是下限，真实条数更多。
  let totalText = `共 ${total} 条`;
  if (total === 0) totalText = "共 0 条";
  else if (estimated) totalText = `共 ${total}+ 条`;
  const toText = estimated && safePage === totalPages ? `${to}+` : String(to);
  const rangeText = total === 0 ? "" : `${from}–${toText} / ${totalText}`;
  return {
    totalPages,
    safePage,
    from,
    to,
    totalText,
    rangeText,
    estimated,
    hint: estimated ? PAGINATION_ESTIMATE_HINT : "",
  };
}
