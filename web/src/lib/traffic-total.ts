// 仪表盘流量卡片的总数口径。
//
// GET /traffic 只回最新一页（仪表盘请求 size=50）的 exchanges，另带 count = 全量录制条数、
// total = 当前过滤条件命中的条数（server/server.go 的 getTraffic）。拿 exchanges.length
// 当总数会在录制超过 50 条后永久卡在 50，所以优先用后端给的 count，缺失时才退回已加载条数。
export function trafficTotalCount(count: number | null | undefined, loaded: number): number {
  if (typeof count === "number" && Number.isFinite(count) && count >= 0) return count;
  return loaded;
}
