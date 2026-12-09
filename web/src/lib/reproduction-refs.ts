// 结构化复现步骤的「引用回写」纯函数层：对话框里改完文字再保存时，要把绑定关系原样带回后端。
// 无 React、无网络；node 测试直接加载。

import type { ReproductionStep } from "./types";

/**
 * 这一步回写给后端的 traffic_id。
 *
 * 读接口在步骤上带两种 ID：traffic_id（快照的 source_traffic_id，写侧认的就是它）与
 * traffic.binding_id（finding_traffic_bindings 的主键，只用于页面「预览这条流量」）。
 * 两个 ID 空间不相交，写回时必须取 source_traffic_id；取 binding_id 会被后端的引用校验
 * 整体 422 拒绝（db/finding_reproductions.go 的 checkReproductionRefsTx 只认 source_traffic_id）。
 *
 * traffic 摘要还在但 source_traffic_id 缺失（老接口 / 坏数据）时退回步骤自带的 traffic_id，
 * 不拿 binding_id 顶替。
 */
export function reproductionTrafficId(step: ReproductionStep): string | undefined {
  if (step.traffic) {
    const source = step.traffic.source_traffic_id;
    if (typeof source === "string" && source !== "") return source;
  }
  return step.traffic_id;
}

/** 这一步回写给后端的 replay_id：留档摘要优先，其次步骤自带的编号。 */
export function reproductionReplayId(step: ReproductionStep): number | undefined {
  if (step.replay) return step.replay.id;
  return step.replay_id;
}
