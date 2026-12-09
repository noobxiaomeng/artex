// agent-load-error 把「读单个 Agent（GET /api/agents/{key}）」的失败分成两类：
//
//   - registry_unavailable：后端读技能登记表失败（server/server_mgmt.go 的 pgGetAgent 回
//     code=registry_unavailable、500）。这是可重试的临时故障，界面必须说「读取失败，稍后重试」，
//     不能显示成「未找到 Agent」——否则用户会以为这个 Agent 被删了。
//   - not_found：其余一切失败（404 不存在、网络错误、没有错误码的老后端、解析失败）沿用原来的
//     行为（显示「未找到 Agent」）。
//
// 判定只看响应体里的 code 字段，不认错误类名，也不匹配人类可读的错误文本：真接口抛 ApiError、
// 演示模式抛 MockHttpError，两者都把整份响应体挂在 body 上（web/src/lib/api.ts:184、
// web/src/lib/mock/delivery-engagement.ts:39）。

/** 后端「技能登记表读不到」的稳定错误码，与 server/server.go 的 errCodeRegistryUnavailable 逐字一致。 */
export const AGENT_REGISTRY_UNAVAILABLE_CODE = "registry_unavailable";

/** 登记表读失败时界面的提示（可重试）。 */
export const AGENT_REGISTRY_UNAVAILABLE_MESSAGE = "技能登记表读取失败，请稍后重试";

export type AgentLoadFailureKind = "registry_unavailable" | "not_found";

/** 从请求抛出的错误里取响应体的 code（没有就 undefined）。 */
export function errorBodyCode(error: unknown): string | undefined {
  if (typeof error !== "object" || error === null) return undefined;
  const body = (error as { body?: unknown }).body;
  if (typeof body !== "object" || body === null) return undefined;
  const code = (body as { code?: unknown }).code;
  if (typeof code !== "string") return undefined;
  const trimmed = code.trim();
  return trimmed ? trimmed : undefined;
}

/** 判定一次 Agent 读取失败属于哪一类；除 registry_unavailable 外一律 not_found（保持原行为）。 */
export function agentLoadFailureKind(error: unknown): AgentLoadFailureKind {
  return errorBodyCode(error) === AGENT_REGISTRY_UNAVAILABLE_CODE ? "registry_unavailable" : "not_found";
}
