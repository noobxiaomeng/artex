import {
  AGENT_REGISTRY_UNAVAILABLE_CODE,
  AGENT_REGISTRY_UNAVAILABLE_MESSAGE,
  agentLoadFailureKind,
  errorBodyCode,
} from "./agent-load-error.ts";
import assert from "node:assert/strict";
import test from "node:test";

// 后端契约：server/server.go 的 errCodeRegistryUnavailable = "registry_unavailable"，
// server/server_mgmt.go 的 pgGetAgent / pgGetAgentVisibility 在技能登记表读失败时回
// 500 + {error, code}。前端按 code 区分「可重试的读失败」与「Agent 不存在」。
const apiErr = (status, body) => Object.assign(new Error("x"), { name: "ApiError", status, body });
const mockErr = (status, body) => Object.assign(new Error("x"), { name: "MockHttpError", status, body });

test("错误码与后端常量逐字一致", () => {
  assert.equal(AGENT_REGISTRY_UNAVAILABLE_CODE, "registry_unavailable");
});

test("body 里 code=registry_unavailable 判为可重试的登记表读取失败", () => {
  const err = apiErr(500, { error: "读取技能登记表失败：open /x: not a directory", code: "registry_unavailable" });
  assert.equal(agentLoadFailureKind(err), "registry_unavailable");
  // 演示模式的 MockHttpError 同样按 body.code 判，不认类名。
  assert.equal(agentLoadFailureKind(mockErr(500, { code: "registry_unavailable" })), "registry_unavailable");
});

test("「Agent 不存在」（404、无错误码）仍判为 not_found", () => {
  assert.equal(agentLoadFailureKind(apiErr(404, { error: "agent not found" })), "not_found");
  assert.equal(agentLoadFailureKind(mockErr(404, { error: "agent not found" })), "not_found");
});

test("其余失败路径（无 body / 无 code / 其它 code / 网络错误 / 非对象）一律 not_found", () => {
  assert.equal(agentLoadFailureKind(apiErr(500, null)), "not_found");
  assert.equal(agentLoadFailureKind(apiErr(500, { error: "读取 MCP 可见性失败" })), "not_found");
  assert.equal(agentLoadFailureKind(apiErr(500, { code: "something_else" })), "not_found");
  assert.equal(agentLoadFailureKind(new Error("Failed to fetch")), "not_found");
  assert.equal(agentLoadFailureKind(undefined), "not_found");
  assert.equal(agentLoadFailureKind("oops"), "not_found");
  // 空串/纯空白的 code 不算。
  assert.equal(agentLoadFailureKind(apiErr(500, { code: "   " })), "not_found");
});

test("errorBodyCode 只取字符串 code，并去掉首尾空白", () => {
  assert.equal(errorBodyCode(apiErr(500, { code: "registry_unavailable" })), "registry_unavailable");
  assert.equal(errorBodyCode(apiErr(500, { code: " registry_unavailable " })), "registry_unavailable");
  assert.equal(errorBodyCode(apiErr(500, { code: 42 })), undefined);
  assert.equal(errorBodyCode(null), undefined);
});

test("可重试提示是明确的中文文案，不含「未找到」", () => {
  assert.equal(AGENT_REGISTRY_UNAVAILABLE_MESSAGE, "技能登记表读取失败，请稍后重试");
  assert.ok(!AGENT_REGISTRY_UNAVAILABLE_MESSAGE.includes("未找到"));
});
