import { loginErrorMessage } from "./login-error.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 后端登录失败的真实状态码（server/auth.go:379 429 限流、:400 503 数据源不可用、
// :403 密码未初始化、:404 401 密码错）。api.ts 把 401 提前转成 Error("未授权")
// （api.ts:233-240），所以 401 到这里没有 status；其余带 status 的不能一律吞成密码错。
class StatusError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

test("429 限流原样显示后端说明，不冒充密码错", () => {
  assert.equal(
    loginErrorMessage(new StatusError(429, "尝试过于频繁，请 1 分钟后再试")),
    "尝试过于频繁，请 1 分钟后再试",
  );
});

test("503 数据源不可用与 403 密码未初始化也原样显示", () => {
  assert.equal(loginErrorMessage(new StatusError(503, "数据源不可用")), "数据源不可用");
  assert.equal(loginErrorMessage(new StatusError(403, "密码未初始化，请先设置密码")), "密码未初始化，请先设置密码");
});

test("被 api.ts 转成无状态的 401 仍按密码错处理", () => {
  assert.equal(loginErrorMessage(new Error("未授权")), "用户名或密码错误");
});

test("带状态的 401、400 与网络错误也按密码错处理，不透后端细节", () => {
  assert.equal(loginErrorMessage(new StatusError(401, "用户名或密码错误")), "用户名或密码错误");
  assert.equal(loginErrorMessage(new StatusError(400, "请求格式错误")), "用户名或密码错误");
  assert.equal(loginErrorMessage(new TypeError("Failed to fetch")), "用户名或密码错误");
  assert.equal(loginErrorMessage(null), "用户名或密码错误");
});

test("透传的状态码但没有 message 时退回密码错，不显示空文案", () => {
  assert.equal(loginErrorMessage(new StatusError(429, "   ")), "用户名或密码错误");
});

// 光有纯函数不够：登录页必须真的把 err 交给它，而不是继续吞掉 err 写死文案。
test("登录页 catch 绑定 err 并按状态分流，不再一律写「用户名或密码错误」", () => {
  const page = readFileSync(new URL("../app/(auth)/login/page.tsx", import.meta.url), "utf8");
  assert.match(page, /import \{ loginErrorMessage \} from "@\/lib\/login-error";/);
  assert.match(
    page,
    /catch \(err\) \{[\s\S]*?setError\(loginErrorMessage\(err\)\);/,
    "catch 要绑 err 并交给 loginErrorMessage",
  );
  assert.doesNotMatch(page, /catch \{\s*setError\("用户名或密码错误"\);/, "不能继续无条件吞错");
});
