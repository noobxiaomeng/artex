> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# 开放重定向打法（低价值警惕）

单独跳转洞默认低价值。本篇的存在意义是**把跳转挂到硬链上**（OAuth token 落地/SSRF 中转/Referer 绕过），挂不上就不交。

## 适用信封

- 参数名命中：`url`、`redirect`、`next`、`return`、`callback`、`continue`、`target`、`jump`、`to`、`backUrl` 族（类型层 §2 全表）。
- 登录后跳转、登出跳转、分享外链、支付回跳这类**带会话上下文**的跳转优先。
- OAuth 回调域内的跳转参数（最硬链）。
- 登出回跳、支付回跳这类带Referer敏感上下文的跳转点优先级上调。

## 执行步骤

1. **跳转面枚举**：参数填 `https://evil.example`，观察 30x Location 与浏览器实际落点（客户端 JS 跳转 sink 也要认：`window.location=` 系列）。判据：外域真跳 → 面成立。
2. **白名单绕过矩阵**（面被拦时逐条上，每条一发）：
   - 协议相对 `//evil.example`；
   - userinfo `https://trusted.example@evil.example`；
   - 反斜杠 `/\evil.example`；
   - 后缀绕过 `http://evil.example/www.trusted.example`（endswith 类校验）；
   - 查询混淆 `http://evil.example?trusted.example`、`#trusted.example`；
   - 编码与空白拆字（`java%09script:` 族——仅判协议通不通，真打换 cookie 读取型 payload）。
   判据：任一条落到外域 → 绕过成立，进步骤 3。
3. **挂链判定**（决定价值，按序试）：
   - **OAuth 链**：跳转参数位于授权回调域内 → 回调拿 code 后再跳 evil，token/code 落外域 → 高危候选；细节走 `oauth-flow-hijack.md`；
   - **SSRF 链**：目标服务端会 follow 跳转（预览/抓取功能）→ 跳转指向内网/元数据 → 按 SSRF 口径；细节走类型层 ssrf 模块；
   - **Referer/CSRF 链**：跳转保 Referer 绕过校验 → 并入 `csrf-write-guard.md`；
   - **钓鱼链**：仅可信域 URL 外观 → 低价值，默认不交（定级口径见下）。
4. **判真记录**：每条绕过成功的变体单独留包；「跳转成功但只是自域路径」不算绕过。
   - 浏览器实际落点为准（30x Location 与 JS 跳转 sink 分开记）；
   - 服务端 follow 型跳转（预览/抓取）单独立项，转 SSRF 链时用。
5. **收口**：挂链成功按挂上的链报；纯钓鱼链写低危参考或不写。
6. **回灌**：命中参数名与绕过变体回灌短表；同站其余跳转参数复用已验证变体各补一发。

## 判成标准

- 挂上 OAuth token 落地 / SSRF / CSRF 绕过任一链 → 按该链定级（可到高档）。
- 纯外域跳转（钓鱼放大）→ 低危参考制，多数 SRC 不收；「低价值警惕」条默认不进正式流。
- `javascript:` 伪协议执行 → 按 XSS 口径（本质是 XSS 不是跳转）。

## 止损与红线

- 绕过矩阵每参数 ≤8 发；探测值只用自控域，不跳第三方真实站点。
- OAuth 链验证用自己的应用/自己的号，不截获他人 code。
- 30 分钟挂不上任何链 → 收队记低价值观察，不反复换参数磨。
- 禁用真实可信域做钓鱼演示页面。
- `javascript:` 伪协议验证只 alert 级，不带 cookie 外带 payload。
- 跳转日志别刷屏：同一参数验证成功后不再重复发包取证。
- 跳转链中转页（中转域名先 302 一次）逐跳记录，OAuth 链判定看最终落点不是第一跳。
- 白名单内可信站跳转（link 服务类）当二跳验证，不直接注册新域名占位。

## 关联

- 知识库/open-redirect-test.md（参数表 / 绕过矩阵 / 利用链详解）
- references/playbooks/oauth-flow-hijack.md、csrf-write-guard.md
- 知识库/ssrf-test.md（服务端 follow 口径）
- references/strategy/low-value-cut.md、rules/vuln-report-format.md（低危参考制）
- references/strategy/attack-priority-ranking.md（跳转参数优先级）
- 知识库/打穿短表.md（跳转行）、rules/hunt-iter.md（绕过变体迭代）
