> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# OAuth 流程劫持打法

流：state/授权码面检查 → redirect_uri 宽松测试 → 钓鱼取会话链验证。三枪里中一枪成洞；state 那枪有 FIELD 单例经验段。

## 适用信封

- 登录页有第三方授权（统一身份/微信/企业身份/OIDC），授权 URL 含 `client_id`、`redirect_uri`、`state`。
- 回调路径形如 `/callback`、`/oauth/redirect`，或 JS 里能抽出授权端点模板。
- SSO 类场景优先级上调（见 `references/scene/hotel-booking-sso.md` 类场景层）。
- 授权 URL 能被第三方页面直接发起（无 referer/origin 校验迹象）时 state 链优先。

## 执行步骤

1. **授权流基线**：自己的号走一遍完整授权，抓全「授权 URL → 回调 URL（含 code/state）→ 换 token 请求」三段。这是所有后续对照的基线。
2. **state 面三连**：
   - 去掉 state 参数走授权 → 仍能完成？
   - state 换成自造值 / 他人 state → 仍被接受？
   - state 重放（同值二次）→ 仍通？
   判据：任一「仍通」→ state 防护缺失/失效，记录待挂步骤 5 链。
3. **redirect_uri 宽松测试**（逐条一发，判据=官方身份页接受且不报错）：
   - 路径穿越 `回调/../../evil.example`；
   - 开放后缀 `回调?next=https://evil.example`（回调页自身有跳转参数时最常见）；
   - 子域混淆 `evil.example/回调域` 反向拼接、`trusted.example.evil.example`；
   - 协议/大小写/编码微变体。
   判据：code 落到攻击者可读位置（外域回调/外域跳转）→ URI 校验宽松成立。
4. **授权码钓鱼面**：若客户端是「授权码换 token 在前端/移动端」或 code 可重复消费 → 记录换 token 端点形态。
5. **会话绑定链验证**（state 缺失时的经典链，FIELD 单例段——某电商 SRC 单例经验泛化，已脱敏）：
   - 自己发起授权拿到「带自造 state 的授权 URL」；
   - 把这条 URL 发给自己的另一个浏览器（受害者模拟，未登录目标站、登录着自己第三方身份）；
   - 受害者模拟完成授权 → 回调在目标站建立会话；
   - 判据：受害者模拟的第三方身份被绑进**发起者控制的流程**（或反向：发起者会话被换成受害者身份）→ state CSRF 闭环，账号绑定劫持成立。
   单例要点：当时 state 完全由客户端自造、服务端不校验来源，钓鱼链接可长期有效——复测时先确认这两点还在不在。
6. **收口**：绑定的测试身份解绑；证据留基线三段 + 攻击链三段。
7. **回灌**：确认的宽松 redirect_uri 变体/state 缺陷回灌短表；同身份源的其它 client_id 各补一发同款检查。

## 判成标准

- code/token 落外域（redirect_uri 宽松）或会话绑定劫持闭环（state 缺失链）→ 高危候选（进号/接管档）。
- 仅 state 缺失但绑不成具体危害（换不到会话/数据）→ 不单写，记录配置面。
- SAML 断言面另走 `saml-federation-abuse.md`，JWT 算法面走 `jwt-algorithm-confusion-playbook.md`。
- 回调域内跳转参数挂链 → 并入 `open-redirect-playbook.md` 口径，不重复计。

## 止损与红线

- 全程只用自己双账号/双浏览器模拟；禁止把授权链接发给真实用户。
- 拿到的 code/token 即刻失效处理（用掉或丢弃），不留可用凭证。
- redirect_uri 变体一轮 ≤8 发；授权页操作克制，不真给第三方应用授权敏感 scope。
- 30 分钟三枪全灭 → 转 JWT/SAML 面或普通登录面。
- 钓鱼链验证页面只放本地，不部署公网可访问形态。
- 单例经验复测前先确认前提还在（state 仍自造、服务端仍不校验），前提变了立即停。

## 关联

- 知识库/oauth-jwt-test.md（redirect_uri 绕过表 / state 测试 / 会话绑定链原文）
- references/playbooks/jwt-algorithm-confusion-playbook.md、saml-federation-abuse.md、open-redirect-playbook.md
- references/scene/hotel-booking-sso.md（SSO 场景优先级）
- ddddocr skill（双浏览器模拟）、`rules/vuln-report-format.md` 证据链自查
- references/strategy/hypothesis-competition.md（三枪轮次管理）
