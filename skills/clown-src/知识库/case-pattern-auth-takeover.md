> SOURCE: src-hunter 案例库（H1 公开披露）
> 子篇：认证接管（主篇 `case-pattern-digest.md` §一 240 份 H1，9.0% + 密码重置/验证码 WooYun 残余）。写不写只认 `rules/vuln-report-format.md`。模式→判定→假点→升链；测法在 `oauth-jwt-test.md` / `authbypass-test.md` / `logic-test.md` §二。案例指纹脱敏、编号可回溯。**测试账号自演红线**：接管演示只用自注册两号互测（`rules/vuln-report-format.md`）。

# 案例模式 · 认证接管（重置 / 验证码 / OAuth / SAML / JWT / SSO）

## 一、族内分布

H1 240 份 weakness：Improper Authentication 123 / 密码学泛化 18 / 证书校验不严 12 / 备用路径绕认证 12 / Open Redirect 10 / 会话不失效 4 / Cookie 无完整性校验 3 / Session Fixation 2 / 硬编码密钥 2。

WooYun 残余：密码重置 4 模式（22 案例，**挖到即高危 88.0%——全表第一**）；验证码绕过 20 案例；任意账号/任意登录 220 案例 86.4%（"登录不要 password、token 可伪造"型，主篇 §2.1 已收归属侧，本篇收认证侧）。

## 二、四段式（族级）

**模式**：认证/令牌/流程链路上的**信任错置**——平台把"证明你是你"外包给一个可被伪造/绕过/错绑的环节。业务语境四块：找回密码流程、短信/邮箱验证码、第三方登录回调（OAuth/OIDC/SAML/SSO）、会话令牌（JWT/Cookie/Session）。

**判定**（按链路分四口径，都到"进入他人身份"才算）：
- 重置：**不持 B 的任何凭证**改掉 B 的密码并能登录（模式 A 回显/B 解绑/C 跳步/D 凭证可控逐一试）。
- 验证码：码与目标解绑（A 的码验 B）、回显、万能码、无频控爆破任一到"进号"；只触发发送不算（去 `sms-email-bomb-test.md` 口径）。
- OAuth/SAML：`redirect_uri` 篡改后 code/token 落到攻击者域并能换 token；SAML 改 Subject 进管理侧；`state`/nonce 缺失导致受害者会话绑到攻击者账号。
- JWT：`alg=none`/HS-RS 混淆/`kid` 可控/`jku`·`x5u` 外链/弱密钥任一造出**被应用接受**的伪造 token 并调通一个身份敏感接口。

**假点**：`redirect_uri` 服务端精确匹配（子串/`@`/编码/路径全绕不过）；`state` 与会话绑定且服务端校验；重置流程每步服务端持前置 token（直接打第 3 步返 403）；验证码绑手机号+会话+一次性（A 码验 B 直接拒）；JWT 签名强制验+`kid` 白名单（`alg=none` 被拒）；SAML 签名+Recipient 校验（重放失效）；响应里"改密成功"但实际登录不上——按登录实证定，不按响应回执。

**升链**：
```
重置/验证码 → 接管任意账号（H1 中位 $2k–$10k）→ 以受害者身份走主篇 §2.1 收数据/走 §2.2 链
redirect_uri 绕过 → code → token → 业务 API 全权（拿 token 即停，不调业务）
state 缺失 → CSRF 登录绑定 → 受害者数据归攻击者账号
JWT 伪造 → 任意用户/管理员 → 后台全沦
SAML XSW → Subject 改 admin → 管理后台
会话不失效/Session Fixation → 长期口 → 改密前旧会话仍活
Open Redirect（10 条同族）→ 钓鱼/配合 token 外流
```

## 三、密码重置 4 模式（88% 高危率的主矿，22 案例归纳）

| 模式 | 探针一句 | 指纹 |
|---|---|---|
| A 验证码回显 | 抓发码响应搜 `verifyCode`/`smsCode`/`code` | 某停车 APP/社区/邮箱（wooyun-2015-0134914） |
| B 码与用户解绑 | 攻击者手机收的码去验受害者手机号 | 某记账 APP，影响 8000W 用户（src-hunter logic-flaws §3.1） |
| C 流程跳跃 | 记录 4 步 URL 后直打第 3 步 / 改前端流程态 | 某户外用品商城（wooyun-2014-054890） |
| D 凭证参数可控 | 重置请求体改 `username`/`userId`/token | 实证登录新密码（多家同型，src-hunter 同节） |

## 四、案例指纹（脱敏）

| 指纹 | 一句话 | 编号 |
|---|---|---|
| 无交互重置接管 | 某代码托管平台：密码重置链路无需用户交互即可接管任意账号 | H1-2293343，Critical $35k |
| 第三方登录 response-type 切换 | 某社区论坛 Apple 登录：改 `response_type` 让授权码/token 落入攻击者可控通道 → 一键接管 | H1-1567186，Critical |
| 改手机号 OTP 缺陷 | 某出行平台：换绑手机号的 OTP 校验有缺陷 → 任意手机号接管 | H1-2588329，Critical $2k |
| `redirect_uri` 子串+`@` 旁路 | 某协作 SaaS：回调校验是子串匹配，`https://target.com@evil` 不报错收 code | src-hunter oauth-saml-jwt §6 |
| `kid` 路径遍历 | 多家 SaaS：JWT `kid` 指到 `/dev/null` 等可控路径 → HMAC 密钥可控 | src-hunter oauth-saml-jwt §6 |

## 六、开场半分钟

```
1. 找回密码 4 模式按 A→B→C→D 顺序各打一发（88% 高危率的主矿，别只爆破短信码）
2. 有第三方登录：抓 authorize 请求改 redirect_uri（子串/ @ / 路径 / 大小写）看 code 落点
3. 有 JWT：alg=none → HS/RS 混淆 → kid 可控，三连各一发
4. 全部用自注册两号互测；拿到 code/token 即停，不调业务 API
```

## 七、假点与边界速记

- 验证码链三态分流（`logic-test.md` §二口径）：接管/越权**闭环**才算打穿；只发码/只过滑块/只爆破没进号 → 写"认证链未闭环"，别停半截也别夸大。
- 短信/邮件发到自己手机 5–10 次封顶；不真改陌生人密码（用自号互改后还原）。
- JWT 靶场型 `alg=none` 先确认是应用逻辑不是教学靶场配置。
- Open Redirect 单独不收，写进接管链的前置才报。
- 拿到 token/会话不调业务 API；报告附伪造 token 的解码结构而非真 token 值（脱敏留前 2+后 2）。

指针：测法 `oauth-jwt-test.md` / `authbypass-test.md` / `sms-email-bomb-test.md` / `open-redirect-test.md`；越权归属侧主篇 §2.1；写报告 `rules/vuln-report-format.md`。
