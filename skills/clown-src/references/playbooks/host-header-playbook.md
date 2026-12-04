> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# Host 头注入打法

流：注入面枚举 → 三条影响链分别验证（缓存/密码重置/路由）。核心坑：多数框架「验的是 Host、拼链吃的却是 X-Forwarded-Host」。

## 适用信封

- 清单里有重置/激活/邀请发信口（`dig-scope` §4.2.2 认过的口），**有重置口就打，不必先看见邮件形态**。
- 站点明显按 Host 做虚拟主机路由或生成绝对链接（响应里域名拼接痕迹）。
- 有 CDN/反代层（XFH 族头可能被透传）。
- 多虚拟主机共享 IP 的资产（vhost 枚举能翻出内部站点名）。

## 执行步骤

1. **注入面枚举**：对目标首页/重置口各发一组头变体：
   - `Host: 协作域`（直接换）；
   - Host 保持原站 + `X-Forwarded-Host: 协作域`；
   - `Host: 原站.协作域`、`Host: 原站:@协作域`（拼接/userinfo 变体）；
   - 请求行绝对 URI 形态。
   判据：被 400/403 拒的记录「校验在位」；没拒的看步骤 2-4 哪条链跟得上。
2. **密码重置链**（价值最高）：
   - 先对自己的号走正常重置，看邮件里链接域名来源（是不是请求头拼的）；
   - 再对自己号发重置但带步骤 1 变体头；
   - 判据：协作域收到带 token 的重置链访问，且 token 在**原站**能换密成功 → 毒重置闭环。token 绑死会话/点不开 → 假点记录。
3. **缓存链**：不同 Host 值请求同一路径，第二个干净请求若回第一个 Host 拼的链接/内容 → 缓存键不含 Host。细节走 `cache-poisoning-playbook.md` 步骤 4。
4. **路由链（SSRF/内网 vhost）**：Host 改成内网 vhost 名/内部面板域，看是否路由到不同后端（响应形态变化）。判据：命中内部 vhost 内容 → 路由绕过面；仅错误页 → 记录。
5. **OAuth 变体**：未登录的授权地址口回包若用 Host 拼 `redirect_uri` → 改 Host 后打开官方身份页，仍 200 且回调 URL 是外域 → 判成（身份页拒外域 → 假点）。
6. **收口**：重置链成功后立即用 token 改回自己号密码；证据留「正常邮件对照 + 毒化邮件 + 协作域收链」三件。
7. **回灌**：确认的注入头（Host 直改 / XFH / 拼接变体）回灌短表；同站其它发信类口（激活/邀请/通知）直接用已验证头打一轮。

## 判成标准

- 协作域收到可用的重置/激活 token 且能在原站消费 → 高危候选（账号接管链）。
- 缓存链按投毒口径判成（见姊妹打法）；路由链按内网面暴露判。
- 只有 Host 反射进页面、无任何下游消费 → 不写，记录注入面在位。

## 止损与红线

- 重置验证只打**自己的号**；协作域收链后 token 即刻消费改回，不留活动 token。
- 每条链变体一轮 ≤6 发；发信口一轮 ≤3 封（别把目标邮件服务打限流）。
- OAuth 变体在官方身份页操作要克制，不真授权他人应用。
- 单站 Host 链没中不删短表行；三链全灭 30 分钟即转面。
- 绝对 URI 请求行形态部分代理直接拒，两发判死即收。
- 路由链命中内部 vhost 后按内网纪律只记录（`intranet-clue-pivot.md`），不深打。
- 重置邮件对照实验用同一邮箱二次触发前先等前一封过期，防 token 串号误判。
- XFH 变体（X-Forwarded-Server/X-Host）与 Host 拼接组合逐个试，不同轮换并发。
- 重置链两轮之间等待邮件 TTL（部分平台 60 秒内去重），防误判「没收到」。
- Host 改写后响应异常（500 类）立即恢复原值并记录，不连发变体。
- 步骤 1 变体头全部留底（含被 400 拒的），报告要展示「校验在位」的对照。

## 关联

- 知识库/http-host-header-test.md（注入面表 / 绕过技巧 / 框架行为差异）
- references/playbooks/cache-poisoning-playbook.md、oauth-flow-hijack.md
- rules/dig-scope-workflow.md（§4.2.2 发信口）、references/strategy/rate-limit-and-ban-discipline.md
- `rules/vuln-report-format.md` 证据链自查
- references/playbooks/intranet-clue-pivot.md（路由链线索去向）、gui-handoff-strategy.md（邮件/身份页协作）
- 知识库/打穿短表.md（Host 毒重置行）、rules/hunt-iter.md（头变体迭代）
- references/strategy/osint-cross-check.md（发信口存在性核对）
