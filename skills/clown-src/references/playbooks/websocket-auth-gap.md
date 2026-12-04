> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# WebSocket 鉴权缺口打法

WS 面三段流：握手鉴权 → 帧面越权 → Origin 策略。很多站 HTTP 面鉴权齐、WS 面裸奔——本打法专挑这道缝。

## 适用信封

- JS / 抓包里出现 `wss://` / `ws://` 连接（聊天、客服、实时推送、协同编辑、大屏）。
- 握手 URL 形如 `wss://example.com/ws`、`/chat`、`/socket`、`/push`，或带 `?token=` 形参。
- 已在 `js\` 提取阶段（`api-recon` skill 静态抽取）发现 WS 域名 → 进本打法。
- HTTP 面鉴权齐但实时功能裸奔的站优先（公共 API 拦、WS 忘拦是常态）。

## 执行步骤

1. **握手基线**：用 wscat / websocat 对 WS URL 发起握手，分别测三态：
   - 无任何凭证 → 握手 101 即通；
   - 带 Cookie（自注册账号）→ 101；
   - 过期 token / 乱 token → 看回 401 还是照通。
   判据记录：三态各自的握手结果与首帧内容。
2. **鉴权缺失定性**：无凭证握手 101 且能收帧 → 匿名面；只有带 token 通 → 进步骤 3 越权；全部拒 → 本打法收，转打 HTTP 面。
3. **帧面越权**：抓正常业务帧（无头抓包或 JS 逆向取帧模板，见 `知识库/js-reverse-guide.md`），复制帧结构后只换 id/uid 类参数发出去。判据：回帧是他人会话数据（他人消息流、他人工单、他人位置）→ 帧 IDOR 成。
4. **首帧鉴权绕过**：若协议要求首帧 `{"type":"auth","token":...}`，则发空 token、过期 token、他人可预测 token 三组对照。判据：任一组仍进消息流 → 鉴权闸形同虚设。
5. **Origin 策略**：握手时带 `Origin: https://evil.example`（及 `null`、`example.com.evil.example` 变体）重连。判据：恶意 Origin 仍 101 且业务帧照收 → 跨站 WS 劫持（CSWSH）面成立，留档。
6. **消息注入**：在帧里注入畸形 JSON / 超长字段 / 他人 ID 数组，只观察服务端回帧形态（错误栈、回显、广播）。
   - 判据：回帧把注入内容原样广播给同会话其它连接 → 注入成立；
   - 仅回错/静默 → 记录「解析稳态」，不深挖；
   - 广播类帧（全员推送）注入命中时立即停：广播面影响真实用户。
7. **整理**：把三态握手结果、越权帧对照（改前/改后）存 evidence，敏感帧内容脱敏后进 `报告\` 流程。
8. **关联面回灌**：WS 帧里出现的业务字段/接口名回灌资产清单（WS 常泄露 HTTP 面没有的隐藏操作）；帧模板存任务目录供复测。

## 判成标准

- 无凭证收他人帧，或换 id 出他人数据 → 未授权/越权，按数据敏感度定级（对得上人 → 高危候选）。
- Origin 不校验只在**能配到具体危害**（偷消息/替发指令）时才写；裸 Origin 通过不单写。
- 首帧鉴权绕过同上：跟到真实数据面才成洞。
- 帧注入广播成立但只影响自己测试连接 → 降级记录，不写。

## 止损与红线

- WS 长连接别当扫描器用：一 host 同时挂 ≤2 连接，帧间隔 ≥3 秒（对齐 `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律） 纪律）。
- 消息注入禁止广播垃圾帧打扰真实用户；注入验证用自建两个测试连接互收。
- 握手全拒且 30 分钟无新 WS 面 → 转 HTTP 同业务接口（WS 后面往往是同一批 REST），不磨协议。
- 禁止把 token 重放打到他人账号造成登出/挤下线。
- 帧里的他人真实消息内容不外传、不批量留存，取证样本即弃。
- 重连风暴禁止：断线退避 ≥10 秒，不自动重试打服务端。
- 心跳帧按服务端周期发（伪造高频心跳=变相 DoS，禁止）。
- 帧模板里的签名参数复现失败不硬猜签名算法（转 js-reverse 路线）。
- 收队前主动 close 全部测试连接，不留半开连接占服务端资源。

## 关联

- 知识库/websocket-test.md（Origin 变体表 / 三类认证方式 / CSWSH 原理）
- 知识库/idor-test.md、知识库/js-reverse-guide.md（取帧模板）
- references/strategy/rate-limit-and-ban-discipline.md
- references/strategy/blacklist-hygiene.md（断连 host 记录）、false-closure-prevention.md
- references/strategy/waf-evasion-strategy.md（握手被 WAF 拦时换头）
- lanes/api-security
- 知识库/打穿短表.md（WS 行迭代口径）、rules/hunt-iter.md
- references/strategy/rate-limit-and-ban-discipline.md（长连接退避细则）
