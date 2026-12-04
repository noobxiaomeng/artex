> 与 `graphql-test.md` 互补：本篇只收深层误配/新技法。识别、基础 introspection、字段建议、浅层越权/注入/批量/嵌套 DoS 走那边；这里写那边没写的误配面与绕过面。DoS 只测边界不打挂。

## 一、判定

- 引擎/网关先认出来：错误消息风格（`Cannot query field` vs `Field ... of type ...`）、响应头（Apollo/GraphQL Yoga/gateway 类指纹头）、`graphw00f` 指纹（`graphql-test.md` 工具表）。
- **内省关闭 ≠ schema 不可得**，判定分三层：`__schema` 拒 → 再试 `__type(name:)` 单查（部分实现/WAF 只匹配 `__schema` 关键字）→ 再试前端资产里的 operation 文档（JS/Mobile bundle、persisted query manifest、`.graphql` 文档产物）。
- 限流层级判定：同 payload 分别测「HTTP 请求维度 / operation 数维度 / 字段（resolver）调用维度」，三层计数不一致时挑最弱层进（手法 2）。
- 复杂度防线判定：深度限制（逐层加深到被拒的层数）、分页量限制（`first: 99999999` 之类上限）、复杂度/成本分析（错误消息出现 `complexity`/`cost` 字样 = 有分析层）。
- 联邦面判定：响应含 `_entities`/`_service` 字段、`@key`/`@external` 痕迹、网关域名与子图端点分离（不同端口/内网域名/`/subgraphs/*` 路径）。
- subscription 面判定：schema 有 `subscriptionType` 时，长连接（WS/SSE）上的订阅鉴权与 query/mutation 分开判 —— 常见 query 面有授权、订阅面裸奔（通道问题见 `websocket-auth-deep.md`）。
- 假点先行：`__schema` 报错 ≠ 内省全关（`__type` 可能还在）；网关回的 schema ≠ 子图真实 schema（漂移）。

## 二、手法

1. **内省关了但字段仍可猜（深层）**：
   - `__type(name: "User") { fields { name } }` 单查：只挡 `__schema` 的 WAF 规则/实现漏配常见。
   - 关键字型 WAF 绕过（判定"是 WAF 拦还是引擎关"）：`__schema` 拆进 fragment、注释断词 `__sche/**/ma`、query 整体走变量（`{"query":"q($s:String)","variables":...}` 形态差异）、GET/POST 与 `application/json`/`application/graphql`/multipart 的 Content-Type 切换 —— 拦截口径不同说明是 WAF 层，改形态即可复活内省。
   - 编码变体：query 里的字段名用 `\u005f`（下划线转义）/Unicode 同义形态过一遍 —— 解析器还原后照常执行，基于关键字匹配的规则看不见。
   - 错误消息差异分析（字段建议被关后的替代品）：拼错字段名时「Cannot query field X on type Y」= X 不存在或不可见；「not authorized」/「requires authentication」= **X 存在但没权限** —— 存在性差异本身就是 schema 枚举信号，逐字段扫常见命名（`admin`/`internal`/`ssn`/`role`/`passwordHash`）。
   - Relay 风格 `node(id:)`/`nodes` 直查：即使字段名猜不全，`node` + 全局 ID（base64 `类型:ID`）可直接摸对象，配合 IDOR 口径（`idor-test.md`）。
2. **批量化绕限流（深层增量）**：
   - 计数维度差：代理/WAF 按**原始请求数**计（OWASP 口径：batching 一条请求里塞 N 个 operation 天然绕过）；alias 折叠（一个 operation 里 `user1: user(id:"1") … userN: …`）更是只算一次；`@include(if:)` 开关同一模板出 N 个变体绕"相同 query 限速"。
   - persisted query（APQ）面：`extensions.persistedQuery.sha256Hash` 白名单实现里试「hash + 全量 query 混发」「hash 猜测（弱 hash/枚举已知文档）」「persisted 白名单 query 套 alias/变量变化」—— 白名单锁 query 文本但常不锁变量值，变量维度照样枚举。
   - 传输层绕 IP 限流：H2 多路复用单连接多 stream、多连接轮换 —— IP/连接维度限流被稀释（只做判别性验证，不打爆）。
3. **嵌套查询 DoS 边界（只测不打）**：
   - 深度：逐层加深到被拒，记录「第几层拒 + 错误消息」；有深度限制的实现会明说 `maximum depth`，没说但超时 → 可能只有基础设施超时兜底（脆弱）。
   - 乘积效应：嵌套 × 分页 size × fragment 展开的组合才是真成本（`posts(first:100){ comments(first:100){ ... } }` 一层就是万级行）；探测用小步进逼近，不发洪水。
   - fragment 循环引用（`fragment F on User { friends { ...F } }`）：解析层拒绝 = 有环检测；跑起来 = 缺失（判定项，不实打）。
   - 判别信号三件套：`complexity`/`cost`/`too deep` 类错误消息 = 有分析层；`partial data + errors` = 部分执行；纯超时 = 兜底在基础设施。**找到边界即停**，报告写"缺复杂度/深度/分页限制"，按 `rules/vuln-report-format.md` 定级。
4. **指令注入与 resolver 注入（增量）**：
   - 自定义 directive 参数可控：schema 里 `@auth(role:...)`/`@cache(ttl:...)` 这类带参自定义指令若作用于执行计划且参数来自请求（变量/字面量），改参数看行为（改 role/改 ttl）——指令层没有字段级授权时就是垂直面。
   - 对象型参数注入（GraphQL 特有）：`filter: {field: {ne: null}}`/`where: {or: [...]}` 这类结构化过滤参数直通 Mongo/ORM 时是 NoSQL/查询注入面（浅层只有字符串注入，这里是结构化注入）；`orderBy: "id; --"` 类排序参数注入 SQL。
   - 下游拼接注入：网关/服务端把 resolver 参数拼进**下游子图/内部 GraphQL 查询字符串**时，参数里的 `"`/`}` 可截断内层 query 注入内层字段（服务端对服务端的注入）。
   - `Upload` scalar / multipart 上传：文件名、MIME、字段名进 GraphQL 变量后走文件面（`file-upload-test.md`），GraphQL 的 multipart 规范实现差异可绕扩展名校验。
   - 查询指令面（`@skip`/`@include`）本身参数是布尔表达式、注入收益低；真收益在**自定义指令**与 resolver 参数 —— 别在内建指令上耗时间。
5. **联邦网关信任错配**：
   - **直连子图绕过**：网关验 token、子图信任内网不验 —— 找到子图端点（同路径不同端口/内网域名/服务发现名）直接打，网关的字段级授权全绕过。
   - **`_entities(representations:)` 直查**：`query($r: [_Any!]!){ _entities(representations: $r){ ... on User { email } } }` 直接按 representation 摸对象 —— 这是 node 级访问点，OWASP 口径「edges 与 nodes 都要验权」；representation 里塞 `__typename` + 主键，跨服务拉字段。
   - **`@external`/`@requires`/`@provides` 信任**：伪造/篡改 representation 中的外部字段值，若子图信任网关注入的 `@external` 字段不做自校验 → 权限判断被喂假数据（如伪造 `role`/`tenantId`）。
   - 子图独立内省：网关关了 `__schema`、各子图自己的 `/graphql` 没关 —— 内省搬家继续枚举。
   - schema 漂移：网关缓存的 schema 与子图实际 schema 不同步（新字段已上线但网关规则没跟）→ 新字段无授权规则直达。
   - 判定/假点：`_entities` 报错先分语义（representation 格式错 ≠ 鉴权拒）；直连子图 404 可能只是路径不对，别急着下"安全"结论。

## 三、升链

- 字段枚举/`node` 直查 → 命中敏感字段/越权对象，走 `idor-test.md`；`admin` 类 mutation → 走 `authbypass-test.md`。
- 批量化绕限流 → 账户枚举/OTP/密码试错面（`default-cred-test.md`/`oauth-jwt-test.md`），按"限流缺失"写判别。
- 注入面（结构化参数/下游拼接）→ 走 `injection-test.md`/`deserialization-test.md`；上传面走 `file-upload-test.md`。
- 联邦直连子图/`_entities` 越权 → 按"网关边界缺失"写，数据面走 `idor-test.md`；子图若在内网 → `intranet-pivot-test.md` 的授权边界先看。
- DoS 边界 → 只出"缺深度/复杂度/分页限制"判别结论。

## 四、假点

- `__schema` 被拒 ≠ 内省全关：`__type`、前端资产、persisted manifest 都没试完之前不下结论。
- "Did you mean" 建议出现在**编辑器/客户端本地**（graphiql 类 IDE 自带拼写提示）时不是服务端信号，抓原始响应确认。
- 429 只说明限流生效；批量数组被拒 ≠ 安全（alias 折叠/`@include` 变体可能还在）。
- 单次 500/超时 ≠ 复杂度漏洞：网络抖动、后端限流、调试模式开着都长这样；DoS 面拿"特征 + 缺配置"写，不拿打挂写。
- `_entities` 报错分三种：representation 格式错、类型不存在、鉴权拒 —— 错误消息语义看清楚，别把格式错当防护。
- 网关 schema 与子图 schema 漂移时，"网关说没这字段"不代表子图不可达；反之"内省有字段"不代表当前角色可读（字段级授权在 resolver 里）。
- WAF 拦 `__schema` 造成"已禁用"错觉：换形态（手法 1）复测一遍再定性。
