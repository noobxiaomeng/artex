> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# GraphQL 内省滥用打法

GraphQL 面的标准执行流：先认端点 → 内省拿全 schema → 按字段级鉴权缺口换对象。打法是流程；查询语法与 payload 知识在类型层，不在本篇重复。

## 适用信封

- 站内有 `/graphql`、`/v1/graphql`、`/api/graphql`、`/graphiql`、`/query`、`/gql` 任一路径，或 JS 里出现 `__schema`、`query IntrospectionQuery` 痕迹。
- 前端请求体含 `"query":` / `"operationName":` / `"variables":` 三件套之一。
- 已过进站短表，本站对得上 `知识库/graphql-test.md` 才展开；禁止每个站都当 GraphQL 摸一遍。
- 移动端 BFF 常把 REST 包装成 GraphQL：两种形态并存时 GraphQL 侧鉴权未必同步，都进清单。
- 进 `lanes/api-security`。

## 执行步骤

1. **确认端点存活**：POST 探测 `{"query":"{ __typename }"}`。判据：回 `{"data":{"__typename":"Query"}}` 或任何 GraphQL 形态 JSON（errors 数组也算 GraphQL，只是查询写错）。回 HTML/405 → 换路径重试一轮，仍不中 → 本打法 N/A。
2. **内省探测**：发完整 IntrospectionQuery（类型层 §二原文取用）。判据分三档：
   - 全开：回完整 `__schema` → 直接进步骤 3；
   - 生产禁内省：回 "introspection disabled" 类错误 → 试带 `X-GraphQL-Playground` / 图形界面路径（`/graphiql`、`/playground`）后再试，仍禁 → 跳步骤 4 字段建议法；
   - 401/403：换匿名 / 带最低权限自注册账号各试一次，仍拦 → 记录后转打别的面。
3. **schema 全读落盘**：把 introspection 结果存任务根 `js\` 或 `资产\` 下，人工过一遍清单：
   - 标出 Mutation 全量（写口）与 Query 里带 id/uid/userId 入参的字段（越权候选）；
   - 标出管理类命名（admin/manage/internal/export 一类字段名）；
   - 标出返回类型里的敏感字段（phone、idCard、token、address）。
4. **字段级越权流**（核心出洞段）：拿自注册低权账号会话，对步骤 3 标出的对象字段换他人 id 查询。判据：回包是他人真实数据（对得上人）而非空/报错。一次只换一个参数，对照组（自己 id 正查）先打留档。
5. **普通用户调管理 mutation**：对步骤 3 标出的管理类 mutation，用低权会话发最小化请求（只传必填参）。
   - 判据：返回成功态或管理数据 → 垂直越权成立；
   - 返回 forbidden/权限错误 → 记录「面在、鉴权在位」，不磨；
   - 同名 query 版的管理字段各补一发（读面常比写面松）。
6. **深度/批量滥用**（DoS 面，默认收手）：嵌套查询深度 ≥10 或单请求批 50 条同名查询，只发一次看是否被拒（深度限制器回错即算防护在位）。判据：防护在位 → 记录一条配置观察；无防护 → 不加码，DoS 不打。
7. **字段建议枚举**：故意拼错敏感字段名（`phon`），回包若带 "Did you mean: phone" → 用此法补全被藏字段，回步骤 4 重测。
8. **回灌清单**：schema 抽出的隐藏字段/管理 mutation 回灌资产清单；未测完的 mutation 面留短表备注。
   打完的站点标「GraphQL 已走」，防复测线程空转重打同一端点。

## 判成标准

- 越权读到他人数据（字段级 BOLA）或低权调通管理 mutation → 按越权链路出报告，等级认 `rules/vuln-report-format.md`。
- 内省开启本身只是信息面：schema 里再挖到敏感字段/未授权查询才成洞；只有 schema 无后续 → 不单写。
- 批量/深度查询被限制器拦 → 不成洞，做一条「防护在位」记录即可。
- 内省开 + 管理字段在但调用全拒 → 记「面在、鉴权在位」留档，防复测重走。

## 止损与红线

- 深度/批量查询**禁止加码打挂**：一轮探测被拒即停，GraphQL DoS 不当产出。
- 步骤 2 内省被禁且图形界面也不通 → 15 分钟内转字段建议法（步骤 7）一轮，不中即转其它面，不在猜测字段名上空转。
- mutation 只验证不落地：改他人数据的写口用「改回原值/改自己可控字段」证明，禁删禁改他人业务状态。
- 全流程遵守 `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律） 速率默认（≥3 秒/发、并发 ≤2）。
- 内省结果文件按任务目录归档（schema 含内部命名，不外传不进短表）。
- 批量查询探测避开业务高峰；目标响应明显变慢立即停。
- variables 探针保持最小化（只传必填），错误回显里的 resolver 栈不外传。

## 关联

- 知识库/graphql-test.md（查询语法 / introspection 原文 / 字段建议 payload）
- 知识库/idor-test.md（越权判据与对照法）
- references/strategy/rate-limit-and-ban-discipline.md、rules/dig-scope-workflow.md
- references/strategy/attack-priority-ranking.md（字段优先级排序）、false-closure-prevention.md
- references/strategy/coverage-metrics.md（GraphQL 面覆盖记账）
- lanes/api-security
