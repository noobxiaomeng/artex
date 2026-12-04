---
name: api-recon
description: 收集已授权 Web 应用的 API、参数、前端路由和 UI 触发点，适用于 JS 接口提取、SPA 运行观察、接口枚举和真实会话下的 API 侦察。
triggers:
  - API 收集
  - 接口收集
  - 接口枚举
  - 前端接口
  - API 侦察
  - 接口发现
  - JS 里的接口
  - 路由枚举

---

# API Recon（前端接口侦察）

在**已授权**前提下，尽可能完整地发现：**后端 API**（路径、方法、参数、响应体）、**前端路由**、**UI 功能触发点**（Tab、弹窗、表格操作等）。

---

## 任务定位与观察方式

本 skill 的主要产出是 Web API、参数、路由和 UI 触发点，供任务中的漏洞验证与报告环节直接复用。侦察与漏洞验证可以在同一任务中连续进行；需要切换到具体漏洞打法时，携带接口来源、参数样本和会话上下文进入相应 lane。

### 任务边界

| 范围 | 侦察产出 | 后续工作 |
|---|---|---|
| **目标** | 枚举 method/path、参数、路由、UI 触发点、WebSocket/SSE | SQLi/XSS/越权等验证使用对应漏洞 lane 的判据与报告合同 |
| **鉴权** | `discovery_mock` 扩展前端路由；`authenticated_observe` 复用任务已有授权会话 | 结合任务已有凭据、授权登录流程及发现的会话线索，按授权和证据缺口继续验证 |
| **证据** | 记录请求是否真实发送、响应是否来自后端、是否被 stub/改写 | mock 或改写后的响应只能证明 UI/请求构造行为，不能单独证明服务端漏洞 |

### 观察模式

| 模式 | 用途 | 证据解释 |
|---|---|---|
| `discovery_mock` | 用 stub/本地成功响应展开前端路由、权限分支和组件请求 | 记录 mock 配置及每条请求的处理方式；mock 响应不代表后端行为 |
| `authenticated_observe` | 用任务已有授权会话观察真实菜单、对象、异步流程和 API 响应 | 保留 HTTP 状态与原始响应样本；不要把前端改写后的结果记成服务器原始返回 |

`runtimeMode` 选择 depth/coverage/both，`observationMode` 选择 discovery_mock/authenticated_observe，两者解决不同问题。按任务已有凭据和当前证据缺口选模式；可以先用 mock 找功能入口，再用授权会话观察其真实服务端行为。

### 方法选择与证据判断

| 情况 | 做法 |
|---|---|
| 已有可用会话、API 文档或关联任务产物 | 先复用并补差分，不必重跑全部阶段；静态与运行时互相补足 |
| bundle 很大、路径很多 | 优先 harvest 批处理；先定位 path/调用点，再读取有限上下文；必要时调整或另写针对性提取器 |
| 工具失败或结果无增量 | 根据错误、日志和假设换参数、修脚本或换路径；只有条件变化或仍有信息增益时继续重复 |
| 参考脚本已匹配目标 | 检查参数后可直接使用；需要改动时在 OUTDIR 副本修改并记录差异 |
| 导出、创建、批量操作或状态变化 | 按具体接口是否发通知、耗资源或改变真实业务选择动作与验证深度；必要数据读取和导出可用于证据，出现业务影响时替换该动作并继续其它路径 |
| 覆盖或参数证据仍有缺口 | 说明已观察范围与未知项；用多样本 diff、校验规则、错误反馈继续补足，不把单个样本外推为全部参数 |

---

## 两层模型 + 运行模式

| 层 | 产出 | 上限 |
|---|---|---|
| **静态**（JS bundle） | endpoint 路径、路由草案、组包点字段候选 | 方法与参数需要结合调用点；可能漏掉运行时拼接 URL |
| **运行时**（mock 或授权会话） | 方法 + path/query/body + 响应来源 + 动态 URL + WS/SSE；多样本 diff 补全参数 | 页面须实际渲染才会发请求；单样本不足以定必填/可选；mock/改写响应不是后端证据 |

| 运行模式 | 引擎 | 适用 |
|---|---|---|
| **depth** | `runtime_harvest.js`（Puppeteer） | API 清单、method/params、响应来源、WS/SSE、可复现批量跑 |
| **coverage** | 当前可见 browser 工具 + 原始 Network/CDP；mock 时可选 `preload.js` | 点 Tab/弹窗/表格，功能点覆盖更深 |
| **both** | depth 与 coverage 互补 | 按现有产物和缺口决定先后与是否补跑 |

**参数方法论**（无通用脚本）：path 用 harvest/正则；参数用 **锚点扩窗 + UI 绑定链 + 多样本 diff + 错误反推**（grep 配方见 [reference.md](reference.md) J 节）。

---

## 完成定义

按本轮目标记录覆盖与缺口，支持只做静态、只观察具体流程，或组合运行模式。完成声明对应实际观察范围：

- [ ] **来源**：静态 path 可追溯到 bundle；运行请求保留方法、参数、触发步骤及响应来源。
- [ ] **会话与覆盖**：记录观察身份、已访问模块、可达路由和未覆盖原因；mock 展开的页面与真实后端响应分开标记。
- [ ] **参数**：重要接口记录字段候选、样本、传输位置及置信度；需要时以操作矩阵和多样本补齐。
- [ ] **缺口处理**：空白模块先判断会话、网络、业务前置、路由或组件问题；mock 权限树仅在需要展开前端分支时使用。
- [ ] **交付**：保留本轮适用产物，使用 `insert_assets` 登记服务/端点，并将事实与产物引用写入任务黑板供后续验证复用。

---

## 脚本使用

`scripts/` 为参考模板。先确认目标形态与参数是否匹配；匹配时可直接运行，需要适配时复制到 OUTDIR 修改并记录差异。脚本失败时可局部排障、换现有工具或使用针对性提取，不把脚本本身设为前置门槛。

| 动作 | 适用时机 | 参考脚本 | 检查项 |
|---|---|---|---|
| **静态** | 缺少 endpoint、lazy chunk 或路由来源 | `harvest_static.py` / `spider_mpa.py` | endpoint 方言、webpack/Vite publicPath、MPA exclude/cookie；输出过少时核对覆盖与解析 |
| **运行时** | 缺少方法、参数、对象流程或响应 | `runtime_harvest.js`；mock coverage 可选 `preload.js` | 观察模式、会话来源、API 前缀、hash/history；mock 时再配置 neutralize/stubs/login hook |

---

## 工具与输出方法

| 情况 | 方法 |
|---|---|
| 大文件 | 先按 path、函数或字符串定位，再扩窗口；大量文件用脚本批处理，保留决定性调用点与来源 |
| 搜索输出 | 用 head、rg -m、上下文窗口或输出文件控制体积，按判据需要补读；对话保留结论和关键片段 |
| 覆盖核对 | 用文件清单、条数、manifest 与实际下载集合核对，缺少内容时追踪失败原因 |
| regex 初探 | 按目标方言逐步调整；检查每轮新增与误匹配，必要时转 AST/调用链提取 |
| reference | 配方/模板/排障见 [reference.md](reference.md)，按需读取相关段落 |

---

## 执行路线图

```
Phase 0 分类 + OUTDIR
  → Phase 1 静态来源补全（harvest 或已有产物）
  → Phase 1b 参数逆向
  → Phase 2 鉴权三道门 → config.json
  → Phase 3 运行时 + 按需参数矩阵
  → Phase 4 mock 权限树（需要时）→ 定向补跑
  → Phase 5 合并产物 + 任务事实/资产登记
```

阶段是方法索引，按证据缺口交叉执行；已有任务黑板和产物可直接复用，遇阻塞时继续其它有信息增益的路径。

1. [ ] **Phase 0**：初探 SPA/MPA；创建 `OUTDIR` → [Phase 0](#phase-0--分类)
2. [ ] **Phase 1**：静态来源、chunk 与覆盖核对 → [Phase 1](#phase-1--静态)
3. [ ] **Phase 1b**：锚点扩窗 + 绑定层 → `param_candidates.json` → [Phase 1b](#phase-1b--参数逆向)
4. [ ] **Phase 2**：选择观察模式；已有会话配置原始观察，mock 按鉴权三门配置 → `config.json` → [Phase 2](#phase-2--鉴权三道门)
5. [ ] **运行配置**：选用现有浏览器观察或配置 runtime；仅按需修改脚本 → [Phase 3](#phase-3--运行时)
6. [ ] **Phase 3**：depth / coverage / both；确认进壳；参数触发矩阵 → `param_samples.json`
7. [ ] **Phase 4**（若需要）：权限树 → patch stubs → 重跑 Phase 3 → [Phase 4](#phase-4--权限树还原)
8. [ ] **Phase 5**：合并产出 + 报告 + `insert_assets` → [Phase 5](#phase-5--合并与报告)

---

## Phase 0 — 分类

拉取入口 HTML，**创建 `OUTDIR`**（勿改 skill 内 `scripts/`）：

- **SPA**：空壳 + `<div id=app>` + chunk → Phase 1–5
- **MPA**：SSR + `<form>`、无 endpoint bundle → 可选 spider：

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

产出 `forms.txt`、`links.txt`、`api_inline.txt`。SPA 若 forms ≈ 0 → 切 Phase 1。

---

## Phase 1 — 静态

按 [脚本使用](#脚本使用) 与 [工具与输出方法](#工具与输出方法) 选择采集方式。

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest：解析 HTML script → webpack/Vite manifest → 下载可达 lazy chunk → 产出 `js/`、`api_static.txt`、`api_static.json`、`routes.txt`、`chunkmap.txt`；JSON 保留 path 对应的 bundle URL、文件、行号与上下文，未推断方法。

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- chunk 数 vs manifest：追踪 404、解析失配或缺失 URL；可批量重试，也可定向请求关键 chunk 核对
- `api_static.txt` 过少 → 放宽 OUTDIR 内 endpoint 正则后重跑（见 reference）

### Phase 1b — 参数逆向

path 来自静态、运行观察或已有任务产物；参数字段结合调用链另行补全。搜索方法见 [工具与输出方法](#工具与输出方法)。

**完成标准**：重要接口能答——字段名、传输位置、类型推断、是否必填、样本值、置信度。

#### 1b.0 — 传输形态

| 形态 | 参数在哪 | 静态优先看 |
|---|---|---|
| REST JSON | body + query | path 锚点旁 `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql 模板、`$page: Int` |
| 传统 form | urlencoded | `<form>`、`FormData` |
| 文件上传 | multipart | `FormData.append` |
| 路径参数 | `/user/:id` | 路由表 + `useParams` / `$route.params` |
| 加密/签名 | 包进 `sign`/`data` | Hook 加密函数入参（reference D 节） |

产出：每接口标注 `transport: query|json|form|graphql|encrypted`。

#### 1b.1 — 锚点扩窗

以已知 path 为锚，扩窗口找组包对象：

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| 包装层 | 参数线索 |
|---|---|
| axios 实例 | `data` / `params` |
| 统一 request | 拦截器注入全局字段 |
| OpenAPI 客户端 | 生成 method 签名 |
| React Query / SWR | hook 第二参数 |
| Vue composable | composable 入参 |

类型残留：`yup`/`zod`/rules、`Form.Item name=`、内嵌 Swagger。

→ `param_candidates.json`：`{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 — 绑定层

```
Form field → onFinish/handleSubmit → transform → API payload
```

| 绑定源 | 手法 |
|---|---|
| 表单 submit | 跟 submit → transform → API |
| 表格搜索 | `getFieldsValue()` → `params` |
| 路由 | `:id` / `?tab=` |
| 拦截器 | 全局 `tenantId`、分页、sign |
| 枚举 select | `options` → API 枚举值 |

DevTools call stack 从 `fetch`/`XHR.send` 往上追组包函数。

#### 1b.3 — 组包三问（≠ Phase 2 鉴权三门）

| 问 | 要答什么 |
|---|---|
| **组装** | payload 在哪 build、transform 痕迹 |
| **校验** | required、pattern、enum |
| **传输** | path / query / body / multipart / 头 |

拦截器门（Phase 2）顺带读全局注入字段（Authorization、`X-Tenant-Id`、sign）。

#### 1b.4 — 与 Phase 3 衔接

候选字段来自静态/绑定层；**必填/可选/条件依赖**结合实际样本、校验规则、操作矩阵、diff 或错误反馈确定，并记录依据与未知项。

---

## Phase 2 — 鉴权三道门

先选择观察模式：已有会话的 `authenticated_observe` 记录会话来源、身份与目标路由，并配置 `rewriteResponses: false`、`stubs: []`；需要展开前端功能的 `discovery_mock` 在 `OUTDIR/js/` grep（带 `head`），将三门结论写入 config.json（配方见 reference）：

| 门 | 问题 | 关键词 |
|---|---|---|
| **渲染门** | 如何判断已登录？ | `isLogin`、`getToken`、Cookie/localStorage |
| **拦截器门** | 什么触发跳 `/login`？ | `response_code`、`errno`、axios interceptor |
| **内容门** | 菜单/权限从哪来？ | `menu`、`permission`、`role`、`acl`、`routes` |

禁止把 localStorage 键名当凭据——须从 chunk/请求链确认。

将观察模式与会话/三门结论记录到任务；使用 runtime 时落到 config.json，脚本不匹配时再修改 OUTDIR 副本。

### Phase 2b — API 观察（可选）

使用浏览器原始 Network/CDP 确认会话键名、Authorization、嵌套 API URL。discovery_mock 还可用 OUTDIR 内 preload.js：

| 配置 | 产出 |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | headers 观察 |
| `extractUrlsFromResponse: true` | 响应内子 API |
| `observe.storageReads/cookieReads: true` | 回填 config |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

mock coverage 可导出上述 __API_RECON_* 产物；真实观察导出浏览器网络记录、触发步骤和对应产物引用。

---

## Phase 3 — 运行时

使用脚本时配置目标与 observationMode；使用现有浏览器时记录会话、模式与触发步骤，按任务授权推进。

`config.json` 设置 runtimeMode（depth/coverage/both）和 observationMode（discovery_mock/authenticated_observe）（模板见 reference）。

### discovery_mock 可选 Hook 与 stub

| 层 | 范围 | 目的 |
|---|---|---|
| L1 精确 | auth/权限/bootstrap stub | 过首屏鉴权 |
| L2 负向修正 | 所有 JSON 响应 | 未登录码 → 成功 |
| L3 兜底 | 未命中 L1 的 `/api` 等 | 空成功体，撑开 UI |

- **depth + discovery_mock**：设置目标需要的 stub/`forward` 行为；遍历 `routes`（hash/history），记录每条请求的 source、响应处理方式和改写状态。
- **depth + authenticated_observe**：配置任务提供的会话；默认保留真实状态码和原始响应、忽略遗留 stub、不启用登录跳转 Hook，并保留站点已刷新的 localStorage；只有显式配置时才改写或启用 stub，并标记合成响应。
- **coverage + discovery_mock**：**document-start** 注入调整后的 `preload.js`（CDP `addScriptToEvaluateOnNewDocument` 或 Userscript）。
- **coverage + authenticated_observe**：复用浏览器已有会话与原始 Network/CDP 记录，保留请求、状态码、响应及触发步骤；当前 preload 是 mock 模板，此路径直接观察真实网络。

验证：mock coverage 检查 `window.__API_RECON_PRELOAD__`；真实会话检查身份及实际业务 path；depth 检查输出中的 observationMode、request/response source、originalStatus/servedStatus、改写与请求/响应截断标记。captureTimedOut/capturePendingAtWrite 表示采集未完成，应补充该条响应。

```bash
cd recon && npm install
node runtime_harvest.js config.json
```

### 3b — coverage 动态枚举

1. 主导航/侧栏 — 每项点击，等网络 1–3s
2. Tab — `role=tab`、`.ant-tabs-tab`
3. 表格 — 首行查看/编辑/详情
4. 工具栏 — 导出、筛选、新建；根据任务授权和具体操作影响选择验证方式
5. 每进模块 — 合并 API/路由
6. SPA — 对 `routes.txt` 未覆盖 path 可尝试 router/pushState；MPA 使用正常页面导航

**参数触发矩阵**：针对重要模块和未明确字段选择操作，按信息增益收集样本并 diff：

| 操作 | 通常多出的参数 |
|---|---|
| 列表首屏 | 分页 + 默认筛选 |
| 点搜索 | keyword、filter |
| 高级筛选 | 更多 optional |
| 新建/编辑 | 完整 entity |
| 批量/导出/排序 | `ids[]`、`exportType`、`sortField` |

**stub 下 outbound body/headers 反映前端构造**，不表示后端接受或处理了它们。录制请求与响应来源 → `scan_raw.json`、`param_samples.json`、`api_detail.json`；服务端行为以 authenticated_observe 的原始响应或对应漏洞验证证据判定。

- **Vue**：真实观察使用原始导航/网络；mock 需要展开前端分支时可选 neutralizeVueRouter + document-start preload
- **React**：`routes.txt` + 侧栏点击 + `pushState`
- **both**：按已有覆盖和缺口选择先后，定向补充另一种模式

---

## Phase 4 — 权限树还原

**适用**：discovery_mock 中确认模块依赖前端权限/菜单数据，需要还原内容门。真实观察出现空白时先排查会话、网络、业务数据/前置条件与路由，不自动转入 mock 权限树。

| 现象 | 含义 |
|---|---|
| mock 进壳成功 | 检查渲染与拦截器门是否符合预期 |
| 侧栏缺项/点击空白 | 可能是 stub shape、权限码，也可能是路由/组件失败；根据调用链定位 |
| 每路由 API 相同且极少 | 检查条件渲染、业务前置与权限判断 |
| `routes.txt` 远少于 bundle | 可从 auth/route 模块补全并核对可达性 |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

典型链：`role_permissions`（flat codes）+ `permissions/all`（tree）→ `getResultTree` → `userRouteAuth[CODE].url`。

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

中间产出：`route_map.json`、`userRouteAuth.json`、`permissions_tree.json`、`*_stub.json`、`perm_codes_all.txt`。

stub 检查：外层 `response_code` 与拦截器门一致；flat codes 与 tree 对齐；`routes` 覆盖 `route_map` 全部 link。

更新 mock 配置后定向补跑相关模块；已采集结果继续复用。大型 SPA 可调 waitUntil、routeTimeout、perRouteMs（见 reference A3/I 节）。

---

## Phase 5 — 合并与报告

### 产出表

| 文件 | 阶段 | 内容 |
|---|---|---|
| `js/`、`api_static.txt`、`api_static.json`、`routes.txt`、`chunkmap.txt` | 1 | 静态 bundle、path 及源码定位 |
| `param_candidates.json` | 1b | 静态参数字段候选 |
| `config.json` | 2 | 三道门 + runtime 配置 |
| `runtime_api.json` | 3a | depth 详细录制（含 WS/SSE） |
| `param_samples.json`、`scan_raw.json`、`api_detail.json` | 3b | 多样本、点击日志、detail |
| `route_map.json` 等 | 4 | 权限树中间文件（若执行） |
| `params_merged.json` | 5 | 合并参数字段 + 置信度 |
| `api_merged.txt` | 5 | `METHOD /path [source]`；静态未知 method 用 `?` 表示，保留 GET/POST 差异 |
| `site_map.json` | 5 | 路由、API、params、功能点、局限 |
| **insert_assets** | 5 | 将所有服务、端点资产写入资产库 |

### 5b — 参数合并

从 `param_samples.json` diff，**无通用合并脚本**。置信度规则见 reference J7（高/中/低/待触发）。

### 5c — 错误反推

授权范围内可发不完整请求读 400（**属参数 recon，非漏洞测试**）：`field 'x' is required`、枚举错误等。注意 `data` 包装、`variables`、加密前 `bizData`。

报告须注明：runtimeMode、observationMode、静态/运行时 API 数、参数置信度、未覆盖模块、相对参考脚本的 `CHANGES.md` 摘要。

`site_map.json` 建议结构：

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "observationMode": "authenticated_observe",
  "appType": "vue-spa",
  "routeGuardStrategy": ["existing-session", "observed-response"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "observations": [{ "method": "POST", "path": "/api/user/list", "requestSource": "browser-outbound", "responseSource": "browser_direct", "originalStatus": 200, "servedStatus": 200, "rewritten": false, "requestBodyTruncated": false, "responseBodyTruncated": false }],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

更多字段与 grep 配方见 [reference.md](reference.md)。

---

## 通用说明

- **框架无关**：webpack/Vite/Angular lazy load 方法相同
- **传输**：REST/JSON、GraphQL、WebSocket、SSE；gRPC-web 当前采集脚本不覆盖——遇到时把端点/引用登记为事实并标注传输形态，供后续工具或人工补充
- **SSR**：客户端 fetch 可录；RSC/Server Actions 不完全可枚举
- **盲区**：JSVMP、WASM、HMAC/mTLS 强校验 → 静态 + 标注局限
- **参数盲区**：条件联动、hidden params、WASM 组包 → 「待触发」/「不可达」
- **静态是安全网**：runtime 被挡时静态仍能枚举 endpoint

---

## 附加资源

- Grep 配方、`config.json` 模板、排障、Hook、参数逆向 J 节、site_map 模板：**[reference.md](reference.md)**
- 参考脚本路径见 [脚本使用](#脚本使用) 表
