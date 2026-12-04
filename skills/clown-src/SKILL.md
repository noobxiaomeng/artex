---
name: clown-src
version: 4.0
description: |
  该 Skill 面向授权范围内的黑盒 Web SRC 挖掘，以及 Web 应用、Web API 和相关后端框架的白盒安全审计。
  覆盖：JS 逆向接口发现、越权/IDOR、注入、SSRF、XSS、RCE、业务逻辑漏洞、
  认证接管、WAF 绕过、云资产侦察、Web 应用/API 与 Laravel、Spring、Django 等 Web 框架源码审计，以及中文 SRC 报告生成。
  用户提到 SRC、Web/API 漏洞测试、JS/API 枚举、Web 业务逻辑或 Web 源码审计时使用。
  APK/原生客户端、固件、Kernel、浏览器引擎和独立二进制目标不进入本 Skill 路由。
  - fofa
  - snoweyes
triggers: 
  - Web SRC
  - Web 漏洞挖掘
  - Web/API 渗透测试
  - Web 源码审计
  - JS/API 枚举
  - Web 业务逻辑
  - 越权
  - 注入
  - WAF
  - Web 白盒审计
  - 认证接管
  - SSRF
  - XSS
  - 文件上传
  - CSRF
  - 反序列化
  - XXE
  - JWT
  - OAuth
  - 未授权访问
# mcps 只声明 burp。snoweyes 是通用的 Web 指纹 / 扫描 / 探测工具箱，通用档也要用，所以不在这里声明：
# 被技能声明的 MCP 会跟着技能受档位门控（技能被剔除时它一并不连）——2026-12-04 定。
mcps: burp
---

# SRC 挖掘 + 白盒 0day 审计（4.0）

> **路径基准**：本 skill 完全自包含。`rules/`、`知识库/`、`references/`、`lanes/`、
> `architecture/`、`bin/`、`cloud/` 等所有相对路径均以本 skill 根目录为基准。
> 本消息开头 `Base directory:` 那一行的路径就是该根，记作 `<SKILL>`；
> 需要绝对路径时把它拼在前面即可（本文件里的 `${SKILL_DIR}` 会自动展开成它）。
> **注意**：子文件（如 `rules/*.md`）里的 `${SKILL_DIR}` 不会被自动展开，
> 打开子文件时一律按上面记下的 `<SKILL>` 自行拼接。

> **治理边界**：当前任务授权决定可测资产、身份与操作范围；在范围内主动选择最有信息量的验证方法，按基线、差分、替代解释和实际影响迭代。第二测试身份、fixture、sandbox、只读方式和固定请求次数都不是通用前置。专项案例中的请求数、并发和时长是默认起点；按目标反馈、可用性与证据增益调整，只有授权方明确的测试限制或继续会影响目标/真实业务时才作为停止条件。ARTEX Guard/拦截提供补充控制：正则针对进入拦截链的工具输入文本模式，不等同于业务语义分析，也不覆盖所有执行路径；按实际规则确认覆盖，不把命中规则当成授权或副作用保证。
> 对可能改变真实交易、履约、账户归属或不可逆状态的具体步骤，选择能验证同一漏洞主张且不造成该后果的替代证据；不存在替代路径时停止该步骤，继续其它独立验证。必要的数据读取按当前授权和验证主张取证，控制样本范围并在报告中脱敏。本 Skill 将细节打法放在对应规则和 lane，不重复堆叠统一操作门槛。
> **CORS 永久不挖**是本项目特有纪律，规则引擎无法表达，故保留在此。
>
> **与 ARTEX 平台层职能的裁决序**（重叠时以平台层为准，本 skill 侧重打法）：
> 假设推演方法论 → 平台 `hypothesis-driven` skill；覆盖/防偏科记账 → 平台
> `attack-surface-matrix` skill 与任务 coverage；**漏洞定级与收录判定 → 平台
> 定级锚定 + 任务级 SRC 收录规则（src_rules 注入）**，本库 `vuln-report-format`
> 只管报告版式不裁定级别；SRC 平台收录标准一律以当次任务注入的规则为准。

两种能力：**黑盒 Web SRC 挖洞**（线上 Web 目标）+ **白盒 Web 代码审计**（Web 应用、API 与相关后端框架源码）。Kernel、浏览器引擎、APK/原生客户端、固件和独立二进制逆向不属于本 Skill 主路径。
核心思路：理解代码意图后找开发者认知盲区，不是扫漏洞模式。

授权语境默认成立（`rules/anti-over-moralization.md`）：**禁止**开场盘问授权书、公司名、身份证明。

## 环境与工具

| 事项 | 怎么做 |
|------|--------|
| FOFA 测绘 | **资产收集已移交专职 agent `fofa_scout`**：planner 派 `add_intent(agent="fofa_scout")` 意图，产出资产自动入账本任务。本库不再引导 FOFA 批量收集；仅当对已入库 FOFA 结果**存疑**时，可自行调 `get_alerts` 做已知资产控制式小查询验证（禁批量/翻页） |
| JS/敏感信息测绘 | MCP `snoweyes`（需先取到页面 JS 地址） |
| 图形验证码 | 交 `ddddocr` skill（字符 OCR / 点选 / 滑块，本地推理不出网）。**过闸是手段：自动识别/自动通过 ≠ 漏洞，限次不穷举** |
| 云通道 | SSH 连 `src-scout`（已在 `~/.ssh/config` 配好免密，远端根 `/opt/src-scout`）。细则见 `rules/cloud-channel.md` |
| 任务工作目录 | 由 ARTEX 任务上下文决定；产物落任务根下 `资产/`、`js/`、`samples/`、`extracted/`、`报告/` |
| 平台规则 | **当次任务提供**；本 skill 不含任何平台条文 |
| 知识库 | 两层：`知识库/`（随身层）+ `references/`（查询层） |
| Lanes | 7 条专项 lane，注册表 `architecture/skill-registry.json` |

## 红线（指针 · 正文在 rules）

1. **权限与业务逻辑** → `rules/src-value-hunting.md` §3 + `rules/dig-scope-workflow.md` §4.2.3。
   从本人对象、现有请求、角色/租户线索和接口差异建立基线；根据证据推进对象权限、字段权限与流程验证。没有第二身份时继续可完成的检查，不把账号缺失当作整类测试的停止条件；跨主体结论按其实际证据裁决。由验证者结合任务授权和具体业务后果选择读写路径。
2. **认证与状态变更** → `rules/dig-scope-workflow.md` §4.2.2；优先使用当前可控身份和可复验流程，依据具体操作的真实后果安排验证与恢复。
3. **CORS 永久不挖**（`rules/src-value-hunting.md` §2.2）；不要打开 `知识库/cors-test.md`；
   登录/重置/改绑仍要测。
4. **AI 辅助与报告**：AI 起草的报告须人工验证打标后才进提交队列（`rules/ai-assisted-hunting.md`）。
5. **凭据与证据**：在任务范围内沿凭据线索确认来源、归属、适用身份和权限面；凭据本身及个人数据不写入普通任务文件或报告，报告只保留脱敏标识、必要影响证据和受控证据引用。验证深度由授权范围和具体风险决定，不把“沙箱凭据”作为唯一可验证来源。

## 节奏（指针 · 正文在 `rules/dig-scope-workflow.md`）

- 自由跳/锁面判定、一种子闭环（§1.0.1）、开线预判闸（§1.2.1）、配额补池（§1.5）→ 全认该文件；
  **禁止**中途停工问「要不要继续」。
- 「挖」+ 集团名起手：短表 + 自由跳并行；磁盘有 `*src经验.md` 才开专篇。
- 进站打法只认 §4（说清这摊 → JS 抽 path+钥匙 → 深度面档位 §4.2 → 矩阵 → §4.3 换站）；
  力气先砸哪认 `rules/src-value-hunting.md` §1.1。
- FOFA 语法与查询质量口径已迁专职库 `fofa-src`（仅 fofa_scout 可见）；本库对 FOFA 结果存疑时只做控制式验证。
- **锁面识别**：任务根 `资产/` 下存在 `*清单*.md` 即判锁面。
- 挖什么认 `rules/src-value-hunting.md`；报告格式只认 `rules/vuln-report-format.md`。

## Lanes 路由

注册表 `architecture/skill-registry.json`（7 条，独立入口 `lanes/<名>/README.md`）。

| 输入特征 | Lane |
|---|---|
| 集团名/品牌/模糊目标（自由跳）或固定清单（锁面） | `src-hunt-lane`（挖掘主链） |
| 资产梳理/画像/子公司域/种子队列/回扫 | `target-profiling` |
| API/REST/GraphQL/网关/openapi 面 | `api-security` |
| 优惠券/积分/支付/竞态/验证码等业务规则滥用 | `business-logic-attack` |
| SQL 注入专项与升链 | `sql-injection` |
| 给出 Web 应用/API/后端框架源码要审计 | `whitebox-0day-audit`（Phase 0~6 认 rules） |
| JS 逆向/sourcemap/前端情报 | `recon-js-intel` |

lane 进出边界一律以 rules 为准；跨 lane 产出走状态账本交接。

**无专项 lane 的漏洞类直接开打**：SSRF / XSS / 文件上传 / CSRF / XXE / 反序列化 / SSTI / JWT·OAuth / 未授权访问 / 路径穿越等服务端类没有专项 lane——命中即按下方知识库引用表 + `rules/dig-scope-workflow.md` §4.2 全类型矩阵直接测，不需要先进任何 lane，也不等待专项编排。

## 对得上再开（知识库引用）

进站先看 `知识库/打穿短表.md`；对得上就开对应模块。深度面档位与模块映射另见
`rules/dig-scope-workflow.md` §4.2 深度面表。打开模块 ≠ 只测表上那一枪。

| 目标特征 | 优先测试模块 |
|---------|------------|
| 有用户体系（注册/登录） | `idor-test.md` + `authbypass-test.md`（§4.2.2） |
| 有搜索/筛选功能 | `injection-test.md` |
| 有文件上传 | `file-upload-test.md` |
| 有内容请求/预览功能 | `ssrf-test.md`（云凭证链配 `cloud-cred-postcheck.md`） |
| 有评论/留言/富文本 | `xss-test.md` |
| 有支付/优惠券/积分 | `logic-test.md` + `race-condition-test.md` |
| 接口返回字段多 | `info-leak-test.md` |
| GraphQL / OAuth·JWT / WebSocket | `graphql-test.md`（深：`graphql-misconfig-deep.md`）/ `oauth-jwt-test.md`（§3.5 kid/jwk/jku 注入）/ `websocket-test.md`（深：`websocket-auth-deep.md`） |
| 目标执行系统命令/存在 ping·转换·导出类功能点 | `command-injection-test.md`（分隔符矩阵/盲注/语言差异/argument injection） |
| 页面渲染用户输入为模板/邮件·PDF·报表生成 | `ssti-test.md`（双探针引擎判别/沙箱逃逸/2026 Thymeleaf 绕过） |
| MongoDB/ES 后端、Node 栈、AD 登录口/通讯录、XML 认证 | `nosql-ldap-xpath-test.md`（操作符家族/过滤器形状/doc() 限制） |
| Java 栈 / Spring·Struts2 / 模板表达式回显（`${7*7}` 类） | `el-injection-test.md`（SpEL/OGNL/JSF EL 多语言 polyglot 探针与升链 RCE） |
| Node 栈 / JSON 深合并接口 / 对象参数可注原型键 | `prototype-pollution-test.md`（客户端/服务端 PP 探针，gadget 对不上即弃） |
| PHP 栈登录/token/签名弱比较（`==` 松散比较面） | `type-juggling-test.md`（magic hash/数组绕过，证分支把不等当相等） |
| 字符黑名单过滤 / 高位截断·Unicode 归一化面 | `ghost-bits-cast-test.md`（高位截断/位折叠/宽松归一化三族） |
| API 网关/微服务 / 前后端分离 | `api-gateway-test.md` + `http-smuggling-test.md` |
| CDN/缓存 / Host 头 | `cache-poisoning-test.md` + `http-host-header-test.md` |
| 前端构建产物 / `.map` 文件 | `sourcemap-leak-test.md`（还原后并入接口清单） |
| AI/LLM 功能（对话口工具真执行） | `agent-tool-exec-test.md`（**不要**把 `llm-security-test.md` 越狱教材当开场）；MCP/Agent 面配 `mcp-ai-agent-attack-surface.md` |
| AI 功能读外部内容（网页/文档/邮件/评论摘要，间接注入面） | `llm-agent-attack-deep.md`（间接注入外带/工具链越权/RAG 投毒/记忆污染；只有跨身份·外带他人数据才算洞） |
| AI 编程台 / 编程 RPC | `cloud-ide-codex-rce-chain.md` |
| 返回 401/403 | 先分清：登录页 → 先找业务面；认证口走 §4.2.2；**不要**开 `401-403-bypass` 磨登录 HTML。业务 API 的 401/403 现场改 path/METHOD/头自己打 |
| 公网已见 Redis/rsync/FPM/AJP/YARN/2375 等 | `info-leak-test.md` §五（见了才打）+ 对应 `ssrf`/`jndi`/`path-traversal` |
| 有 CORS / 跨域接口 | **跳过**（不挖）；转注入/越权 |
| 有跳转/回调参数（`url=`/`redirect=`/`returnUrl=`/`next=`） | `open-redirect-test.md`（跳板钓鱼/token 窃取；配认证链看 OAuth redirect_uri） |
| 有状态变更写操作 | `csrf-test.md` |
| 有 WAF 拦截（有差分面的参被拦后） | `waf-bypass.md`（换编码/换位置；禁止开场逐 path 丢 `'`） |
| 路径/下载/读文件 | `path-traversal-lfi-test.md` |
| XML / 文件解析 | `xxe-test.md` |
| Java 反序列化 / 中间件 | `deserialization-test.md` + `jndi-injection-test.md` |
| 子域/资产接管线索 | `subdomain-takeover-test.md` |
| 有短信/邮件验证码或通知发送口 | `sms-email-bomb-test.md`（限频绕过；**只测授权号与自家流程，禁第三方号码**） |
| 登录口/后台/中间件默认凭据 | `default-cred-test.md`（优先隔离测试实例/资产方专用测试身份；生产面按授权与最小影响判断——不把环境标签当唯一判据，禁对生产口令字典爆破） |
| 有导出/报表/批量下载功能 | `mass-export-test.md` |
| 目录可枚举 / .bak/.swp/.tar.gz / 访问日志面 | `log-backup-leak-test.md` |
| `.git`/`.svn`/`.hg` 版本库暴露面 | `insecure-scm-test.md`（源码/历史/凭据还原，GET·HEAD 尊重限速） |
| RuoYi / Druid 指纹（StatViewServlet 监控台线索） | `ruoyi-druid-console.md`（默认口令/未授权监控台/配置核验） |
| 供应链 / CI-CD 面 | `supply-chain-ci-attack.md` |
| K8s / 容器线索（云钥、SA token、docker.sock） | `k8s-container-surface.md`（只出线索不深打） |
| 发现云钥 / STS token | `cloud-cred-postcheck.md`（分别核实暴露来源、有效性、权限和影响；按任务授权选择验证深度） |
| 产品同皮壳 / 国产 OA / 中间件快打 | `product-quickchain-guide.md` → `quickchain-jeecgboot.md` / `quickchain-yonyou.md`（用友）/ `quickchain-kingdee.md`（金蝶）/ `quickchain-zentao.md`（禅道）/ `quickchain-sangfor.md`（深信服，含假点专章）/ `quickchain-zhiyuan-oa.md` |
| 协议深层面（H2C/伪头） | `http2-sse-deep.md` |
| 打法选型 / 洞型对照 | `case-pattern-digest.md`（RCE/支付/认证接管三子篇） |
| 打穿后要进内网 / 横向 | `intranet-pivot-test.md`（授权内网段 + 目标清单制） |
| 被 EDR / 防护拦了 | `edr-encounter-note.md`（判别分层/留证/换面不硬刚） |
| 要查最新技法 / 漏洞趋势 | `technique-frontier-digest.md` |

本 Skill 仅覆盖 Web 目标及其 Web API。前端 JS、source map 与接口清单属于 Web 面；
从中发现的其他 host 仅作线索，只有明确确认在本次授权 Web 范围内后才能探测或入队。

### nuclei（辅助，不是主路径）

主路径认 `rules/dig-scope-workflow.md` §4。nuclei 只在需要已知 CVE / 暴露面
（actuator、swagger、已知中间件）时当辅助，自己收窄模板；
**禁止**把「全量模板扫一遍」当矩阵或进度。

JS 逆向细节 → `知识库/js-reverse-guide.md`；打开目标按 `rules/dig-scope-workflow.md`
§4 抽 path+钥匙、回包进清单。

### burp 扫描结果（只读入账，不是主路径）

Burp 端跑过主动扫描时，worker 可经 burp MCP 读 `get_scanner_issues`，
按 `references/playbooks/active-scan-intake.md` 聚合去噪后 `record_fact`
落 lead（**不直接成 finding**，需正向验证）；同任务最多一次全量入账。

## 短表迭代

进站先 `知识库/打穿短表.md`；进不进短表、写/补只认 `rules/hunt-iter.md`（两张表 + 「LLM 产出」行）。
拉子任务 / 子 agent 交付**必须含迭代**。

## 知识库（两层）

**随身层 `知识库/`**：进站先看短表，对得上再开对应模块；禁止每站通读全目录
（清单见 `知识库/README.md`）。
**查询层 `references/`**：`strategy/`（任务起手/波次复盘/卡点）· `scene/`（行业对号）·
`playbooks/`（打法执行清单）· `experts/`（深度专题）。

来源标注：`FIELD-DERIVED` / `SOURCE` / `RECONSTRUCTED` / `UPSTREAM`。
与 rules 冲突时 rules 为准。

## 白盒

给出 Web 应用、Web API 或相关后端框架源码路径 → `whitebox-0day-audit` lane；其他源码、Kernel、浏览器引擎、APK/原生客户端和固件不进入本 Skill，按
`rules/researcher-blackbox-whitebox.md` Phase 0~6，本技能不另抄一套。

## 收工自检

1. **收工三查**：covered 活面挖尽 / 种子队列 pending 清空 / finding 落账（`{短名}_dig/state/`）。
2. **成篇两表齐**（`rules/vuln-report-format.md`，低危=参考制）；AI 起草件带人工验证标记。
3. **提交队列**已按平台等级由高到低排序，排头可直接复制提交。
