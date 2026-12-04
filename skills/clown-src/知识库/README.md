# 知识库索引

实战方法论 / 测试清单 / 场景矩阵。与 `skills/clown-src/SKILL.md` 流程配合使用。

## 使用约定

- 进站先读 `打穿短表.md`；对得上再打开对应模块看细节。文件不长就整篇开；超长篇可先开点名节，不够就继续开。禁止每站通读本目录
- 磁盘有 `*src经验.md` 才开专篇，没有不算缺。开 `skills/clown-src/SKILL.md` 不会再带集团日记
- 短表和「注入/SSRF/XSS/RCE」都不是上限。本站过全类型矩阵；四件套打在有差分面上（防空窗），不是只测这四类，也不是每个 path 喷 `'`。有会话时越权/逻辑与四件套同硬（`dig-scope` §4.2.3）
- 方便和能力优先；省 token 是顺带，不挡开模块
- 短表点名的手法用标题搜。有指针的肥篇只留实战中文 + 指针段；禁开/几乎不交的篇已收成一行。手法行不删、算成不改矮。
- **「几乎不交」= 历史 SRC 平台低收录沉淀，不是永久禁令**：出现新证据、新平台口径变化、或目标特征明确命中该篇时，按短表三问正常开篇重测，不因这行字跳过。
- 篇内跳转已改成本目录真实文件（`idor-test.md` 一类）；不要再跟 `../xxx/SKILL.md`
- 与 `rules/` 冲突时 **以 rules 为准**（挖什么 `src-value`；CORS 不挖 `src-value-hunting` §2.2；写不写 `vuln-report-format`）
- **`cors-test.md` / `llm-security-test.md`：不挖/禁开越狱。** `401-403-bypass.md` 不磨登录 HTML。
- 正式 SRC 报告：`rules/vuln-report-format.md`

## 文件清单

| 文件 | 说明 |
|------|------|
| `打穿短表.md` | 挖洞手法索引（一行/指针；正文仍在各模块） |
| `401-403-bypass.md` | **禁开磨登录 HTML**；业务 API 401/403 现场枪速查（hack-skills 浓缩，2026-09） |
| `api-gateway-test.md` | API 网关 |
| `agent-tool-exec-test.md` | 对话口工具真执行（不是越狱、不是云 IDE RPC） |
| `app-client-test.md` | **归档（Web-only 范围外，不主动加载；SPEC Out-of-scope）**移动端接口（抓包入口/证书钉绕过思路/私有 API 面/版本对比降级） |
| `authbypass-test.md` | 认证绕过（未登录改密/IDaaS + 短表指针；英文字典已砍） |
| `cache-poisoning-test.md` | 缓存投毒/欺骗（原有+补充） |
| `clickjacking-test.md` | 缺头不写（已收成一行） |
| `cloud-ide-codex-rce-chain.md` | 云 IDE/Codex 系：弱口令→RPC RCE→集群/API Key 链（短表有指针） |
| `cors-test.md` | **不挖勿开**（已收成一行） |
| `crlf-injection-test.md` | 几乎不交（已收成一行） |
| `csp-bypass-test.md` | 几乎不交（已收成一行）；XSS 走 `xss-test.md` |
| `csrf-test.md` | 专题知识（hack-skills 导入或融合） |
| `command-injection-test.md` | 命令注入专篇（2026-11-14 研究蒸馏：分隔符矩阵含本机实测纠错/盲注 OOB/WAF 绕过/语言 sink 差异/假点） |
| `ssti-test.md` | SSTI 专篇（双探针引擎判别/各引擎 RCE 链/沙箱逃逸含 Thymeleaf CVE-2026-40478/数据面定级） |
| `nosql-ldap-xpath-test.md` | 三合一（Mongo 操作符+报错外带+Mongoose CVE/ES Painless 真相/LDAP 过滤器形状+服务端差异/XPath 布尔盲注+doc() 硬限制） |
| `csv-formula-injection-test.md` | 几乎不交（已收成一行） |
| `dangling-markup-test.md` | 几乎不交（已收成一行） |
| `default-cred-test.md` | 默认/弱口令（国产中间件与 OA 口径；字典源指 src-hunter；防爆破红线） |
| `dependency-confusion-test.md` | 几乎不交（已收成一行） |
| `deserialization-test.md` | 专题知识（hack-skills 导入或融合） |
| `dns-rebinding-test.md` | 几乎不交（已收成一行）；SSRF 走 `ssrf-test.md` |
| `el-injection-test.md` | 专题知识（hack-skills 导入或融合） |
| `email-header-injection-test.md` | 几乎不交（已收成一行） |
| `file-upload-test.md` | 文件上传（STS/列桶/分享鉴权等指针） |
| `ghost-bits-cast-test.md` | Ghost Bits 原理+常用字+公式；逐字节两套表已砍 |
| `graphql-test.md` | GraphQL（原有+补充） |
| `hpp-test.md` | 几乎不交（已收成一行） |
| `http-host-header-test.md` | 专题知识（hack-skills 导入或融合） |
| `http-smuggling-test.md` | 请求走私（原有+补充） |
| `http2-attacks-test.md` | 几乎不交（已收成一行）；走私走 `http-smuggling-test.md` |
| `idor-test.md` | 越权（中文主线 + 短表指针） |
| `info-leak-test.md` | 信息泄露 |
| `injection-test.md` | 注入（OR+total / 邮件订阅 iframe / SSTI 探测；英文百科已砍） |
| `insecure-scm-test.md` | 专题知识（hack-skills 导入或融合） |
| `jndi-injection-test.md` | 专题知识（hack-skills 导入或融合） |
| `js-reverse-guide.md` | JS 逆向 |
| `llm-security-test.md` | **禁开越狱教材**（已收成一行）；对话工具走 `agent-tool-exec-test.md` |
| `log-backup-leak-test.md` | 日志/备份/临时文件（.bak/.swp/rsync/FTP 匿名/日志泄 token） |
| `logic-test.md` | 业务逻辑（支付/流程 + 商家促销绑定 + hack-skills 差分补强 §六：改回包/退款比例/验证码流程枪/找回会话顶替等） |
| `mass-export-test.md` | 越权批量导出（租户过滤漏/报表无鉴权/分页上限绕过/N+1 判定） |
| `mini-program-test.md` | **归档（Web-only 范围外，不主动加载）**小程序（wxapkg 解包口径/硬编码 AppSecret/云开发越权/隐藏页） |
| `oauth-jwt-test.md` | OAuth/JWT/SAML/OIDC（原有+多源补充） |
| `open-redirect-test.md` | 专题知识（hack-skills 导入或融合） |
| `path-traversal-lfi-test.md` | 专题知识（hack-skills 导入或融合） |
| `prototype-pollution-test.md` | 专题知识（hack-skills 导入或融合） |
| `race-condition-test.md` | 竞态（原有+补充） |
| `recon-methodology.md` | 侦察方法论 |
| `ruoyi-druid-console.md` | RuoYi 系 Druid 运维监控台：指纹 → 默认口令单发 → 连接串/SQL 监控取证 |
| `sms-email-bomb-test.md` | 短信邮件轰炸频控缺失（仅授权号对自家流程；变体/跨口/语音绕过） |
| `sourcemap-leak-test.md` | SourceMap 泄露（.map 文件 → 原码/接口/密钥还原） |
| `ssrf-test.md` | SSRF（IMDS 路径差 / GOPROXY / 对象存储回源） |
| `subdomain-takeover-test.md` | 专题知识（hack-skills 导入或融合） |
| `type-juggling-test.md` | 专题知识（hack-skills 导入或融合） |
| `waf-bypass.md` | WAF 绕过（hack-skills 全量，含厂商矩阵；2026-09 核对零差分） |
| `websocket-test.md` | WebSocket（原有+补充） |
| `xslt-injection-test.md` | 几乎不交（已收成一行） |
| `xss-test.md` | XSS（中文开场 + 冷门事件 + XSS→RCE / 自定义协议） |
| `xxe-test.md` | 专题知识（hack-skills 导入或融合） |
| `intranet-pivot-test.md` | 红线域：内网/AD 横向边界与接线（2026-10-01 扩建） |
| `edr-encounter-note.md` | 红线域：被 EDR/防护拦的判别与处置 |
| `binary-scope.md` | 红线域：pwn/固件/内存破坏面边界 |
| `social-eng-scope.md` | 红线域：社工/钓鱼授权演练边界 |
| `wireless-scope.md` | 红线域：无线/物理现场边界 |
| `browser-extension-test.md` | **归档（Web-only 范围外，不主动加载）**浏览器扩展蓝海面（7 枪） |
| `desktop-client-test.md` | **归档（Web-only 范围外，不主动加载）**Electron/CEF 桌面客户端面（6 枪） |
| `cloud-cred-postcheck.md` | 云钥/STS 获得后判别与延伸边界 |
| `supply-chain-ci-attack.md` | 供应链/CI-CD 攻击面（外脑 2026 技法） |
| `k8s-container-surface.md` | K8s/容器线索面（发现与判定） |
| `mcp-ai-agent-attack-surface.md` | MCP/AI Agent 攻击面（含本项目自查节） |
| `technique-frontier-digest.md` | 2025-2026 前沿技法摘要 + 仓库清单 |
| `http2-sse-deep.md` | 协议深层：H2C/伪头/SSE（与 http2-attacks-test 互补） |
| `graphql-misconfig-deep.md` | 协议深层：GraphQL 深层误配（与 graphql-test 互补） |
| `websocket-auth-deep.md` | 协议深层：WS 认证面（与 websocket-test 互补） |
| `product-quickchain-guide.md` | 产品指纹→1day 快打链量产模板 |
| `quickchain-yonyou.md` | 快打链产品篇：用友 NC/NCC/U8C/BIP/T+（2026-11-14 外部研究，含 2025 QVD 链与注入兜底面） |
| `quickchain-kingdee.md` | 快打链产品篇：金蝶 EAS/云星空 .kdsvc/Apusic（含 build 区间与 IIOP） |
| `quickchain-zentao.md` | 快打链产品篇：禅道（15263 标准链/注入三档/补丁线速查） |
| `quickchain-sangfor.md` | 快打链产品篇：深信服 AF/SSL VPN/EDR/OSM（含假点专章） |
| `quickchain-jeecgboot.md` | 快打链产品篇：JeecgBoot |
| `quickchain-zhiyuan-oa.md` | 快打链产品篇：致远 OA |
| `case-pattern-digest.md` | H1 案例模式库主篇（TOP8 洞型） |
| `case-pattern-rce-family.md` | 案例模式子篇：RCE 家族 |
| `case-pattern-payment-logic.md` | 案例模式子篇：逻辑/支付 |
| `case-pattern-auth-takeover.md` | 案例模式子篇：认证接管 |
| `排障特征库.md` | 排障特征库（错误特征→诊断→修复，遇错自查；3.0 自 runtime 陷阱库改写成知识文体） |
| `README.md` | 本索引（文件清单 + 使用约定） |
| `llm-agent-attack-deep.md` | LLM/Agent 攻击面深化：间接注入外带/工具链越权/RAG 投毒/记忆污染四摊（与 agent-tool-exec-test 互补；判据=跨身份影响，越狱=假点；2026-11-10 新增） |
| `false-positive-cases.md` | 假点案例库：资产探测/Web/业务逻辑/LLM/流程五类假阳性模式与一发判别（上报前对照；2026-11-10 新增） |
| `attack-surface-2025-2026.md` | 2025-2026 攻击面增刊（外查实录）：走私新世代/Golden SAML/cookie 前缀绕过/ORM Leaking/IngressNightmare/AI-MCP 生态面/SVG 绕过——全部可溯源，文末带目标特征→打法映射（2026-11-10 新增） |
| `case-patterns-2025-2026.md` | 真实案例模式 2025-2026（外查实录）：jeecg 全家桶/EDUSRC 支付五式/OSS 四连/白盒链/资产测绘方法论/H1 模式组——打法链级+收录边界（2026-11-10 新增） |

**2026-11-14 校准（round16）**：本目录实测 **90 个知识文件 + 本 README = 91 个 md**（round16 新增：快打链 4 篇——用友/金蝶/禅道/深信服；注入专篇 3 篇——命令注入/SSTI/NoSQL-LDAP-XPath），上方清单已全量在列。**归档口径**：`app-client-test / mini-program-test / browser-extension-test / desktop-client-test` 4 篇属 Web-only 范围外（SPEC Out-of-scope），标注归档、不主动加载；`cors-test.md` 永久不挖（用户裁决）、`llm-security-test.md` 禁开越狱教材。SRC 报告版式不在本库：见 `rules/vuln-report-format.md`。定级只认 format，本库不定级。
