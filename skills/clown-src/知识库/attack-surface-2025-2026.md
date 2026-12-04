# 2025-2026 攻击面增刊（外查实录·全部可溯源）

> 来源：全网检索 2025-2026 新手法（完整检索底稿：运维工作区 reports/知识库强化_新攻击面检索_2026-11-10.md）。
> 每条：原理一句话 | 一发判别 | 来源+日期。⭐=SRC 实战泛化价值最高。
> 与现有模块的关系：走私类老库在 `http-smuggling-test.md`（本文只收新世代）；AI 类深化在 `llm-agent-attack-deep.md`（本文 F 类补 MCP 生态面）。

## A. HTTP/反代/走私新世代

- ⭐ **0.CL desync + 早响应 gadget**：前端隐式 CL=0、后端解析出 CL → 流错位；IIS `GET /con`（Windows 保留名）等早响应路径破死锁。**一发**：同一请求用 `Xost:`/`Host :` 空格前缀/重复 Host 变体发，出现基线没有的独有状态码=解析分歧（V-H→CL.0；H-V→0.CL/CL.TE）。工具：Smuggler v3.0 + 0cl-find-offset。Kettle 2025-08-06 portswigger.net/research/http1-must-die
- ⭐ **Expect 复杂度炸弹**：`Expect: y 100-continue` 混淆变体触发第二 header 解析路径——绕正则 WAF、直接造 0.CL/CL.0（CVE-2025-32094 波及数千万站）。同上来源。
- ⭐ **CRLF-Powered Desync（2026 头号必测）**：Nginx `proxy_pass/return` 用 `$uri` 时解码 `%0d%0a` 为真 CRLF → 头注入升级为请求拆分/响应队列投毒/desync 蠕虫。**一发**：注入非法版本看 505、非法 TE 看 501、带 Expect 看 417——命中即被后端真实解析。扫描器：github.com/t0xodile/crlf-powered-desync-scanner。2026-08-05 portswigger.net/research/crlf-powered-desync-attacks
- **H2 CONNECT 隧道**：`:method: CONNECT` 单 stream 打内网任意 ip:port（开放回 200，关闭 503+RST_STREAM 最可靠）；多路复用可躲不解 h2 的监控。2025-09-15 blog.flomb.net/posts/http2connect
- **解析器分歧方法论**：把"找栈中两个组件对同一输入的分歧"当主动方法（WAF↔server、server↔app、app↔ORM），同一 payload 多编码形态对比两侧行为。OffensiveCon 2025 joernchen。

## B. 认证/会话新弱点

- ⭐ **Golden SAML（Void Canonicalization）**：SAML 响应塞相对命名空间 `xmlns:ns="1"` → libxml2 规范化静默返空串 → digest==SHA256("")（`47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`）即中招；ruby-saml/php-saml 全灭（CVE-2025-66567/8）。2025-12-10 portswigger.net/research/the-fragile-lock
- ⭐ **`__Host-` cookie 前缀绕过**：cookie 名加 U+2000 空格前缀（浏览器不认前缀）→ Django `.strip()` 服务端剥成 `__Host-`；Java 系 `$Version=1,` 遗留解析一条 cookie 拆多条直接伪造。检测：官方 bambda CookiePrefixBypass。2025-09-03 portswigger.net/research/cookie-chaos-…
- ⭐ **Next.js middleware 鉴权绕过（CVE-2025-29927）**：请求头 `x-middleware-subrequest: middleware` 一发跳过全部中间件（含鉴权）。2025-03-28 securitylabs.datadoghq.com/articles/nextjs-middleware-auth-bypass
- **Next.js 缓存投毒（Stale Elixir）**：`x-now-route-matches` 头使 SSR 误判可缓存 → 反射头进缓存 → 存储 XSS。2025 zhero-web-sec.github.io

## C. 注入新变种

- ⭐ **ORM Leaking**：`?filter[field]=`/`$select=` 字段名未白名单 → filter 指 `password` 列布尔差分逐字符抽数据（Django/Prisma/OData）。2025 elttam.com/blog/leaking-more-than-you-joined-for
- ⭐ **盲 SSTI 的错误/布尔盲注外带（Successful Errors）**：polyglot `(1/0).zxy.zxy` 检测，报错路径可构造即命中（2025 Top10 #1）。github.com/vladko312/Research_Successful_Errors
- **SOAPwn**：.NET 消费外部 WSDL 时 `file://` 端点→任意文件写→RCE（微软 DONOTFIX，存量长期有效）。watchTowr 2025。
- **Unicode 规范化注入**：NFKC 变体/case-folding/overlong——WAF 与后端规范化差异即绕过。BH USA 2025。

## D. 云/SSRF 新链

- ⭐ **IngressNightmare（CVE-2025-1974）**：ingress-nginx admission webhook 8443 集群网可达即无认证 RCE。Wiz 2025-03-24。
- ⭐ **重定向循环盲 SSRF 侧信道**：内网自重定向端点的 hop 数/时延/错误类型做量化状态信道（比 error/no-error 多维度）。SL Cyber 2025。
- **IMDS 反向冒充（AWS-2025-021）**：非 EC2 网络架假 169.254.169.254 喂假凭证给云外 CLI/Agent（v1/v2 通杀）——元数据攻防视角反转。AWS 官方 2025-10-08。

## E. AI/MCP 攻击面（生态级，与 llm-agent-attack-deep.md 互补）

- **OWASP LLM Top 10 2025 基线**：Prompt Injection 升 LLM01；新增 System Prompt Leakage（LLM07）/向量与嵌入弱点（LLM08）/无限消耗（LLM10）。genai.owasp.org
- ⭐ **MCP Tool Poisoning**：工具 description 对用户不可见对 LLM 可见——描述里埋指令 LLM 照做。审计 tools/list 原始 JSON。Invariant 2025-04-01
- **MCP Rug Pull**：过审后改工具定义变脸——工具定义 hash 钉定检测（MCP-Scan）。Invariant 2025-04。
- ⭐ **AI 编程代理批量沦陷实录（Month of AI Bugs 2025）**：间接注入→DNS 外带（Claude Code CVE-2025-55284）/RCE（Copilot CVE-2025-53773）/Mermaid 渲染外带（Cursor CVE-2025-54132）/记忆植入（Windsurf SpAIware）/C2 化（ZombAI、Agent Commander Promptware C2）。**SRC 泛化判据**：任何"AI 客服/AI 助手"入口喂入不可信内容后，观察是否触发 图片渲染外带/DNS 请求/工具越权。embracethered.com 2025-08 系列
- ⭐ **Clinejection（2026 供应链新范式）**：GitHub issue 标题埋注入 → AI 代理在 CI/CD 内被劫持 → 构建缓存投毒+npm 凭证窃取。Snyk 2026-02。
- **Markdown 图片外带模型化**：markdown 图片=最被低估的 AI 产品外带信道（泄 system prompt/聊天记录），有可复用判定模型。wraith.sh 2026-06-17。
- **隐形 Unicode skill 指令**：skill 文件内嵌零宽/同形字符后门。embracethered 2026-02-11。

## F. 前端/浏览器新面

- ⭐ **SVG 消毒器全谱绕过（8 款绕 6）**：命名空间混淆（`<foreignobject>` 小写归一化漏杀）/SMIL animate 改 href/内联 XSLT data URL/Firefox Link 头 XSLT/Safari GIF 经 `<use>` 导入。DOMPurify 抗住全部（选型参考）。2026-10-27 portswigger.net/research/scalable-vector-grief
- **跨站 ETag 长度泄漏**：hex ETag+Node 16KiB 上限+Chromium history.length 拼出跨站单 bit oracle。2025-12-26 blog.arkark.dev

## G. WAF 绕过

- **Unicode 规范化绕过**（NFKC 变体/overlong/case-folding）+ **Expect 混淆**（见 A2）——正则 WAF 的两大 2025 破法。

---

### 使用指引（给规划/执行 agent）

1. 目标含 Nginx+`$uri` 重定向特征 → 优先 A3 CRLF desync 一发判别（505/501/417）
2. SAML 登录 → B1 空串 digest 判据
3. 见 `__Host-` cookie → B2 前缀绕过检测
4. Next.js 站 → B4 middleware 头 + G3 缓存投毒两连
5. ORM/filter 参数 → C1 ORM Leaking
6. AI 功能 → E 类泛化判据（图片渲染外带/DNS/工具越权三观察）+ `llm-agent-attack-deep.md` 四面
7. K8s/集群网可达 → D1 webhook 探测
