# 技法前沿摘要（2025-2026 外脑情报，增量不搬运）

> **来源三标**：SOURCE（外脑公开来源，条目内逐条标 URL+日期，只登记不搬运正文）｜FIELD-DERIVED（战术摘要为项目沉淀）｜混合处分别标。
>
> 总源（条目明细见各节内联标注）：
> SOURCE: https://portswigger.net/research/top-10-web-hacking-techniques-of-2025 （PortSwigger 第 19 届年度 Top10，2026-01 发布，引用/登记）
> SOURCE: https://portswigger.net/research （研究索引，2026-10-01 取）
> SOURCE: https://www.hackerone.com/report/hacker-powered-security （HackerOne 2025 年度报告页，引用/登记）
> SOURCE: https://api.github.com/ （仓库元数据/星标/license 于 2026-10-01 取）
> SOURCE: https://www.anquanke.com/post/id/316072 （安全客：AI 让漏洞工业化生产，引用/登记）
> FIELD-DERIVED: §1 判读、§5 战术摘要与本库指针。
>
> 本篇是**摘要+索引**：每条只留「是什么、值多少、去哪看」。细节不搬（防供应链风险+防抄袭），落到打点时开原始来源。本库已有专篇的面只做指针，不重复。

---

## 一句话

**2025-2026 的高产洞型在三处：AI 面（提示注入/agent）、越权与业务逻辑、以及「解析差异」这个万金油——HTTP 流、XML、ORM、Unicode、缓存键，谁跟谁理解不一致谁就有洞。新技法看着吓人，落点还是老四件套的差分面。**

---

## 一、SRC / 赏金趋势（2025 报告口径）

SOURCE: https://www.hackerone.com/report/hacker-powered-security （2025 年度）

| 趋势 | 数字 | 一句话判读（FIELD-DERIVED） |
|------|------|--------------------------|
| AI 漏洞报告 | 同比 +210% | AI 面从「尝鲜」变「常产」；但**越狱类默认不写**的口径不变（`llm-security-test.md`），值钱的是工具/数据/SSRF 闭环 |
| 提示注入 | +540%，最快增长向量 | 与 `mcp-ai-agent-attack-surface.md` 的工具链传导同一根线 |
| AI 进 scope 的项目 | +270%；72% 客户表示担忧（2024 是 48%） | 平台口径在放，SRC 战线跟着平台 scope 走 |
| 越权/IDOR/访问控制 | 上升 | 与本库判断一致：有会话时越权/逻辑与四件套同硬（`rules/dig-scope-workflow.md` §4.2.3） |
| XSS/SQLi 等商品化 | 下降 | 不是不用打，是**单报价值降**——链到越权/数据才肥 |
| AI vs 人 | 58% 研究员说 AI 漏业务逻辑/链式利用；仅 12% 认为 AI 能替代 | 链式与业务逻辑还是人的主场 |
| 总盘 | 58 万+ 有效漏洞 / 年度 $81M 赏金 / 1,950 个企业项目 | 别只看单洞，看「链到数据」的均价 |

补充判读（SOURCE: https://www.anquanke.com/post/id/316072 ，2026）：AI 把漏洞经验「复制粘贴」，低危/重复洞产量工业化——**平台会更卷基础洞，独家链路与新面才是溢价点**。

---

## 二、2025 年度 Top10 web hacking techniques（19 届）

SOURCE: https://portswigger.net/research/top-10-web-hacking-techniques-of-2025 （发布于 2026-01；条目日期为原文/演示日期）

| # | 技法 | 谁 | 一句话 | 来源 URL / 日期 |
|---|------|----|--------|----------------|
| 1 | Successful Errors：盲 SSTI/代码注入新技 | Vladislav Korchagin | 报错信道当 oracle + polyglot 探测，「SSTI 新纪元」 | https://github.com/vladko312 （2025） |
| 2 | ORM Leaking More Than You Joined For | Alex Brown (Elttam) | 框架 ORM 特性从搜索/筛选参里出数据 | https://www.elttam.com/blog/leaking-more-than-you-joined-for/ （2025） |
| 3 | HTTP 重定向环做盲 SSRF oracle | @shubs | 盲 SSRF 可观测化：重定向环响应差异 | https://slcyber.io/research-center/novel-ssrf-technique-involving-http-redirect-loops/ （2025） |
| 4 | Unicode 归一化利用 | Ryan & Isabella Barnett | 归一化差异实战化（含 ActiveScan++ 工具更新） | https://www.youtube.com/watch?v=ETB2w-f3pM4 （2025） |
| 5 | SOAPwn | Piotr Bazydło (watchTowr) | 老 .NET WSDL/HTTP 代理面跨产品堆到 RCE | https://watchtowr.com/wp-content/uploads/SOAPwnwatchtowr_soappwn-research-whitepaper_10-12-2025.pdf （2025-10-12） |
| 6 | Cross-Site ETag Length Leak | Takeshi Kaneko | ETag 泄响应长度的跨域 oracle，比 origin-leak 难修 | https://blog.arkark.dev/2025/12/26/etag-length-leak （2025-12-26） |
| 7 | Next.js、缓存与链：stale elixir | Rachid Allam | 读源码挖出内部缓存投毒+链 | https://zhero-web-sec.github.io/research-and-things/nextjs-cache-and-chains-the-stale-elixir （2025） |
| 8 | XSS-Leak：跨域重定向泄露 | Salvatore Abello | 用 Chrome 连接池优先级当 oracle 泄重定向主机名 | https://blog.babelo.xyz/posts/cross-site-subdomain-leak/ （2025） |
| 9 | Playing with HTTP/2 CONNECT | @flomb | HTTP/2 CONNECT 做内网端口扫描；老洞在新协议栈复活 | https://blog.flomb.net/posts/http2connect/ （2025） |
| 10 | Parser Differentials：解释差异即漏洞 | @joernchen | 跨语言/框架的解析差异案例合集 | https://www.youtube.com/watch?v=Dq_KVLXzxH8 （2025） |

入围但主理人自弃（也是本年重要工作）：James Kettle《HTTP/1.1 Must Die》（2025，https://portswigger.net/research ）——HTTP/1.1 存活本身就是 desync 之源。

---

## 三、新型绕过技法（2025-2026 公开）

### 3.1 CRLF 驱动的 desync（2026-08，最新的一枪）

SOURCE: https://portswigger.net/research/crlf-powered-desync-attacks （PortSwigger，2026-08-05，BHUSA/DEFCON）

- **新在哪**：不靠前后端解析分歧，把**一个头注入**直接升成 CL.TE / 0.CL desync；`$uri`/`$document_uri` 进 `proxy_pass`/`return` 的 Nginx（含 OpenResty/Tengine）会把 `%0d%0a` 解码成真换行。
- **认**：路径里编码 CRLF 能改变上游请求结构；探针出 505/501/417（Expect 头）就是面。
- **打点提示**：HEAD+Range 组合当 gadget、`Expect: 100-continue` 套隧道、双 CRLF 拆请求做响应队列投毒；浏览器 `fetch`/导航就触发，能自我复制成 worm。
- **本库指针**：走私与缓存的基础打法在 `http-smuggling-test.md` / `cache-poisoning-test.md`，本条只补「头注入升 desync + Nginx 变量配置」这个新入口。
- **修**：Nginx 变量别进 `proxy_pass`/`return`；正则变量排掉空白；上游开 HTTP/2。

### 3.2 SAML 新绕过（The Fragile Lock，2025-12）

SOURCE: https://portswigger.net/research/the-fragile-lock （PortSwigger，Black Hat EU 2025，2025-12-10）

- 三类新绕过：**属性污染**（`ID` vs `samlp:ID` 同名属性歧义）、**命名空间混淆**（REXML 把 `xmlns` 当普通属性，签名 XPath 对不上）、**Void Canonicalization**（相对 URI 触发规范化失败被当空串——**空串签名预计算 = 万能签**「Golden SAML Response」）。
- 影响面：ruby-saml <1.18.0、php-saml、xmlseclibs <3.1.4、GitLab EE 17.8.4（CVE-2025-66568/66567）。签的材料可复用：签名 metadata、错误响应、WS-Fed metadata。
- **本库指针**：认证面基础走 `authbypass-test.md` / `oauth-jwt-test.md`；SAML 一句话记住「双解析器架构 + `//ds:Signature` 太宽 + 规范化失败不 fail-secure = 脆」。

### 3.3 HTTP/2 面（老洞新栈）

- HTTP/2 CONNECT 当内网端口扫描 oracle（SOURCE: Top10 #9，https://blog.flomb.net/posts/http2connect/ ，2025）。
- HTTP/2→HTTP/1.1 转换处是 desync 富矿（CRLF 那篇案例含支付商/CDN/TikTok 域，2026-08）。
- HTTP/3 进 Burp（2026-09-23，https://portswigger.net/research ）：抓包面扩到 QUIC，字典战升级。
- 本库指针：`http2-attacks-test.md`（骨架）+ `http-smuggling-test.md`。

### 3.4 缓存键混淆 / 缓存投毒新案例

- Next.js「stale elixir」：内部缓存投毒+链（SOURCE: Top10 #7，2025）——缓存键里**后端才看的内部态**没进键，就是键混淆。
- `CDN-Cache-Control: private="Location"` 剥 Location → 重定向上 XSS（CRLF 那篇附赠，2026-08）。
- 本库指针：打法大全在 `cache-poisoning-test.md`（不重复），新案例只当指纹补。

### 3.5 鉴权框架新误配

- SAML 双解析器/规范化（§3.2）；邮件解析差异叠加（Splitting the Email Atom 影子）→ 帐号面绕过。
- 供应链侧「trusted publishing 把根信任挪进 CI」（`supply-chain-ci-attack.md` §2.2）——**鉴权误配的新家在 CI**。
- Starlette HTTP 请求走私进 CISA KEV（2026-09，SOURCE: https://www.anquanke.com/post/id/316075 ）——框架级走私在野。
- 本库指针：`oauth-jwt-test.md` / `authbypass-test.md`。

### 3.6 其他值得记一嘴的

- **ORM 泄露**（Top10 #2）：搜索/筛选参带出 join 之外的字段——跟 `idor-test.md` 列表面一起看。
- **盲 SSRF 重定向环 oracle**（Top10 #3）：盲打不再瞎猜，`ssrf-test.md` 的新探针。
- **Unicode 归一化**（Top10 #4）：绕匹配的经典新装，配合 `waf-bypass.md` 的换编码思路。
- **CSS 邮件炸弹**（2026-08-06）与 **AI 做出新漏洞研究（HTTP Terminator）**（2026-08-05，均 https://portswigger.net/research ）：一个是客户端 DoS 面，一个是「AI 挖新洞」的实证。

---

## 四、GitHub 高质量安全知识仓库清单（列名不搬内容）

元数据（星标/license）2026-10-01 经 api.github.com 取；**只登记，内容开原仓看**。license 为仓库声明，再分发前自查条款。

| 仓库 | 一句话价值 | license |
|------|-----------|---------|
| https://github.com/trimstray/the-book-of-secret-knowledge | 速查表/工具/一行命令总集，日常第一站 | MIT |
| https://github.com/Hack-with-Github/Awesome-Hacking | 攻防资源总索引 | CC0-1.0 |
| https://github.com/swisskyrepo/PayloadsAllTheThings | 漏洞类型 payload/绕过大全 | MIT |
| https://github.com/danielmiessler/SecLists | 字典/Fuzzing 清单 | MIT |
| https://github.com/OWASP/CheatSheetSeries | 各主题安全速查（ASVS 伴读） | CC-BY-SA-4.0 |
| https://github.com/OWASP/wstg | Web 安全测试方法论基线 | CC-BY-SA-4.0 |
| https://github.com/projectdiscovery/nuclei-templates | 漏洞模板库（看新洞怎么写检测） | MIT |
| https://github.com/google/security-research | 谷歌安全研究 PoC/公告集 | Apache-2.0 |
| https://github.com/HackTricks-wiki/hacktricks | 渗透技法百科（云/内网/web） | 见仓库声明 |
| https://github.com/visma-prodsec/confused | 依赖混淆多包管理器检查 | MIT |
| https://github.com/doyensec/confuser | 依赖混淆测试工具 | 见仓库声明 |
| https://github.com/Checkmarx/dustilock | 依赖混淆候选识别 | Apache-2.0 |
| https://github.com/schibsted/artishock | Artifactory 依赖混淆调查 | Apache-2.0 |
| https://github.com/Puliczek/awesome-mcp-security | MCP 安全事件/论文/工具索引（本篇 §二、§五素材源） | 见仓库声明 |
| https://github.com/slowmist/MCP-Security-Checklist | MCP 安全清单（自查节用） | MIT |
| https://github.com/slowmist/MasterMCP | MCP 攻击演示分类（投毒/JSON注入/函数覆盖/跨MCP） | MIT |
| https://github.com/Tencent/AI-Infra-Guard | AI 基础设施漏洞评估工具 | Apache-2.0 |
| https://github.com/trailofbits/mcp-context-protector | MCP 上下文安全护栏 | Apache-2.0 |
| https://github.com/makalin/SecureMCP | MCP 安全审计（OAuth 泄露/工具投毒/流氓 server） | MIT |
| https://github.com/kapilduraphe/mcp-watch | MCP server 漏扫 | MIT |
| https://github.com/praetorian-inc/MCPHammer | MCP 安全测试框架 | Apache-2.0 |
| https://github.com/Teycir/Mcpwn | MCP 自动扫描（RCE/穿越/注入） | MIT |
| https://github.com/LLMSecurity/awesome-agent-skills-security | agent skills 攻防资源清单 | 见仓库声明 |
| https://github.com/Threekiii/Awesome-Redteam | 红队知识库（中文） | 见仓库声明 |
| https://github.com/netlas-io/netlas-cookbook | 网络资产测绘用法 | CC0-1.0 |

---

## 五、战术摘要（FIELD-DERIVED，一句话级）

1. **差分是万金油**：Top10 十条里六条本质是「两边理解不一致」（ORM、Unicode、Etag、HTTP/2 CONNECT、parser differentials、缓存键）——打点先找「同一输入两个解释」。
2. **头注入别降级**：CRLF 一枪能升 desync + worm（2026-08 实证），`http-smuggling-test.md` 的新入口。
3. **AI 面按 `mcp-ai-agent-attack-surface.md` 打闭环**，越狱照旧不开（`llm-security-test.md`）。
4. **新协议栈=老洞复活**：HTTP/2、HTTP/3、trusted publishing、MCP——每换一次栈，走私/混淆/信任面重开一局。
5. 趋势数据看 §1，判断归自己；写不写只认 `rules/vuln-report-format.md`，挖什么只认 `rules/src-value-hunting.md`。
