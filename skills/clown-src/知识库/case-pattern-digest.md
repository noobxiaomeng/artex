> SOURCE: src-hunter 案例库（H1 公开披露）
> 写不写只认 `rules/vuln-report-format.md`；挖不挖看 `rules/src-value-hunting.md`；动手边界看 `rules/dig-scope-workflow.md`。本篇是**案例模式库**（模式→判定→假点→升链），测法仍在本目录各 `*-test.md`，不重复展开。
> 口径：上游 `h1-reports/`（2887 份 H1 High/Critical 已披露报告原始数据）**不落本机**；本篇提炼自 src-hunter playbooks 内嵌 2,656 份 H1 案例引用 + WooYun 统计残余（22,132（分项求和 21,291，差 841 属未归类/其它） 样本 16 类占比表、27,732 SQLi / 8,292 逻辑 / 7,532 XSS / 7,337 信息泄露归类）。案例指纹全部脱敏——无真实域名/公司名，只留案例编号可回溯。升链只写思路，不写利用细节。
> 大头三篇已拆出：`case-pattern-rce-family.md`（RCE 家族）、`case-pattern-payment-logic.md`（逻辑/支付）、`case-pattern-auth-takeover.md`（认证接管）。行内编号 `H1-xxxxxx` = hackerone.com/reports/xxxxxx；`wooyun-xxxx-xxxxxx` = WooYun 档案号。

# 公开案例模式提炼 · 总表 + TOP 洞型

## 一、洞型分布（双口径）

### 1.1 H1 口径：2,656 份内嵌案例按洞型

> 2,887 份 = 上游全量；2,656 份 = 19 个 playbook 内嵌引用合计（92%）。差额 231 份未被收录/未归类，不计入下表。

| 洞型 | H1 份数 | 占比 | 命中 weakness 头名 | 精写位置 |
|------|------:|------:|------|------|
| 任意 X 越权 / IDOR | 465 | 17.5% | Improper Access Control 203 / PrivEsc 122 / IDOR 97 | 本篇 §2.1 |
| RCE（命令/反序列化/表达式/框架） | 385 | 14.5% | Code Injection 138 / Cmd Injection 144 / 反序列化 33 / XXE 22 | `case-pattern-rce-family.md` |
| XSS | 335 | 12.6% | Stored 166 / Generic 74 / Reflected 51 / DOM 29 | 本篇 §2.3 |
| 信息泄露 | 319 | 12.0% | Information Disclosure 207 / 明文存储 22+22 / 隐私 15 | 本篇 §2.2 |
| 认证接管（OAuth/SAML/JWT/重置） | 240 | 9.0% | Improper Authentication 123 / 密码学 18+12 | `case-pattern-auth-takeover.md` |
| 逻辑 / 支付 | 234 | 8.8% | Business Logic 64 / CSRF 59 / MAID 9 | `case-pattern-payment-logic.md` |
| 路径遍历 / LFI / 删 | 163 | 6.1% | Path Traversal 144+5+2 | 本篇 §2.6 |
| SQLi（含 XML/LDAP 尾巴） | 147 | 5.5% | SQL Injection 140 / Blind 1 / XML 2 / LDAP 2 | 本篇 §2.4 |
| DoS | 138 | 5.2% | 资源放大类 | 本篇 §3 短条 |
| SSRF / Host 头 / 缓存 | 108 | 4.1% | SSRF 93 | 本篇 §2.5 |
| 未授权访问 / 配置暴露 | 46 | 1.7% | Misconfiguration 18 / 硬编码凭据 6+1 | 本篇 §2.7 |
| HTTP 走私 / CRLF | 38 | 1.4% | 请求解析不一致 | 本篇 §3 短条 |
| API 面（BOLA/批量赋值/速率） | 15 | 0.6% | Improper Access Control 子集 | 本篇 §3 短条 |
| 文件上传 | 8 | 0.3% | 校验+解析双层 | 本篇 §3 短条 |
| 移动端 | 8 | 0.3% | 导出组件/Intent/WebView | 本篇 §3 短条 |
| 竞态 | 5 | 0.2% | TOCTOU 3 / Race 1（README 记 5、篇内记 4） | 本篇 §2.8 |
| LLM 提示注入 | 1 | 0.04% | — | 本篇 §3 短条 |
| GraphQL | 1 | 0.04% | — | 本篇 §3 短条 |

### 1.2 WooYun 口径：22,132（分项求和 21,291，差 841 属未归类/其它） 样本 16 类「挖到即高危」占比

> 与 1.1 互补：1.1 是"披露报告里哪类多"，本表是"动手挖到 == High/Critical 的概率"（src-hunter methodology/05 同源）。高危 = 平台/委员会评定 high 或 critical。

| 排名 | 类别 | 案例数 | 高危占比 | 黑盒探测代价 |
|---:|------|------:|------:|------|
| 1 | 密码重置 | 777 | **88.0%** | 中（走完流程比对响应） |
| 2 | 任意账号 / 任意登录 | 220 | **86.4%** | 低（登录接口是否要 password） |
| 3 | 提现 | 59 | 83.1% | 高（测试账号 + 风控边缘） |
| 4 | 金额篡改 | 176 | 83.0% | 低（改 `amount=0.01` 即知） |
| 5 | 余额篡改 | 113 | 77.9% | 中（要懂账本/积分模型） |
| 6 | 任意用户注册 | 24 | 75.0% | 低 |
| 7 | 逻辑漏洞（综合） | 266 | 74.8% | 中 |
| 8 | 订单篡改 | 1,227 | 74.2% | 中 |
| 9 | 价格篡改 | 70 | 74.3% | 低 |
| 10 | 配置不当 | 1,796 | 72.6% | 低（端口扫 + 默认凭据） |
| 11 | 任意操作 | 40 | 72.5% | 中 |
| 12 | 支付绕过 | 1,056 | 68.7% | 中 |
| 13 | 设计缺陷 | 1,391 | 65.3% | 高 |
| 14 | 信息泄露 | 4,858 | 64.7% | 低（路径字典 + Wayback） |
| 15 | 越权（IDOR 横纵） | 1,705 | 62.3% | 低（双账号比对） |
| 16 | 弱口令 | 7,513 | 58.2% | 低（限速内爆破） |

### 1.3 两表合成的出手顺序

```
时间盒回报 ≈ 基线价值（H1 赏金带） × 挖到即高危概率（1.2 表） / 探测代价
6 小时窗口：配置暴露/默认凭据（10）→ 密码重置 4 模式（1）→ 双账号 IDOR（15）→ 金额/价格（4/9）
单日深度：+ 信息泄露（14）+ 认证接管（1.1 表 240 份那条线）
长尾刷分：信息泄露 4,858 × 64.7% 与弱口令 7,513 × 58.2% 是两个"低危率但海量"矿
```

反直觉三句（1.2 表同源结论）：密码重置 88% 常年被只测"短信爆破"的人漏掉；配置不当 72.6% 是最低成本必中型；任意账号 86.4% 比泛 IDOR 62.3% 高 24 个点，要单列盯"登录不要密码、token 可伪造"的接口。

---

## 二、TOP 洞型精写（四段式）

### 2.1 任意 X 越权 / IDOR —— 案例量第一（465 份，17.5%）

**模式**：对象按 ID/账号名取，服务端不查 owner；或"申请≠审批"没人管。业务语境是平台默认"ID 不可猜、流程没人跳、能调到接口的就是有权限的人"。子类高危占比：任意账号 86.4% > 任意注册 75.0% > 任意操作 72.5% > 任意修改 63.5% > 任意查看 55.6%。高危 weakness 里 Privilege Escalation（122）几乎与 IDOR（97）同量——**垂直线不要只测水平线**。

**判定**：双自测号 A/B 互换对象 ID：A 的 token + B 的对象 ID → 200 **且 B 的数据真动了/身份真换了**（C 端价掉、状态真改、真进了后台）。写类只 200 不算。自审自批类要闭环到"自己的申请被自己批了"。任意账号类要到"不持 B 的凭证进入 B 的身份"。

**假点**：改 `id` 返 200 但 body 还是自己的数据（后端按会话重写对象）；对象 ID 是 UUID 且逐条比对无越界 → 有 owner 过滤；管理接口返 200 但 body 是 403 语义错误（网关吞状态码）；批量导出返空数组（租户过滤在起作用，N+1 判定见 `mass-export-test.md`）；分享/预览链接本是公开能力；改的是金额/状态而非归属——去 `case-pattern-payment-logic.md` 对号。

**升链**：任意登录/重置 → 接管账号 → 以受害者身份再走 IDOR 收 PII（黑市 $1–5/条）；垂直越权 → 管理后台 → 全站功能面；财务类"自审自批" → 直接提钱（上限=日转账额度）；顺序 ID + 任意查看 → 批量拖库位 PII（走 `mass-export-test.md` 判定）。终态 CVSS 可达 8.8，接近 RCE。

**案例指纹**（脱敏）：
- 某地方门户后台：`?userAccount=admin` 直接写 Cookie 就进管理后台——URL 参数直接成为会话身份（wooyun-2015-0157092）
- 某支付平台商户后台：加子用户接口按 `userId` 取对象不查 owner，可给任意商户添加管理子账号（H1-415081，High $10.5k）
- 某协作平台职业档案：改证书记录的记录 ID 即可删除他人执照/证书——写接口只信客户端 ID（H1-2122671，High $12.5k）

测法细节：`idor-test.md`；批量导出：`mass-export-test.md`；写不写：`rules/vuln-report-format.md`。

### 2.2 信息泄露（319 份，12.0%）

**模式**：服务暴露了不该暴露的资产——`.git`/`.svn`、备份 zip/sql、配置文件、phpinfo/探针、日志、管理面、云桶。业务语境：上线流程"拷代码/留备份/开调试"没人回收。WooYun 7,337 归类里 48.7% 是敏感信息、**40% 直接涉及凭证/数据库**——本类的真价值是链路起点不是"低危凑数"。

**判定**：拿到**不该公开的原文**才算：源码/配置含连接串、备份含真实数据、日志含活跃 token、桶可列可读。命中路径但返回 404/默认页不算；`X-Powered-By` 这类单头只算信息面广度不单报。

**假点**：`.git/HEAD` 返回的是前端路由兜底页（SPA fallback 200）；备份文件是空壳/占位；phpinfo 是运维故意放的探测页且无敏感项；桶列出的是公开静态资源；日志里的 token 已过期——要验证一次有效性再定级（验完即弃，见 `rules/vuln-report-format.md` 拿到不用）。

**升链**：`.git` → 全源码 → 配置里 DB/API/云凭据 → 数据或云接管；`.env` → S3/邮件服务/支付网关接管；Session 日志 → 劫持管理员会话；泄露的短信/推送 API key → 任意下发 → 起认证接管链（`case-pattern-auth-takeover.md`）；源码 → 找到隐藏接口/硬编码 → 再入测试循环。SRC 报告值钱的写法是把链路写到终点（脱敏），不是停在"目录可列"。

**案例指纹**（脱敏）：
- 某金融公司站点 `.git` 目录可 dump → 还原源码 → 配置里数据库密码（wooyun-2015-0125565）
- 某集团后台 Session 日志文件未鉴权可读 → 劫持管理员会话进后台（wooyun-2015-0163955）
- 某电商短信接口凭据泄露在 JS/配置里 → 任意下发短信 → 账户接管链起点（wooyun-2015-0128813）

测法细节：`info-leak-test.md`、`log-backup-leak-test.md`、`sourcemap-leak-test.md`。

### 2.3 XSS（335 份，12.6%）

**模式**：不可信输入落进 HTML/JS 上下文被当代码执行。价值排序**存储型（尤其后台/盲打）≫ DOM ≫ 反射型**——H1 weakness 里 Stored 166 条是 Reflected 51 的三倍，反射型多数平台降级/拒收。业务语境：昵称/签名/评论/工单备注/文件名/邮件正文/搜索回显，凡"存了给别人看"的输出点都是。

**判定**：payload 在**目标上下文**真实执行（alert/`document.domain` 截图，或 DOM 里 `<svg onload>` 原样入库可见）；盲打类要等管理员触发一次留证据。上下文识别先行（HTML 体/属性/JS 串/URL/JSON），落点不同 payload 不同。

**假点**：输入被转义后以文本呈现（F12 看 elements 实体化）；只在自己页面可见的 self-XSS（单独不收，配合 CSRF 让别人触发才是链）；CSP 全拦且无绕面（降级依据写清）；alert 弹的是浏览器扩展/翻译插件的窗（关插件重放）；反射型仅 URL 回显且平台明文不收——先看 `rules/src-value-hunting.md` 挖不挖。

**升链**：存储 XSS 落后台 → 管理员触发 → 会话/CSRF/改密 → 后台沦陷 P0/P1；反射 + self-XSS + CSRF 组合 → 变"打别人"；DOM + postMessage → 跨域读；蠕虫型自我复制 → 从单点变面（报告只写传播机制不真传播）。**不做真钓鱼**，alert+截图即停。

**案例指纹**（脱敏）：
- 某职场社交平台：昵称/签名存储 XSS 自我复制成蠕虫——"资料页即传播面"（src-hunter xss §6 指纹表）
- 某医疗咨询平台：工单备注存储 XSS 盲打后台，管理员查看触发（src-hunter xss §6 指纹表盲打行）
- 某知识协作平台 wiki 页：RDoc 渲染允许多数 HTML 标签/属性 → 存储 XSS（H1-662287，High $3.5k）

测法细节：`xss-test.md`；CSP 判定：`csp-bypass-test.md`（不挖勿开，先看 README 口径）。

### 2.4 SQL 注入（147 份，5.5%；WooYun 归类 27,732）

**模式**：数据被拼进 SQL 指令。WooYun 27,732 归类的向量分布：**登录框 66% / 搜索框 64% / POST 表单 60% / Header 26%**。高频参数：`id`/`sort_id`/`username`/`password`/`name`，ASP.NET 必查 `__viewstate` 族。业务语境：搜索、登录、筛选、排序、导出这几类"读多写少"的查询口。

**判定**：报错回显/布尔差分/时间盲（双层 sleep 互证）任一稳定复现；拿到库名/版本/一条样本即够证明（红线：**不 dump**）。WAF 拦截页与"无注入"不可区分时用时间盲或换入口（Header/Cookie）再定。

**假点**：`'` 报 500 是参数解析错不是注入（差分不随布尔条件变）；时间盲 ±2s 抖动——串行重复 5 次看稳定性；二次注入"先存后触发"没触发到查询就无事发生；NoSQL/ES 参数体 `{}` 是语法不是 SQLi（口径换 `injection-test.md`）。

**升链**：admin hash → 离线破解 → 后台（→再走 §2.1 垂直线）；DBA 权限 → `load_file`/`outfile` → 任意文件读写 → webshell；MSSQL `xp_cmdshell`/堆叠 → RCE（细节归 `case-pattern-rce-family.md`）；Oracle `UTL_HTTP` → SSRF（→§2.5）。证据链终点写"DBA 权限 + 一条脱敏 hash 指纹"即可，别拖数据。

**案例指纹**（脱敏）：
- 某酒店预订系统 `hotelid` 双层 sleep 时间盲绕 WAF（wooyun-2015-0114228）
- 某软件公司登录框报错链 `txtuser=-7004' OR 6089=6089#` → DBA 权限 + root hash + 512 条用户密码（wooyun-2015-0157074）
- 某老 CMS 后台：内联注释 `/*!50000union*//*!50000select*/` 类绕过过滤器直接取管理表（src-hunter sqli §4 真实绕过 payload）

测法细节：`injection-test.md`（本篇只留模式）。

### 2.5 SSRF / Host 头 / 缓存（108 份，4.1%）

**模式**：服务器替你向"它能到、你不能到"的地方发请求；Host/X-Forwarded-* 让应用错构 URL/缓存键。业务语境：头像/远程图导入、URL 预览、Webhook 测试、RSS 订阅、PDF/Excel 生成、OAuth 跳转、邮件预览——**凡"服务端 fetch 用户给的 URL"都是**。

**判定**：带外回连（自架 interactsh/厂商 DNSLog，**禁公共 DNSLog**）+ 协议差分（`http://127.x` 系列/十进制 IP/`@` 绕过）稳定复现；云元数据面拿到 `iam/security-credentials/` 响应才算 P0 级证据。

**假点**：URL 预览是**前端**浏览器 fetch（看响应来源/耗时特征，不是服务端）；白名单在服务端精确校验且解析后比对（`@`/子域/编码全绕不过）；回连命中但来自你自己的重定向跳转（是客户端跟跳不是服务端发）；IMDSv2 强制且 v1 拒——升链就断在元数据前，按内网面计价。

**升链**：内网端口扫描 → 内网 Redis/Mongo（gopher/未授权）→ 写 ssh key / 读数据；云元数据 → IAM 临时凭据 → 全云控制 + 桶读写（H1 上 AWS metadata 型 $5k–$50k 普遍）；Host 注入 → 密码重置链接指到攻击者域 → reset_token 外流（进 `case-pattern-auth-takeover.md`）；Host/缓存 → og:url/资源键污染 → 全站分享卡钓鱼；Web Cache Deception → `/account/.css` 缓存了 A 的页 → B 看到 A 数据。

**案例指纹**（脱敏）：
- 某金融集团（AWS metadata 型）：SSRF → `http://169.254.169.254/latest/meta-data/iam/security-credentials/...` → IAM 凭据 → 对象存储全量数据（src-hunter ssrf §6 指纹表头行）
- 某众测平台自身业务：`?url=` 接受 `http://localhost` → 命中内网 MongoDB（src-hunter ssrf §6 指纹表）
- 某文档/PDF 生成服务：富文本 `<img src=>` 被服务端渲染器 fetch → SSRF（wkhtmltopdf / WeasyPrint 类渲染器，src-hunter ssrf §6 指纹表）

测法细节：`ssrf-test.md`；缓存面：`cache-poisoning-test.md`；Host 头：`http-host-header-test.md`。

### 2.6 路径遍历 / 任意文件读删（163 份，6.1%）

**模式**：用户可控的文件路径绕过目录边界。高频参数 `filename`(63)/`filepath`(30)/`path`(20)；高频端点 `down.php`(20)/`download.jsp`(17)/`download.asp`(13)。业务语境：附件下载、预览、导出、模板渲染、上传后整理。**任意文件删**是常被漏掉的同族高危（删 `index.html` 即瘫首页）。

**判定**：读到**目标文件特有字节**才算（`root:x:0:0`、win.ini 的 `[boot loader]`、`web.xml` 的 `<web-app`、`connectionString=`）；编码梯度（`../`→URL 编码→UTF-8 超长→base64 参数）按序过一遍，命中任一层都要写清是哪层绕的。

**假点**：响应是统一错误页/下载了同名无关文件（按内容特征判定不按 200）；`..` 被正则化后落在允许目录内（只算路径可控不算穿越）；读到的是前端静态资源本身（公开能力）；删除类只 200 但文件还在（后台有回收站/延迟删）——必须二次 GET 验证。

**升链**：`/etc/passwd` → 用户名面；`/proc/self/environ` → 启动 secret；`application.yml`/`.env`/`jdbc.properties` → DB/Redis/API 凭据（→§2.2 链路继续）；ssh 私钥读到**不许用**（报告写存在性+指纹）；任意删 → 业务瘫痪（DoS 型报，边界见 `rules/dig-scope-workflow.md`）；`WEB-INF/web.xml` → 隐藏路由/密钥。报告停在"配置文件 + 首行脱敏内容"。

**案例指纹**（脱敏）：
- 某云服务商 Java Web：`?urlParam=../../../WEB-INF/web.xml%3f` → 配置泄露（src-hunter path-traversal §6 指纹表 1）
- 某家电厂商上传管理页：`upload.aspx?id=8&dir=../../../../` → 目录浏览 + 任意删（同表 2）
- 某 Java 容器文档示例端点：`inputFile=/etc/passwd` **绝对路径直达**——不校验目录边界（同表 Resin 行）

测法细节：`path-traversal-lfi-test.md`。

### 2.7 未授权访问 / 配置暴露（46 份，1.7%；WooYun 配置不当 1,796 × 72.6%）

**模式**："服务该有鉴权但没有"或"默认凭据没改"。业务语境：运维口开在公网（管理端口/调试端口/API 面）、云原生组件默认暴露、监控/中间件全家桶。**入口最浅、影响最重**：一次端口扫 + 一次 curl。H1 份数低但 WooYun 侧 72.6% 高危率——是时间盒第一枪。

**判定**：未持凭据拿到**管理语义**的响应（管理界面 HTML、`/actuator/env` 的键值、`/pods` 列表、数据库 `ping` 通）；默认凭据进到后台第二页才算（首页可能是登录页缓存）。

**假点**：`/actuator` 只暴露 health/info（无敏感端点）；管理端口是蜜罐/占位（响应是静态假页）；`guest/guest` 能连但 vhost 权限只读；反代层有 IP 白名单（外网 200 内网才有动作）——白名单进报告当缓解因素写。

**升链**：Actuator heapdump/env → 内存 token/密钥 → 云与数据库；Docker Remote API 2375 → 容器挂宿主根 → 全机；Kubelet 10250 `/pods` → 集群内 exec；Redis/Mongo/ES 未授权 → 数据 + 写 ssh key/计划任务（→RCE）；监控设备直进后台 → 配置面全开（→改 SMTP/改账号）。横移看完就停，不建持久化。

**案例指纹**（脱敏）：
- 某监控设备：直接访问 `/admin/index.jsp` 进入管理后台（wooyun-2015-0108547）
- 某内网容器平台：2375 端口 Docker Remote API 未授权 → `-v /:/host` 挂载读宿主（src-hunter unauth-access §6 指纹表）
- 某 Spring Boot 应用：`/actuator/heapdump` 200 返回堆快照 → 其中活跃 token/连接串（同表）

测法细节：`default-cred-test.md`（字典源 src-hunter dictionaries，防爆破红线）；401/403 现场枪：`401-403-bypass.md`（禁开磨登录 HTML）。

### 2.8 竞态（H1 仅 5 份，0.2%）—— 低频高产

**模式**："读→改→写"被并发打断。业务语境：提现、优惠券、限购、邀请奖励、验证码消耗、注册唯一性、订单状态机——**所有"先查后用"的资源**。H1 披露量低（平台常按逻辑类收），但单发价值 $500–5k，金融场景放大。

**判定**：并发 50–100（红线：**绝不 1000+**）下同一"一次性"资源被消耗 N 次，或余额变负、状态双跳（取消+发货同时成立）；串行 5 次对照必须不复现。

**假点**：有幂等键且服务端按业务键去重（换 key 也无效）；唯一约束在 DB 层兜底（只产生 500 报错不双花）；并发下只有一笔成功其余 409——那是正常限流不是洞；验证码类"重用"其实是缓存 TTL 宽松（口径算验证码逻辑，去 `case-pattern-auth-takeover.md`）。

**升链**：余额超扣 → 真实提现（证明金额封顶 1 元级，写清退款意愿）；礼品卡/券双花 → 多倍商品；限购突破 → 黄牛面；唯一约束破坏 → 抢注同名/管理员同名账号（→§2.1 垂直）；状态机双跳 → 已取消订单仍发货。停在"第 2 笔成功"的证据即可，别刷满。

**案例指纹**（脱敏）：
- 某连锁咖啡礼品卡：并发充值 $1000 余额变 $6000（src-hunter race-conditions §6）
- 某外卖平台优惠券并发双花（同上）
- 某二手交易平台礼品卡兑换接口：竞态多次兑换 = 凭空"钱"（H1-759247，High）

测法细节：`race-condition-test.md`。

---

## 三、短条洞型（一行式四段）

| 洞型（H1 份数） | 模式 | 判定 | 假点 | 升链 |
|---|---|---|---|---|
| HTTP 走私 / CRLF（38） | 前置代理与后端对 CL/TE 解析不一致 | 响应队列错位/下个请求被"搭车"，H2→H1 降级面 | 单机无代理层；TE 校验严格 | 会话劫持/缓存投毒/绕 WAF；`http-smuggling-test.md` |
| DoS（138） | 放大比 ≥1:1000 的资源炸弹（解析/正则/GraphQL 嵌套） | 单请求放大比实测 + 60s 内可复现 | 放大比不足；平台明文不收 | 账单炸弹（按量计费面）；`dos` 短表行；红线 60s |
| 文件上传（8） | 不可信字节入库 + 后端能解析（双层） | 上传+访问后解析出执行/嵌入（XSS 型也算） | 后缀改名但存储改写/不解析；只到"能传" | → webshell/RCE（`case-pattern-rce-family.md`）；`file-upload-test.md` |
| 移动端（8） | 导出组件/Intent/WebView/硬编码密钥 | 能从外部唤起内部组件或提取 secret | 组件有权限守卫；secret 是示例值 | → 认证接管/接口面降级；`app-client-test.md` |
| API 面 BOLA/批量赋值（15） | REST/批量接口把对象 ID 与字段白名单交给客户端 | 多写字段被接受生效；跨租户 ID 可达 | 字段白名单在服务端；网关层挡跨租户 | → §2.1 同链；`api-rest` 短表行 |
| GraphQL（1） | Introspection 开 + 嵌套 ID 拉平 | 内省可拉 schema；嵌套取到他人节点 | 内省关闭且深度/复杂度限死 | 批量数据抽取/DoS；`graphql-test.md` |
| LLM 提示注入（1） | 间接提示注入/工具面越权 | 诱导模型执行越权动作或外带上下文 | 只能改自己会话输出 | → 工具执行面（`agent-tool-exec-test.md`）；**禁开越狱教材** |

---

## 四、跨洞型假点速查（误报共性）

1. **200 ≠ 有洞**：先分"接口能调"与"业务生效"，写类看数据真变，读类看拿到非自己数据。
2. **差分不稳 = 无结论**：时间盲/布尔差分串行 5 次起步，抖动就换向量。
3. **能力 ≠ 漏洞**：公开分享链接、公开桶静态资源、探测页，是产品能力。
4. **WAF 拦截页 ≠ 无洞**：换入口（Header/Cookie/编码梯度）再定，拦了要写"被 X 拦"。
5. **self-XSS/自伤面**：单独不收，组合（CSRF/盲打/蠕虫机制）才算链。
6. **过期凭据/沙箱支付**：验证一次即弃（`rules/vuln-report-format.md`）；支付网关沙箱回调不算真实资损。
7. **反代 IP 白名单**：外网 200 内网 403 的写进缓解，不当"未授权"报。

## 五、升链通用语法（单点 → 更大危害）

```
信息泄露（§2.2）→ 凭据/源码 → 认证接管（auth-takeover）或 RCE（rce-family）
越权（§2.1）→ 垂直 → 管理面 → 全站功能（含支付/配置）
注入（§2.4）→ 权限够高 → 文件读写/命令执行（rce-family）
SSRF（§2.5）→ 内网/云元数据 → 凭据 → 全云
逻辑/支付（payment-logic）→ 资损闭环；竞态（§2.8）→ 放大同一资损
认证接管（auth-takeover）→ 任意账号 → 回到 §2.1 收数据
```

写报告时**链路写全、动作停在最小**：id/一条样本/脱敏首行/1 元级资金证明。红线总纲：`rules/dig-scope-workflow.md`；证据纪律：`rules/vuln-report-format.md`。

## 六、指针（测法映射）

| 本篇洞型 | 测法篇 | rules |
|---|---|---|
| §2.1 任意 X / IDOR | `idor-test.md` / `mass-export-test.md` | `rules/vuln-report-format.md` |
| §2.2 信息泄露 | `info-leak-test.md` / `log-backup-leak-test.md` / `sourcemap-leak-test.md` | `rules/vuln-report-format.md` |
| §2.3 XSS | `xss-test.md` | `rules/src-value-hunting.md` |
| §2.4 SQLi | `injection-test.md` | `rules/vuln-report-format.md` |
| §2.5 SSRF/Host/缓存 | `ssrf-test.md` / `http-host-header-test.md` / `cache-poisoning-test.md` | `rules/dig-scope-workflow.md` |
| §2.6 路径遍历 | `path-traversal-lfi-test.md` | `rules/dig-scope-workflow.md` |
| §2.7 未授权/配置 | `default-cred-test.md` / `401-403-bypass.md` / `authbypass-test.md` | `rules/vuln-report-format.md` |
| §2.8 竞态 | `race-condition-test.md` | `rules/dig-scope-workflow.md` |
| 三子篇 | `logic-test.md` / `oauth-jwt-test.md` / `deserialization-test.md` / `file-upload-test.md` | `rules/src-value-hunting.md` |
