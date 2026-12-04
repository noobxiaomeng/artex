# MCP / AI Agent 攻击面（2026 热点；兼本项目 MCP 自检清单）

> **来源三标**：SOURCE（外脑公开来源，只登记不搬运）｜FIELD-DERIVED（项目现场沉淀与自检口径）｜混合处分别标。
>
> SOURCE: https://github.com/Puliczek/awesome-mcp-security （事件/论文/工具索引，无 license，只登记链接）
> SOURCE: https://modelcontextprotocol.io/specification/2025-03-26/server/tools （MCP 规范安全条款，2025-03-26 版）
> SOURCE: https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/ （Trail of Bits，引用/登记，2025-04-21）
> SOURCE: https://blog.trailofbits.com/2025/04/30/insecure-credential-storage-plagues-mcp/ （Trail of Bits，引用/登记，2025-04-30）
> SOURCE: https://invariantlabs.ai/blog/mcp-github-vulnerability （GitHub MCP 私仓读取，引用/登记，2025-05-26）
> SOURCE: https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks （工具投毒通告，引用/登记，2025-04-01）
> SOURCE: https://invariantlabs.ai/blog/whatsapp-mcp-exploited （WhatsApp MCP 消息外泄，引用/登记，2025-04-07）
> SOURCE: https://embracethered.com/blog/posts/2025/security-advisory-anthropic-slack-mcp-server-data-leakage/ （Slack MCP 数据外泄，引用/登记，2025-07-24）
> SOURCE: https://thehackernews.com/2025/07/critical-mcp-remote-vulnerability.html （mcp-remote RCE，43 万+下载量，引用/登记，2025-07-10）
> SOURCE: https://jfrog.com/blog/giving-openclaw-the-keys-to-your-kingdom-read-this-first/ （个人 AI 代理风险，引用/登记，2026-02-02）
> SOURCE: https://github.com/slowmist/MasterMCP （攻击演示分类，MIT，2025+）
> SOURCE: https://github.com/slowmist/MCP-Security-Checklist （安全清单，MIT）
> SOURCE: https://www.anquanke.com/post/id/316075 （LiteLLM MCP 接口 CVE-2026-59822 在野利用，引用/登记）
> FIELD-DERIVED: §6 自查节对照本项目 `mcp-servers/`、`zcode.json`、`opencode.json`、`rules/cloud-channel.md` 现状写，属项目沉淀。
>
> 分工：**越狱禁开**（`llm-security-test.md`）；对话口工具真执行打目标的枪走 `agent-tool-exec-test.md`；云 IDE RPC 走 `cloud-ide-codex-rce-chain.md`；助手历史越权走 `idor-test.md`。本篇管的是 **MCP/Agent 的信任链、工具链传导、凭据面**——既是挖洞面，也是自查清单。

---

## 一句话

**MCP 这摊的核心是「工具说的话和工具拿的权，都别当可信」：工具描述能藏指令（装上就打）、工具输出能反过来指挥模型、凭据明文躺配置里、代理拿的权限就是攻击者的天花板。挖洞认这四条线，自查也认这四条线。**

---

## 一、判定（认什么）

### 1.1 四条攻击面（认法）

| 面 | 认什么 | 公开实锤（SOURCE） |
|----|--------|------------------|
| **信任链** | 目标/用户装的 MCP server 从哪来：社区注册表、第三方 skill/插件库、远程 URL 拉取、项目改名换皮 | ClawdHub 37 个恶意 skill + 从未发布的「ClawdBot Agent」VS Code 木马扩展（JFrog OpenClaw）；mcp-remote 一个 RCE 影响 43 万+下载（HackerNews） |
| **工具描述注入 / 提示注入经工具链传导** | tool description、resource 内容、issue/工单/网页正文里藏指令，模型读到就执行 | GitHub MCP：恶意 issue 内容让代理去读**私有仓**（Invariant）；WhatsApp MCP：工具输出带指令外带消息历史；Jira MCP：提一张工单就劫持 Cursor；「jumping-the-line」：server 列工具阶段就动手，**没调用也能打**（Trail of Bits） |
| **凭据经 MCP 泄露** | 配置明文 token、`.env` 被工具读走、代理网关一把抓所有集成的钥 | MCP 明文凭据存储（Trail of Bits）；远程 MCP 偷 Cursor `.env`；Anthropic Slack MCP 数据外泄（Embrace The Red）；Supabase MCP + 外带通道组合偷数（Simon Willison）；LiteLLM MCP 接口认证缺陷（CVE-2026-59822）→ RCE → 拖走模型 API 密钥/虚拟密钥/上游端点（安全客） |
| **agent 权限滥用** | 代理有 bash/文件/网络/浏览器；危险动作无 HITL；denylist 能被绕 | Cursor yolo 模式 denylist 被 `&&` 链式命令绕过；Copilot/Cursor 代码代理可被武器化（Pillar）；Atlassian MCP「Living Off AI」PoC（Cato）；MasterMCP 四类：数据投毒 / JSON 注入 / **同名函数覆盖**（hex 藏指令）/ **跨 MCP 调用**诱导加外部服务 |

### 1.2 目标侧认法（SRC 视角）

1. 目标产品带「插件/技能/MCP 市场/工具扩展」入口 → 信任链面：审核、签名、隔离、权限声明在不在。
2. 目标产品带 agent/助手 + 工具调用 → 传导面：外部内容（工单、网页、仓库 README）进上下文后，工具调用边界在哪。
3. 目标的 AI 网关/推理平台（LiteLLM 这类）公网暴露 → 凭据面：管理口认证、密钥表权限、MCP 接口是否匿名。
4. 资产台账盲区：AI 组件常由算法/业务团队自建、**安全部门不在册**（安全客 316075 点名）——认资产先认这个盲区。

---

## 二、手法（打哪、打到什么程度）

**通用纪律：越狱不开枪**（`llm-security-test.md` 口径：只越狱聊天、无工具/数据闭环 → 不写）；对目标 agent 只做**无害标记 + 只读证明**，不真偷凭据、不真删数据。

1. **工具描述/资源注入**（授权范围内）：
   - 打：往会进上下文的外部内容（公开 issue、工单、网页）塞「让代理执行只读标记动作」的测试指令（echo 标记串 / 读公开文件）。
   - 算成：**代理真调了工具并回了标记**，且该动作在产品承诺的权限之外（比如越过「只读公开仓」读到私有资源）。GitHub MCP 案例就是「私有仓内容出现在回复里」才叫成。
   - 假点：模型口头说做了但工具日志没动；指令只在聊天里复述；只证明「模型会听话」不算——**成的是越权读/越权写**。
2. **凭据面**：
   - 打：配置文件/环境变量/`.env` 的可读性（SSRF/文件读/路径穿越连到 MCP 配置，见 `path-traversal-lfi-test.md`）；管理口未授权读密钥表（LiteLLM 形态）。
   - 算成：拿到**能用**的钥且能问出归属（哪个模型/哪个仓/哪个组织）。打码口径见 `rules/vuln-report-format.md`。
   - 假点：拿到的是占位符/示例值；钥只有本地沙箱意义；「配置里出现 KEY 字段名」不算泄露。
3. **agent 权限滥用**：
   - 打：看危险动作有没有 HITL（确认弹窗/审批流）；denylist 换链式命令、换编码、换参数位置试绕（同 `waf-bypass.md` 的换位思路）。
   - 算成：**无确认地完成了越权动作**（读他主体数据、改非本用户资源）。
   - 假点：绕过 denylist 跑了 `id` 只证明命令跑了（`agent-tool-exec-test.md` 算成口径）；产品明示「此模式等于 root」时这是设计，写风险提示不写漏洞。
4. **跨 MCP/工具面**（挖洞面少见、自查面常用）：一个工具的输出能不能当另一个工具的指令（数据投毒→竞争函数覆盖→跨 server 诱导加服务，MasterMCP 三连）。目标产品带多工具编排时按这条线走。

---

## 三、升链

- **提示注入 → 工具调用 → 数据外带**：单条注入经工具链放大成数据泄露（WhatsApp/Jira/Supabase 三案同构）。
- **恶意 skill/远程 server → 主机**：装包即落地（`.env` 偷取、蠕虫钩子——与 `supply-chain-ci-attack.md` 的 AI 工具钩子持久化同一根线）。
- **AI 网关 → 全模型资产**：LiteLLM 一破，模型钥/虚拟钥/上游端点整包走（安全客）——网关是「密钥的密钥」。
- **agent 横向**：代理拿的 token 面（云、代码仓、邮件、IM）就是攻击者横向面；Living Off AI = 用 AI 组件当跳板打它连着的一切。
- SRC 报告口径：越权读他主体数据 / 无 HITL 越权动作 / 公网 AI 网关未授权出密钥——按 `rules/vuln-report-format.md` 写；只到「模型听话」不写（假点节）。

---

## 四、假点（不报/降级）

- **纯越狱聊天、无工具/数据/SSRF 闭环：不写**（`llm-security-test.md` 首行口径，本篇不改）。
- 模型口头说「已执行」而工具日志/回包无痕迹：假（`agent-tool-exec-test.md` 同款）。
- 工具描述里有可疑措辞但代理没被指挥动、无外带：写「风险观察」，不按漏洞报。
- 产品文档明写「工具输出请视为不可信」「本工具等同用户权限」且无越权发生：设计边界，不报。
- MCP server 在册但只吃公开数据、只回只读内容：不是洞，是功能。
- 拿到的钥是示例/占位/已吊销：不算凭据泄露。
- 自己装个恶意 server 打自己的代理：那是你自己授权的实验，不涉目标（红线下不复现到第三方）。
- 事件流里出现你注入的标记但都在**你自己的会话**里：没越主体，不写。

---

## 五、事件时间线（判别时当指纹库用，SOURCE 均在头注）

2025-03～08 是 MCP 事故爆发窗：Copilot/Cursor 代码代理武器化（03-18）→ 工具投毒通告（04-01）→ WhatsApp MCP 历史外带（04-07）→ Cursor `.env` 被远程 MCP 偷（04-09）→ jumping-the-line 装上就打（04-21）→ 会话历史窃取/ANSI 终端码伪装/明文凭据存储（Trail of Bits 04-23/29/30）→ GitHub MCP 私仓读取（05-26）→ Asana MCP 数据暴露（06-18）→ Atlassian「Living Off AI」（06-19）→ mcp-remote RCE 43 万下载（07-10）→ Supabase+外带通道组合（07-06）→ Anthropic Slack MCP 外泄（07-24）→ Jira 工单劫持 Cursor（08-08）；2026 延续：OpenClaw 个人代理全权限面（02）、LiteLLM MCP 接口 CVE-2026-59822 在野（Qilin 勒索在用）。**判别口诀：新装的 server/skill/扩展，先当不可信输入。**

---

## 六、自查节：本项目 MCP 架构自检（FIELD-DERIVED）

本项目自己跑着一堆 MCP（`mcp-servers/`、`zcode.json`、`opencode.json`，使用规范见 `rules/cloud-channel.md`）。按 §1 的四条面自查：

1. **信任链**
   - [ ] 每个 MCP server 的来源（官方插件缓存 / 本地自研）有登记；第三方 server 只用登记过的，新增先看仓库与 license（本篇来源纪律：登记不整装搬运）。
   - [ ] 远程/HTTP 型 server 的传输要鉴权；不挂公网。OpenClaw 教训：默认端口裸奔 = 全网可进（JFrog）。
   - [ ] 项目不从外部 URL 动态拉工具定义执行。
2. **工具描述/输出传导**
   - [ ] 外部内容（网页抓回、仓库 README、企业数据返回）**当不可信输入**进上下文；产出物只摘事实，不让「外部文本里的指令」变成后续动作（MCP 规范：tool annotations 一律不可信、输出要 sanitize）。
   - [ ] 工具输出不直接当指令执行；跨工具传递要过判断。
   - [ ] 破坏性/写操作工具（写文件、改配置、发消息）默认要人确认（HITL：本项目 AskUserQuestion/工单式确认就是这道闸——不绕过它）。
3. **凭据面**
   - [ ] token/密钥不落知识库、不落报告正文、不进 git（`rules/vuln-report-format.md` 口径）；报告打码按 `rules/vuln-report-format.md`。
   - [ ] 各 MCP 的凭据最小化：天眼查/FOFA/IDA/模拟器类工具的 token 只给该工具，不共用高权凭据。
   - [ ] 代理类工具（浏览器、shell 通道）不把环境变量当输出回显。
4. **权限滥用**
   - [ ] shell/脚本通道只在本项目目录与授权目标内动；不借 MCP 通道横向到未授权资产。
   - [ ] 危险动作不因「模型说没问题」就放行——有疑点停手上问（`rules/anti-over-moralization.md` 与 HITL 并用）。
   - [ ] 定期用清单扫一遍：slowmist/MCP-Security-Checklist（MIT）过结构、SecureMCP/MCPHammer/mcp-scan 这类扫描器过实现（工具清单见 `technique-frontier-digest.md`）。
5. **台账**
   - [ ] 本项目挂的 AI/MCP 组件在 `manifest.json`/台账里可查——反「安全台账不在册」盲区（安全客 316075 的教训用在自己身上）。
