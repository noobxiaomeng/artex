> source: IMAGE-TRANSCRIBED

> **3.0 注**：旧版的编排/闸门脚本已随机器强制层退役。本文所有动作均映射到平台现行机制：测绘走 fofa MCP（`get_alerts`）；证书反查/备案用 Bash + `web-fingerprint-fofa` skill；事实/额度/覆盖写 `record_fact`；凭据走 `get_credential`。随包可跑脚本 = `scripts\` 轻校验 4 件（task_ledger / validate_report / check_task_dir / kb_ref_check）。

# target-profiling — 资产画像

以资产的**发现 / 归类 / 画像 / 回扫**为主，系统性打点与深度验证交 `src-hunt-lane`；
画像产物（活面清单 + 价值排序）喂给主链进站。

## 何时进这条 lane

- 触发词：画像、资产梳理、子公司域、种子队列、FOFA 测绘、crt 反查、备案主体
- 锁面任务（固定 URL 清单 / 范围文档）起手需要先把面画全 → 本 lane 先行
- 自由跳挖到换种 / 扩面节点，需要补画像再回来
- 输入强调「这个集团有哪些资产/面」而非「打这个站」

## 入口流程

任务工作目录由 ARTEX 任务上下文决定；本文相对路径均相对该根。

1. **种子队列**：用 Read/Write 建立并维护 `资产\种子队列.md`
   （用户词 + 业务名/品牌 + SRC 范围域 + 全资子公司域，多条）；
   扩面/换种前自查过闸：队列在、多条、不越授权面（缺队列/单条/锁面越界 = 拦下补齐）
2. **被动测绘**：搜资产首选 fofa MCP `get_alerts`
   - 额度与调用记录用 `record_fact` 落账；FOFA Key/凭据由平台管理（`get_credential`），不落对话/文档
   - 节奏认 `rules/dig-scope-workflow.md` 一种子闭环 §1.0.1 与限流闸 §2.1.4：
     搜一条种子 → 去重去废 → 交主链挖完 → 才搜下一条 pending
   - 被动侦察板 `references/strategy/recon-passive-board.md`（开多深、速率与封禁纪律）
3. **反查与备案**：用 `web-fingerprint-fofa` skill 或 Bash 查 crt.sh 证书反查扩子公司域；
   备案主体 / 行业形态对号 `references/scene\`（edu / 电商集团 sprawl / 政务锁面…）
4. **活面判定**：去重 → 去废（CDN / 坟站 / 非存活）→ 归类（主业 / 边缘 / 第三方托管）；
   结果用 Write 维护 `state\coverage.json`（追加式可复核），摘要 `record_fact` 落图谱
5. **出网冻结**：用 Write 维护 `state\blacklist.json` 冻结本轮出网域清单；
   范围外目标进 blacklist，不私扩
6. **回扫**：按任务节奏用 HTTP 工具/Bash 对已知域做存活级回扫（新上线 / 掉线 / 换皮），
   增量补进队列与 coverage 账本（变更写 fact）
7. **价值排序**：按 `rules/src-value-hunting.md` 类型矩阵 + 覆盖事实（`list_facts`/`graph_overview`）出攻击优先级；
   挖什么值钱认类型矩阵（不是条数多就值钱）
8. **交接**：画像完成 → 活面清单 + 排序经 `线程必读.md` / `state\coverage.json` 交 `src-hunt-lane` 进站

## 进退边界

- **发现为主、深打交主链**：系统性打点 / 漏洞深度验证 → 交 `src-hunt-lane`
  （顺手可证的低风险纯读确认可就地做并记录；交接物 `state\coverage.json` + `线程必读.md`）
- JS 包解析抽接口抽钥匙 → 转 `recon-js-intel`（本 lane 只登记资产面，不解析包体）
- 画像完成后直接要对某接口做矩阵差分 → `api-security`
- 锁面越界（清单外目标）→ 拦下报老大裁定（升级口径 `references/strategy/escalation-pathing.md`），不自行扩面

## 红线提醒

1. **锁面纪律**：范围文档 / 清单外目标不碰；扩面必须过闸且留账（`state\coverage.json` 可复核）
2. **FOFA 额度与限流**：认 `dig-scope` §2.1.4；额度与调用写 `record_fact`；
   Key 由平台凭据管理，禁入对话 / 文档 / 报告
3. **探测节奏**：主动探测以存活/指纹级为主，守 `references/strategy/recon-active-probe-discipline.md` 速率纪律；
   可疑洞型登记后可做低风险纯读确认，深度验证交主链

## 平台工具与随包脚本速查（本 lane 动作映射）

| 动作 | 现行机制 |
|---|---|
| 建和维护种子队列 / coverage / blacklist | Read / Write（任务目录内） |
| 被动测绘 | fofa MCP `get_alerts`；crt.sh 用 Bash；子域被动枚举 `E:\gopath\bin\subfinder.exe` + 批量探活 `E:\gopath\bin\httpx.exe`（路径基准见 `references/strategy/toolchain-baseline.md`） |
| 证书反查扩域 / 指纹 | `web-fingerprint-fofa` skill |
| 额度 / 覆盖 / 变更落账 | `record_fact` |
| 凭据获取 | `get_credential` |
| 已知域存活回扫 | HTTP 工具 / Bash curl |
| 攻击优先级排序 | `rules/src-value-hunting.md` 类型矩阵 + 覆盖事实 |
