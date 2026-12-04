> source: IMAGE-TRANSCRIBED

> **3.0 注**：旧版的编排/闸门脚本已随机器强制层退役。本文所有动作均映射到平台现行机制：接口收集用 `api-recon` skill + Bash 跑采集脚本；会话/身份用平台凭据（`get_credential`）；事实/覆盖/线索写 `record_fact`；finding 落账走 `report_finding`（平台侧统一做准入判定、去重与 CVSS4 评分）；每波编排由 planner 意图派发承担。随包可跑脚本 = `scripts\` 轻校验 4 件（task_ledger / validate_report / check_task_dir / kb_ref_check）。

# src-hunt-lane — SRC 挖掘主链

黑盒线上目标的总编排 lane：**种子 → 资产 → 进站 → finding → 报告**，一条链走完。
其余 6 条专项 lane 的产出最终回流本链落账、出报告；模糊输入默认先进本 lane 再分发。

## 何时进这条 lane

- 输入是「挖 + 集团/品牌名」、没给 URL 清单 → **自由跳**（`rules/dig-scope-workflow.md` §1.0.1 一种子闭环）
- 输入是固定 URL 清单 / 范围文档 → **锁面**（起手先拉 `target-profiling` 做画像）
- 触发词：挖SRC、挖某集团、渗透测试某站/平台、「帮我测一下这个站」「这个平台有没有漏洞」
- 范围判定口径见 `architecture/skill-registry.json` routing_rules（文档级）：模糊目标 = 自由跳，固定清单 = 锁面
- 输入含源码 / 项目路径 → 不进本 lane，直接转 `whitebox-0day-audit`

## 入口流程

任务工作目录由 ARTEX 任务上下文决定（`data/tasks/<id>/`）；本文相对路径均相对该根。

1. **建工作区**：`{名}_dig\`（子目录 `资产\`、`报告\`、`state\`，用 Write/Bash 建）
   - 拉子意图/子任务时，必读上下文（短表进出规则认 `rules/hunt-iter.md`）写进意图描述或 `线程必读.md`
2. **起手短表**：进站先读 `知识库\打穿短表.md`（手法索引，禁每站通读知识库）；
   磁盘有 `*src经验.md` 才并行开专篇，没有不算缺
3. **种子落盘**：`资产\种子队列.md` = 用户词 + 业务名/品牌 + SRC 范围域 + 全资子公司域（多条，禁只留原词一条）；
   换种/扩面前自查过闸：队列在、多条、不越授权面（缺队列/单条/锁面越界 = 停下补齐再动）
4. **进站打法**：只认 `dig-scope` §4；力气先砸哪认 `rules/src-value-hunting.md` §1.1，每类怎么打认其 §3
   - 按漏洞类型/目标特征直接读 `references/playbooks\` 对应篇作执行清单
   - 行业形态对号入座 `references/scene\`（edu / 电商集团 sprawl / 政务锁面…）
   - 打开是登录页：按 `dig-scope` §4.1.1 自主分诊（HTTP 工具/浏览器工具均可用，工具支持的登录流程可自主完成）；
     不是登录相关一律不管；进了会话立刻转 §4.2.3 对象图/换 id，不要还打引号
5. **每波编排**：收波→复核→派下波由 planner 意图派发承担（无新方向时允许 0 意图并记录缺口，不硬凑）
   - 覆盖记账：活面覆盖与在途状态用 `record_fact` 落事实（意图图谱即账本，`graph_overview`/`list_facts` 可回看）
   - 深挖优先：按 `rules/src-value-hunting.md` §1.1 价值排序 + 覆盖事实自主排序
   - 主动打点守 `references/strategy/recon-active-probe-discipline.md` 速率与封禁纪律（平台 guard 兜底）
6. **finding 落账**：用 `report_finding` 平台工具落账——类型白名单（CORS 出局）、口径、去重、CVSS4 评分由平台 finding 管线统一处理；
   最小验证按 `rules/vuln-report-format.md` 证据链条款自查（证据版本一致才可导出）
7. **报告出口**：中危以上确认立刻按 `rules/vuln-report-format.md` 落 `报告\`（CRLF，文件名=漏洞标题）
   - 报告用 Write 起草；终检跑随包 `scripts\validate_report` 轻校验 + 按报告格式条款自查
   - 短表用 Read/Write 直接维护对应行；迭代差量按短表进出规则认 `rules/hunt-iter.md`
8. **收工声明**：由 planner 终局规划判定——已达成目标逐个标记，未达成的记录证据缺口与重开条件，本轮不派发新意图
   （covered 活面未尽 / 未落账 finding = 不许静默收工，缺口写清交任务记录）

## 进退边界

- 输入带源码/项目路径要 0day → 退出，转 `whitebox-0day-audit`；交接物：平台 finding 账本 + `线程必读.md`
- 资产梳理/画像/子公司域/回扫 → 转 `target-profiling`，经 `state\coverage.json` + `资产\种子队列.md` 交接
- 接口面专项（REST/GraphQL/网关/BOLA）→ `api-security`；业务规则滥用（券/支付/竞态）→ `business-logic-attack`
- 注入专项与升链 → `sql-injection`；JS 逆向情报 → `recon-js-intel`
- 跨 lane 交接一律带 `state\*.json` 账本或 `线程必读.md`（平台 fact/finding 账本自动共享，文件账本补上下文），不留口说交接
- 一轮搜完 ≠ 任务结束；「本种子收工」= 该种子活面挖完再换种；有 pending 禁止问句收尾停住（§1.6）

## 红线提醒

1. **越权最小伤害**：读/列表差分优先证跨用户·跨租户；写越权先添加→再删自己刚加那条；
   禁改/删别人现成的订单/地址/密码/角色；禁批量、禁真资损（红线正文见 SKILL.md 红线节 + `rules\`）
2. **禁登出/注销**：`/logout` `/signout` `/revoke` 一律不碰，保持用户会话始终有效；改密/改绑过了立刻改回
3. **CORS 永不挖**：`src-value-hunting.md` §2.2；`知识库\cors-test.md` 勿开勿报；跨域接口转注入/越权等面

## 平台工具与随包脚本速查（本 lane 动作映射）

| 动作 | 现行机制 |
|---|---|
| 建任务工作区 / 文件账本 | Write / Bash（任务目录内） |
| 事实 / 覆盖 / 线索落账 | `record_fact`（图谱回看 `graph_overview` / `list_facts`） |
| finding 落账（白名单/口径/去重/CVSS4） | `report_finding` 平台管线 |
| 凭据获取 | `get_credential` |
| 编排 / 收工判定 | planner 意图派发 + 终局规划 |
| 报告终检轻校验 | `scripts\validate_report`（随包 4 件之一） |
| 短表 / 种子队列维护 | Read / Write |
