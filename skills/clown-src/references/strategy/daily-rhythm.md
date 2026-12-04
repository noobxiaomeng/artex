> 来源: RECONSTRUCTED（按 rules 与 2.1 运行时语义重构）

# 每日节奏：开工 checklist、收工 checklist、STATE 与 PROGRESS

## 何时用

- 每个新会话/新窗口开工的第一件事、收班的最后一件事。
- 长任务跨天续跑（旧夹续挖，§1.3-A）时的标准起手。

## 开工 checklist（按序过，缺哪项补哪项）

1. [ ] 读 `{名}_dig/STATE`：昨天停在哪（种子/host/下一步一行）。
2. [ ] 读种子队列：pending 优先；done/cold 跳过（§1.3-A 续挖）。
3. [ ] 读 `covered_hosts`：已 §4.3 的站不重复全矩阵；同 host 新 path 仍测。
4. [ ] 读拉黑台账：入黑 host 不碰（入黑即禁重试）；冷却期内的只做被动。
5. [ ] 读冻结名单：冻结面直接跳（scope-freeze）。
6. [ ] 读钥匙清单/凭据挂起：到手的钥匙今天就花（ready_actions）；该催的 GUI 交接发出去。
7. [ ] 读短表 + 磁盘有才读 `*src经验.md`（没有不算缺）。
8. [ ] 开工动 作：从 STATE 的「下一步」或第一条 pending doing 接续——**不问继续、不从零开**。

## 日中节奏（与波次/空转闸联动）

- 波次 30 分钟周期跑着（wave-cadence），每波收波三行。
- 周期心跳自检（§2.1.6 三硬件，每轮自查不设固定时长）：清单/四件套 payload/换 id/报告至少一项在推进；三无+只见测绘 → 强制回深挖。
- FOFA 记账随手（budget-quota）；打穿当场落证据（evidence-chain）。

## 收工 checklist（收班/停工前）

1. [ ] 报告该落的都落了（确认了立刻写，不攒批——format 立刻写格）。
2. [ ] 证伪/不落态归档齐（false-closure 四态）。
3. [ ] 停工快照落盘：进度+证据+台账（rate-limit 停工快照节）。
4. [ ] STATE 更新：种子/host/下一步三行（incident-response 软停标记）。
5. [ ] PROGRESS/README 进度一行：`种子 X 剩余活面挖完 / 报告 Y 已落`（不以问句结尾）。
6. [ ] 拉黑台账/冻结/挂起三本账当天有更新就核对闭合。
7. [ ] 凭证卫生：凭据卫生语义自查——会话文件、明文钥没散落过程件。
8. [ ] 收工声明过缺口自查（还有 pending 禁止收尾停工——除非用户叫停；口径认 planner 终局判定）。

## 跨天续跑要诀

- 四件套优先级：STATE > 种子队列 > covered > 报告/（报告不可再生，先确认在）。
- 压缩/换会话后禁止「只记得用户原词」重开（§1.4 压缩续跑条款）。
- 老任务根还在 → 进既有；不在 → 按 §1.3-B 新开，种子重建。

## 假点与踩坑（反模式）

- 开工直接挖：没读台账把昨天封的 host 再打一轮、把 covered 站重新全矩阵——开工十分钟读四件套省一小时返工。
- checklist 走形式：勾了没看（拉黑台账勾了但 host 照打）——checklist 是读+动作，不是打勾仪式。
- 收工=写长总结：STATE 三行就够；总结类内容只在 experience-replay 的 10 行表里。
- 收工漏快照：明天事故时才发现昨天的进度全靠记忆。
- 「今天差不多了」式收工：缺口自查不过——有 pending/有未挖活面，收工即违规（用户叫停除外）。

## 一句话

开工八步读四件套（STATE/队列/covered/黑名单）从 pending 接续不问继续；收工先落报告与快照再更新 STATE/PROGRESS，过 false_closure 才能收尾。

## 关联

- rules/dig-scope-workflow.md §1.3（续挖）/ §1.4（压缩续跑）/ §2.1.6（心跳）
- strategy/incident-response-playbook.md（STATE 与快照）
- strategy/false-closure-prevention.md（收工闸）
- strategy/budget-quota-management.md（日终记账）
- planner 终局判定（缺口记录，拦假停） / `get_credential`（平台凭据）（收工前置闸）
