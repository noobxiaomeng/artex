> 来源: FIELD-DERIVED（某企业面/商户面 SRC 任务提炼，已脱敏）

# 凭据挂起清单：等钥匙的钱面集中排队，钥匙到位即按优先级重启

## 何时用

- 碰到「面肥但差一把钥匙」的目标：SSRF 首选口要登录、ERP/管理面要企业账号、商户后台要商户号、接口要测试证号。
- 钥匙暂时拿不到（要 GUI 交接、要用户审批、要收码号）时，**不空等、不弃单**，登记后立刻转下一个可打面。

## 挂起队列结构

落 `{名}_dig/state/credential_pending.json`（或任务根 `资产/凭据挂起.md`），字段：

```
{
  "target": "erp.example.com",           // 泛化示例
  "surface": "ERP 后台-审批流",
  "need": "企业测试账号一枚（任意只读角色）",
  "priority": "P1",                       // 按 attack-priority-ranking 严重度×钥匙
  "blocker": "GUI 注册需真人实名+营业执照（滑块已 ddddocr 自主过）→ 升交老大",
  "ready_actions": [                      // 钥匙到位后第一波动作，预先写好
    "基线: 自己账号对象图（列表→详情→附件）",
    "换 id: 邻号/回包抄 id（idor-test.md）",
    "写口: 先添加→删自己刚加的（安全红线1）"
  ],
  "status": "waiting | armed | done",
  "ts": "..."
}
```

## 运转纪律

1. **登记即转场**：写入队列后立刻回当前种子的其它活面，禁止对着登录页等。
2. **优先级随排序表刷新**：每波收波（wave-cadence-30min.md）重排；`ready_actions` 同步更新——钥匙到位时不靠回忆接续。
3. **钥匙到位 = 立刻重启**：GUI 交接回来的会话/账号，按 `ready_actions` 顺序打，先基线后差分；同时从 `waiting` 转 `armed`。
4. **会话时效**：用户给的 Cookie/Token 先测有效性（一个只读 GET），过期回挂起并升级交 GUI 纪律（严禁登出类接口，红线正文见 SKILL.md 红线节 + `rules\`）。
5. **周期回看**：收工 checklist 里过一遍挂起队列——能升交 GUI 的升交（gui-handoff-strategy.md），确认拿不到的（内部账号）标 `blocked-by-design`，下个窗口不再重复登记。

## 与钥匙清单的关系

- key-checklist-management.md 管**所有人工配合项的全景**（谁欠什么、代价多少）。
- 本文件管**具体某条钱面的重启预案**（到位后打什么）。挂起队列每一项必须能在钥匙清单里找到对应行。

## 假点与踩坑

- 空等型挂起：登记后每 10 分钟刷一次登录页看「账号批了没」——挂起的意义就是转场，回头由 key-checklist 统一催。
- 弃单型挂起：写进队列后永不再看。教训：某商户面挂了两周，商户号到手当天打出越权写，但窗口只剩半天——挂起项要进每日开工 checklist。
- ready_actions 不写：钥匙到位时上下文已丢，重头侦察一遍，GUI 交接的会话都过期了。
- 把「需要真实手机号」当 blocker：收码号列进 key-checklist 由老大决定；禁止 agent 自己去搞号——这是人工配合项边界。
- 挂起面挡住当前进度：挂起 ≠ 当前种子的活面没挖完，§1.0.1 闭环照走，挂起只是并行的账。

## 一句话

差钥匙的钱面集中排队：登记即转场、ready_actions 预写好、到位按优先级重启；不空等不弃单，进每日开工 checklist 复核。

## 关联

- strategy/key-checklist-management.md（人工配合项全景）
- strategy/attack-priority-ranking.md（钥匙可得性打分）
- strategy/gui-handoff-strategy.md（GUI 交接单）
- rules/dig-scope-workflow.md §4.2.3（有会话后的对象图打法）
- `record_fact`（会话登记与时效） / `get_credential`（平台凭据）（会话领用与时效）
