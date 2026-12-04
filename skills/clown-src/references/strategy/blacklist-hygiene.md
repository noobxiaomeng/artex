> 来源: RECONSTRUCTED（按 rules 与 rate-limit 实战语义重构）

# 拉黑台账卫生：入黑条件、冷却期、被动解禁探测、台账随任务迁移

## 何时用

- 每次触发封禁/确认不可达后登记；每次开工先读（daily-rhythm 开工第 4 项）。
- 冷却期满决定「能不能重新碰这个 host」。
- 任务清理/迁移时保全台账。

## 入黑条件（哪些情况必须登记）

| 入黑 | 判据 |
|------|------|
| 出口 IP 级封锁 | edge-block-triage 三级判据确认 |
| vhost 级长期拦（无替代 Host 可用） | 判级记录 + 本轮放弃 |
| 行为封禁升级（429→全拦） | 速率红线触发后 |
| 站方明确封禁提示页 | 「访问被限制」类页面 |
| 人机死挡（无替代通道） | §4.3 必须换线条件 |

**不入黑**：403 单页（可能只是路径级）、payload 级拦截（换 payload 能过）、自己网络抖动（先重判）。

## 台账字段与生命周期

```
{名}_dig/state/blacklist.json（追加式）
{"host":"...","level":"ip|vhost","reason":"...","evidence":"snap_xx.json",
 "ts":"入黑时间","cooldown_until":"...","status":"banned|cooling|probation|cleared",
 "历史":"第几次入黑（第2次起冷却期翻倍）"}
```

- **冷却期基线（保守默认）**：IP 级 60~120min、vhost 级 24h；二次入黑翻倍。被动信号（FOFA 快照持续正常收录/更新）支持时可按下方解禁探测提前评估，不硬等满。
- **probation（观察期）**：解禁后首日速率减半（rate-limit 恢复条款）。

## 解禁探测（被动方式优先，禁止主动硬试）

```
冷却期满 →
  ① 被动判（0 请求）：FOFA 快照该 host 是否仍正常收录/更新（别人视角能不能访问）
     — 快照滞后注意，只当弱信号
  ② 单发探针：换通道（curl，非 python）GET 首页一发
     通 → probation；403/重置 → 冷却期再翻倍，绝不连发
  ③ probation 期：只读+串行 ≥1.6s，逐步恢复；再触发即永久黑（本任务内）
```

**入黑即禁重试**是总纪律：冷却期内的任何「试试解没解」都在续期封禁（FIELD 教训原文）。

## 台账随任务迁移

- 任务清理（desktop-folder §3.2 有报告留 资产/+报告/）：blacklist.json 属过程件会被清——**迁移动作**：把仍有效的入黑条目（目标域级别的）摘出一份并入项目级 `reports\` 或下一任务根的 dig state。
- 意义：出口 IP 相对固定时，上一任务封的域这一任务仍会踩；跨任务的 IP 级记忆只保留「目标域→曾被封」事实，不带会话性信息。
- 冻结名单同理迁移（scope-freeze 联动）。

## 假点与踩坑（反模式）

- 台账当永久黑名单：`banned` 是「本任务内别碰+冷却」，不是「这站没洞」；复核口径里封禁≠证伪（rate-limit 原话）。
- 解禁=恢复原速率：观察期必须减半起步，二次封禁成本远高。
- 被动判当权威：FOFA 快照说活就回打——快照滞后+别人视角≠你的出口解封；单发探针才是确认步。
- 台账不迁移：新任务重踩旧坑；一条迁移摘录一分钟，省一次出口封禁。
- 入黑不落证据：evidence 字段空——复盘「为什么封的」无从查，参数校准（阈值减半）失去依据。

## 关联

- strategy/rate-limit-and-ban-discipline.md（速率红线与快照）
- strategy/edge-block-triage.md（入黑前的判级）
- strategy/daily-rhythm.md（开工必读）/ asset-ageing.md（banned≠cold 分界）
- `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）（黑名单目标打点 → exit 2）
