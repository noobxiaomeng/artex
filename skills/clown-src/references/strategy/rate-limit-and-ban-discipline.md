> 来源: FIELD-DERIVED（某站群任务出口被封实测提炼，已脱敏）

# 速率与封禁纪律：40发/3min 红线、黑名单台账、停工快照

## 何时用

- 任何对目标站的连续打点（矩阵探针、注入差分、目录/参数枚举）之前，先对表核速率。
- 已经触发 403 全拦 / 连接重置 / 出口 IP 被封时，按本文恢复流程走。
- 收工/停工时随黑名单台账落快照，防续挖二次踩封。

## 速率红线（单例校准值，从严执行）

| 指标 | 数值 | 后果 |
|------|------|------|
| 单出口约 **40 发 / 3min** 对同一目标域 | 触发出口封锁（实测单例） | 全域 403/重置，半小时~数小时不等 |
| 安全工作速率 | ≤10 发/min，串行 | 配合间隔 ≥1.6s/发 |
| 复核专用速率 | 串行 ≥1.6s/发 | report-verification-methodology.md 同口径 |

红线是单例校准，不同站敏感度不同；**保守起见按更严的默认执行**，触发过一次封锁的目标域记入台账后阈值减半。目标响应稳定、无封禁迹象且授权允许时，可在实测基础上适度放宽并记录依据——数值是起点不是天花板。

## 黑名单台账（防续期封禁）

落 `{名}_dig/state/blacklist.json`（追加式）：

```
[
  {"host": "x.example.com", "reason": "WAF全拦-出口级", "ts": "2026-xx-xxT10:00",
   "evidence": "snap_xx.json", "cooldown_until": "2026-xx-xxT11:00", "status": "banned"}
]
```

- **入黑即禁重试**：对已入黑 host 再发任何包 = 给封禁续期。实战教训：入黑后「再试一发看看解没解」，把 30 分钟封成 3 小时。
- 冷却期只做**被动**动作：FOFA 查该域旁站、翻历史回包、整理证据，不碰目标。
- 解禁探测见 blacklist-hygiene.md：冷却期满后先 1 发探（换通道），通了才恢复，且首次恢复速率减半。

## 停工快照（随拉黑台账一起落盘）

触发封禁或决定停工的当下，**先落快照再动别的**：

1. 当前 host 清单 + 探针进度（哪个接口打到哪一步、差分有没有出）。
2. 已出的回包原始落盘（证据链，evidence-chain-policy.md）。
3. 拉黑台账更新（host、原因、时间戳、证据文件名）。
4. STATE 软停标记（`{名}_dig/STATE`：当前种子、当前 host、下一步动作一行）。

快照的意义：窗口丢失/会话被杀后，凭快照可无损续挖，不会重复已触发封禁的动作。

## 触发封锁后的处置序

```
确认封锁范围（edge-block-triage.md 三级判据）
  ├─ payload 级 → 换编码/位置继续（waf-evasion-strategy.md）
  ├─ vhost 级 → 本站记档，换同种子下一活站
  └─ 出口 IP 级 → 全域停手：落快照 → 台账入黑 → 转被动（FOFA/JS 分析/报告）
```

## 假点与踩坑

- 「40 发/3min」当普适参数反着用（觉得还能打 39 发）：它是触发线不是配额，安全速率按 ≤10 发/min 执行。
- 封了换出口硬刚：换出口继续同速率打同一站，等于把新出口也送进黑名单；先降速再恢复。
- 台账只记不查：续挖起手必读黑名单台账（daily-rhythm.md 开工 checklist），否则重踩已封 host。
- 快照拖到收工才写：事故窗口（会话杀/误删）来的时候没有快照，进度全丢——见 incident-response-playbook.md 教训。
- 把封禁当证伪：站被封 ≠ 站没洞；台账里标 `banned` 不是 `no-vuln`，两回事。

## 关联

- strategy/edge-block-triage.md（封锁分级判据）
- strategy/blacklist-hygiene.md（入黑/冷却/解禁全周期）
- strategy/recon-active-probe-discipline.md（预防侧速率表）
- strategy/incident-response-playbook.md（停工快照与灾备）
- `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）（打点前速率闸）
- rules/dig-scope-workflow.md §2（空转纠偏：被封站上堆探测即空转）
