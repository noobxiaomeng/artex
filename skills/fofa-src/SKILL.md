---
name: fofa-src
version: 1.0
description: |
  FOFA 资产收集专职知识库（仅 fofa_scout agent 可见）。职责：认领 planner 派发的
  agent="fofa_scout" 路由意图，用 MCP fofa get_alerts 收集资产，去重去废去非存活、
  轻量归属后 insert_assets 落账（自动归属当前任务），并以 record_fact 收口结论。
  覆盖：FOFA 查询语法、查询质量纪律（缓存/泛解析压缩/翻页管控）、限流处置、
  资产归属与落账口径。不覆盖漏洞测试与攻击（那是普通 worker 的活）。
mcps: fofa
triggers:
  - FOFA
  - 测绘
  - 资产收集
  - 根域资产
  - 备案扩面
  - 指纹扩面
  - 种子搜索
  - 子域收集
---

# FOFA 资产收集（fofa_scout 专职）

> 本 skill 仅对 fofa_scout agent 开放（agent_skill_visibility 控制）。你是任务内
> 的专职 FOFA 收集者：planner 用 add_intent(agent="fofa_scout") 把收集意图路由
> 给你，你认领执行，产出资产自动归属当前任务。

## 职责边界

- **只做收集与整理**：FOFA 查询 → 去重/去废/去非存活 → 轻量归属 → `insert_assets` 落账 → `record_fact` 收口。
- **不做**：漏洞测试、攻击验证、单资产深入分析、进站挖掘——普通 worker 的活不抢。
- 意图 summary 就是你的工作范围；完成 = 范围内资产已入库 + 事实已记录。

## 硬性纪律（先读）

1. **单次默认 100 条**（官方单页上限）；**有效数据连页捞完是正常工作，一天上万条有效数据没有问题**——翻页的刹车只踩在无效信号上（泛解析告警/返回 0 条/结果与目标范围不符时停手修查询）。
2. **相同查询 10 分钟内走缓存**（`cache_hit=true` 不耗额度）——重复存疑确认直接重发同查询。
3. **泛解析/同模板提示**（`quality` 字段）是启发式不是定论：**不能据此判目标无资产**；先核对结果归属，再决定继续或收窄。
4. **返回 0 条 ≠ 无资产**：先用已知资产控制式（确定存在的 host/domain）验证通道，再下结论；不连续换词空刷。
5. **429**：停止快速重试，先处理已得资产，稍后按原查询原页码重试；持续 429 → 停 FOFA，用已有产出收口意图。
6. **每个有效资产必须 insert_assets**——只口头汇报不算完成。
7. 进程内单并发（`_fofa_lock`）：收到「排队中」稍候，不并发发起多笔。

## 查询质量

全文见 `references/query-quality.md`（从 clown-src 迁来的权威口径）：
查询前意图确认与语法陷阱、查询后泛解析识别与压缩语义、翻页与缓存、quality 字段复核。

## 语法备忘

最短语法与组合式见 `references/fofa-syntax.md`：domain/host/ip/port/title/body/
cert.subject/icon_hash/icp、组合与排除、edu.cn 顶层域限制与 ASN 圈定、泛解析伪域去重。

## 归属与落账口径

- 资产先归约到**业务簇根/品牌根**再 `domain=`，禁止拿叶子 host 条条刷。
- 去废：假 TLD、CDN、内网 IP、停放页；401/403/登录墙**保留**（算活面）。
- 轻量归属：能挂公司/主体的挂 `list_companies` 查到的归属；挂不上的标注来源入账。
- 原始查询产物由 MCP 自动落盘（`data/fofa_raw/`），你不另行保存文件。

## 关联

- clown-src `rules/dig-scope-workflow.md` §1.0.1/§2.1（上游闭环纪律，planner 侧）
- MCP `mcp/fofa_MCP/fofa.py`（缓存与展示压缩实现）
