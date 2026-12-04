# 主动扫描结果入账（burp scanner → 线索）

> 目标：把 burp 已产出的 scanner issues 接进 `record_fact` 当**线索（lead）**，
> 供后续正向验证。**不直接 report_finding**——主动扫描器输出天然高噪
> （TLS/cookie/CSP 类提示、启发式误报），未经人工/复测验证不得成洞。

## 能力边界（先认这个再动手）

- burp MCP（127.0.0.1:9876，worker/pentest 可见，经本 skill `mcps:` 解锁）
  **没有"发起扫描"的工具**；`get_scanner_issues` 只能**读** Burp 里已跑完的
  扫描结果。扫描本身在 Burp 端人工/半自动发起，ARTEX 侧只做入账。
- 工具是延迟解锁的：先 `SearchExtraTools` 找 `mcp__burp__get_scanner_issues`，
  再 `ExecuteExtraTool` 调用；参数按 Burp 端实际 schema（issue name/severity/
  URL/confidence 等字段）。

## 入账流程

1. **取数**：`get_scanner_issues` 拉全量 issues（一个任务通常几十~几百条）。
2. **归一化去噪**（在内存里做完再落账，别一洞一条）：
   - 按 `issue name` 聚合，同 name 多 URL 合并成一条 lead，URL 列表截断（前 20，其余计数）；
   - 丢弃纯信息级噪音（TLS 版本提示、cookie 缺 Secure HttpOnly、CSP 提示类）
     除非任务目标明确包含配置面；
   - severity 排序取 top（高/中优先，low 只在有富余预算时带）。
3. **落账**：`record_fact`，一条聚合 lead 一次调用：
   - `summary`：`[burp-scan] <issue name> ×N（<top URL 1-2 个>）`
   - `detail`：severity/confidence 分布 + 完整 URL 列表（截断后）+ 取数时间；
   - `evidence`：最有代表性的一条 issue 原始字段（截断 2KB，防 fact 爆体积）;
   - `intelligence: [{kind: "lead", ...}]` 进结构化线索队列（`task_intelligence`），
     状态 pending，等正向验证后 converted。
4. **验证衔接**：lead 不等于洞。后续按 lane 主流程对 top lead 做正向验证
   （构造请求/对照响应），验证成立才走 `report_finding`。

## 纪律

- **每个任务最多一次全量入账**；重跑 burp 扫描后如需增量，先 `list_facts`
  查已有 `[burp-scan]` 前缀 fact，只补新增 issue（避免重复入账）。
- issues **≠** 漏洞成立。任何"扫描器说有洞"在没有自己的请求级证据前，
  只能停留在 lead/pending，不进短表不写报告。
- Burp 端没跑过扫描时 `get_scanner_issues` 返回空——如实记"无扫描数据"，
  不要造。

## 关联

- `references/playbooks/waf-bypass-decision.md`（burp 工具族其余用法）
- `rules/dig-scope-workflow.md`（线索进主链的节奏）
- 平台侧规格（Go 强制层，验证依从性不达标后再上）：
  见运维工作区 `ARTEX-剩余Go项终局验收_2026-11-18.md` §项4 规格。
