> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# 接口 Fuzz 纪律打法

流：字典选择 → 速率对齐 → **404 判真**（同长软 404 形态识别）→ 命中分流。fuzz 本身无洞型，纪律不对就是浪费配额+封禁；判真不对全是假命中。

## 适用信封

- 任何对路径/参数的枚举场景：接口发现（JS 抽完补漏）、备份文件、隐藏管理面、API 版本枚举。
- 政务类站自定义 404 全 200 的场景是判真重点（单例素材泛化：某政务任务全站软 404，首轮字典全「命中」，判真规则救回误报）。
- 与 `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律） 默认纪律（探活 ≥3 秒/发、并发 ≤2、黑名单禁重试）绑定执行。
- FOFA 翻出的新 host 进清单时先走小字典探针轮，再决定是否扩。

## 执行步骤

1. **字典选择**（按目标类型定，不撒大网）：
   - API 面：小型高价值表（管理/导出/调试路径，几百级）；
   - 备份面：构造变体优先（域名/项目名衍生）+ 常见压缩后缀表；
   - 通用面：单 host 一轮 ≤200 项起步，命中后再扩。
   判据：没有明确目标类型 → 不开 fuzz（先 JS 提取/文档泄露路线）。
2. **速率与闸门**：跑前确认 recon-active-probe-discipline 参数生效（rate ≥3s、并发 ≤2）；一轮中间出现 429/连接重置 → 立即停，记黑名单（blacklist-hygiene），该 host 今日不再枚举。
3. **404 判真——软 404 形态识别**（fuzz 前先建基线）：
   - 随机字符串路径请求 2~3 个（`/zzqx-notexist-<随机>`），记录响应三特征：状态码 / 响应体长度 / 正文形态（标题/文案）；
   - 全部 fuzz 结果与该基线比对：**同码 + 同长（±阈值）+ 同形态 → 判软 404 假命中**；
   - 政务站常见形态：全站 200 + 同一张「页面不存在」HTML、或跳登录页的同长响应——没这步规则时全部会误判命中。
   判据：响应偏离基线（长度显著不同/JSON 业务形态/不同头）→ 真命中候选。
4. **真命中分流**：按命中物类型进对应打法——接口 → api 面打法；备份 → `backup-file-hunt.md`；管理面 → `internal-tool-surface.md`；文档（swagger/api-docs）→ 按文档泄露读接口清单。
5. **一轮收口**：命中率与轮次写进工作记录（「200 项字典 / 3 真命中 / host 无封禁」）；真命中 0 且已走两轮 → 该 host fuzz 关闭，转 JS 提取路线。
6. **参数位 fuzz**（URL 参数发现）：同纪律 + 参数名表小型化；命中新参数后先正常值调用再进对应洞型打法。

## 判成标准

- 本打法判成 = 枚举质量：真命中被正确识别并分流到打法层（后续按各打法判成）。
- 假命中清零：软 404 基线比对后无「字典全中」形态记录。
- 违反速率/黑名单纪律 → 复盘记违规，不产出计分。

## 止损与红线

- 字典轮次上限：每 host 每类型 ≤2 轮；扩字典必须给理由（同型命中证据/新线索）。
- 封禁信号（429/超时模式/页面变化）→ 停 + 记黑名单 + 今日不回访；**黑名单禁重试是硬规则**。
- 不对登录口/验证码口做字典枚举（那是爆破纪律范围，默认禁）。
- fuzz 结果不直接进报告——只有分流后打法闭环的才算洞。
- 软 404 基线每次 fuzz 前重建（站点改版后旧基线失效）。
- 命中后先判内容再打：拿不准的「命中」按低价值观察处理，不急着展开利用。
- 多 host 同轮 fuzz 时按 host 分桶限速，总并发不超 recon-active-probe-discipline 上限。
- 命中分流后该字典项从复测队列剔除，防下轮重复报同命中。
- 自定义 404 跳登录页的形态单独记一类基线（跳转型软 404）。
- fuzz 进度（轮次/命中/封禁）写入 run_log，复盘可查。
- 新字典先在已知 404 站标定误报率，超 5% 误报的字典弃用。

## 关联

- `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）、rules/dig-scope-workflow.md（§1.5 配额纪律）
- references/strategy/rate-limit-and-ban-discipline.md、recon-active-probe-discipline.md、edge-block-triage.md
- references/playbooks/backup-file-hunt.md、internal-tool-surface.md（命中去向）
- 知识库/recon-methodology.md、js-reverse-guide.md（优先于盲 fuzz 的路线）
- references/strategy/coverage-metrics.md（枚举覆盖记账）、waf-evasion-strategy.md（被拦换路线）
- 知识库/打穿短表.md（fuzz 纪律口径）、rules/hunt-iter.md（字典迭代理由留档）
- references/strategy/edge-block-triage.md（429 分诊）、blacklist-hygiene.md（黑名单卫生）
- references/strategy/tool-fingerprint-hygiene.md（fuzzer UA 与并发指纹）
