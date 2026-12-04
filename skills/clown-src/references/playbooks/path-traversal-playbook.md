> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# 路径穿越 / LFI 打法

流：参数位定位 → 编码矩阵过 WAF → 截断/包装进阶 → 读敏感文件判成。变体 payload 矩阵在类型层，本篇管流程与判据。

## 适用信封

- 参数名命中高频模式：`file`、`path`、`page`、`dir`、`template`、`lang`、`download`、`read`、`view`、`src`、`doc`（类型层 §15 全表）。
- 功能面：文件下载/预览、模板加载、语言包切换、PDF/图片生成、导入导出。
- URL 直接拼文件名（`?file=report.pdf`）且未见白名单跳转的。
- 报错带绝对路径的站优先（路径已知，字典直接从已知目录起跳）。

## 执行步骤

1. **基线确认**：正常参数值请求一次记录响应（这是后续判真 404 的对照）。判据：能控制返回内容随参数变化 → 可测面成立。
2. **直达变体**：先裸 `../../../` 序列指向系统判活文件（Unix passwd / Windows win.ini）。判据：文件特征内容（root:x: / [fonts]）出现 → 直通成立，跳步骤 5。
3. **编码矩阵**（直达被滤/WAF 拦时逐族上）：
   - 单编码 `%2e%2e%2f` 族 → 双编码 `%252e%252e%252f` 族；
   - 过宽 UTF-8（`..%c0%af`）与全宽斜杠；
   - 过滤剥离型：`....//`、`..././`（剥完还原成 `../`）；
   - 混合大小写与反斜杠（Windows 目标）。
   每族一发，回包与步骤 1 基线比对。判据：任一族出文件特征 → 记住该族，进步骤 5。
4. **进阶通道**（编码全灭再开，按服务器栈选）：
   - PHP：`php://filter` 读源码（确认路径而不只是文件存在）；peardcmd / 日志包含等 RCE 升链只记录线索，不真打；
   - 截断：`%00` 后缀截断仅老 PHP（<5.3.4）有效，一发判死即收；
   - 路径参数：分号、`#` 截断变体。
5. **读敏感文件判成**：通路确立后按价值序读（小型证明即可，不批量拉）：
   - 应用配置（.env / config / 数据库连接配置）；
   - /proc/self/environ（环境变量含钥机会大）；
   - 服务配置（nginx/apache 站点文件 → 内网后端线索）；
   - 密钥文件（.ssh、云 credentials）——读到即脱敏，过认钥闸流程。
6. **影响定级**：按读到的最敏感内容定级；只有 passwd 用户列表无密钥 → 中低档，按 `references/strategy/low-value-cut.md` 评估是否值得写。
7. **回灌**：确认的绕过族与有效路径字典回灌短表（同站其它下载点直接用）；绝对路径线索（报错带出的）补充进下一轮字典构造。

## 判成标准

- 读出应用配置/环境变量/密钥类文件实内容 → 成洞（含库连接串/云钥按认钥闸走高危候选）。
- 只读出系统文件（passwd/win.ini）→ 证明通路，价值看后续能读什么；读不到更多则不勉强。
- 同长软 404（返回自定义错误页但状态 200）→ 不算通，按 `endpoint-fuzz-discipline.md` 的 404 判真法排除。

## 止损与红线

- 编码矩阵每参数位 ≤10 发，间隔 ≥3 秒（`references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律））。
- 只读证明，不写不删不覆盖文件；`php://filter` 只读源码不注入。
- 读到密钥/私钥：脱敏留证即停，钥匙本身不拿去连生产（认钥闸纪律）。
- 三族编码 + 一轮进阶全灭 → 该参数位收，换参数；不在同一位置刷几十个变体。
- 日志包含链只记录可达性，不在生产日志里注入 payload（污染日志影响排障）。
- 读出的配置内容脱敏后再进 evidence，连接串实值只进正式报告。
- Windows 目标盘符/大小写变体一轮即止，不在双栈间反复横跳。
- 文件读取目标优先「小而有证明力」的，不为凑数读大文件。

## 关联

- 知识库/path-traversal-lfi-test.md（变体矩阵 / 目标文件全表 / PHP 升链 / 参数名模式）
- references/playbooks/endpoint-fuzz-discipline.md（404 判真）、backup-file-hunt.md（同源文件面）
- references/strategy/low-value-cut.md、credential-pending-queue.md
- rules/vuln-report-format.md（认钥闸）、`references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）
- references/strategy/waf-evasion-strategy.md（编码族被拦时换族）
- 知识库/打穿短表.md（LFI 行）、rules/hunt-iter.md（有效路径字典迭代）
