> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# CRLF 注入打法（低频，定级克制）

类型层明示：**纯 CRLF 头注入几乎不交**。本篇只做快速分诊：值不值得打、能挂到哪条更硬的链（Host 毒重置 / 日志污染定级参考），打不出链就收。

## 适用信封

- 输入出现在响应头值里（Location、Set-Cookie、自定义头拼接），且未做 CRLF 编码。
- URL 参数/路径直接拼进重定向 Location。
- 只有在「CRLF 能拆头」时才展开，纯反射不展开。
- 下载文件名/导出名拼接响应头的（Content-Disposition 注入位）。

## 执行步骤

1. **拆头探测**：在候选注入点插 `%0d%0a` + 自定义头（`X-CRLF-Test: 1`）。
   - 判据：响应多出该头 → 拆头成立，进步骤 2；
   - 单 `%0a` 与编码变体（`%0d%0a` 双写）各补一发；
   - 被编码成字面量/拦截 → 记录「过滤在位」，收队。
2. **能力分级**（拆头成立后只走一轮）：
   - **Set-Cookie 注入**：注入会话 Cookie 覆盖（`Set-Cookie: session=attacker`）→ 可能造成会话固定，判据：后续请求 Cookie 生效；
   - **Location 覆盖**：注入第二个 Location → 部分客户端取第一个/最后一个的差异行为；
   - **响应拆分到正文**：能注 `<script>` 进正文 → 本质是存储 XSS，转 XSS 口径定级。
3. **挂链判定**（决定交不交的关键）：
   - 能不能进重置邮件链（拆头影响 Host 拼链）→ 有则并入 `host-header-playbook.md` 报，CRLF 只当载体；
   - 能不能污染日志/缓存（`cache-poisoning-playbook.md` 的 unkeyed 入口）→ 有则按那条链报；
   - 都挂不上 → 纯拆头，按「不写」处理。
4. **日志污染定级观察**（组件面才做）：管理后台有日志查看页且日志渲染 HTML 时，CRLF + HTML 注入可升级为存储 XSS。判据：日志页执行标记 → 按存储 XSS 报；日志页纯文本 → 不写。

## 判成标准

- 拆头 + 真实危害链（会话固定/存储 XSS/缓存投毒载体）→ 按挂上的链定级，CRLF 不单独成篇。
- 纯拆头无下游 → 不写；最多短表一行备注。
- 日志污染到存储 XSS → 按 XSS 口径（对得上 XSS 判成标准）。
- 邮件头拆分（收件人注入）类 → 按邮件面口径评估，默认低频不深挖。
- 重定向参数拆出第二个 Location 且浏览器采纳 → 并入开放重定向口径，不单列。

## 止损与红线

- 拆头探测每参数 ≤3 发（`%0d%0a`、`%0a`、编码变体各一）。
- Set-Cookie 注入只用测试值，不伪造他人会话值。
- 邮件类拆头并入 Host 打法纪律：自己的号、发信一轮 ≤3 封。
- 本打法默认 15 分钟盒；无链可挂立即转面，不在 CRLF 上磨定级。
- 日志污染验证只用标记字符串，不注入 HTML 标签进生产日志（除日志页渲染验证那一发）。
- 拆头成功后不追加注入更多头（一次拆头证明足够，连环注头易触发告警）。
- 邮件链占用发信口时先看当日已发数量，超限转隔日。
- 拆头成立但所有挂链接口都要登录态时，转「登录后 CRLF」变体（带会话再试一轮）再收。
- Content-Disposition 注入只加无害文件名标记，不构造下载执行类内容。
- 本篇与走私面（smuggling）不混打：拆的是「响应头」还是「请求体 framing」先分清。
- 纯 CRLF 观察行进短表时标注「已判不写」，防后续线程当漏挖重打。

## 关联

- 知识库/crlf-injection-test.md（默认不写的口径）、知识库/ghost-bits-cast-test.md（邮件/走私公式）
- references/playbooks/host-header-playbook.md、cache-poisoning-playbook.md
- 知识库/xss-test.md（挂链后口径）、rules/vuln-report-format.md（不写条）
- references/strategy/low-value-cut.md、rate-limit-and-ban-discipline.md
- 知识库/打穿短表.md（CRLF 默认不写口径）、rules/hunt-iter.md
- references/strategy/false-closure-prevention.md（拆头在位无链的留档）
- references/strategy/evidence-chain-policy.md（挂链证据归并）
