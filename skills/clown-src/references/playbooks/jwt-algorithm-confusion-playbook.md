> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# JWT 算法混淆打法

流：token 定位与结构解析 → 算法攻击矩阵（none/降级/HS-RS 混淆）→ 密钥爆破 → **否定也要留档**（干净否定方法论）。本打法特点：否定结论与肯定结论同样值钱。

## 适用信封

- 任意位置见三段式 JWT（`xxx.yyy.zzz`，header 解出 `alg` 字段）：Cookie、Authorization Bearer、URL 参数、localStorage 痕迹（JS 里）。
- 自注册账号能拿到至少一枚有效 token 做模板。
- 登录后可观察「带 token 通过 / 不带被拒」的判定口（用于验证伪造 token）。
- 多端（Web/App/小程序）token 互通时，取权限判定最松的端当判定口。

## 执行步骤

1. **token 解析定位**：解开 header/payload，记录：alg 值、关键 claim（sub/role/exp/iss）、判定口路径。改 payload 里一个无害 claim（如 nickname）重签不了就先只看服务端是否验签（步骤 2 第一枪会顺带回答）。
2. **算法攻击矩阵**（逐条独立验证，每条一枚伪造 token 打判定口）：
   - **alg=none**：header 改 none、删签名、payload 抬权（role:admin 或 sub 换他人）→ 判定口仍认？判据：通过 → 签名完全失效，最硬一枪；
   - **算法降级**：RS256 站把 token 改 HS256、用「公钥当 HMAC 密钥」重签 → 通过 → 混淆成立（公钥从 jwks 端点/证书取）；
   - **弱 HMAC 爆破**：HS256 且密钥可能弱 → 常用密钥表爆破（jwt_tool/hashcat 路线，字典用类型层推荐清单，禁止无限跑）。判据：爆破出密钥 → 可伪造任意身份。
   每枪之间换判定口无害资源（避免同口连打触发风控）；三枪结果独立留档。
3. **claim 篡改验证**：拿到可用伪造路径后只做最小抬权证明——改自己 token 的 role/exp 或 sub 换成另一个自注册测试号，访问一个「改前拒/改后过」的对照口。判据：改后通过 → 伪造闭环。
4. **干净否定流程**（没打穿时同样完整走）：
   - none 拒、混淆拒、爆破穷尽字典仍无果 → 记录「三枪否定 + 字典规模 + token 形态」；
   - 否定结论写进短表备注（防止下个线程重复挖同站 JWT）。
5. **延伸枪**（前三枪灭且时间富余才开）：kid 注入（SQLi/路径穿越/命令注入形态）、jku 指向自控 jwks、exp 不校验。判据同「伪造 token 通过判定口」。

## 判成标准

- 伪造 token 通过判定口（尤其抬权/换 sub 成功）→ 高危候选（会话伪造/接管档）。
- 爆破出密钥本身不算成洞（认钥闸：要生产验证带出身份或列表）；配合步骤 3 闭环才算。
- 三枪干净否定 → 不写报告，但否定记录必须留档。
- kid/jku 延伸枪命中 → 同伪造口径判成；纯 kid 报错信息泄露 → 低价值观察。

## 止损与红线

- 爆破只在本地离线跑（拿 token 回来算），**禁止对登录口做在线爆破**。
- sub 换他人只换自己另一个测试号；不伪造真实管理员账号身份真调管理口（用只读对照口证明即可）。
- 伪造 token 用完即弃；不长期持有可冒充凭证。
- 矩阵三枪 + 延伸一轮 ≤12 发判定请求，间隔 ≥3 秒。
- 爆破字典一轮制：跑完推荐清单即收，不自造超长字典无限算。
- 否定记录含字典规模与 token 形态摘要，不贴 token 原文进短表。
- jku 指向自控 jwks 的验证用完即关服务，不留常驻密钥端点。
- alg 判定口请求 UA 与正常流量一致，避免风控按工具指纹拦截干扰判读。
- 矩阵验证用不同判定口交叉（个人信息口/列表口各一），单口异常可能是实现怪癖不是验签缺陷。
- none 枪的空签名格式两种都试（`xxx.yyy.` 与 `xxx.yyy`），部分实现只认其一。
- 爆破期间 CPU 占用自控（后台 nice 跑），不影响主线其它任务。
- jku 枪的自控 jwks 用后即删，避免留下可被他人滥用的公开密钥端点。
- 否定留档同时记判定口清单，后续复测不用重新找口。

## 关联

- 知识库/oauth-jwt-test.md（JWT 攻击全集 / kid·jku 延伸 / 工具用法）
- references/playbooks/oauth-flow-hijack.md（流程面）、agent-tool-exec-playbook.md（tenant_session 伪造变体）
- references/strategy/credential-pending-queue.md（爆出密钥的待验证处理）
- rules/vuln-report-format.md（认钥闸）、references/strategy/hypothesis-competition.md（否定留档价值）
- references/strategy/false-closure-prevention.md（否定记录防重挖）、blacklist-hygiene.md
- 知识库/打穿短表.md（JWT 行）、rules/hunt-iter.md（否定结论迭代）
- references/strategy/rescan_wave.md（字典更新后回扫否定站）
- references/strategy/tool-fingerprint-hygiene.md（判定口请求指纹）
