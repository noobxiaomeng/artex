> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# SAML 联邦滥用打法

流：metadata 定位 → 断言签名面分析 → 签名包装/断言篡改/注释截断三枪 → XXE 注入点补枪。SAML 面在国内 SRC 偏低频，见到企业 SSO/统一身份网关再开。

## 适用信封

- 登录流程出现 SAMLRequest/SAMLResponse（POST 表单 base64 或 XML 明文）。
- 有 FederationMetadata / metadata XML 端点可读。
- 统一身份认证网关、跨组织单点登录场景（教育/政企集团常见）。
- Shibboleth/ADFS/自研 SSO 网关指纹（登录跳转链里带 SAML 参数即可认）。
- 授权范围确认覆盖「向目标 ACS 提交构造的 SAMLResponse」这一动作。
- IdP 与 SP 时钟/时区配置差异明显时（断言时间窗敏感），时间篡改枪优先级上调。

## 执行步骤

1. **metadata 采集**：抓 IdP/SP metadata XML，记录：EntityID、证书指纹、断言消费端点（ACS URL）、签名算法。判据：metadata 可匿名读 → 基础信息面；顺带记 NameID 格式（邮箱/持久 ID——后续篡改目标）。
2. **断言结构分析**：自己的号走一遍 SSO，落一份真实 SAMLResponse 解开，标注：Assertion 数量、Signature 位置（包 Response 还是包 Assertion）、签名引用的 URI。
3. **签名包装攻击（XSW）**：复制原断言、插入恶意断言（改 NameID 成另一自注册测试号或抬 role 属性），调整结构让「应用读第一个、验签验第二个」。常用形态 5~8 种（类型层 §3.1），逐构造造一枚打 ACS。
   - 判据：登录成功且身份是恶意断言里的 → XSW 闭环；
   - schema 校验拒/签名校验拒 → 换下一形态，不微调死磕；
   - 全形态灭 → 记「XSW 已走」，进步骤 4。
4. **断言直接篡改**：若步骤 2 发现签名只盖部分元素或没盖关键属性 → 改 role/NameID/过期时间后原样提交。判据：篡改被接受 → 签名范围缺陷。
5. **注释截断**：NameID 里插 XML 注释对截断（`victim<!--` ... `-->attacker`），利用解析器差异让校验与使用看到不同身份。判据同上。
6. **XXE 补枪**：SAMLRequest（SP→IdP 方向）注入外部实体，按 `xxe-playbook.md` 流程走（IdP 解析请求时的盲 XXE 面）。判据：OOB 自控域回连 → 独立成洞。
7. **收口**：测试身份登出；全部构造请求与响应留证。

## 判成标准

- XSW/篡改/截断任一枪使登录身份变成攻击者指定身份 → 高危候选（会话伪造/接管）。
- XXE 独立判成（读文件/OOB 闭环）→ 按 XXE 口径。
- metadata 泄露 + 证书信息 → 不单写，只作攻击面铺垫记录。
- 断言时间窗绕过（exp 拉长被接受）→ 并入篡改枪结果，不单列。

## 止损与红线

- 身份篡改只换成自己另一个测试账号；禁止冒充真实管理员身份操作业务写口。
- 每种 XSW 形态一发，总量 ≤10；构造失败（schema 拒）不无限微调。
- SSO 面涉及多个机构身份源时，确认授权范围覆盖「发起伪造登录」这个动作。
- 30 分钟三枪全灭 → 转 OAuth/JWT 面（同站常并存）。
- 断言里的真实他人身份值（测试中意外带出的）不使用、不留档，立即丢弃。
- metadata/证书类信息只做攻击面铺垫记录，不写单独报告。
- XXE 补枪的外带纪律按 xxe 打法红线（只打自控域）执行。
- RelayState 参数同轮观察（绑定流转数据，有时可注路由），但不当主枪。
- 构造的 SAMLResponse 只发向目标 ACS，不向 IdP 端点提交构造报文。
- 断言解码工具输出直接落任务目录，不在对话/短表贴完整断言 XML。
- 步骤 1 的 metadata 与步骤 2 的真实断言分开归档，标注时间戳防版本混淆。
- XSW 构造脚本随任务存档（复测同站直接改 NameID 重跑）。

## 关联

- 知识库/oauth-jwt-test.md（SAML 节：XSW 形态 / 篡改 / 注释截断原文；SAML Raider 工具）
- references/playbooks/xxe-playbook.md（补枪）、oauth-flow-hijack.md、jwt-algorithm-confusion-playbook.md
- references/scene/edu.md、gov-service-cloud.md（SSO 高频场景）
- `rules/vuln-report-format.md` 证据链自查、ddddocr skill（SSO 走流协作）
- references/strategy/hypothesis-competition.md（XSW 形态轮次管理）、gui-handoff-strategy.md
- 知识库/打穿短表.md（SAML 行）、rules/hunt-iter.md（形态迭代）
- references/strategy/false-closure-prevention.md（XSW 已走留档）
- references/strategy/rate-limit-and-ban-discipline.md（ACS 提交频控）
