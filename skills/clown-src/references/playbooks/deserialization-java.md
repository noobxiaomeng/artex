> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# Java 反序列化打法（指纹→链→最小验证）

高危面但误报坑多。流：流量指纹定是不是反序列化 → 选 gadget 链 → OOB 判活 → 最小 RCE 证明即收手。链条知识全在类型层，本篇只走流程。

## 适用信封

- 请求/响应/Cookie 里见 Java 序列化指纹：hex `ac ed 00 05`、Base64 `rO0AB`、`Content-Type: application/x-java-serialized-object`。
- 组件面：WebLogic（T3/IIOP、`/wls-wsat/`）、Shiro（`rememberMe=deleteMe`）、暴露的 RMI Registry（1099）。
- 报错栈里出现 `ObjectInputStream.readObject` 类调用链（白盒/灰盒线索）。
- 站群同组件多实例时抽一台代表打，其余只做指纹确认（同链复用）。

## 执行步骤

1. **指纹定性**：按上面信封三来源确认「确实存在反序列化输入口」。判据：只有组件名没有序列化数据通道（如只见到登录页）→ 不算入口，收队。
2. **入口通道分类**，按类型分流：
   - Cookie 通道（Shiro 类）：记住 AES-CBC + 默认 key 形态，走步骤 3a；
   - 协议通道（T3/IIOP/RMI）：走步骤 3b；
   - 请求体 Base64/hex 通道：走步骤 3c。
3. **三通道打点**：
   - 3a：先 `rememberMe=任意值` 看回包是否 `deleteMe`（确认 Shiro 面）；再用已知默认 key 列表逐个 AES 加密 URLDNS 探针塞 Cookie。判据：DNSLog 收到查询 → 反序列化确认 + key 正确。
   - 3b：端口探活确认协议 banner 后，直接投 URLDNS 探针对象（JRMP/RMI 需注意 JEP 290 过滤器版本）。判据同 DNS。
   - 3c：URLDNS payload Base64/hex 后替换原序列化字段重放。判据同 DNS。
4. **URLDNS 判活**（唯一安全第一步）：所有通道第一枪都是 URLDNS——只触发 DNS 查询、无 RCE、全 classpath 通用。DNSLog 用自控协作域，token 唯一化。**没有 DNS 回响，禁止直接上 RCE 链**。
5. **gadget 链选择**：判活后按目标组件依赖猜链优先级：CommonsCollections 系 → Spring → Groovy → Hibernate → Jdk7u21。每链一发 `id` 级最小命令（经 Base64 通道注意编码），间隔 ≥5 秒。
   - 判据：命令输出回显或 DNS 二次回响带命令标记 → RCE 确认；
   - 链抛 ClassNotFound/Transform 相关错 → 依赖不在 classpath，换下一条；
   - 无任何回响 → 记「判活过、链全灭」，不虚报。
6. **最小证明收口**：RCE 确认后只补三样证据：`id`（身份）、`hostname`（是不是持久计算面）、一条只读敏感路径 cat（如 os-release 或环境变量，注意脱敏）。到此为止。
7. **关联面回灌**：确认的组件版本/链依赖回灌短表（同组件其它 host 可复用链选择）；判活但链全灭的站留档，gadget 更新后优先回扫。

## 判成标准

- 命令真执行（回显/带标记 OOB）→ 严重候选，按 `rules/vuln-report-format.md`「命令跑起来」条定级。
- 仅 URLDNS 判活（DNS 回响）但 RCE 链全灭 → 写「反序列化确认 + 无可用链」记录，不冒充 RCE；短表留档待新链。
- 默认 key 被改（Shiro 加密后无 DNS 回响）→ 转 padding oracle / SHIRO-721 思路记录，不爆破 key 空间。
- 只确认组件面（T3 banner / 登录页）无序列化数据通道 → 不算入口，N/A。

## 止损与红线

- **禁破坏性命令**：不写文件、不反弹 shell 常驻、不下载执行二进制；`id`/`whoami`/只读 cat 封顶。
- 链尝试 ≤6 条/目标；全灭即停，不在生产上穷举 ysoserial 全目录。
- 协议通道（T3）发包前确认授权范围覆盖非 HTTP 端口；没覆盖只做 banner 级记录。
- 探针域名只用自控协作域；DNS 外带内容不含敏感数据。
- 收队时清掉投过的 Cookie/请求体副本，不把 payload 留在会话池。
- 环境变量 cat 出密钥 → 脱敏留证即停，按认钥闸走，不拿钥连库。
- URLDNS 探针 token 一次性（每目标唯一），防 DNSLog 平台串号误判。
- payload 文件统一放任务 `samples/`，不散落工作目录。
- Shiro 通道记得 padding 一致性检查，探针失败先怀疑编码（Base64/BLE）再怀疑链。
- 协议通道探测在授权边界不明时只到 banner，进一步动作先报主线确认。

## 关联

- 知识库/deserialization-test.md（指纹表 / ysoserial 链清单 / Shiro key 表 / JDK 版本约束）
- 知识库/jndi-injection-test.md（JNDI 与反序列化交叉）、references/playbooks/jndi-injection-playbook.md
- references/strategy/rate-limit-and-ban-discipline.md、credential-pending-queue.md
- references/strategy/rescan_wave.md（链更新后回扫）、false-closure-prevention.md
- rules/vuln-report-format.md（认钥闸 / 定级）、`rules/vuln-report-format.md` 证据链自查
- 知识库/打穿短表.md（反序列化行）、rules/hunt-iter.md（链依赖迭代）
