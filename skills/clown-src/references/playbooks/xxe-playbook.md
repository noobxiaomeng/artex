> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# XXE 打法

流：解析器面发现 → 有回显先读文件 → 无回显转 OOB（自控）→ 升链（SSRF/内网）。payload 语法在类型层，本篇管怎么走。

## 适用信封

- 请求体是 XML（SOAP、SAML、RSS 订阅、XML 导入/校验接口）。
- 文件上传接受 XML 系格式：SVG、docx/xlsx/pptx、epub、XML 配置导入。
- Content-Type 见 `text/xml`、`application/xml`、`application/soap+xml`。
- 报错信息带「DOCTYPE/ENTITY/external」字样的解析器提示 → 解析器面线索。

## 执行步骤

1. **解析器面确认**：提交带外部实体的最小 XML（实体指向不存在的 file:///nonexist），看错误形态。判据：报「entity not found / DTD 相关错误」→ 有 DTD 解析，进步骤 2；报「DTD 不允许 / 完全忽略」时检查解析器和包装格式差异，再依据响应验证 XInclude 或其他相关路径；明确拒绝且无新差异时再收口。
2. **有回显读文件**：根据漏洞假设和目标返回选择文件类型与读取范围；读取足以确认影响的实际内容并受控留存，普通报告脱敏，不做无关批量复制。判据：文件内容出现在响应 → 直接读通道成立。
3. **无回显转 OOB**：参数实体外带到自控协作域（HTTP 或 DNS 通道）。判据：协作端收到带文件内容的请求 → 盲读闭环。**外带只打自控域**，文件内容 base64 进子域或路径。
4. **包装格式分流**：
   - SVG/Office：解包改内层 XML 加实体再打包上传，看预览/解析环节是否触发（步骤 3 OOB 判）；
   - SOAP：信封内注入，结合 `webservice-enum-sweep.md` 的方法面一起打；
   - SAML：AuthnRequest 注入点，详见 `saml-federation-abuse.md`。
5. **升链评估**（读通后）：
   - XXE→SSRF：实体指向内网地址/云元数据路径，响应差异判端口与状态（同 ssrf 打法纪律）；
   - 协议 handler：`file://`、`php://filter`（PHP 站）按类型层 §10 矩阵试；
   - 升链根据响应、解析器行为和证据价值继续验证 SSRF、协议 handler 等影响；出现真实业务副作用或超出授权时停止该具体步骤。
6. **收口回灌**：解析器面（哪个接口吃 XML）、通路形态（回显/盲/OOB）回灌短表；同站其它 XML 接口依据其解析器、包装格式及鉴权差异决定验证路径。

## 判成标准

- 读到敏感文件实内容（配置含密钥、环境变量、源码路径）→ 按泄露内容定级（过认钥闸的密钥另算高危候选）。
- OOB 判活成立但读不出文件（权限/解析限制）→ 记录「XXE 在位、读取受限」，不虚报。
- 只触发 SSRF 探测到内网 → 按 SSRF 口径合并定级，不重复计洞。

## 止损与红线

- 外带目标只用自控协作域；禁止外带到公共 DNSLog 平台带敏感文件内容。
- 按授权与漏洞主张读取能够证明访问范围和实际影响的数据；继续读取的范围由新证据价值、数据敏感性和具体业务后果决定，不做与假设无关的批量复制。留存敏感内容时使用受控证据流程并脱敏共享材料。
- 云元数据返回临时凭证时先确认其主体、权限与授权边界；仅在目标自身授权范围内验证实际可达能力，不对外部服务使用凭证或进行范围外横向访问。
- 实体探测和包装格式的样本量、间隔、嵌套方式及复验根据解析响应、目标健康、限流信号和证据增益动态调整；不设通用次数或深度上限。
- Office 包装上传只改实体声明，不动业务字段，防上传解析影响下游流程。
- SVG 上传后若进入公开相册/预览位，验证完请求删除自己的测试文件。
- 按解析器对参数实体和嵌套层级的响应逐步调整结构；遇到明确解析限制、超出授权或无新增证据时转向其他可验证路径。
- 文件内容外带按证据所需选择范围和分块方式；目标或通道对内容长度有限制时，逐步调整分块并核对结果完整性。
- 外带通道（HTTP/DNS）在开打前先自测连通（自己域名回环一发），通道故障别当成「无漏洞」。
- 对系统信息或文件读取按目标反馈验证；确认读取边界和影响所需证据后停止无关扩展，若继续读取可验证新的授权影响，可按具体业务和数据影响继续。
- SVG/Office 上传功能若有审核队列，测试文件命名带明确测试标记便于平台侧识别。
- 多解析器站点（网关+后端各解析一遍）记录哪个环节吃 DTD，报告里写清注入点。

## 关联

- 知识库/xxe-test.md（payload / 文件目标清单 / 本地 DTD 技巧 / 协议矩阵）
- references/playbooks/webservice-enum-sweep.md、saml-federation-abuse.md
- 知识库/ssrf-test.md（升链口径）
- references/strategy/rate-limit-and-ban-discipline.md、credential-pending-queue.md
- rules/dig-scope-workflow.md §1.5、references/strategy/evidence-chain-policy.md、平台凭证脱敏与离场检查
- 知识库/打穿短表.md（XXE 行）、rules/hunt-iter.md（解析器面迭代）
- references/strategy/waf-evasion-strategy.md（实体被拦时换编码）
- references/strategy/evidence-chain-policy.md（外带回连留证）
