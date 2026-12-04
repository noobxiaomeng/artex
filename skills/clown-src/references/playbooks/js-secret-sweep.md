> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# JS 钥匙清扫打法

流：静态字符串分级抽取 → 联动工具定位出处 → 复验（禁直接滥用）。JS 里的 key/token/secret/appid 先分级再复验，抄到字符串不算洞。

## 适用信封

- JS 提取阶段已完成（`lanes/recon-js-intel` / `api-recon` skill 静态抽取 产出 `js\` 目录）。
- 前端有地图/推送/对象存储/统计/客服 SDK（这类 key 硬编码高发）。
- sourcemap 泄露命中后（源码树更大）必走本篇一遍。
- 小程序/APK 拆包产物同走本篇（`minapp-api-uncover.md` 第 7 步衔接）。

## 执行步骤

1. **常量抽取**：对 `js\` 目录跑 `api-recon` skill 静态抽取（token/key 常量规则）+ 手工 grep 关键词族（`apikey|appkey|secret|token|accessKey|appid|authorization` 大小写变体）。产出「值 + 文件 + 行号」三元组清单。
2. **四级分级**（每条打标）：
   - A 级：云 AK/SK、私钥 PEM、API 秘钥（服务端语义，能花钱/能读数）；
   - B 级：第三方服务 key（地图/推送/短信——限额消耗型）；
   - C 级：前端公钥类（appid、公开统计 ID——设计上公开）；
   - D 级：手机号加解密钥（前端 AES/SM4 的 key/iv/salt）——按规则**不写**，但记录（喂接口复现用）。
3. **出处固化**：每条 A/B 级记录完整 JS URL（http(s) 全路径）——报告里硬编码条强制要求附完整 JS 地址，这一步现场就做好。
4. **复验（认钥闸流程，禁直接滥用）**：
   - A 级：用对应云厂商/服务 SDK 的**只读身份接口**验证（getCallerIdentity / list 一类）；先假值对照（错 key 应被拒），真 key 通过 → 身份或列表带出 → 过闸。判据：带出身份/列表 → 可写；
   - B 级：调一次该服务最便宜的只读/余额查询接口证明有效；判据：通过 → 有效（价值按限额面写）；
   - 判据不满足（无效/占位/测试 key）→ 标「已复验无效」，防止后续线程重复挖。
5. **联动扩面**：D 级加密钥 + 接口清单 → 复现加密逻辑打接口（`知识库/js-reverse-guide.md` 流程）；JS 里同域的隐藏接口路径补进资产清单。
6. **落盘纪律**：密钥实值只进正式报告（打码策略按平台要求），短表/知识库只留「类型 + JS 文件名」。

## 判成标准

- A 级过闸（身份/列表带出）→ 高危候选；B 级验证有效 → 按消耗型资源定级（中-高看额度面）。
- 只抄到未复验字符串 → 不写（认钥闸）；D 级 → 不写但留复现资产。
- C 级公开语义 → 不写。

## 止损与红线

- **复验只做只读动作**：禁止用 key 创建资源/发消息/消费额度超过一次最小调用。
- 复验失败三次同平台调用即停（防止锁 key 触发告警）。
- 私钥类不在本地解密任何抓包数据留档。
- 抽取跑在本地文件上，不对目标站重复拉 JS（`js\` 已有副本）。
- B 级第三方 key 复验前确认调用不产生计费副作用（地图静态查询类优先）。
- D 级加密钥只用于接口复现，不进任何报告正文。
- 抽取命中量大（>50 条）时先按分级排序复验 A 级，C/D 级只落档不复验。
- 同 key 多处出现合并为一条证据（出处列全部 JS 路径）。
- 复验请求走目标同区域端点（防跨区路由造成假无效）。
- key 命中后的「额度/身份」证明最小化：一次调用带出账号信息即停。
- 撞名误报（业务参数叫 token 但非凭证）标 D 级以下，不再进复验队列。

## 关联

- 知识库/js-reverse-guide.md、sourcemap-leak-test.md（入口）；知识库/打穿短表.md（钥匙行）
- lanes/recon-js-intel；references/strategy/credential-pending-queue.md
- rules/vuln-report-format.md（认钥闸/密钥放哪/硬编码报告条）
- `api-recon` skill 静态抽取、`get_credential`（平台凭据）
- references/strategy/key-checklist-management.md（key 清单管理）、blacklist-hygiene.md（无效 key 标记）
- 知识库/打穿短表.md（钥匙行）、rules/hunt-iter.md（分级口径迭代）
- references/strategy/rescan_wave.md（SDK 更换后回扫）
- references/strategy/evidence-chain-policy.md（key 出处固化）
- references/strategy/credential-pending-queue.md（复验排队）
