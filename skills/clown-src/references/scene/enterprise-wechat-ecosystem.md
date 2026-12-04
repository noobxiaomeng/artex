> 来源: RECONSTRUCTED（按 rules 语义与公开高频模式重构；JS-SDK 签名段含 FIELD 单例素材，已脱敏）

# 企微生态（自建应用 / 代开发 / 通讯录 / JS-SDK）

一句话定位：corpid+secret 泄露、JS-SDK 签名 oracle、通讯录同步面三条主线；JS-SDK 签名 oracle 段为 FIELD 单例经验（源自某电商集团 SRC 任务，已泛化脱敏）。

## 资产形态

- 三类载体：企业自建应用（企业自己开发，secret 在自己服务端）、代开发/服务商应用（服务商一套代码服务多企业=多租户形态）、JS-SDK 网页应用（H5 内嵌企微浏览器）。
- 关键凭据清单（拿到哪个打哪个）：

| 凭据 | 能力 | 验证上限 |
|------|------|----------|
| 应用 secret | 调应用 API、发消息 | gettoken+只读一条 |
| 通讯录同步 secret | 拉全组织架构含手机号 | 读一条即停 |
| jsapi_ticket | JS-SDK 签名 | 对自有 url 验证 |

- 找法：目标资产里的 H5（企微工作台入口）、服务商平台文档域、JS 与配置文件里的 corpid 指纹（`ww`/`wwcorp` 开头特征泛指，非具体号段）。

## 入口特征

- 企微 OAuth 授权链（`/connect/oauth2/authorize` → code → userid）：授权后拿身份的整套流程。
- JS-SDK：页面 wx.config 前调后端签名接口（传 url，返回 signature）。
- 通讯录同步：read 接口可拉部门/成员（含手机号，按权限范围）。
- 代开发应用：多企业共用一套服务商系统，租户参数常在 URL/header。

## 高频洞型

按价值排序：

1. **corpid + secret 泄露（JS/配置文件）**——判成：用泄露凭据 gettoken 成功并调通一个只读接口（如读通讯录一条）；**禁真实发消息/写操作**（最小验证即停）。
2. **JS-SDK 签名 oracle**（FIELD 单例：某电商集团 SRC 实测，签名服务对任意 url 返回有效签名）——判成：签名接口对**攻击者可控的任意 url** 返回有效 signature，可用于对受害者页面伪造企微 JS-SDK 能力（选人/定位/录音类敏感能力）。
3. **OAuth 授权越权**——判成：换 userid/授权 code 上下文拿到他人授权态（访问他人身份的应用会话）。
4. **通讯录越权读**——判成：应用权限范围外的部门/成员可被拉取（越权范围拉手机号=高敏）。
5. **代开发多租户隔离失效**——判成：A 企业租户参数换 B 企业 id 读到 B 企业数据（同 `scene/saas-multitenant.md` 根因）。

验证节奏（凭据类通用）：

- 任何 secret 泄露：gettoken → 一个只读接口 → 截图即收，禁写操作。
- 每一步验证留请求/响应原文（打码 secret 中段），防复现争议。

升链方向（洞成型后往哪打）：

- 签名 oracle → 选人/定位类敏感能力 → 受害者页面伪造演示（自有测试号）。
- 通讯录 secret → 组织架构范围证明 → 手机号字段定级。
- OAuth 越权 → 他人授权态 → 应用内数据面横向。
- 代开发隔离失效 → 租户清单横向 → 多企业影响面合并报。
- corpid 指纹 → 全资产 JS 复扫 → 找更多泄露位。

## 踩坑（已知风险与 FIELD 单例教训）

- secret 泄露验证三步止：gettoken → 调一个只读接口 → 截图留证；发应用消息/改通讯录=对生产的真实写操作，禁止。
- JS-SDK oracle 判成关键在「任意 url」：只对自己域名签名成功不算洞，必须证明攻击者可控 url 也拿到有效签名。
- 企微回调（消息回调 URL/token）别乱试写：验证失败次数多了会触发企业告警。
- 代开发形态先确认授权边界：服务商系统在范围内的，企业侧数据才算可测。
- OAuth code 一次性且短时效：抓包慢半拍就失效，链路验证要一气呵成。

## 关联

- FIELD 单例素材源场景：`scene/ecom-group-sprawl.md`（JS-SDK 签名 oracle 出处）
- 多租户根因：`scene/saas-multitenant.md`；OAuth 链：`知识库/oauth-jwt-test.md`
- 凭据泄露判成：`知识库/info-leak-test.md`；JS 抽取：`知识库/js-reverse-guide.md`
- 最小验证纪律：`rules/src-value-hunting.md` §2；落报告：`rules/vuln-report-format.md`
