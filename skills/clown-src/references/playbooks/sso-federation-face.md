> 来源: FIELD-DERIVED（某高校/企业联邦登录SRC任务提炼，已脱敏）

# SSO 联邦面打法

## 适用信封

- 目标登录页出现联邦协议特征：跳转链含 `SAMLRequest`/`SAMLResponse`、`/saml/`、`/Shibboleth.sso/`、CAS 的 `?ticket=`、`/cas/login`、OIDC 的 `authorize`。
- 有 IdP（身份提供方）与 SP（业务站）两层，目标是找联邦配置面的洞：metadata 泄露、注册面开放、Unsolicited SSO。
- 适合高校（Shibboleth 联盟常见）、集团 CAS、并购后多 IdP 共存的场景。

## 执行步骤

1. **IdP metadata 匿名读**：
   - 拉常见 metadata 路径：`/saml/metadata`、`/Shibboleth.sso/Metadata`、`/cas/idp/metadata`、`/.well-known/openid-configuration`（OIDC）；
   - 判据：200 且 XML/JSON 含 entityID、证书、端点列表即命中；
   - 从 metadata 记录：所有 ACS 断言消费端点（SP 清单）、单点登出端点、NameID 格式——这是整摊联邦面的地图。
2. **SP 注册面探测**：
   - 找 SP 侧「新增信任/接入」入口（Admin 面、`/sp/register`、自助接入页），测试未鉴权可访问性；
   - 若能匿名注册自控 SP（entityID 指向 example.com 自控域）→ 半个洞：联邦允许任意 SP 进来。
3. **Unsolicited SSO（IdP 发起的主动断言）测试**：
   - 构造「IdP 主动向某 SP ACS 发断言」的流：拿到自己的合法会话后，看 IdP 是否允许指定 `spentityid`/`RelayState` 任意重定向；
   - 检查 SP 侧是否校验断言受众（Audience）与签名——把 A 应用的断言发给 B 应用的 ACS（自控双应用），通过即 **跨 SP 断言混淆**。
4. **CAS / Shibboleth 差异判据**：
   - CAS 系：`?service=` 参数决定回跳域，测 service 白名单绕过（子串匹配/大小写/编码 `service=evil%2eexample.com`）→ ticket 外带即成（转 `wx-scan-login-hijack.md` 同型收口）；
   - Shibboleth 系：看 `providerId` 是否可注入、本地 `SessionInitiator` 的 `target` 参数开放重定向、以及 metadata 里 entityID 冒充（注册自控 entityID 与受害者 SP 同名 → 断言劫持）。
5. **RelayState 面收口**：联邦流里 RelayState 开放重定向/钓鱼跳转单独记录，与主洞分列。
6. **证据结构**：每个联邦洞都要「协议时序图 + 关键报文（SAMLResponse base64 解开后断言字段截图）」。

## 判成标准

- 成 = 任一：metadata 泄露整联盟 SP 图（配合可利用项才算，单独泄露低危）；匿名注册 SP 成功；跨 SP 断言混淆做实；CAS service 外带 ticket；entityID 冒充劫持断言。
- 只拿到 metadata 无下一步利用 → info 级记录，不硬抬。

## 止损与红线

- 自控 SP/entityID 全部用 example.com 自域，禁注册含真实业务名的冒充 entityID 留存（测完删除/失效）。
- 断言重放测试只用自己账号的断言；禁收集他人 ticket。
- 联盟站（高校联盟）牵扯第三方 IdP → 只打授权范围内的 SP/IdP，联盟边界认 `anti-over-moralization.md`。

## 常见误判与假点

- **「metadata 公开 = 漏洞」**：IdP metadata 设计上常公开，单独可读只是 L2，要配「下一步利用」才成洞。
- **Unsolicited SSO 误判**：IdP 主动发断言本身是合法特性，只有「可指定任意 SP + SP 不校验受众」组合才是洞。
- **断言签名校验「看起来没验」**：报错才暴露验签路径，静默通过≠没验——跨 SP 混淆测试是唯一做实手段。
- **CAS service 白名单「绕过」实为钓鱼跳转**：service 外带的是「跳到你域」不是「ticket 给你」——ticket 在 URL 参数里被你的域收到才算外带。
- **联盟边界误闯**：高校/企业联盟里第三方 IdP 不在授权面，metadata 拿到的联盟图只当情报不打。
- **RelayState 开放重定向单报成高危**：它是联邦链的附属跳转面，按开放重定向档位定级，别抬。

## 节奏与产出物

- metadata 拉取 + 联邦图 15 分钟；SP 注册/混淆测试各 20 分钟一轮，轮末必清理自控注册项。
- 产出物：联邦配置图（IdP/SP/ACS 端点）；协议时序图（关键报文标注）；自控 SP 注册与删除记录。
- 断言样本（自己账号的）base64 解码留档，敏感字段脱敏。

## 关联

- 知识库/`oauth-jwt-test.md`（SAML/OIDC/CAS 断言与签名校验知识）、`open-redirect-test.md`
- references/playbooks/`wx-scan-login-hijack.md`（token 外带同型收口）、`sso-session-planting.md`
- references/scene/`hotel-booking-sso.md`、`edu.md`
- rules/`vuln-report-format.md`
