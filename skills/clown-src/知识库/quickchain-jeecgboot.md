# JeecgBoot · 已知面快打链（模块）

> 短表行：候选（getDictItems 字典口面型；同型可并 `injection-test.md` 新认法「框架字典口路径段注入」）。
> **历史面型，实测以现场为准。** 国产低代码框架（Spring Boot + Shiro + Vue 前端），高校/政企自建业务系统高频皮；含改皮版（皮换名、骨架同族）。按 `product-quickchain-guide.md` 模板立篇；默认口令值不内嵌，字典源见 `default-cred-test.md` §三。

## 认（指纹）

- 版本横幅：登录页/页脚出「JeecgBoot」/「积木报表」字样；接口族特征头 `X-Access-Token`。
- 接口族（前端 chunk 里搜到即同族）：`sys/login`、`sys/user/list`、**`sys/dict/getDictItems/`**、`jimureport`/`drag` 资源族；前缀常见 `/jeecg-boot/`、`/`（改皮站点看 chunk 命名与接口族，不看皮名）。
- 面在位：`GET {前缀}sys/dict/getDictItems/` 回 JSON 结构（缺参报字段错而非「Token 失效」= 这口没盖鉴权组件）。
- 口诀：**认到 getDictItems 接口族就点一枪字典口**；回「Token 失效」= 鉴权盖住了，转默认口令/未授权面型。

## 打（面型分枪，一枪 + 一对照）

### 面型 A · getDictItems 字典口（历史面型：路径三段可越出预置字典）

- 判定：`getDictItems/` 路径吃三段——表名、取值列、标识列（前端调用形态里能看出来）。历史面型中三段**可指到非预置表/列**，字典口变成任意表查询口；同前缀其它业务口回「Token 失效」即对照（证明鉴权组件没盖这口）。
- 手法：不登录把三段指到非预置对象，回包出真实库内容（表清单/行数据/版本函数结果）即面成立；**只取证明所需最小行**（表名 + 首行脱敏样例），不 dump。这是注入/未授权交叉面，深打按 `lanes/sql-injection/README.md` 红线（不 drop、不整表拖、`evidence_language_guard` 口径）。
- 取证：进数据回包 +「Token 失效」对照 + 指纹三样。
- 假点：字典口只吃预置键（换段回空/字段错）、参数化/白名单校验、非 Jeecg 皮（chunk 无该接口族）。

### 面型 B · Shiro rememberMe 默认 key（历史面型）

- 判定：登录响应/任意口回包带 `rememberMe=deleteMe`（Shiro 在位）+ 服务端是该框架族。历史面型中框架自带 key 未换。**不写 key 值、不写构造**——判别只看指纹与组件在位，利用细节走 `deserialization-test.md` 口径且需现场授权。
- 手法：抓回包看 rememberMe 形态；key 是否已换以现场实测为准（换 key 的站此面不适用）。
- 取证：回包头截图（rememberMe 形态）+ 指纹。
- 假点：无 rememberMe（改 JWT/Session 族）；key 已换（打不进即止，不硬磨）；只有前端皮、后端不是 Java 族。

### 面型 C · 常见未授权面族（同机惯性）

- 判定：同站/同前缀惯性面——swagger/knife4j（`/swagger-ui`、`/doc.html`）直出接口表、Druid 监控台（`/druid/`，见 `ruoyi-druid-console.md` 同面口径）、actuator 族（`/actuator`，见 `info-leak-test.md`）、积木报表历史未授权面（`jimureport` 族出报表/数据源）、文件上传口无校验（按 `file-upload-test.md` 口径）。
- 手法：逐面点一枪，出接口清单/配置/报表即记；**未授权 ≠ 默认口令**，分两篇写（对齐 `default-cred-test.md`「与未授权面的分界」）。
- 取证：直出页面/接口回包 + 去参对照。
- 假点：全部 404/401（闸盖全）；swagger 出的是公开接口表无敏感面；报表是示例数据。

### 面型 D · 默认口令（主登录口）

- 判定：`sys/login` 族登录口；出厂默认账号口令（值从字典源「国产 OA/框架默认表」取，不内嵌）。
- 手法：**单发 + 对照**（对齐 `default-cred-test.md` 纪律）：一次一条、≤1 req/s、错 3~5 次见锁定/图形码即停；登录口若 `captchaEnabled` 出图形码 → 本面不适用（不磨码）。
- 取证：登录成功页 + 一个只读内页截图，立即退出。
- 假点：口令已改（错值对照同错才算没改）；有图形码/锁定；AD/域登录（无本地口令概念）。

## 出（进号/进面后只读取证，全部 GET）

| 面 | 证明什么 |
|----|----------|
| `sys/user/list` 一类名单口（进号后） | 权限面在位：出用户清单（掩码，举 1~2 例） |
| `getDictItems/` 三段换非预置对象 | 出库内容（表清单 + 首行脱敏样例即停） |
| swagger/actuator/druid/jimureport | 各自数据面（接口表/配置/监控/报表数据源） |

## 口径（实测 2026-09-18 · 1 站）

- 字典口差分是数据面：回包能看出条数/内容变化才打；只回「请登录」整段 N/A（对齐 `injection-test.md` 进站勾完标准）。
- 改皮站点认骨架：接口族在、皮名换了照打；皮在接口族没了 → 不适用。

## 假点（不算成）

- 字典口只吃预置键/参数化；三段换非预置对象回空或字段错。
- `getDictItems/` 整口「Token 失效」（鉴权盖住）——转其它面型，不是整篇作废。
- 默认口令已改（error 对照）；主登录口有图形码。
- 未授权面全是 404/401；swagger 只出公开接口表。
- 整站 SPA/catch-all 200（先做随机路径同尺寸对照）。

## 等级口径

- 字典口出全库/任意表行 → 按平台「注入出了他主体的数」条款冲**严重/高危**（按平台注入出他主体数据的条款）；只出版本/库名 = 半条不落盘。
- 未授权面出内部配置/他人数据按对应条款（运维未授权 = 高危 #5 一类，见 `ruoyi-druid-console.md` 等级口径）；默认口令进号按「后台管理员弱口令」条款，影响按登录后最小只读面写。
- 落地按 `rules/vuln-report-format.md` 整包/8 块；字典口深打红线照 `lanes/sql-injection/README.md`。
