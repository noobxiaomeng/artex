# 真实案例模式 2025-2026（外查实录·打法链级）

> 来源：中文 SRC 生态（教育 SRC 为主）+ H1/Medium 公开复盘（完整底稿：运维工作区 reports/知识库强化_真实案例检索_2026-11-10.md）。
> 每条：目标特征 | 打法链（入口→判别→利用）| 收录结果 | 来源。证据四级：【实测全文/部分/二手转述/检索转引】。

## 一、框架通杀类（jeecg 全家桶——教育 SRC 高频）

- ⭐ **JeecgBoot 组合链（实测）**：`queryById` 改 `list` 未授权拉全量三要素 → list 返回的 `idPhotoF` 路径拼 `/download` 拖身份证照 → 泄露的登录包整体替换做水平/垂直越权 → phtml 上传 getshell。**指纹**：路径含 `/jeecg /sys /system`、实名参数 `idPhotoF/idPhotoZ`。cn-sec.com/archives/4616313.html（2025-10-27）
- ⭐ **JeecgBoot `.js` 绕过 + filterSql 盲注（实测）**：`/**/*.js` anon 放行 vs Spring 路由差异 → URL 加 `.js` 绕 JWT；四段式 filterSql 注入，`#` 注释消化 `.js`，LENGTH+十六进制比较绕黑名单逐字节脱 password。xz.aliyun.com/news/92753（2026-08-31）
- **JeecgBoot 高频面全景（实测）**：parseSql 注入（CVE-2025-51825）/jmreport SSTI/exportExcel 未授权导出/download 任意读 application.yml/admin 默认口令指纹。cnblogs.com/tlnshuju（2025-12-06）
- **jeecg actuator+api-docs（转引）**：`/jeecg-boot` 后接 actuator→管理接口；`/v2/api-docs`→接口清单→GET 改 POST 构造调用。slimer.cn（2025-10-16）

## 二、支付/业务逻辑（教育 SRC 主场景）

- ⭐ **EDUSRC 支付五实例（实测）**：①改数量 `prodcount` 负数/小数→总价 1 分（价格有验证数量没有）②`money` 参数直改 ③base64 price"加密≠安全" ④最后弹窗页 price 明文 ⑤`totalSubsidy` 参数语义猜测。**共性**：提交订单→生成→支付某环节缺服务端二次校验；**必须手机端抓小程序支付包**；支付类"起码中高危"、须真实订单。zhuanlan.zhihu.com/p/1920775732705105842（2025-06-24）
- **置空鉴权字段（实测）**：验证码字段置空→任意注册；登录口同法→任意用户 Token 接管（根因=空值跳过校验+登录注册共用接口）。CSDN 2401_84760322（2025-11-25）
- **竞态三连 Single Packet（实测）**：Repeater 复制+Group+并行单包→免费配额/关注/积分全破（830→1460 分）；out-of-scope 边界案例仅 $50。medium.com/legionhunters（2025）
- **关单重付+优惠券循环（实测）**：券未回收+订单状态机允许"关闭→再支付"→同券无限抵扣；**优惠券 ID 越权替换**：只校验"该商品可用券"不校验券面额与 ID 绑定→改 couponId 把 20 元券当 50 元用。cnblogs Kurisu-Christina（2025-12-23）/CSDN（2025-07-21）
- **时间信任型签到（实测）**：客户端时间校验→改设备时间越窗+并发一次补齐全部签到。同上。

## 三、云安全（OSS 四连）

- ⭐ **OSS 桶判别三态→遍历/接管/覆盖（实测）**：逐级删 URL 目录——`AccessDenied`=打不动/`NoSuchKey` 或列对象=可遍历/`NoSuchBucket`=可注册接管；AK 识别正则（阿里 `^LTAI[0-9A-Za-z]{12,20}$`、腾讯 `^AKID…`）→行云管家/oss-browser 接管；PUT 覆盖同名 html→XSS 钓鱼。含 EDUSRC 大学证书站小程序实例。cn-sec.com/archives/3854258.html（2025-03-18）

## 四、白盒/源码链

- **AI 辅助接口文档→源码反编译→越权删除（实测）**：swagger 全量→AI 批量转请求包筛未授权→`GetVideo?Path=../` 任意文件下载拖 .NET 源码→反编译发现存储型 SQL 执行（假防护只拦分号）→`DeleteManifest` 普通用户删管理员资源（**唯一收录 $80**；SQL/下载判重）。zhuanlan.zhihu.com/p/2061780484422645395（2026-07-18）——**收录边界启示**：SQL 执行/文件下载在成熟 SRC 判重率高，越权删除这类"对他人资源的破坏性操作"更易收。
- **高校操作手册→垂直越权→SQL 编辑功能→RCE（二手）**：站内挂操作手册（账号规则泄露）→登录→改角色 ID 垂直越权（水平因 UUID 失败）→超管拉 18 万身份证→系统自带 SQL 编辑器执行→RCE。cn-sec.com/archives/3843365.html（2025-03-14）
- **OJ 判题系统黑名单绕过→容器低权 RCE（实测）**：语法错误仍被拦=静态黑名单判别法→`'o'+'s'` 拼接/反射/execve 绕过→`/.dockerenv` 确认容器；**作者未提交**——低权限容器 RCE 的定级分界案例。cn-sec.com/archives/3884960.html（2025-03-26）

## 五、资产测绘/方法论（教育 SRC）

- ⭐ **body 指纹反查同类（实测）**：resumeId 单引号 403 双引号正常→注入判别后，用 HTML 内系统独有参数做 **body 指纹**反查同类资产（比 icon_hash 多数倍命中）→分组批量提交。cnblogs.com/ya7q（2026-05-11）
- **高校资产测绘流（实测部分）**：备案摸家底→FOFA domain+OneForAll 子域（oa/jwc/lib/card 高频）→AI 筛面→人工定位未授权接口。CSDN weixin_28837817（2026-03-08）

## 六、H1 2025 模式组（检索转引，报告 ID 可溯源）

- **IDOR Top20 洞察**：7/20 在 GraphQL（`AddTagToAssets` 等）；8/20 可删改非只读；共性=可预测 ID+缺对象级鉴权。hackerone.com/reports/3154983 等。
- **SSRF 2025 高发面**：链接预览/unfurl（Basecamp #3445890）、DNS rebinding（Burp #3176157）、重定向跟随（Rocket.Chat #3473145）→ 升级走 169.254.169.254。
- **SaaS IDOR 最小复现模板**：自建资源拿请求模板→只改自增 ID→200 且返回他人对象（Vero $150/P3）。

## 沉淀提示

新案例按本格式追加（目标特征/打法链/收录结果/来源+证据级）。**收录边界教训**（judgment：判重与低赏金模式）单独关注——它直接喂 `false-positive-cases.md` 流程类与定级锚定校准。
