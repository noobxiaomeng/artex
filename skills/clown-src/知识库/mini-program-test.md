> 写不写只认 `rules/vuln-report-format.md`。微信开发者工具/真机 GUI 操作交老大；本篇管包获取口径、解包静态面、接口矩阵。云开发数据面越权与 `idor-test.md`「云开发匿名用户表」「匿名会话读报名表」同根，本篇补小程序侧入口。

## 一、适用场景

- 目标有微信/支付宝/抖音小程序，网页无对应功能或功能阉割
- 小程序接口带独立网关前缀（/wxa/、/miniprogram/、云函数名直调）
- 要找网页里没有的私有接口与写死的云配置
- 小程序承载 B 端能力（核销、员工端、扫码登记）而网页只做 C 端展示——B 端口常只靠「前端不显示」当隔离
- 平台收录含小程序面（教育/零售 SRC 常见「小程序单独算资产」口径，核对 `platforms\{平台}\速查.md`）

## 二、判定信号（认什么）

- 微信 PC 版 `WeChat Files\Applet\` 下出现 `wx32...` 开头目录（含 wxapkg 包）
- 安卓 `/data/data/com.tencent.mm/MicroMsg/{用户hash}/appbrand/pkg/` 下 `_xxx.wxapkg`（需 root/模拟器）
- 抓包见 `servicewechat.com` 域或云函数 URL（`tcb-api`/`api.weixin.qq.com` 带 appid）
- 小程序前端能匿名打开、接口不需 code 换 session 就出数
- `project.config.json` 残留（解包根目录）：`appid`、`projectname`、编译模式（能对出主体）
- 页面栈里有「员工/核销/管理」类标题但入口按钮隐藏（`wx:if` 控制）
- 抓包回包 JSON 里直接带 `openid`/`unionid` 字段（服务端把身份回显给前端 = 可换打）
- 上传/下载走独立 OSS 直传域且前端带签名参数（STS 类，对齐 `file-upload-test.md`）

## 三、测试步骤（授权口径）

0. **工具链**：node + wxappUnpacker/unveilr（解 wxapkg）、jadx 不需要；微信开发者工具可「导入」已解包源码直接跑（GUI 操作交老大）；抓包同 app 侧（Charles + 手机代理，小程序流量走微信进程）
1. **包获取**：PC 微信打开过小程序后本地 wxapkg 即落盘（路径同上，按 wx 开头目录名定位目标 appid）；真机路径需 root 模拟器更省事。**不破解微信本体、不碰别人小程序的付费功能**
2. **解包（wxapkg_unpacker 口径）**：用 `wxappUnpacker`/`unveilr`（wxapkg_unpacker 同类）解开主包+全部子包：`node wuWxapkg.js [-d] 主包.wxapkg`，子包依赖主包解出的结构再逐个解。产出即小程序前端源码树（wxml/js/json）
3. **静态面排查**：
   - `app.json` 看全部页面/分包清单（找隐藏页：管理页、测试页、未上架活动页）
   - 全局搜 `appid`/`appKey`/`appSecret`/`secretKey`/`accessKey`：**AppSecret 出现在小程序前端 = 泎露**（能换 access_token 调服务端 openapi）
   - 云开发配置（env id、集合名）+ 写死的云函数名
   - 请求封装层抄签名算法与盐（与 app 同思路）
4. **接口矩阵**：小程序抓到的接口照 `dig-scope` §4 打全类型；重点：匿名可调的管理类云函数、`wx.request` 域名的测试环境
5. **云开发 API 越权**：匿名/低权 token 打 `_` 云函数或数据集合 REST（口径全在 `idor-test.md`「云开发匿名用户表」，含行权限失败改文档库 query 的别停表）。小程序侧三个高频皮：
   - `wx.cloud.callFunction` 直调未鉴权函数（函数名在解包源码里全可见）
   - 数据库 REST `tcb-api` 带匿名 ticket 查 `users`/业务集合
   - 云存储 `cloud://` 前缀文件无 ACL 校验（列桶/直下他人文件）
6. **身份链对照**：`wx.login` code 换 session 的口若回显 `session_key`（应在服务端保密）→ 拿 key 可解密用户敏感数据包（手机号/水印），单独一条

## 三点五、平台差异备忘

- **微信**：包在 PC 端 `WeChat Files\Applet\` 或安卓 `appbrand/pkg/`；接口域 `servicewechat.com`；云开发走 tcb
- **支付宝**：包在 `com.eg.android.AlipayGphone` 数据目录（需 root）；小程序 id `2` 开头；接口走 `alipay.com` 网关
- **抖音**：包在字节系数据目录；接口走 `snssdk.com`/`zijieapi.com`
- **request 合法域名**只是客户端约束：抓包见实际请求域与后台配置不一致（IP 直连、http）时，说明服务端没按规范收口——这些域常没 WAF
- 小程序代码里 `wx.request` 封装层常统一加 `Authorization`；注意匿名态下这个头是什么（空/游客 token）——游客 token 能打通的口都是未授权面

## 四、现场枪

1. **AppSecret 前端写死**：认=解包源码出现完整 `appSecret`/`secret` 字段（微信小程序 appSecret 本就只应存服务端）；打=抄出来走 `https://api.weixin.qq.com/` 换 token，再调该 appid 的 openapi（发模板消息/拿用户信息按平台范围）；成=token 换到且能调敏感接口；假=字符串是占位/别家 SDK key/已重置
2. **隐藏管理页直开**：认=app.json 页面清单里有 `admin`/`manage`/`test`/`login` 类路径且前端无入口；打=拼路径直接开（小程序内 navigateTo 或改包重编译）；成=未登录出管理功能/他人数据；假=页面有独立服务端鉴权
3. **云函数未鉴权直调**：认=解包出云函数名且前端匿名调用；打=匿名/假 openid 直调写操作类云函数；成=数据落库或他人记录可读；假=云函数侧校验 openid（报错别停，换 code 换的真 openid 再对照）
4. **子包越权面**：认=分包里的内部员工/BD 端小程序（同 appid 或同账号体系）；打=用 C 端身份调 B 端接口（同网关不同函数）；成=C 端票通了 B 端口；假=网关按端隔离
5. **合法域名外的裸接口**：认=解包出 IP 直连/http 域接口（不走合法域名清单）；打=直连该域打全矩阵；成=无 WAF 且越权/未授权成立；假=域有独立网关鉴权
6. **体验版/开发版接口**：认=解包配置里有 `envVersion` 分支（develop/trial/release 不同 host）；打=把 release 包的请求改打 trial host；成=trial 环境鉴权更松出数据；假=三环境同闸

### 解包操作备注（wxapkg_unpacker 口径）

- 主包先解：`node wuWxapkg.js 主包.wxapkg -d`（-d 产出可读目录）；子包要在主包解出 `page-frame.html` 后同目录再解，否则缺依赖
- `__APP__.js`/`app-service.js` 是逻辑层入口：请求封装、签名、云函数名都在这里全局搜
- 遇 `subPackages` 字段：每个子包单独 wxapkg，都要解（管理端常藏在子包）
- PC 端最新加密（wxapkg 头部异化）解不动时：换安卓端旧版本微信抓的包，或记「PC 包加密」转真机路径获取——不硬磨超过 15 分钟

## 五、证据留存

- wxapkg 原包+解包产物存 `extracted/{小程序名}/`；app.json/关键 js 摘录进报告
- AppSecret 位置给文件路径+行号截图；换 token 请求/回包全文（密钥打码后贴）
- 隐藏页与管理功能录屏或页面截图（URL/路径可见）
- 云函数调用给「匿名成功 vs 鉴权报错」对照回包
- wxapkg 原始文件（哈希）+ 解包目录树清单（`tree /f` 输出）存 `extracted/`
- `project.config.json`/`app.json` 原文摘录（appid、页面清单、分包配置）
- session_key 回显证据：登录回包原文（key 打码一半）+ 本地解密对照结果

## 六、报告要点

- AppSecret 泄露按「能换 token 并调了什么」写实际影响；只泄露不能调 = 按低危参考（对齐平台粒度）
- 云函数越权对齐 `idor-test.md` 口径：读差分优先、写要能回滚
- 解包本身不是漏洞，报告写解包后打成的洞（面泄露/越权/未授权）
- 拿别人的 wxapkg（非授权目标）不打不报；只打授权范围内 appid
- 云函数/云数据库面按 `idor-test.md` 口径写（未授权读他人数据为轴），不把「云开发配置暴露」单独凑数
- session_key 回显按「可解密用户敏感数据」写影响，给本地解密前后对照
- 体验版/开发版接口（枪 6）若数据与生产共库，按生产口径定级；独立库则降档写实
