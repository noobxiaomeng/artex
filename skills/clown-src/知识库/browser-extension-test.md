> 客户端分工：装扩展、点安装确认交老大（`ddddocr` skill）；本篇管 crx 解包静态面、特权上下文注入面、消息/IPC 面。写不写只认 `rules/vuln-report-format.md`。桌面 Electron/CEF 见 `desktop-client-test.md`；移动端见 `app-client-test.md`；网页 XSS 本体见 `xss-test.md`。扩展是蓝海面：SRC 收的是「厂商发行的扩展产品」自身漏洞——打产品，不是打浏览器、不是打别的扩展。

# 浏览器扩展测试手册（manifest / content script / 消息面 / 供应链）

## 一、适用场景

- 目标厂商在 Chrome/Edge 商店发行扩展，或官网/企业门户分发 crx、策略部署扩展
- 扩展干的活本身有含金量：登录态管理（SSO 接管、代填、会话保持）、抓页面数据（翻译/划词/比价/客服助手）、代调 API（网关助手、内嵌代理）
- 网页面挖平了换面：扩展特权上下文（跨域 fetch、`cookies` API、全网 content script、`storage`）是普通网页拿不到的权限，网页 403 的接口扩展能 200
- 只测厂商自己发行的扩展；第三方个人扩展、非授权商店包不碰

## 二、判定信号（认什么）

crx 拿法：商店详情页「下载 crx」（商店 ID 即扩展 ID），或厂商官网/安装包里的 `.crx`/策略包。拿到后 `crx 头 16 字节跳过即 zip`，解包看 `manifest.json`。企业策略部署看注册表/策略 json 里的 `ExtensionInstallForcelist`。

| manifest 字段 | 面在哪 |
|---|---|
| `permissions` / `host_permissions` | `<all_urls>`、`*://*/*`、`tabs`、`cookies`、`history`、`downloads`、`webRequest`、`scripting`、`nativeMessaging`、`debugger`——每项都是可变现的权限声明 |
| `optional_permissions` | 运行时静默/诱导追加的权限；升级后新增权限用户点「确认」常无感 |
| `content_scripts.matches` | 注入范围；功能只服务厂商域却写全网 = 注入面过宽 |
| `background`（MV2 `scripts`/`page`、MV3 `service_worker`） | 特权面中枢：消息路由、代取请求、cookies 读写 |
| `web_accessible_resources` | 全网可读的包内资源（JS/HTML/本地页常含内部端点与逻辑） |
| `content_security_policy` | `unsafe-eval`、远程脚本源 = 扩展上下文可被喂代码 |
| `externally_connectable` | 谁能给本扩展发消息；匹配 `<all_urls>`/宽域 = 外部网页直接打消息面 |
| `update_url` | 更新源；非商店源要单独看完整性（见枪 6） |
| `oauth2` / `key` | 内嵌 client_id / 固定公钥，配合 `cloud-cred-postcheck.md` 认钥闸 |

打包 JS 里搜关键词定位 handler：`onMessage`、`onMessageExternal`、`connect(`、`sendMessage`、`exposeInMainWorld`、`ipcRenderer`、`chrome.cookies`、`fetch(`、`storage.set`。

## 三、测试步骤（授权口径）

1. **先解包后动手**：crx/安装目录解出 `manifest.json` + 全部 JS；有 `.map` 先还原（`sourcemap-leak-test.md` 同口径），没有再读压缩 JS
2. **权限-功能映射**：拿扩展商店描述列出 3~5 个核心功能，逐个问「这个功能需要哪些权限」，多出来的权限就是攻击面主张（不是洞，是面）
3. **面型对表**：manifest 七面（下节）逐个过；消息面是重点——扩展的鉴权缺失形态和 API 越权同构，按 `idor-test.md` 的 BOLA 思路打「消息里的身份/对象参数」
4. **特权上下文判定**：先确认注入面/消息面可控输入能到特权上下文（background/preload），再谈升链；只在普通网页上下文弹的按 `xss-test.md` 网页口径写
5. **速率与交互**：全静态为主；涉及自家账号登录态只用测试号一个；不磨商店评分/评论、不发扩展商店评论当 PoC
6. **报告归属**：洞写「某厂商扩展（版本号 + 商店 ID）」；换版本复测留同版本证据

## 四、现场枪（四段式）

### 枪 1 · manifest 权限面过宽（over-broad permissions）

- 判定：`permissions`/`host_permissions` 含 `<all_urls>`/`*://*/*`/`cookies`/`history`/`tabs`，而功能清单（商店描述 + 包内逻辑）只服务厂商域；`optional_permissions` 在无业务动作时被静默申请。
- 手法：做「功能 × 权限」映射表找富余权限；富余权限本身不是洞，**用它当杠杆**打枪 2~5——例如 `cookies` 权限 + 任一消息面 = 任意站会话可读。升级 diff：老版本 crx 与新版本 manifest 对比，看新增权限是否走 `optional` 且提示语含糊。
- 升链：全网 content script + `cookies` 权限 + 消息面无鉴权 → 跨站会话读取（对得上人即高危，按 `rules/vuln-report-format.md` 定级）。
- 假点：扩展本职是全网翻译/划词/密码管理器，全网权限是功能本职（不报）；权限富余但没有任何可控输入能碰到特权面（只登记面，不成篇）。

### 枪 2 · content script 注入面与 DOM 窜改

- 判定：content script `matches` 全网（或宽到业务无关域）；脚本里有 DOM sink（`innerHTML`、`insertAdjacentHTML`、`document.write`、`outerHTML` 赋值）且数据源含页面可控输入（`location`、`URLSearchParams`、`postMessage`、DOM 读回的业务字段）。
- 手法：跟数据流「页面可控输入 → content script 处理 → DOM sink/回传 background」。注入点三投递：URL 参数（反射式，发链接即触发）、页面自身 DOM（存储式，等业务渲染）、`postMessage`（构造宿主页发消息）。注意 content script 的世界隔离——**窜改只发生在页面世界**时按存储 XSS 写；能摸到 `chrome.*` API（MV2 content script 可拿部分 API）才算扩展特权面。
- 升链：可控内容被回传 background 当可信数据渲染/代发 → 特权上下文 XSS 级；`chrome.cookies`/`storage` 可读 → 会话级危害（对得上人即高危）。
- 假点：sink 只写自家注入 UI（浮窗），数据源只有自家接口回包（无页面可控输入）；只用 `textContent` 无 HTML sink；窜改内容不含他人数据、不落特权上下文（只算自家 UI bug，不报）。

### 枪 3 · 消息通道鉴权缺失（onMessage sender 校验缺失 / BOLA 式）

- 判定：background 的 `chrome.runtime.onMessage` / `onMessageExternal` / `runtime.connect` port handler 不校验 `sender.id` / `sender.url` / `sender.origin`；或 `externally_connectable` 匹配 `<all_urls>`；或消息体里的身份/对象参数（`userId`、`tabId`、`url`、`action`）handler 不做归属校验直接执行——和 API 越权同构，只是搬进了扩展消息面。
- 手法：① 打包 JS 里枚举 message type/action 清单（搜 `onMessage` 分支的字符串常量）；② 构造恶意页面 `chrome.runtime.sendMessage(扩展ID, {action:..., 参数})`（`externally_connectable` 开着就能打；MV3 下另试 `externally_connectable.matches` 宽匹配）；③ BOLA 式：消息里对象参数换他人 id/换任意 URL，看 handler 是否照办。敏感 handler 形态：代取任意 URL、读 cookies、导出 storage、执行 `tabs.sendMessage` 注入。
- 升链：无鉴权消息 → background 以扩展权限代调跨域请求/cookies → 他人会话数据出（对得上人即高危）；handler 可指定注入脚本 → 特权上下文代码执行面。
- 假点：handler 校验 `sender.url`/`sender.origin` 前缀是自家域（贴出校验代码当证据）；`externally_connectable` 只列自家扩展 ID/自家域；消息面只回显无敏感动作（状态查询类）；单条消息必须扩展内部 UI 上下文才可达（`sender.tab` 空即拒）。

### 枪 4 · background / service worker 暴露面

- 判定：MV3 service worker（或 MV2 background 页）里存在「代取任意 URL」型 `fetch` handler、`chrome.cookies.getAll`、`chrome.scripting.executeScript`/`tabs.executeScript`、`chrome.downloads` 高危 API 的 handler，且这些 handler 可被枪 3 的消息面或外部输入触达。
- 手法：通读 background 的消息路由与 fetch 代理逻辑，重点看 url/path 参数有无域白名单；代取型 handler 直接当「扩展权限 SSRF」打——用它取自家业务接口、他人会话页（扩展发起的请求带的是用户浏览器态）；MV2 background 页有 DOM 的，看 `innerHTML` sink 与 `window` 消息面。
- 升链：代取任意 URL + 用户浏览器态 → 跨域读他人数据；`executeScript` 参数可控 → 任意页注入特权脚本；`cookies` handler 无归属 → 全站会话导出（按 `cloud-cred-postcheck.md` 口径验「能当别人用」）。
- 假点：fetch 域白名单硬编码且不可绕（贴白名单当证据）；handler 都要自家 token 且 token 服务端归属校验；只代取静态资源无业务态。

### 枪 5 · CSP 与 web_accessible_resources

- 判定：`content_security_policy` 允许 `unsafe-eval`/`unsafe-inline`/远程脚本源（MV3 默认收紧，能放宽必有原因）；`web_accessible_resources`（WAR）把含逻辑的 JS/HTML/本地页全网可读——任意外站 `<script src="chrome-extension://<id>/xxx.js">` / `<img>` 探测可读即中。
- 手法：WAR 清单逐个构造外站页面加载探测（onload/onerror 差分）；读到的 JS 搜内部端点、硬编码 token、环境域名、API 契约（抄到钥按 `info-leak-test.md` + `cloud-cred-postcheck.md` 认钥闸走）；CSP 宽的，结合枪 2/枪 3 的可控输入验「远程代码能不能在扩展上下文跑」。
- 升链：WAR 泄露的 JS 含钥/内部端点 → 钥面报告（须过认钥闸）；CSP 宽 + 任一可控注入 → 扩展上下文执行，等价特权 XSS。
- 假点：WAR 只暴露图标/字体/无逻辑资源；CSP 宽但没有任何可控输入能到扩展上下文（不单独成篇）；WAR 里 JS 是公开 SDK 无自家逻辑。

### 枪 6 · 更新劫持 / 供应链

- 判定：`update_url` 指非商店源、明文 HTTP、或可被中间人改写的分发链；企业 crx 分发（官网下载/MDM 推送）无签名/完整性校验；`app.asar.integrity`/包签名缺失或可改。
- 手法：看 `update_url` 协议与域；自更新链抓一次更新请求，看更新清单（XML/JSON）是否 HTTPS + 是否校验包哈希/签名（能替包即中）；企业分发链按「安装包下载 URL 可劫持（HTTP/无 TLS 校验）」打；商店分发本身有签，不用打更新面，只打 `update_url` 覆盖了商店源的怪配置。
- 升链：更新链可劫持 → 恶意版本下发到全部装机 = 供应链 RCE 级（写「可下发恶意更新」，真发包需老大点头，只在本地链路证明）。
- 假点：`update_url` 是商店官方 HTTPS；企业分发走 MDM/内网且有签名校验；只发现 HTTP 但实际不可劫持（HSTS/内网分发/证书钉）→ 半条不写；同名个人扩展的更新链（超范围，不碰）。

### 枪 7 · popup / options 存储泄露

- 判定：`chrome.storage.local`/`storage.sync`、`localStorage`、`IndexedDB` 明文存 token/会话/密钥；options 导出配置含钥；popup 页面 URL/`window.name` 带会话参数。
- 手法：解包搜 `storage.set`/`localStorage.setItem` 键名（token/key/secret/session/cookie）；调试装扩展（`chrome://extensions` 开发者模式）看 `chrome.storage` 实值与 `Local Storage`；`storage.sync` 会同步到账号——拿到钥按 `cloud-cred-postcheck.md` 认钥闸验证（假值对照 + 认钥枪带出身份/列表才算）。
- 升链：抄出的钥能当他人会话/调云 API → 高危（认钥闸口径）；`storage.sync` 泄露 = 跟着账号走，危害面按「所有装机端」写。
- 假点：存的只是 UI 偏好/主题/语言；token 是自家测试占位串（对照打真接口无效）；钥是公开 publishable key（客户端本来就要带）；`storage.session` 只在内存、扩展关闭即失。

## 五、证据留存

- crx 原包 + SHA256、解包目录存任务 `extracted/`（`{扩展名}_{版本}/`）
- manifest 关键字段截图（permissions / matches / WAR / CSP / update_url，带行号）
- 消息面 PoC：恶意页面 HTML + sendMessage 参数 + 扩展 handler 响应截图（含 `sender` 校验缺失的代码行）
- WAR 探测页面的 onload/onerror 差分截图；存储泄露的 storage 实值截图（token 掩码，实值只进正式报告）
- 更新链证据：更新请求/响应原文 + 包完整性校验缺失的代码位置

## 六、报告要点

- 主报「扩展产品自身的面」（消息无鉴权/注入面/存储泄露/更新链），不把「我能解包、我懂 manifest」当漏洞；权限过宽单独不成篇，只作为危害放大器写进对应洞的危害
- 消息面按越权/未授权口径定级：出他人会话/对得上人的数据 → 高危起；只出自家配置 → 中危
- 存储/包内抄到的钥**没过认钥闸不写**（`rules/vuln-report-format.md` 认钥闸：假值对照 + 认钥枪带出身份或列表）
- 每条写明扩展名 + 版本 + 商店 ID/分发渠道；「最新版已修」要注明测的版本号
- 供应链洞（更新劫持）写「可下发恶意更新」到装机用户，不真发包、不碰商店发布流程
- 与 `xss-test.md` §8 分工：扩展 XSS 落在特权上下文按本篇写（危害按扩展权限面），只在普通网页上下文弹的按 `xss-test.md` 写
