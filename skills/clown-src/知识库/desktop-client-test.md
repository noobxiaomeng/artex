> 互补分工（别重复）：移动端抓包/包内静态/证书钉见 `app-client-test.md`；「XSS → RCE」「自定义协议塞外站 URL → RCE」两条升链见 `xss-test.md` §8，本篇不重抄。本篇管**桌面客户端（Electron / CEF / QtWebEngine / 自研壳）**自己的面：asar/资源解包、preload/contextBridge IPC 面、本地监听端口与调试端口、deep link/scheme 劫持、自动更新劫持、日志/凭据残留。写不写只认 `rules/vuln-report-format.md`；装客户端、点安装/协议确认交老大（`ddddocr` skill）。

# 桌面客户端测试手册（Electron / CEF 壳）

## 一、适用场景

- 目标发行 Windows/macOS 桌面客户端（办公套件、IM、网盘、运维/开发工具、金融终端）；SRC 常把「客户端产品漏洞」单列收
- 客户端是壳 + 内嵌 Web：本体是 JS/HTML，解包即得源码——比 APK 逆向轻一个量级，优先打
- 网页版阉割/风控严、客户端带特权能力（本地文件、剪贴板、命令桥、自动登录）
- 判别壳型：安装目录有 `resources/app.asar`、`electron.asar` = Electron；`libcef.dll`/`locales/` + `*.pak` = CEF；两者都有 web 资源与本地桥面

## 二、判定信号（认什么）

| 面 | 认法 |
|---|---|
| asar/资源解包 | `resources/app.asar` 可 `npx asar extract` 直接还原目录树；`.js.map` 残留（`sourcemap-leak-test.md` 同口径）；`app.asar.integrity` 缺失/可改 |
| preload/IPC | 包内 `preload.js`：`contextBridge.exposeInMainWorld` 暴露的 API 清单；`ipcRenderer.invoke/on` 的 channel 名；主进程 `ipcMain.handle/on` 的 handler 清单 |
| contextIsolation 判别 | `nodeIntegration: true`；`contextIsolation: false`；`sandbox: false` + preload 透传危险通道（fs/exec 类）——三者任一 = 页面世界能摸 Node |
| 本地监听端口 | `netstat -ano` 看客户端监听 `127.0.0.1` 端口；`--remote-debugging-port`、DevTools 9222 族；无鉴权 HTTP API |
| deep link/scheme | 安装时注册的协议（Windows 注册表 `URL Protocol`、macOS `Info.plist` `CFBundleURLSchemes`）；包内 `setAsDefaultProtocolClient`/`open-url`/`second-instance` |
| 自动更新 | 更新配置在包内（electron-updater 的 provider/feed URL、Squirrel 的 `RELEASES`）；更新请求的协议与完整性校验 |
| 日志/凭据残留 | `%APPDATA%/{产品名}/`、`~/Library/Application Support/{产品名}/`：`logs/`、`Local Storage/`、`Cookies`（SQLite + leveldb）、`config.json`/`*.db` |

## 三、测试步骤（授权口径）

1. **解包先行**：安装目录整体拷进任务 `extracted/{产品名}/`；`npx asar extract app.asar out/`；有 `.map` 先还原（`sourcemap-leak-test.md`），没有读压缩 JS（全局搜关键词：`exposeInMainWorld`、`ipcMain.handle`、`exec`、`spawn`、`token`、`update`）
2. **特权判定**：先判壳的隔离配置（`BrowserWindow` 构造参数），再看 preload 桥——**「页面世界的可控输入能不能到 Node/命令」是唯一判据**，桥死了只按普通网页面打
3. **面型对表**：下节六面逐个过；IPC 面按 BOLA 思路打 handler 参数（`filePath`/`userId`/`tabId` 无归属校验 = 客户端版越权，对齐 `idor-test.md`）
4. **本地端口**：只看本机客户端自己监听的口；别的进程流量不看不留；调试端口只在本机验证可达性
5. **交互边界**：deep link/协议确认弹窗交老大点；自动更新只抓请求与校验逻辑，不真发伪包给线上用户（本地链路证明）
6. **收尾**：测试号会话退出；本地测试残留（自建文件/测试配置）删掉

## 四、现场枪（四段式）

### 枪 1 · asar / 资源解包泄露

- 判定：`app.asar` 未加密可直解；还原树里出现完整源码、`.js.map`、内部 API 契约、测试/预发环境域名、写死的 key/盐/口令生成规则、更新 feed 配置。
- 手法：解包后三搜：① `.map`/`sourcesContent`（还原源码树）；② `secret|appKey|password|token|-----BEGIN`（抄钥）；③ `test|pre|gray|uat`（环境域名清单）。抄到钥按 `info-leak-test.md` + `cloud-cred-postcheck.md` 认钥闸验证；环境域名属授权范围才打（`app-client-test.md` 同纪律）。
- 升链：源码出 IPC 契约 → 精确定位枪 2 的 handler；写死钥/口令规则 → 按 `打穿短表.md` 簇二口径验活；asar 未签名 + 更新链弱（枪 5）→ 本地包篡改面。
- 假点：只有第三方 SDK 无自家逻辑；钥是占位/公开 publishable 值（假值对照无效）；环境域名在授权范围外（只记台账不打）；加密 asar 但密钥就在旁边（那是形态价值，按实测升链再议）。

### 枪 2 · preload / contextBridge IPC 面（含 contextIsolation 绕过判别）

- 判定：`contextBridge.exposeInMainWorld` 暴露的 API 含高危动作（fs 读写、`exec`/`spawn`、任意 URL 代取、cookies/凭据读写）；或主进程 `ipcMain.handle` 的 handler 对消息参数不做归属/路径校验（BOLA 式：`filePath` 任意读、`userId` 换人、`url` 任意取）。**contextIsolation 绕过判别**：`nodeIntegration:true` / `contextIsolation:false` / `sandbox:false` 且 preload 把 `require`·`ipcRenderer` 原样漏进页面世界——任一命中即「页面世界可摸 Node」；三个都收紧时，打面只剩「暴露的桥 API + handler 逻辑」。
- 手法：① 列桥 API 清单（`exposeInMainWorld` 的每个方法 = 一张牌）；② 对每个方法问「参数可控吗、handler 验归属吗」；③ 可控输入源三处：deep link 参数（枪 4 带进页面）、页面加载的外站/本地内容（对齐 `xss-test.md` §8 投递）、`postMessage`。BOLA 式 handler 直接换参数打（任意文件读用自建文件证明，不读他人文件）。
- 升链：桥到 `exec`/`spawn` 且参数可控 → 本机命令（算成 = 无害命令回显，对齐 `xss-test.md` §8 算成口径）；任意文件读 + 可控路径 → 本机凭据文件（按最小动作读自证文件）；代取任意 URL → 客户端态跨域读。
- 假点：桥 API 全是白名单动作（固定方法无参）；handler 校验 sender/frame 来源且路径白名单；`ipcRenderer` 暴露但 channel 全是 UI 通知类；三个隔离配置都收紧且无危险桥（这条链死，转枪 1/5/6）。

### 枪 3 · 本地监听端口与调试端口

- 判定：客户端在 `127.0.0.1` 监听端口且：① 无鉴权 HTTP API（任意本地进程可调）；② 远程调试口开着（`--remote-debugging-port`、9222 族，DevTools 协议可直接驱动页面/读 cookies）；③ CDP 无 token 或 token 在命令行/日志里可抄。
- 手法：`netstat -ano | findstr LISTEN` 圈出客户端 PID 的口；`curl 127.0.0.1:{口}/` 探 API 形态；调试口用 DevTools 协议列 target、读页面（含登录态页）。**网页打本地口**会被 CORS 挡 preflight——要从网页跨过来走 `dns-rebinding-test.md` 口径；本篇只证「本地任意进程可达」。
- 升链：调试口 → 直接驱动登录态页面 = 会话级（按认钥闸口径出身份/列表）；无鉴权本地 API 带 `filePath`/命令类参数 → 文件/命令面（接枪 2 口径）。
- 假点：端口有鉴权（要本地 token，token 不可外得）；只监听随机口且关进程即失（危害按「本机恶意进程」写，常降中危）；调试口只在开发者构建（生产构建无）；端口是别的进程的（不看）。

### 枪 4 · deep link / scheme 劫持

- 判定：注册的 scheme 处理 `open-url`/`second-instance` 时：① 参数直接进本地 API/IPC（url、path、action 类）；② scheme 注册宽（空 host、通配）；③ 本机同名 scheme 可被恶意应用抢注（Windows 先装先得、macOS 后装可覆盖声明）。**与 `xss-test.md` §8「自定义协议 → RCE」的分工**：那条是「协议参数塞外站 URL 拉特权页执行」；本篇管参数注入本地 API、scheme 抢注劫持、参数进更新/配置面。
- 手法：① 协议参数逐个喂给包内处理函数（看参数去向：进 `shell.openExternal`/webview 加载/IPC）；② scheme 抢注在本机验证（注册表改默认指向测试程序，看客户端启动参数是否被截——只本机演示不下发）；③ `open-url` 参数撞上枪 2 的桥 = 协议直达特权面。
- 升链：协议参数 → 桥 API（文件/命令/代取）→ 本机面；scheme 抢注 → 启动参数/登录跳转被劫（会话/授权码落攻击者端）。
- 假点：scheme 只开自家域 + 参数白名单；协议处理只做聚焦窗口；抢注要先安装恶意程序（本地前提，只按「链路可劫」写弱一档）；`open-url` 只进普通网页上下文无桥（按 `xss-test.md` 网页口径）。

### 枪 5 · 自动更新劫持

- 判定：更新 feed（electron-updater `provider`/`url`、Squirrel `RELEASES`）走 HTTP 或域可劫持；更新包下载后不校验签名/哈希（或校验公钥可换）；差分/增量包拼接逻辑可注入路径。
- 手法：抓一次更新请求看 feed 协议与清单格式；读更新器代码里的校验逻辑（`verifySignature`/`sha512` 校验缺失或只校哈希不校签）；**只在本地链路证明**：本地起假 feed 收到客户端拉取/校验通过即算「可下发」，不真推给线上装机用户。
- 升链：更新链可劫 → 全量装机用户 RCE（供应链级，写「可下发恶意更新」）；结合枪 1 未签名 asar → 本地包篡改同样成立。
- 假点：feed HTTPS + 包签名校验在位（贴校验代码）；企业内网分发不可劫；只缺哈希但有签名校验（半条，不写）；商店分发渠道本身有完整性（那只打自更新链）。

### 枪 6 · 日志 / 凭据残留

- 判定：`%APPDATA%/{产品名}/`、安装目录 `logs/`、`Local Storage/leveldb`、`Cookies`（SQLite `cookies` 表 + `Local State` 加密钥）里有明文 token/会话/口令/连接串；卸载不清理；日志级别过低把请求头/回包打全。
- 手法：翻日志与本地存储目录（`findstr`/`sqlite3`）；抄到 token 在另一会话验「能当这个号用」（认钥闸：假值对照 + 带出身份/列表）；Cookies 解密（Electron `Local State` 的 DPAPI/LC 键）只到「能解出登录态」即停。
- 升链：残留会话可直接当他人/本人号用 → 按 `rules/vuln-report-format.md` 「能当别人用的会话」定级；残留库连接串/云钥 → 接 `cloud-cred-postcheck.md`。
- 假点：token 过期/绑设备指纹；只存自家测试环境凭据；日志只有操作流水无敏感值；`storage.session`/内存态无落盘。

## 五、证据留存

- 安装包原文件 + SHA256、解包树存 `extracted/{产品名}/`；`.map` 还原产物单列
- 隔离配置与桥代码截图（`BrowserWindow` 参数、`exposeInMainWorld` 清单、handler 校验缺失行，带文件+行号）
- 本地端口证据：`netstat` 输出 + 探测回包（调试口给 DevTools 列 target 截图，token 掩码）
- deep link/更新链：请求原文 + 校验逻辑缺失的代码位置；本地假 feed 证明记环境与端口
- 日志/凭据残留：文件路径 + 内容截图（实值掩码，实值只进正式报告）
- 工具版本（asar/node/asar 解包版本）记 `extracted/` 便于复检

## 六、报告要点

- 主报「客户端产品自身的面」（IPC 无鉴权/更新链/凭据残留/调试口），不把「我会解包/会抓包」当漏洞
- IPC 面按越权/未授权口径定级：出他人数据/能当别人用的会话 → 高危起；命令面（桥到 exec）→ 按 `rules/vuln-report-format.md` 「命令跑起来」往严重写，算成只做无害命令
- 抄到的钥/会话**没过认钥闸不写**；测试装机残留的会话不当「他人」，写「本机任意进程可取」或按实际受害者面写
- 更新劫持写「可下发恶意更新到装机用户」，不真发包；scheme 抢注写明前提（需先装恶意程序）
- 与 `app-client-test.md` 分工：移动端包内静态/抓包/证书钉不在本篇重复；桌面端抓包若需代理，按同篇「只对授权目标 app 流量看」纪律
- 与 `xss-test.md` §8 分工：XSS/协议 → RCE 两条链在那篇收口，本篇只补 IPC/端口/更新/残留四面
