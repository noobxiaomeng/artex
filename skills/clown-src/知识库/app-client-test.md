> 写不写只认 `rules/vuln-report-format.md`。装 app、滑块、点验交老大（`ddddocr` skill）；本篇管抓包面、包内静态面、接口差分。收码只用授权号（项目 AGENTS.md「手机号与收码」节）；同站一个任务最多 1 个测试号。APK 深度逆向（脱壳/frida hook）不是本篇主业，要上时走 `rev-frida` / `rev-dex-dumper` skill；so 层分析走 `rev-*` 系列。

## 一、适用场景

- 目标有安卓/iOS 客户端，网页只是下载壳或功能阉割版（金融、政企、工具类高频）
- 网页接口带签名/加密，客户端里能抄到算法、盐、密钥
- 网页登录风控严，客户端走独立 API 网关（风控常比网页松）
- 小程序另见 `mini-program-test.md`；桌面 Electron/CEF 见 `xss-test.md` §8；公众号 H5 按普通 web 打

## 二、判定信号（认什么）

- 官网/应用市场/历史版本站能拿 APK；iOS ipa 需账号拉包，拿不到不强求（不磨账号，对齐 `dig-scope` §4.2.3）
- Charles/mitmproxy 挂代理：HTTP 明文直接出；HTTPS 装证书后部分域仍失败 = 证书钉（有钉的域常是核心 API，值得绕）
- `AndroidManifest.xml`：deeplink scheme、exported 组件、`android:debuggable`、测试渠道 meta
- 包内 `assets/`、`res/raw/`、strings 资源里出现：完整 host 清单、`test`/`pre`/`gray` 环境域名、第三方 SDK AppKey、写死的升级/灰度开关
- 接口带 `sign`/`nonce`/`timestamp` 且算法在 dex 里能静态跟出（jadx 全局搜 `sign`）
- 国产 app 常见加固（360/腾讯乐固/梆梆）：dex 进 so、字符串加密——加固不拦抓包，只拦静态读
- so 库文件名/图标残留渠道包信息（`channel` meta）：能对出灰度/渠道后缀，配合升级口打定向面
- WebSocket / gRPC 长连接：Charles 默认解不了 gRPC，mitmproxy 可；长连接里常见推送的他人数据面
- `assets/h5` 目录（离线包）：内嵌 H5 的接口常比线上网页少一层风控

## 三、测试步骤（授权口径）

1. **抓包入口**：
   - Charles/mitmproxy 系统代理 + 手机装证书。Android 7+ 默认不信用户证书——优先旧设备（≤6.0）或 root 后把用户证书装进系统层（`magisk` 模块 MoveCertificate 一类）
   - 真机 HttpCanary/Reqable 同口径；模拟器优先（雷电/夜神带 root）
   - 只对授权目标 app 抓；同 WiFi 下别的 app 流量不看不留
2. **证书钉绕过思路**（只在授权目标用；绕不过即停）：
   - objection：`android sslpinning disable`（先 `objection -g 包名 explore`）
   - frida 通用 unpinning 脚本（hook SSLContext/OkHttp CertificatePinner/X509TrustManager）
   - LSPosed 系 JustTrustMe 模块
   - 双向校验（客户端证书）要抽包内 .p12/.bks：password 常在 dex 里可搜——抽到即静态证据
   - flutter app 的钉在 so 里（BoringSSL），frida 脚本 hook `ssl_verify_peer_cert`——上 `rev-frida` skill
3. **私有 API 面**：
   - manifest 全部 scheme/host 清单（deeplink 拉起任意页 = 网页测不到的入口）
   - 包内 host 清单逐个探活：测试/灰度环境常无鉴权或弱鉴权；**同属授权范围才打，出圈即停**
   - 升级接口（/version、/upgrade、热更新 URL）回包：强制更新开关、热更新包地址（热更新包常无签名校验，是 RCE 面，按 `file-upload-test.md` 口径）
4. **版本对比（downgrade）**：
   - 应用市场历史版本/豌豆荚/ppdroid 下旧 APK（1~2 个大版本差即可）
   - `apktool d` 两版解包 diff：smali 接口路径增减、assets 配置变化、签名算法是否换代
   - 旧版接口常未下线且无新版校验；旧签名算法若仍被服务端接受 = 单独一条
5. **登录态与设备指纹**：
   - 登录回包里 deviceid/uuid 若服务端可接受任意值 → 风控可被「新设备」绕过（配合改密/改绑场景测）
   - 客户端生成的 `deviceId` 常是本地随机串：换串重放，看会话是否被踢（不踢 = 凭据无设备绑定）
   - 统计/风控 SDK（ GrowingIO、神策、友盟）上报口常无鉴权：伪造「他人设备」事件是否被业务侧采信（只测形态，不批量伪造）
6. **接口矩阵**：客户端抓到的接口照 `dig-scope` §4 过全类型矩阵（越权/注入/逻辑与网页同口径）；客户端专属面补三处——登录态存储（sp/xml 明文 token）、设备指纹参数（伪造后风控是否放行）、推送/统计 SDK 上报口（常可伪造上报）

## 四、现场枪

### 抓包与网络面

1. **测试环境域名直连**：认=包内出现 test/pre/gray/uat 域名；打=直连打业务接口（多数无登录闸）；成=未授权出业务数据/管理功能；假=测试域在授权范围外（停，只记台账）、域已下线
2. **证书钉绕过后首查清单**：钉住的域 = 核心 API。绕开后先补：登录链（code 换 token 细节）、支付链（签名材料）、管理接口（C 端 app 里常带 B 端口）
3. **旧版本接口降级**：认=历史版本可下且接口带版本号（/v1/、/api2/）；打=旧版抓包的接口与签名打生产；成=旧接口无新版校验仍可用（越权/注入按矩阵打）；假=旧接口 410/404、旧签名已废
4. **热更新包无校验**：认=升级口回包含热更新 URL 且客户端直接加载；打=对照 `file-upload-test.md` 上传链（能否劫持/伪造更新包只在授权面验证思路，真利用需老大点头）；成=替换包被加载执行；假=包有签名校验/https 固定

### 包内静态面

5. **deeplink 任意页拉起**：认=manifest 导出 scheme + host 规则宽（`.*` 或空 host）；打=拼 deeplink 拉起他人内容页/支付页/设置页；成=未登录拉起本应鉴权的页并出数据；假=scheme 只开首页、目标页自身有闸
6. **写死 AppSecret/签名盐**：认=`strings`/jadx 全局搜 `secret`/`appKey`/`sign` 出完整串；打=抄出来 curl 复刻签名打生产口（MD5(盐+参数) 类先在本地对齐一次再放行）；成=自签通过业务出数；假=占位串、只过网关签名业务仍 401（对齐短表「前端 JS 写死签名盐」同判定）
7. **本地明文 token**：认=root 后 `/data/data/包名/shared_prefs/` 里 token 明文；打=复制到另一设备/重装后仍有效（无设备绑定）；成=凭据可异地复用；假=token 绑设备指纹
8. **统计 SDK 无鉴权上报**：认=友盟/神策类上报口不要签名；打=伪造自定义事件字段（带 HTML/超长串）看管理台是否原样展示（存储 XSS 面，对齐 `xss-test.md`）；成=后台渲染执行；假=上报口字段白名单

## 五、证据留存

- 抓包全量 Charles session/pcap 存任务 `资产/`；关键请求导 http 原文进报告
- 包内证据：apktool/jadx 产物存 `extracted/{包名}/`；host 清单、secret 位置截图（文件+行号）
- deeplink 拉起效果录屏或截图（页 URL + 未登录回包对照）
- 版本对比给 diff 摘要表（接口清单增减、签名算法变化）
- 绕钉过程记工具与脚本版本（复现需要）

## 六、报告要点

- 主报「客户端导致的面」（secret 泄露/测试域裸奔/旧接口未下线/热更新无校验），不把「我会抓包/会脱壳」当漏洞
- AppSecret 泄露按平台口径定级：能换票/过生产验签才往高了写；只过网关签名按受理证明写
- deeplink 拉起要有「本应鉴权」对照（网页同路径 401/302 或 app 内需登录）
- 测试环境域若在授权范围外：不写报告、不发包，只在任务台账记「范围外线索」
- 抓包若意外截到他人流量（公共 WiFi 等）：不看不留，只保留目标 app 域名的请求
- 绕钉与脱壳工具版本、frida 脚本哈希记进任务 `js/` 或 `extracted/`，便于复检
