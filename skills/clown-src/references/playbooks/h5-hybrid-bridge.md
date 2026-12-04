> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# H5 混合壳 Bridge 打法

流：壳内环境识别 → JSBridge 枚举 → 原生能力暴露测试 → 本地文件读收口。H5 壳把原生能力通过 bridge 暴露给 WebView 里的 JS——桥上没鉴权，能力就是白给的。

## 适用信封

- App 内嵌 H5 页（WebView 容器），或 H5 壳应用（页面在壳里跑、功能靠原生桥）。
- JS 里出现 bridge 注入痕迹：`window.WebViewJavascriptBridge`、`window.JSBridge`、`webkit.messageHandlers`、`wx.`/`my.` 之外的私有桥对象。
- 能通过外链/扫码把**自己控制的页面**带进同一个 WebView（bridge 作用域可达）。
- 壳内页面 URL 可被 scheme/deeplink 拉起任意地址的（作用域测试通道现成）。

## 执行步骤

1. **环境识别**：抓 H5 页运行环境——UA 里的壳标识、`window` 上挂的桥对象清单（控制台枚举 `Object.keys(window)` 过滤 bridge/handler 字样）。
   - 壳版本与桥协议版本一并记录（复测对齐用）；
   - 无头/快照方式取 DOM 时桥对象不可见属正常，桥枚举要在真壳环境里做。
2. **Bridge 枚举**：
   - 找桥的注册表：`init`/`registerHandler` 调用、原生方法名列表（常从 JS 源码 `api-recon` skill 静态抽取 抽取调用点）；
   - 判据：拿到「方法名 + 参数结构」清单 → 面展开；桥对象都没有 → 本打法 N/A。
3. **作用域测试**（核心判断）：把自己控制的页面加载进同一 WebView（扫码/外链跳转/任意页面让壳打开）。判据：自己的页面里桥对象仍可用 → 桥无 origin/域白名单，任意外部页面可调。
4. **原生能力暴露分级测试**（按危害序，每能力一发）：
   - 读写类：`readFile`/`writeFile`/`getFilesDir` 类方法 → 试着读应用私有目录清单（不写不改）；
   - 执行类：`exec`/`runCommand`/`installApp` 类 → 只读命令一枚（`id` 级）；
   - 设备敏感类：读剪贴板、读通讯录、读位置、截屏 → 只读一次自己设备数据证明；
   - UI/支付类：拉起支付、弹原生框 → 只证明可拉起，不真支付。
5. **本地文件读收口**（价值最高链）：读类方法指向应用私有文件（cookie 存储、token 文件、配置库）。判据：读到会话/token 实值 → 桥文件读闭环，密钥按认钥闸处理。
6. **证据**：桥方法清单、外部页调用成功录屏/回包、读到的文件内容（脱敏）三件。

## 判成标准

- 外部可控页面调通敏感原生能力（文件读出 token、命令执行、隐私读）→ 成洞，按能力危害定级（token 文件读 → 会话窃取档）。
- 桥可用但只有 UI 类低危方法 → 低价值，cut 策略处理。
- 桥有白名单（外部页调不通）→ 记录，转打白名单绕过（伪造 referrer/scheme 一轮）后收。

## 止损与红线

- 读文件只读证明性小文件，不批量拉取用户数据；写/删类方法**只测存在性不真执行**。
- 隐私类（通讯录/位置）只读自己设备且立即丢弃内容。
- 支付/安装类只拉起不确认。
- 枚举与调用一轮 ≤15 发；App 流量走代理时遵守速率纪律。
- 桥方法回包里的他人数据（缓存/会话残留）不外传，取证样本即弃。
- 壳内会话 Cookie/token 读出后按认钥闸纪律处理，不拿去复放他人会话。
- 作用域测试的载体页放本地服务（127.0.0.1 起），不部署公网再引入第三方依赖。
- 桥方法清单按「读/写/执行/隐私/UI」五列落表，报告只引命中列。
- scheme 拉起测试前确认壳的 deeplink 白名单形态，避免误触其它 App。
- 能力验证顺序从低危到高危，前一级失败不跳级硬打高危。
- 桥调用参数结构变化（版本升级）后旧 payload 不复用，重走枚举。

## 关联

- references/scene/minapp-runtime.md（同壳生态）、ride-hailing-h5apk.md（H5/APK 同型）
- 知识库/js-reverse-guide.md（桥调用点抽取）、知识库/idor-test.md
- references/playbooks/js-secret-sweep.md（读出的 token 处理）
- references/strategy/low-value-cut.md、credential-pending-queue.md
- ddddocr skill（真壳内 GUI 操作协作）、`rules/vuln-report-format.md` 证据链自查
- 知识库/打穿短表.md（bridge 行）、rules/hunt-iter.md（方法清单迭代）
- references/strategy/rate-limit-and-ban-discipline.md（调用频控）
- references/strategy/false-closure-prevention.md（白名单在位留档）
