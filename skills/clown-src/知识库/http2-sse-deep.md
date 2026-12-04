> 与 `http2-attacks-test.md`（存根）、`http-smuggling-test.md` 互补：本篇只收深层误配/新技法。经典走私（CL.TE/TE.CL/H2.CL/H2.TE/CL.0/FAT GET/CSD）走那边，这里只写那边没有的面。带外/DoS 只写判别不写打挂。

## 一、判定

- H2 面：ALPN 协商出 h2、响应带 `SETTINGS`、抓包见 HEADERS/DATA/RST_STREAM 帧。TLS 上正规走 ALPN；**h2c（明文 H2）走的是另一条面**——HTTP/1.1 明文发 `Connection: Upgrade, HTTP2-Settings` + `Upgrade: h2c` + `HTTP2-Settings: <base64>`，回 `101 Switching Protocols` + `Upgrade: h2c` 即 h2c 升级可用（多见于内网链路、明文 80、服务网格东西向）。
- H2C 隧道面判定关键：升级请求**被前置当作普通 GET 放行**，而 101 来自后端 → 说明前置没拦 h2c、升级后连接成了前置"看不见"的通道（详见手法 1）。
- 伪头面：请求里 `:authority` 与 `Host` 并存且值不同、`:path` 带绝对 URI/异常字符、`:method` 大小写/尾随空格 —— 观察降级后后端以哪个为准。
- SSE 面：`Content-Type: text/event-stream` + 长连接不收尾 + `data:` 行流式返回。响应头三件套缺失即线索：无 `Cache-Control: no-cache`、无 `X-Accel-Buffering: no`（nginx 前置时）、`EventSource` 只带 cookie 或 token 走 URL query。
- 通道先分清：SSE 与长轮询/WebSocket 混用的站点，先抓 `Accept: text/event-stream` 的请求确认真 SSE 通道再进手法 6-8；SSE over H2 时多个 EventSource 复用同一连接（H2 stream），与 H1 的 6 连接饥饿面不同。
- 差异对拍：同一请求用 H1/H2 各发一遍（`curl --http1.1` / `--http2`），响应体、跳转、鉴权结果有差 = 两版本处理逻辑不一致，是深层面的入口信号。
- 帧级对照：抓握手后的 `SETTINGS` 帧看 `MAX_CONCURRENT_STREAMS`/`HEADER_TABLE_SIZE`/`MAX_HEADER_LIST_SIZE` 的取值，容忍度暴露实现松紧。
- 假点先行：ALPN 协商到 h2 只说明边缘支持 H2，内部可能仍是 H1 隧道化（H2C 打法打不到源站）。

## 二、手法

1. **H2C 升级走私 / 请求隧道（request tunnelling）**：向明文链路发 h2c 升级，多数前置只把 `Upgrade: websocket` 放进白名单、h2c 被透传；后端接受升级后连接变成客户端↔后端的 HTTP/2 会话，前置按"升级后的不透明连接"处理，**后续 stream 里的请求不经 WAF/ACL/限流/审计**。h2csmuggler（`http-smuggling-test.md` 工具表列过名）就是这个路数：升级成功后把任意 H1 请求塞进 stream 去打 admin/内部路径。判定用极小请求验证：升级后发一个带唯一 canary 路径的 stream，看前置日志里有没有这条请求（没有 = 隧道成立）。
2. **降级交界的新变种**（H2.CL/H2.TE 基础走 `http-smuggling-test.md`，增量如下）：
   - `content-length` 与 DATA 帧实际长度不一致的三个方向各有行为差：CL=0 + 带 body（后端按空体解析、余字节变下一请求）；CL < DATA（后端读满即止、余下滞留缓冲）；CL > DATA（后端等待、做时间差信号）。
   - `:method: GET` 带 body —— FAT GET 的 H2 版：H2 规范不禁止任意方法带 DATA，降级后后端对 GET body 的取舍（读/忽略）决定余字节去向。
   - `transfer-encoding` 头在 H2 里本非法，但翻译层可能洗掉/保留/只认小写；大小写、多值、`transfer-encoding: identity` 过一遍降级看哪层放行（那边 §21.4 的变种表按此对拍）。
   - DATA 帧与 HEADERS 的边界异常（DATA 早于/交错头部块）：严格实现直接 RST_STREAM（PROTOCOL_ERROR），宽松翻译层可能把滞留字节当下一请求开头 —— 观察 RST 错误码反推实现松紧。
3. **伪头注入深层**：
   - **`:authority` vs `Host` 不一致**：降级翻译层有的用 `:authority` 生成 Host、有的保留客户端 Host 原值。两值不同 + 后端以 Host 为准 → 路由错配、密码重置/绝对 URL 生成被覆盖、缓存键污染（升链见下）。判定：双值请求后触发一处"响应里生成绝对 URL"的功能，看 URL 用的谁。
   - **`:path` 异常**：绝对 URI（`https://target/path`）、`//` 双斜杠、`;` 参数、`%0d%0a` 编码字符、`*`（OPTIONS）——逐个过降级看规范化差异，差异点即 ACL 绕过候选。
   - **伪头序与形态**：`:method` 不在首位、伪头重复、方法小写 `get`、尾随空格 —— 规范实现直接拒（这是好现象），宽松翻译层会带病转发，基于方法/路径的 WAF 规则就可能被形态差绕开。
   - **CONNECT/扩展 CONNECT（RFC 8441）**：`:method: CONNECT` + `:protocol` 开隧道，隧道内流量与 H2C 隧道同性质 —— 前置对隧道内不解析。
4. **Stream 面滥用（只测判别，不打挂）**：
   - 优先级：RFC 7540 依赖树/权重、RFC 9218 `priority`（urgency/incremental）可让少数 stream 抢占响应调度 —— 判别：并发多 stream 时调权重看响应顺序是否被操纵（响应乱序到达且中间层按序配对 → 队列错位，见手法 5）。
   - Rapid Reset（CVE-2023-44487）判别特征：RST_STREAM 占比异常、stream 存活极短、新建 stream 速率远超业务正常值；缓解方向 = 连接级新建流速率限制（代理层常见配置项）。
   - CONTINUATION 洪水（CVE-2024-27316）判别特征：HEADERS 后挂长串 CONTINUATION 且不置 END_HEADERS、单连接头部块体积/帧数异常、连接内存单调涨；缓解方向 = 限单头部块总大小与 CONTINUATION 帧数。
   - 其余：SETTINGS 不带 ACK 连发、PING 洪水、慢速 DATA、`GOAWAY` 后仍开新 stream —— 全是帧速率/体积/连接生命周期异常特征，报告写"缺帧速率限制/连接资源配额"即可。
5. **请求合并/响应错配类**：H2 多路复用下多个 stream 复用同一条 H1 后端连接；若中间层按 H1 队列语义"请求顺序=响应顺序"配对，而优先级/调度让响应乱序到达 → **响应串台**（A 的响应配给 B）。判别：同连接并发发两条响应体可区分的 stream（如 `/a` `/b`），看各自 body 归属；串台可读到他人响应，是升链点不是终点。
6. **SSE 鉴权缺失/弱**：`EventSource` **无法自定义 Authorization 头**（MDN 口径），所以只有两条路——cookie（跨域要 `withCredentials` + 精确 CORS Origin）或 **token 塞 URL query**。后者是常见误配：token 进代理/访问日志、Referer、浏览器历史。判定：把 SSE URL 的 query token 抹掉/换成他人 token 看拒不拒；跨域 `Access-Control-Allow-Origin: *` 与凭证组合属 CORS 面，按 CORS 永久不挖口径跳过不验证（只可登记配置事实）。
   - 浏览器侧细节：跨域 EventSource 是简单 GET、**无 CORS 预检**，cookie 是否附带只看 SameSite/凭证开关 —— 所以 SSE 的跨站读面与 CSWSH 同构（`websocket-auth-deep.md` 手法 2 的绕过变种可平移到 SSE 的 Origin/白名单判定）。
7. **SSE 长连接劫持/串会话**：
   - **缓存串会话**：`text/event-stream` 响应缺 `Cache-Control: no-cache` 时中间缓存可能存流 → 甲的事件流被乙读到。判定：同 URL 两次会话收流比对 `id:`/`data:` 是否含他人数据。
   - **代理缓冲**：nginx 默认缓冲导致事件成批延迟（不是劫持），`X-Accel-Buffering: no` 缺失只是体验问题；真问题在缓冲层**可见/可改**事件流（明文链路）。
   - **连接饥饿（判别不打）**：H1 下同域约 6 条 SSE 连接即占满浏览器并发额度，同域其他请求被拖慢 —— 判别信号，不拿去打挂。
   - **重连重放越权**：`id:` 行写事件 ID，自动重连带 `Last-Event-ID` 头续传。若服务端按 ID 从**全局日志**续发而不校验"这条 ID 是不是当前会话的" → 换任意 Last-Event-ID 能读到他人历史事件。判定：连上后带一个不属于自己的 Last-Event-ID，看回流内容。
8. **SSE 事件注入**：用户输入进 `data:` 行未剥离 `\r\n` → 可注入整行字段：`event:`（换事件类型，改客户端处理分支）、`id:`（配合手法 7 篡改重放游标）、`retry:`（改客户端重连间隔，DoS 面只写判别不写打挂）。注入行前加 `:` 变注释行可藏特征。判定：往任何会被写进流的字段（用户名、消息内容、通知文本）打换行标记，看订阅端收到的行数/事件类型是否变化。

## 三、升链

- H2C 隧道/CONNECT 隧道成立 → 隧道内打 ACL 后的 admin/内部路径，走 `authbypass-test.md`；隧道本身按"前置审计缺失"写。
- `:authority`/Host 错配 → 缓存键污染与绝对 URL 投毒，走 `cache-poisoning-test.md`；重置链接类走 `oauth-jwt-test.md` 的 token 面。
- 响应串台（手法 5）→ 读到他人响应体，按越权数据泄漏定级，走 `idor-test.md` 口径。
- SSE 事件注入（`event:`/`data:`）→ 订阅端渲染未转义即存储型 XSS，走 `xss-test.md`；Last-Event-ID 重放越权 → 他人事件数据，走 `idor-test.md`。
- Stream 面（Rapid Reset/CONTINUATION/PING）只做判别：报告写"缺帧速率/连接资源限制 + 缓解方向"，按 `rules/vuln-report-format.md` 定级，不复现打挂。

## 四、假点

- ALPN 到 h2 ≠ 源站支持 H2：CDN 边缘终止 H2、内部 H1 是常态，H2C/伪头面要打到真正做翻译的那一跳才作数。
- `Upgrade: h2c` 无响应/被拒是常态（nginx 默认不代理 h2c 升级），**不能反推"有防护"，也不能算发现**；只有 101 + 后续流量绕过才算。
- 伪头冲突回 `421 Misdirected Request` / `400` = 校验在工作，不是洞。
- h2c 升级成功 ≠ WebSocket 升级也有洞：两者共用 `Upgrade` 机制但白名单/处理链不同，分开判定；TLS 链路上没有 h2c（ALPN 是唯一协商路径），明文链路上的"h2 成功"不外推到 HTTPS。
- SSE 心跳（`:` 注释行）不是泄漏；事件成批到达多是代理缓冲（`X-Accel-Buffering` 未关）不是劫持。
- 优先级/权重差异是正常调度，只有造成**响应错配**才升级为问题。
- 单次 stream 超时/500 ≠ DoS 漏洞：网络抖动、后端限流都长这样；DoS 面拿"特征 + 缺配置"写，不拿"打挂复现"写。
- token 走 URL query 是坏味道，但只有配合日志/Referer 实际泄漏面才按信息泄露定级（见 `info-leak-test.md` 口径）。
- `withCredentials` 场景下浏览器拒绝 `Access-Control-Allow-Origin: *` 是强制行为，服务端回通配只是配置坏味道；实际能否跨域收流以浏览器行为为准，别按响应头臆断。
