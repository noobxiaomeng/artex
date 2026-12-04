> SOURCE: src-hunter 案例库（H1 公开披露）
> 子篇：RCE 家族（主篇 `case-pattern-digest.md` §一 385 份 H1，14.5%，洞型量第二）。写不写只认 `rules/vuln-report-format.md`；动手边界 `rules/dig-scope-workflow.md`。模式→判定→假点→升链，测法在 `deserialization-test.md` / `jndi-injection-test.md` / `el-injection-test.md` / `file-upload-test.md` / `injection-test.md`。案例指纹脱敏、编号可回溯；**升链只写思路，执行证明止步 `id`/`whoami`**。

# 案例模式 · RCE 家族（命令注入 / 反序列化 / 表达式 / 框架洞 / 上传解析）

## 一、族内分布（385 份 H1 weakness 归类）

| 子类 | H1 条数 | 入口指纹一句话 |
|---|---:|---|
| Code Injection | 138 | 表达式/模板/脚本被 evaluate |
| 命令注入（Generic+OS） | 144 | 参数拼进系统命令 |
| 反序列化 | 33 | 不可信字节进 `readObject`/`unserialize`/`pickle`/`Marshal` |
| XXE | 22 | XML 解析器外部实体（并入本族，详见 `xxe-test.md`） |
| RFI / 文件包含 | 5 | 远程文件被 include |
| 其他（类型混淆/调试后门/危险函数） | 43 | 零散 |

框架/中间件指纹类（案例数）：Struts2（23，URL 含 `.action`/`.do` + `Server: Apache-Coyote`）、JBoss（9，`/jmx-console/` `/invoker/`）、Tomcat（9，8080 `/manager/html`）、ElasticSearch（8，9200 + script_fields）、WebLogic（5，7001 `/console/`、T3）、Redis（4）、Spring（4）、Zabbix（2）；Log4j/Fastjson/Jenkins 不计数但"处处可能"。

功能类命令注入入口（案例数）：文件操作解压/转换（34，`filename`/`path`）、网络诊断 ping/traceroute（13，`host`/`ip`/`target`）、图片处理（12，`image`/`file`）、URL 抓取（12，`url`/`callback`）、DNS 查询（8，`domain`）、备份/任务调度（`cmd`/`task`/`job`）。

## 二、四段式（族级）

**模式**：任何"服务端拿用户数据去执行"的口——拼命令、求值、还原对象、解析 XML、加载远程文件、上传后被解析。业务语境极固定：**运维向功能**（诊断/备份/转换/抓取）与**框架向入口**（老组件、调试面、序列化态）。五个子类共用一句判定语：执行发生在服务端。

**判定**：
- 命令注入：时间盲/带外（自架 interactsh，禁公共 DNSLog）+ `id`/`whoami` 输出三选一稳定复现；拼接符族（`|`/`||`/`;`/`&`/`` ` ``/`$`/换行）逐个过。
- 表达式/模板：`{{7*7}}`/`${7*7}`/`<%=7*7%>` 系差分出 49；类探针（`class.module.classLoader...`）不报错也算面。
- 反序列化：入口态是序列化格式（`rO0AB` Java / `O:8:` PHP / pickle / `Marshal`），DNSLog 回连或延时即证；ysoserial 仅授权场景。
- 框架洞：指纹（版本 banner/报错页/路径）+ 对应 CVE 探针命中。
- 上传解析：传上去 + 访问后真的被解析执行（不是下载）。

**假点**：时间盲 ±3s 抖动（串行 5 次）；DNSLog 公共平台被污染/别人在扫（只认自架唯一子域）；回显是**反射**不是执行（`id` 输出带 HTML 实体转义、随输入走）；WAF 拦截页当 500 看——换编码/分块/换入口再定；框架版本 banner 是反代伪造（`Server:` 头不可单独定版，以报错页/端点行为定）；`{{7*7}}` 原样显示 = 模板不求值；上传后解析器把它当下载/图片缩略图失败 = 只算存储不算执行。

**升链**：
```
命令注入 → 读 /etc/passwd、/proc/self/environ → ssh key/.bash_history（只读不用）→ sudo/SUID 提权面
        → 横向看 /etc/hosts、~/.aws/credentials、~/.docker/config.json（写存在性）
反序列化 → gadget RCE → 同上；容器内 → 云凭据/编排 API
XXE → file:// 读配置 → 凭据链（回主篇 §2.2）；expect:// 类 → 直接命令
上传+解析 → webshell → 同命令注入终点
SQLi（主篇 §2.4）DBA → outfile/xp_cmdshell → 本族终点，链写全长、动作停 id
```
报告终点：`id`/`hostname` 输出或 DNSLog 截图 + 影响段写"服务器完全沦陷"；**禁**反弹 shell、禁写文件、禁提权/横移实做（除非靶方明文允许内网面）。

## 三、案例指纹（脱敏）

| 指纹 | 特征 | 编号 |
|---|---|---|
| Log4Shell | Log4j 2.0–2.14.1；任何被记录的输入点 `${jndi:dns://x/a}` DNSLog 命中；CVSS 10.0 | CVE-2021-44228 |
| Spring4Shell | JDK 9+ + Spring 5.3.x + WAR 部署；`class.module.classLoader.resources.context.parent.pipeline.first.pattern=` 不报错即面 | CVE-2022-22965 |
| Fastjson `@type` | 错误页/响应含 `com.alibaba.fastjson`；`{"@type":"java.net.Inet4Address","val":"x.dnslog"}` 回连；版本梯度 1.2.25→1.2.83 各有绕法 | CVE-2017-18349 / CVE-2019-12384 |
| 老框架反序列化面 | 7001 T3/`/wls-wsat/` SOAP fault、`/invoker/JMXInvokerServlet` 返 `application/x-java-serialized-object` | src-hunter rce §2.3 / unauth-access §6 |
| 功能型命令注入 | 某运维向"网络诊断"接口 `host` 参数拼 ping，`;id` 出回显——十三例同型（文件转换 34 例更大） | src-hunter rce §2.2 |

## 四、开场半分钟（时间盒顺序）

```
0. 指纹先行：报错页/Server 头/端点行为定框架与版本 → 有 CVE 面直接套对应探针
1. 功能口扫命令拼接符族（诊断/转换/抓取三类口），时间盲 5s 一发看双口径
2. 抓 Cookie/Authorization/ViewState 看序列化头（rO0AB / O:8: / pickle）→ 有即反序列化线
3. 有模板/富文本/导出 PDF 的口插 {{7*7}} 差分
4. 有上传就走"传→访问→看是否解析"，不过度堆 shell
全程带外只用自架 interactsh/厂商 DNSLog；三口径两两一致才写"已证执行"。
```

## 五、假点与边界速记

- 执行证明三次原则：一次回显 + 一次带外 + 一次时间盲，两口径一致才定论。
- `id` 输出进了 WAF 转义/被日志系统二次编码 → 写"疑似执行、证据不足"，别按已证交。
- 框架洞**先报上游 CVE 归属再报业务面**（src-hunter dos 篇同源纪律：IBB 程序先报上游拿 CVE）。
- 边界：拿到 shell 不进内网、不碰 `.aws/credentials` 值、不留物；报告后删本地样本。

指针：测法 `deserialization-test.md` / `jndi-injection-test.md` / `el-injection-test.md` / `xxe-test.md` / `file-upload-test.md`；绕过通用 `waf-bypass.md`；证据 `rules/vuln-report-format.md`。
