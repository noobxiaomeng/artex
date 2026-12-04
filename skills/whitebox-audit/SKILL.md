---
name: whitebox-audit
description: 该 Skill 用于审计 Web 应用、Web API 或相关后端框架源码并验证可复现漏洞。用户提出 Web 源码审计、API 白盒审计、后端安全代码审查时使用；不用于 APK、原生客户端、固件、Kernel、浏览器引擎或独立二进制审计。
triggers:
  - Web 源码审计
  - Web 代码审计
  - API 白盒审计
  - 后端源码审计
  - Web 白盒
  - Web 0day
  - Web 供应链依赖审计
---

# Web 应用白盒安全审计

> 定位：**理解代码意图后找开发者认知盲区**，不是扫漏洞模式。黑盒 SRC 主流程不在这里
> （那是 clown-src skill 的地盘）；本 skill 只审计 Web 应用、Web API 与相关后端代码。
> 治理：授权范围与拦截纪律同平台层（clown-src 治理边界同款）；PoC 只打无害标记。

## Phase 0：目标画像与大仓库入手（工具链落地）

**先回答三个问题再动手**：什么语言/框架（看 manifest：pom.xml/composer.json/requirements.txt/package.json/go.mod/CMakeLists）？信任边界在哪（对外入口清单）？有没有历史 CVE（查 advisory + 修复 commit）。

大仓库入手序（避免迷路）：

1. **结构速览**：`ls` 根/`src` 一层 → 找路由注册文件（Spring 的 `@RestController`/`RequestMapping`、Django `urls.py`、Express `app.use`、Laravel `routes/`）
2. **入口清单**：grep 注解/路由模式拉全量对外面 → 按暴露面排序（无鉴权 > 弱鉴权 > 已鉴权）
3. **配置与依赖面**：application.properties / .env.example / config 目录——先看有没有硬编码密钥、调试开关（这些是快赢）；宽松 CORS 只登记配置事实，按 CORS 永久不挖口径不展开（clown-src `rules/src-value-hunting.md` §2.2）
4. **Git 考古**（有 .git 时）：`git log --oneline | head -50`、搜 "fix"/"security"/"CVE" 的 commit、**被 revert 的安全修复**（修了又回滚=洞还在）

## Phase 1：心智模型（默认必建；已有既往心智模型/定向线索明确时可压缩为一页速览并标注来源）

1. 信任边界：哪些输入不可信（HTTP 入口、消息队列、文件导入、回调、**内部 RPC 的上游是否可信**——微服务互信是高频盲区）
2. 数据全路径：进 → 校验 → 处理 → 存储 → 回显（找校验只在一处但消费在另一处的错位）
3. 权限模型：鉴权中间件覆盖哪些路由（**grep 鉴权注解/中间件的白名单例外**——例外清单就是攻击面清单）
4. 开发者安全假设：注释里的 "已经过滤"/"可信数据" ——逐条验证

## Phase 2：CVE 变体分析（最高效的 0day 来源）

1. 查目标同框架/同组件历史 CVE → **读修复 commit diff**（不是读文章）
2. 提取漏洞模式为 grep 表达式（如反序列化修复通常改 readObject 加白名单 → 搜全库还有谁调 `readObject`/`ObjectInputStream`）
3. **查修复是否只堵一个入口**：同 sink 的其它调用点、上游可达性重评
4. 自研代码的"类 CVE"：把已知漏洞类型翻译成本库的 grep 模式（见 Phase 4 表）

## Phase 3：Sink 逆向追踪

危险 sink 起 grep（语言通用速查）：

| 类 | 模式 |
|---|---|
| 命令执行 | `exec\|system\|popen\|Runtime.getRuntime\|subprocess\|os/exec\|child_process` |
| SQL 拼接 | `Query\|execute\|raw\|\.query(`+字符串插值/`+` 拼接（ORM 的 raw 接口是重点） |
| 反序列化 | `readObject\|unserialize\|pickle\|yaml.load\|from_json(`自实现） |
| 路径拼接 | `open(\|file_get_contents\|new File\|Path.` + 入参可控的目录名 |
| SSRF | `requests.get\|http.Get\|curl_\|fetch(` + URL 来自请求体 |
| 模板渲染 | `render_template_string\|Thymeleaf inline\|freemarker\|Velocity\|Jinja(`+字符串拼接 |
| 表达式 | `SpEL\|OGNL\|eval\|MVEL\|EL.` |

逆向三步：sink → 参数来源（grep 调用点逐层上溯到 HTTP 入口）→ 中间过滤点逐个评估绕过（编码/截断/类型混淆/二次解码）。

## Phase 4：框架专项判据表

- **Spring**：`@RequestMapping` 无 `@PreAuthorize`；Actuator 暴露（/env /heapdump）；SpEL 注入（`SpelExpressionParser`+拼接）；Jackson 多态反序列化（`@class`）；拦截器白名单 `excludePathPatterns` 误宽（`/api/**`）
- **Laravel/PHP**：Mass Assignment（`$fillable` 缺字段 vs `create($request->all())`）；`whereRaw/orderByRaw` 拼接；`unserialize`（`__destruct` 魔术链 phar:// 触发）；类型杂耍（`==` 比较）；ThinkPHP 的 `invokeFunction` 系列
- **Django/Python**：ORM `extra()/raw()`；Pickle/YAML.load（非 safe_load）；SSTI（模板串来自请求）；`DEBUG=True` 泄露；SECRET_KEY 硬编码 → session 伪造
- **Node**：原型链污染（`merge/defaults/deepExtend` 递归赋 `__proto__`）；NoSQL 注入（`{$gt:''}` 对象注入）；JWT `algorithms:['none']/ HS256 vs RS256 混淆`；`child_process` + 用户输入模板渲染
- **Go**：html/template 自动转义**只在内建函数**——`template.HTML()` 强转点；`text/template` 用在 HTML 输出；SQL 拼接（fmt.Sprintf 进 query）

## Phase 5：深层（默认前三相扫完再开；入口信号明确——如已见危险 sink 直接可达——可提前定向进入）

竞态（读→判→写无锁：余额/次数/兑换码——双发差分）；业务状态机（跳步/回退重放：支付回调重放、订单状态直改）；内部服务互信边界（内网 RPC 无鉴权+外部可达）；密钥与配置（除硬编码外注意：配置中心默认口令、云元数据 169.254.169.254 的 SSRF 链）；依赖 CVE（`go list -m all`/`npm audit`/`safety check` 输出对照可达性——**可达才报**）。

## Phase 6：验证与报告（禁静态断言成洞）

每个候选必答：输入可控吗（调用链可达+参数穿透）/过滤可绕吗（给出绕过输入）/前置条件（鉴权？特定角色？默认配置？）/影响（读什么写什么执行什么）/**PoC**（最小可运行：授权测试环境中的单个 HTTP 请求或单测调用串；静态“应该可以”不算发现）。APK、原生客户端、固件与独立二进制不属于 ARTEX 当前 Web-only 范围；遇到这类目标时停止该审计路径。

## 节奏

- 单仓一轮默认 = Phase 0-3 全扫 + Phase 4 按框架命中项 + Phase 5 按信号密度选深层项（默认 1-2 个，高危面多时相应加）；全 N/A 写否定结论（哪个 Phase、查了什么模式、为何不成立）
- 大仓库以入口/配置/sink 三张清单驱动为主；清单命中的链路必读，关键链路（认证/支付/导出/回调）值得逐文件通读——省的是无差别通读，不是该读的深度
- 相关知识指针：clown-src skill 的 `知识库/agent-tool-exec-test.md`（Web AI 功能审计）；报告版式认 clown-src `rules/vuln-report-format.md`
