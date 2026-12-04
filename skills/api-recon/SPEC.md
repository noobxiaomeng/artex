# api-recon 维护契约

本 Skill 以 Web 应用接口侦察为目标，采用现有脚本工作流及参考手册；不增加独立记忆系统。接口、参数、路由和触发步骤应可被同一任务的漏洞验证环节复用。

阶段作为方法索引，按现有产物、可用工具与信息增益交叉执行。参考脚本匹配目标时可直接使用；真实会话观察不以 mock、Hook 或权限树为前置。任务黑板与产物引用为主要复用路径。

## 触发与范围

- 应触发：JS 接口提取、SPA 路由枚举、API 参数侦察、已有会话下的请求观察。
- 不单独触发：APK 逆向、CVSS 评分、仅撰写漏洞报告、与接口发现无关的系统运维。
- `SKILL.md` 负责运行路由；`reference.md` 保留项目既有参考布局；`scripts/` 负责可重复的采集动作。

## 来源与证据

- 静态 path 必须能追溯到 bundle URL、独立本地文件及源码位置；静态提取不自动填充 HTTP 方法。
- HTTP 与 WebSocket 仅在解析后的 origin 完全相等时简写为路径；其它 origin 保留完整 URL，避免相似域名前缀混入本域。
- 运行采集按 method + path 合并，保留响应来源、原始状态、送达状态、改写及截断标记。
- discovery_mock 的合成响应证明客户端触发行为。authenticated_observe 默认保留浏览器网络结果，身份有效性仍需由实际会话/响应确认。
- 真实观察默认不启用遗留 stubs、登录/Location Hook 或覆盖已有 localStorage；显式会话初始化只作用于 baseUrl 的 origin。请求 Cookie 复用浏览器按 host/path 选择的值，不用 baseUrl 配置覆盖其它主机请求。
- 写出前等待已接收的请求和响应采集；采集超时标记未完成，不能作为完整响应证据。
- 旧配置缺少 observationMode 时标为 unspecified_legacy；不得根据 Cookie 非空推断已认证。
- 采集产物保存在任务目录。公开报告中的凭据与敏感数据遵循任务证据呈现规则。

## 验证与维护

- 修改脚本后检查 Python/JavaScript 语法，使用本地合成输入核对来源、状态、方法与截断语义。
- 修改采集字段或观察模式时同步 SKILL.md、reference.md 和本契约。
- 引用检查器只覆盖其声明的扫描范围；动态文件、外部报告与缺失内置引用分别统计。
- 当前 coverage preload 为 mock 模板；真实会话 coverage 使用浏览器原始 Network/CDP，不能把 depth 模式配置当作 preload 已实现的开关。
- 静态提取受 bundle 方言与可达 chunk 限制；SSE 仅登记端点/状态，WebSocket 帧是截断样本。离线用例不证明真实目标覆盖率或漏洞命中率。
