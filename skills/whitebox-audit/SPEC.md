# whitebox-audit Skill Specification

## Intent

为 Web 应用、Web API 与相关后端框架源码提供以入口、信任边界和数据流为中心的安全审计流程。

## Scope

In scope:
- Web 应用与 API 的鉴权、授权、输入处理、业务状态、竞态、配置和依赖风险。
- 能在授权测试环境中复现的最小验证步骤与修复建议。

Out of scope:
- APK/原生客户端、固件、Kernel、浏览器引擎和独立二进制逆向。
- 仅靠静态猜测、没有可达性或影响证据的漏洞结论。

## Users And Trigger Context

- Should trigger: Web 源码审计、API 白盒审计、Web 后端安全代码审查。
- Should not trigger: 通用二进制逆向、移动客户端或固件审计。

## Runtime Contract

- 按入口映射、信任边界、source-to-sink、框架专项、深层状态与安全 PoC 的顺序审计。
- 对每个候选说明可控输入、过滤、鉴权前提、可达性、影响和复现证据。
- 只在授权隔离环境验证，不把静态迹象写成已复现漏洞。

## Source And Evidence Model

- 以目标源码、依赖版本、修复差异、调用链和最小可复现结果作为依据。
- 对 PoC 和报告移除无关的密钥、会话凭证与客户数据。

## Reference Architecture

- `SKILL.md`：Web-only 的白盒审计流程。
- 当前没有独立的 bundled references 或自动化脚本。

## Validation

- 使用覆盖 Web/API 鉴权、授权、注入、状态机与竞态的正例、负例和不确定样例复核输出。
- 每项 finding 必须能从结论追溯到源码位置和可复核证据。

## Known Limitations

- 结果受仓库完整度、构建配置、动态路由和运行时条件影响。
- 不覆盖 APK、固件或独立二进制分析。

## Maintenance Notes

- 若路由或覆盖范围变化，同步更新描述、触发词和本规格。
- 新增命令时验证其环境、参数和安全边界，避免仅凭命令名假设可用。
