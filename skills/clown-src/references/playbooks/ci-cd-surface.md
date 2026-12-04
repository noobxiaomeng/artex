> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# CI/CD 面打法

流：流水线配置泄露 → 流水线 id 外部位 → 仓键线索管理。核心价值链是「配置里的仓库凭证」，不是控制台本身。

## 适用信封

- 资产里翻出 CI/CD 控制台（构建台/流水线平台/自托管 runner 面板）。
- JS/接口清单里出现 pipeline、job、runner、artifact 类端点。
- 与 `internal-tool-surface.md` 分诊衔接：组件识别为 CI 类即转本篇。
- 构建产物下载端点匿名可达（artifact 直链）→ 配置泄露外的第二入口。

## 执行步骤

1. **入口分诊**：匿名/默认口两档先判（同 `internal-tool-surface.md` 步骤 2-3）。判据：进台 → 步骤 2；进不去但有公开 API → 只走步骤 3 匿名面。
2. **流水线配置读**（入台后第一优先）：
   - 找「配置即代码」文件（流水线定义、构建脚本）——内容里的环境变量、deploy 段、secret 引用名；
   - 判据：读到真实凭证（仓 token、部署钥、AK/SK 实值）→ 认钥闸流程；只读到 secret 引用名（`secrets.MY_TOKEN` 类）→ 转步骤 4 找解析面。
3. **流水线 id 外部位枚举**（匿名 API 可用时）：
   - job/构建记录端点按 id 递增枚举（只读列表页）：判据：匿名翻到他人项目构建记录/日志 → 未授权读面；
   - 日志页看构建输出：判据：日志里带凭证回显（部署日志常见）→ 直接回收。
4. **Secret 解析面**：能改/触发流水线的会话下，看 secret 是否可回显（日志开关、变量导出、API 读）。判据：引用名能换出实值 → 仓钥闭环。**只读一枚证明，不批量导。**
5. **仓键线索管理**：拿到仓凭证（deploy key / PAT）后的动作纪律——
   - 只做「我是谁/我能看什么」级验证（列自己可见仓库一枚）；
   - 实值脱敏进 `credential-pending-queue.md` 待验证队列，不直接 clone 数据仓；
   - 判据：仓钥匙带出身份或仓库清单 → 认钥闸过，可写。
6. **Runner 面**（自托管）：匿名 API 一发看 runner 注册端点形态；只记录，不注册恶意 runner（等同 RCE 投放，红线）。
7. **回灌**：流水线名/job id 与配置引用的 secret 名清单回灌线索池；同平台其它实例复用已验证路径一眼差分。

## 判成标准

- 未授权读到流水线配置/日志中的真实凭证（过闸）或他人构建记录 → 高危候选（凭证=仓与部署面）。
- 仓钥验证带出身份/仓库清单 → 高危候选（认钥闸闭环）。
- 只进台无敏感读 → 不写（无密钥壳条）。
- 引用名可见但全部不可回显 → 记「secret 面在、解析关」，留档。

## 止损与红线

- **不触发构建**：改 pipeline 文件、点 rebuild、推分支触发流水线都是红线（在生产跑代码）。
- 仓凭证不 clone 业务数据仓、不推代码；只验证权限面。
- secret 只回显一枚；日志枚举翻 ≤3 页证明。
- runner 注册面只记录形态，不注册。
- 构建日志里的第三方密钥回显 → 脱敏留证，不拿去消费。
- 入台动作避开活跃构建时段；控制台会话用完即退。
- 构建日志翻页只读正向（最新往旧 ≤3 页），不倒序全量翻。
- 同平台多项目命中时按项目价值抽验，不逐项目走全流程。
- artifact 直链下载体积自控（同备份打法纪律）。
- 平台 API 版本变化（v3/v4 并存）时用旧版 API 复测一遍鉴权。

## 关联

- references/playbooks/internal-tool-surface.md（分诊前置）、git-exposure-playbook.md（同源代码面）
- references/playbooks/intranet-clue-pivot.md（内网 runner 地址线索）
- references/strategy/credential-pending-queue.md、evidence-chain-policy.md
- 知识库/insecure-scm-test.md、info-leak-test.md；`rules/vuln-report-format.md` 证据链自查
- references/strategy/attack-priority-ranking.md（CI 面优先级）、rate-limit-and-ban-discipline.md
- 知识库/打穿短表.md（CI 行）、rules/hunt-iter.md（secret 名清单迭代）
- references/strategy/false-closure-prevention.md（secret 面在解析关留档）
- references/strategy/rescan_wave.md（平台升级后回扫）
