# 供应链 / CI-CD 攻击面（2025-2026 外脑情报增量）

> **来源三标**：SOURCE（外脑公开来源，只登记不搬运正文）｜FIELD-DERIVED（项目现场沉淀）｜混合处分别标。
>
> SOURCE: https://research.jfrog.com/post/equation-of-compromise/ （JFrog 博客，引用/登记，无再分发许可，2026-09-21）
> SOURCE: https://research.jfrog.com/post/shai-hulud-trinitite/ （JFrog 博客，引用/登记，2026-08-30）
> SOURCE: https://research.jfrog.com/post/arrayref-proc-macro1-crates-io/ （JFrog 博客，引用/登记，2026-08-20）
> SOURCE: https://research.jfrog.com/post/gemstuffer-openai-rubygems/ （JFrog 博客，引用/登记，2026-09-15）
> SOURCE: https://jfrog.com/blog/npm-v12-from-implicit-to-explicit-trust/ （JFrog 博客，引用/登记，2026-06-18）
> SOURCE: https://jfrog.com/blog/jfrog-ai-bot-stopped-shai-hulud-3/ （JFrog 博客，引用/登记，2026-03-05）
> SOURCE: https://www.anquanke.com/post/id/316013 （安全客，引用/登记，中文三角验证，2026-08 后）
> FIELD-DERIVED: 本篇判定/假点口径与「SRC 交不交」边界沿用本库实战沉淀。
>
> 分工：依赖混淆**交不交**的口径没变——`dependency-confusion-test.md`（几乎不交）。本篇只补 2025-2026 新技法的**判定标准 / 取证 / 假点**，两篇不重复。`.git` 泄露走 `insecure-scm-test.md`。写不写只认 `rules/vuln-report-format.md`。

---

## 一句话

**供应链这摊分两半打：对目标，打的是「他的 CI / 他的包组织 / 他的制品库」上的泄露与注入面（能出内网/云钥/源码）；对生态公共 registry 的投毒样本，只做判别取证、登记不复现。两半都先算「下载量/依赖比失真 + repo 与 tarball 不一致」这两个判据。**

---

## 一、判定（认什么）

### 1.1 目标侧（SRC 可打面，看到就测）

| 认什么 | 一句话线索 |
|--------|-----------|
| 目标公开仓的 GitHub Actions/GitLab CI 工作流吃不可信输入 | `pull_request_target` / `issue_comment` / `workflow_run` 触发，里面又 checkout PR 分支、拿 PR 标题/分支名拼命令（pwn request） |
| 工作流没写 `permissions` 块 | 缺省继承 write；`actions/checkout` 还默认 `persist-credentials: true`，token 落进 `.git/config` |
| 低可见度仓挂着组织级 secret | 「测试仓」「playground」里跑 org 包发布权限；只进 `secrets.*` 一眼 |
| 发布流水线能被评论/PR 推着走 | release workflow 监听 PR 评论触发短语、无人工闸（Shai-Hulud Trinitite 就这一道缝：**20 分钟发 10 个投毒版本**） |
| 目标锁文件里出现私有包名 | `lockfile` / `requirements` 里带内部 scope（`@corp/xxx`、内网 index）→ 依赖混淆候选（交不交见 `dependency-confusion-test.md`） |
| 制品/镜像库匿名可读写 | Nexus/Artifactory/Harbor 公网口、匿名 deploy 权限、S3 桶放制品 |
| 云 IDE / CI Runner 与目标业务同网 | 供应链面的 RCE 到内网延伸（链上打法见 `cloud-ide-codex-rce-chain.md`） |

### 1.2 生态侧（投毒样本判别，只取证）

看到「包 / 制品」不对劲，按这两个判据先判：

1. **下载量/依赖比失真**：百万级下载、**零个依赖它的包**、几天内冲量 → 八成是刷的。刷量农场就是拿 GitHub Actions worker 仓（WASM 解码器 + `commands.json` 目标清单）每秒一次下 tarball 再扔掉（SOURCE: Equation of Compromise）。别拿下载量当信任指标。
2. **repo 与 tarball 对不上**：公开仓干净、恶意文件只在**发布时注入 tarball**（克隆 mathjs 改名 mathsbase 那批：仓里全是改名 commit，`lib/cjs/utils/event.js`/`graph.js` 四个文件只在包里）。取证动作：拉上游源码对拍文件清单 + hash。

次级判据（命中加权）：

- **typosquat 伴生**：知名库拼写变体（`proc-macro1` ← `proc-macro2`）、**同 owner 被打的正规包加了可疑传递依赖**（arrayref 0.3.10 就是这么把 proc-macro1 带进 403 个下游的）
- **yank 武器化**：一分钟内 yank 掉干净旧版（arrayref 0.3.5–0.3.9），升级提示只指向投毒版（SOURCE: 安全客316013）
- **构建依赖异常**：proc-macro 包突然挂 `ureq`+`rustls`+`base64` 这种「下载器三件套」（SOURCE: JFrog arrayref）
- **发布新鲜度窗口**：锁文件清晨批量刷新后中招（那批暴露窗 7–8 AM UTC）
- **AI 主题名**：蹭 AI 热词的空包量产（GemStuffer 3000+ RubyGems「OpenAI Swarm」皮）；模型幻觉包名抢注（slopsquatting）同理——**AI 推荐的包名先当可疑**

---

## 二、手法与取证（怎么打/怎么取）

### 2.1 依赖混淆 / 投毒模式（2025-2026 模式清单）

安装期到运行期的执行点，判别时按这个清单过：

| 执行点 | 实锤案例（SOURCE） | 取证动作 |
|--------|-------------------|---------|
| `preinstall`/`postinstall` lifecycle（npm 恶意包 46% 走这） | Shai-Hulud 蠕虫系列 | 看 `package.json` scripts；`--ignore-scripts` 不是护身符 |
| **`binding.gyp` 隐藏 Python 条件**（绕过 `--ignore-scripts`，node-gyp 当 Python 跑 `os.system`） | Shai-Hulud Trinitite（`binding.gyp` 里 `Frot`/`dog.c` 关键词） | 装包前后 diff 工作目录；node-gyp 构建日志 |
| `build.rs` / proc-macro 构建时执行（cargo build/check/test 都跑） | arrayref/internment/append-only-vec → proc-macro1 | `Cargo.lock` 里查 `proc-macro1` 字样；落盘物 `/tmp/rust-setup`、`%TEMP%\rust-setup.ps1`、`rust-setup-launch.vbs` |
| Import-Time Execution（`require` 即跑）/ Runtime Invocation（调函数才跑） | npm v12 文章点名 Astral Injection、Crypto Stealer（`aesCreateIpheriv`） | 静态看入口 import 链；别只扫 lifecycle |
| git:/远程 URL 依赖（payload 不进 tarball，`github:` 引用拉） | Shai-Hulud 用 `github:` 甩扫描 | lockfile 里 `resolved` 非 registry 源的都记一笔 |
| 发布时注入 tarball（repo 干净） | Equation of Compromise 四文件 | 对拍 + 文件名/hash 登记 |
| 蠕虫自传播：偷 token → 用你的身份再发包 | Shai-Hulud 全家（偷 GitHub/npm/PyPI/RubyGems/云/Vault/**Kubernetes token**、刮 Runner.Worker 内存、加密后用你的 token 提交到公开仓当「dead-drop」） | 受害者视角：CI 日志里陌生 publish、公开仓陌生 commit |
| 持久化+吊销陷阱 | systemd/sysvinit 伪服务、AI 工具钩子（Claude/VS Code/Cursor 配置被改）；**先吊销 token 后杀监控会触发删家目录** | 处置顺序本身就是证据：先隔离→杀监控→再吊销 |
| 双信道 C2 | 链上合约（Sepolia 14 个合约存加密任务，两次 emit 触发执行）+ Slack 轮询（10 秒无抖动） | dev 机出网打 Sepolia RPC / Slack API 是行为判据；触发矩阵（3×3 Pascal 矩阵）与 LICENSE「感染锁」字样 |

### 2.2 CI/CD 密钥面（pwn request 标准三件）

1. **认触发器**：`pull_request_target`（外人 PR 跑在基线分支上下文）/ `issue_comment` / `workflow_run`，任一吃不可信输入就算认到面。
2. **打**（授权范围内，只做无害证明）：往触发器塞标记字符串（分支名/PR 标题/评论体），看工作流日志回显或 echo 出 `secrets` 句柄、看 `.git/config` 里 `persist-credentials` 落的 token 能不能拉到组织包权限。**证明到「能读 secret/能发包」就停，不真发包、不真拉他仓代码走**。
3. **取证**：workflow YAML 全文、`permissions` 块有无、`persist-credentials` 值、secret 名单（名不取值）、触发日志时间戳。

Shai-Hulud 3.0 的四阶段链（SOURCE: JFrog RepoHunter，13 个 OSS 项目 10 Critical——Ansible/QGIS/Typst/Telepresence 等）：**exposure（配置缺陷）→ execution（CI 内 RCE）→ harvesting（GITHUB_TOKEN/PAT/包仓 token/云钥）→ propagation（木马包/工作流持久化/毒镜像）**。trusted publishing 把「根信任」挪进了 CI——**CI 被打等价于静态密钥失守**，这是 2026 年最要紧的一句话。

### 2.3 制品投毒判别（取证 SOP）

1. 对拍：制品 vs 上游源码的文件清单/hash（tarball 里多出来的东西最实锤，如 `event.js`/`graph.js` 一存数月仍在）。
2. 签名**不背书**：npm provenance 有效 ≠ 安全——发布工作流本身被打时签名照过（Shai-Hulud 受害包全带 valid provenance）。判「投毒」看内容差异，不看绿勾。
3. 落盘物巡检：`/tmp/rust-setup`、`%TEMP%\rust-setup.ps1`、`~/.local/share/diaper/`、`/var/tmp/.shit`、`trinnyyyy-*` 目录、伪装服务名（`systemd-detect-fash`）。
4. 网络判据：分段 base64 拼 C2 + **关 TLS 校验**的下载器、固定 10 秒轮询、dev 机打 Sepolia RPC。
5. 登记口径：**只登记包名/版本/hash/落盘物路径/IOC 域名**，payload 正文不搬运（本篇来源纪律同款：防供应链风险）。

### 2.4 npm v12 信任模型变化（防线侧背景，认环境用）

npm v12 把「默认跑」改「默认禁」：`allowScripts`（关 lifecycle + node-gyp 隐式构建）、`--allow-git`、`--allow-remote` 三开关默认收（覆盖约 53% 观测到的恶意向量；47% 在这三闸外——import-time/运行期/传递深埋）。看目标/自己的 CI 用 npm v12 与否，直接决定 2.1 清单里哪几枪还打得动。pin 版本别整包放行：`{"allowScripts":{"pkg":true}}` 是放行**未来所有版本**。

---

## 三、升链

- **pwn request → secret → 组织级**：一道缝 = org 包发布权 = 全下游中毒（Ansible 案例 token 能发 29 个包）。
- **CI RCE → 内网/云**：Runner 在目标网内 → 延伸面到 K8s/内网（SA token 一并被偷；判别见 `k8s-container-surface.md`）。
- **投毒包 → 客户端/服务端部署面**：蠕虫把「受害开发者」变成新的传播节点（dead-drop 仓、AI 工具钩子），报告价值在「打穿了谁的发布权」。
- **SRC 口径**：目标的 workflow 注入/密钥泄露/制品库未授权 **能出内网、云钥、源码的都值得写**；公共 registry 投毒样本不是目标的洞（假点见下）。

---

## 四、假点（不报/降级）

- **依赖混淆默认不交**：口径没变（`dependency-confusion-test.md`）。锁文件出现内部包名只是候选，能真解析到你注册的包才有戏——而**注册包这个动作本身不做**（红线）。
- 下载量高 ≠ 热门 ≠ 安全，也**≠投毒**：判据是「下载量/依赖比失真 + repo/tarball 不一致」两条一起看；单条不构成。
- provenance 绿勾/签名有效：只说明「发布链路自称合法」，不构成安全证明，也不构成洞。
- typosquat 包存在但没人装、目标没解析到：是生态问题不是目标的洞。
- 只在自己机器复现出 lifecycle 跑了 `id`：那是你自己的包，不涉目标。
- workflow 里能 echo 出 secret **名**（不是值）：配置面提醒，通常不按泄露报。
- 目标 CI 全部 `permissions: read-all` + 手工审批发布：这面暂关，转头打别的。
- 刷量农场/链上 C2 这类黑产基础设施：情报归情报，别去碰对方 infra（红线）。

**红线**：公共 registry 上**不注册、不发布、不复现投毒包**；不搬运 payload 正文；打 CI 只做无害标记证明；黑产基础设施只登记不动手。取证产物按 `rules/vuln-report-format.md` 登记。
