> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# .git 暴露打法

流：目录探测 → 对象恢复还原源码 → 源码与凭据回收。三段每段都有明确判据；恢复不全时的降级路径也要走完。

## 适用信封

- 站点根或子目录下 `/.git/` 可能可达（404 自定义页站点重点，软 404 判真见 fuzz 纪律篇）。
- 探活阶段发现 `.git/HEAD`、`.git/config` 形态响应。
- 与 `backup-file-hunt.md`、`ci-cd-surface.md` 同属「源码面」三兄弟，命中一个顺手带另外两个的一眼。
- 子目录部署（`/admin/.git/`、`/h5/.git/`）不只打根路径。

## 执行步骤

1. **目录探测**：`/.git/HEAD`、`/.git/config`、`/.git/index` 三发探测。判据：
   - HEAD 回 `ref: refs/heads/...` 且 config 回仓库配置 → 暴露成立；
   - 整目录被禁但单文件可达也成立；全 404 → 收。
2. **完整性评估**：
   - 有 index：对象清单在手，可全量恢复；
   - 无 index 但 objects 可遍历：按对象哈希逐步恢复（慢路径）；
   - 仅 config：记远端 URL/凭据形态（本身就是线索）。
3. **对象恢复**：用 git dumb HTTP 拉取（`git clone` 对可遍历的 objects 目录，或按 index 清单逐对象 GET + zlib 解包还原）。判据：还原出可读源码树（含提交历史更好）→ 恢复成功。
4. **源码优先级审读**（拿到树后按价值序，不是通读）：
   - 配置与环境：.env、config 目录、数据库连接串、云钥；
   - 认证逻辑：鉴权中间件、签名算法、token 生成；
   - 内部地址：注释/配置里的内网后端、测试环境域名（进线索池）。
5. **凭据回收与过闸**：连接串/密钥类按认钥闸——假值对照 + 生产认（带出身份或列表）才可写；只抄到字符串 → 进 `credential-pending-queue.md`。
6. **交叉带面**：恢复的源码反过来喂其它打法——签名算法复现打接口、隐藏路径补清单、内部包名进 `supply-chain-confusion.md` 候选。
7. **收尾**：恢复的源码树按任务目录归档（`extracted/`）；敏感凭据清单单独落 pending 队列，不混在源码树里散放。

## 判成标准

- 恢复出源码 + 读到可用凭据（过闸）或鉴权绕过逻辑 → 高危候选。
- 只恢复源码无敏感内容 → 中低档按泄露内容定（源码树本身多数平台收，等级看内容）。
- 只有 config 无对象 → 不够写，线索档。

## 止损与红线

- 对象拉取遵守速率纪律（≥3 秒/发，并发 ≤2，`references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律））；
- 大仓不整站镜像——按 index 抽关键路径对象即可，单任务 git 面流量上限自控。
- 恢复的源码/凭据只进本地任务目录，不外传；密钥实值不进短表（密钥放哪条）。
- 凭据验证一律最小动作（连上问身份即停，不导数据）。
- 恢复出他人提交人（姓名/邮箱）只作线索，不用于社工动作。
- 拉取中断的对象不重试轰炸，失败对象记清单隔轮再补。
- index 恢复优先于 objects 遍历（快一个量级），index 缺失才走慢路径。
- 恢复出的 .env 类文件单独标记，密钥字段直接进 pending 队列不进正文。
- 历史提交里的旧密钥同样过闸（老钥未轮换是常态，别当无效跳过）。
- 对象恢复脚本随任务归档，复测增量对象只拉差异。

## 关联

- 知识库/insecure-scm-test.md（git/svn/mercurial 全家族 + 活 Git 产品段）
- references/playbooks/backup-file-hunt.md、ci-cd-surface.md、supply-chain-confusion.md、endpoint-fuzz-discipline.md（软 404 判真）
- references/strategy/credential-pending-queue.md、evidence-chain-policy.md
- `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）、`api-recon` skill 静态抽取（源码抽 path 复用）
- 知识库/js-reverse-guide.md（签名算法复现）、rules/vuln-report-format.md（认钥闸）
- 知识库/打穿短表.md（.git 行）、rules/hunt-iter.md（对象恢复技巧迭代）
- references/strategy/false-closure-prevention.md（仅 config 形态留档）
- references/strategy/rescan_wave.md（子目录 .git 回扫）
