> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# 云 IDE / Codex 编程台 RCE 链打法

链：弱口令 → RPC 面（`command/exec` / `fs/*` / env）→ 凭证链（模型 Key / 集群 SA）。与对话口工具枪是两回事：这枪打的是编程台自己的 RPC 网关。

## 适用信封

- 公网编程台/AI 编程助手控制台，出现 `/tenant-api/login` + `/codex-api/rpc`（或同类租户登录 + Codex RPC 形态）。
- 框架痕迹：Codex 系、`@openai/codex`、thread/model RPC 字样。
- 环境：dev/pre/fat/gray/sandbox 公网暴露的优先扫，找到生产同构更稳。
- 编程台带「模板/邀请注册」入口的（注册码枪概率上调）。

## 执行步骤

1. **指纹探测**：
   - POST `/tenant-api/login` 发假账密，看是否回 JSON（userId/session/密码错误形态）而非整站 405；
   - POST `/codex-api/rpc` 发 `{"method":"meta/methods","params":{}}`（无 Cookie），看错误形态：401 / method not found / 直通。
   判据：任一回 JSON-RPC 形态 → 编程台面成立。
2. **裸默认口**（只打当前站这形态控制台，不是通用字典）：`admin/admin`、`admin/123456` 一眼枪；有邀请码（`TENANT_INVITE_CODE` 类）当第二把钥匙。判据：`Set-Cookie: tenant_session=...` 或 body 带 admin 身份 → 会话到手。
3. **RPC 能力枚举**：带会话调 `meta/methods`。判据：回方法列表 → 数量与危险方法名清单落档（`command/exec`、`fs/readFile`、`fs/writeFile`、git 类、`thread/start`、`model/list`）。
4. **最小命令证明**：`command/exec` 跑 `["id"]`（及 `hostname`、只读 cat 一条指定路径）。判据：回 `uid=0(root)` → Root RCE 闭环。
5. **凭证链回收**（只读，按价值序）：
   - `env` 拉环境变量找 `*_API_KEY`（模型 Key，报告打码中段）；
   - 集群 SA token（`/var/run/secrets/kubernetes.io/serviceaccount/token` 类路径只读 cat）；
   - 邀请码 / 管理员用户名。
   判据：root + hostname 像持久计算面 Pod + 任一凭证 → 整链闭环。
6. **同构变体**（一步枪，不展开）：零认证 RPC 直通；注册接口 + 固定邀请码；`tenant_session` JWT 弱密（转 `jwt-algorithm-confusion-playbook.md`）；普通租户会话也能 exec（垂直越权变体，一眼）。
   - 每个变体一发探测，判据同主链各步；
   - 变体命中不另开种子，并入当前站报告面。

## 判成标准

- root + 集群/模型 Key 任一 → 严重候选（命令跑起来 + 凭证链）；DEV 环境正文标明，找到 prod 同构一并打更稳。
- 只登录无 RPC → 半条链，继续挖 RPC 不进短表当打穿。
- 通配符证书临时实例（随时销毁形态）→ 不算持久面，记录即止。

## 止损与红线

- 命令只做 id / hostname / 只读 cat 指定路径；禁止破坏性写、扫内网爆破、装后门。
- 密钥按脱敏策略写报告；钥匙不拿去外部消费（认钥闸纪律）。
- **认到只打当前站**：禁止认到同框架就开新种子 FOFA 全网工厂（一种子闭环）；同种子 sibling（-dev/生产 host）只做一眼差分。
- 模型只口头说执行了不算（无 RPC 回执不采信）。
- 凭证回收只读 env/SA token 两种路径，不翻业务数据目录。
- 方法枚举结果截危险段留档即可，不把 80+ 方法全表贴报告。
- 登录成功即改默认口痕迹（不动原配置，只记录），防其它测试者同时进场互相干扰。
- RPC 枚举结果按「危险/普通」两组落档，报告只引危险组。
- env 输出整段不直接贴报告，摘密钥类字段并打码。
- sibling 差分一眼即止：只看 path 新增与回码变化，不做功能对比。

## 关联

- 知识库/cloud-ide-codex-rce-chain.md（模式画像 / 探测矩阵 / 危害证明原文）
- references/playbooks/agent-tool-exec-playbook.md（姊妹枪辨析）、jwt-algorithm-confusion-playbook.md
- references/strategy/demo-env-hunting.md（DEV 面优先）、credential-pending-queue.md
- rules/dig-scope-workflow.md、hunt-iter.md、`rules/vuln-report-format.md` 证据链自查
- references/strategy/severity-calibration.md（root+凭证链定级）
- 知识库/打穿短表.md（编程台行）、rules/hunt-iter.md（同构变体迭代）
- references/strategy/rate-limit-and-ban-discipline.md（RPC 枚举频控）
- references/strategy/target-intel-enrichment.md（DEV/prod 同构核对）
