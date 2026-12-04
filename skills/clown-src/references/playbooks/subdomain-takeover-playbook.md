> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# 子域接管打法

流：CNAME 悬挂扫描 → 服务商指纹确认 → 无害页面接管证明。**CNAME 存在 ≠ 可接管**，必须指纹 + claim 双确认。

## 适用信封

- 子域枚举产出后（`lanes/target-profiling` 阶段）的例行分诊步骤。
- 子域解析指向第三方服务（云存储/静态托管/PaaS）但 HTTP 回错页或 NXDOMAIN。
- 授权范围覆盖目标根域的子域（接管要在第三方平台注册资源，先确认 SRC 认这类）。

## 执行步骤

1. **CNAME 全量解析**：对子域清单逐个 `dig CNAME`，输出「子域 → CNAME 目标 → HTTP 状态/正文」三列表。
   - A 记录指向弹性云 IP 的单独标注（IP 悬挂形态少见但要认）；
   - 解析失败的（SERVFAIL）重试一次再定性，防 DNS 抖动误判。
2. **悬挂候选筛**：CNAME 目标回 NXDOMAIN，或 HTTP 命中服务商「资源不存在」错误页。注意 CNAME 链要跟到底（二阶跳转常见），只看第一跳会漏。
3. **指纹确认**（对照类型层 §3 指纹表）：目标回 404 + `NoSuchBucket` / `No such app` / `There isn't a GitHub Pages site here` 等特征文案 → claimable 候选。**403/私有桶/正常站不算**——这是最常见误报点。
4. **接管证明**（只在指纹确认后）：在对应服务商注册同名资源（桶/应用/仓库+Pages），放**无害证明页**（一行文字 + 时间戳 + 测试标记，无任何恶意内容），等待解析生效后访问原子域。判据：原子域返回自己的证明页 → 接管闭环。
5. **影响面评估**：
   - 该子域与主域共享 Cookie 域（`*.example.com` Cookie）→ 会话窃取链；
   - 主域 CSP/OAuth redirect_uri 白名单含该子域 → XSS/token 链（CORS 单独报不算，按规则不挖）；
   - NS 级悬挂（NS 服务器域名过期）→ 全区控制，高危候选，单独记录。
6. **收尾**：证明页保留至报告审核，之后删除注册资源，恢复「未接管」状态。

## 判成标准

- 无害证明页在目标子域真实可达 → 接管成立；等级按影响面（Cookie 共享/白名单引用 → 高档；孤立子域 → 按低价值评估）。
- 只有指纹没去 claim → 不算成，记录候选；claim 被平台限制（保留名/区域锁）→ 记录并试变体一次。
- NS 悬挂确认 → 直接高危候选（全 DNS 控制）。
- 通配符面证明一个子域 → 记「整域可接管」，不批量 claim。
- 二阶 CNAME（链中转跳）跟到底后命中 → 同判成口径，链路写进证据。

## 止损与红线

- 接管证明页**只放无害内容**：禁止放钓鱼克隆页、窃取脚本、伪造公告。
- 证明完成后尽快释放资源；长期占着目标子域需向老大/平台说明。
- 不为接管去注册与目标商标强相关的资源名引起纠纷；claim 用中性测试名命名里的必要同名部分。
- MX 接管（收重置邮件）类只记录不动真实邮箱；通配符 CNAME 面只测一个子域证明，不批量接管。
- 子域扫描量按 `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律） 纪律，DNS 解析不做高频爆破。
- claim 前确认该子域当前无真实流量（HTTP 近期 MISS/无访问迹象），避免顶掉在用服务。
- DNS 查询走权威/公共解析双源比对，防本地缓存误导定性。
- S3 类 claim 注意区域匹配（桶名全局、站点端点分区），区域错配=假阴性。
- 扫描阶段 NXDOMAIN 判定做双查询确认（DNS 抖动假 NXDOMAIN 是最大误报源）。
- claim 用到的第三方平台账号提前注册好，避免确认可接管后临时注册错过窗口。
- 接管证明页不引用目标站任何资源（防解析回环误判成接管成功）。
- NS/MX 类高危形态先报主线定打法，不按子域接管常规流程自行处置。
- 证明期间每小时检查一次证明页可达性，发现解析被回收立即更新证据。

## 关联

- 知识库/subdomain-takeover-test.md（指纹表 / 各服务商 claim 流程 / NS·MX·通配符段）
- references/strategy/subdomain-governance.md、recon-passive-board.md
- lanes/target-profiling、rules/src-value-hunting.md
- references/strategy/evidence-chain-policy.md（证明页留证）
- references/playbooks/cors-skip-policy.md（接管后 CORS 链的例外口径）
- references/strategy/osint-cross-check.md（子域归属交叉核验）
- 知识库/打穿短表.md（takeover 行）、rules/hunt-iter.md（指纹表迭代）
- references/strategy/asset-ageing.md（老子域优先——悬挂高发段）
