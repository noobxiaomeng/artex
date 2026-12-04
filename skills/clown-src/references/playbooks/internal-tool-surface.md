> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# 内部工具暴露面分诊打法

运维组件面（nacos/jenkins/harbor/xxl-job 类）的分诊流：识别 → 默认口/key 空间全走一遍 → **按低预期判据收口**。素材按教育任务组件漏斗经验泛化：这类面全走但命中预期要放低，别当主力矿。

## 适用信封

- FOFA/端口面翻出运维组件：注册中心、CI 构建台、镜像仓、调度台、消息队列控制台一类形态。
- 教育网/高校站群、大型集团 sprawl 里常见（`references/scene/edu.md` 组件漏斗）。
- 组件面只做**分诊级**动作，深打按各专属打法分流。
- 子域命名规律（ops/dev/ci/reg 前缀）翻出来的组件优先于端口撞见的。

## 执行步骤

1. **组件识别与建档**：按指纹认组件类型与版本（登录页/banner/默认路径形态），每个候选记「类型 / 版本 / 是否公网匿名可达 / 登录形态」四元组进线索池。
2. **匿名面分诊**（比默认口优先）：先试匿名直达——
   - 注册中心：配置读接口匿名 GET 一发（配置里常带数据库连接串/云钥）；
   - 构建台：匿名 API 读 job 列表；
   - 调度台：管理 API 匿名调一个只读方法；
   - 判据：匿名读到配置/任务清单 → 直接判成（跳步骤 4）；全拦 → 进步骤 3。
3. **默认口/key 空间全走**（一轮制）：每个组件过一遍「该形态的裸默认口 + 公开已知默认 key」固定清单（不是通用字典爆破）。判据：进后台 → 进步骤 4；全灭 → 该组件记「已走、低预期」，下一组件。
4. **入台后只读收口**（限三样）：
   - 配置/凭据读：连接串、AK/SK、token（认钥闸流程，脱敏留证）；
   - 一枚只读敏感操作证明能力（列任务/列镜像/列项目——证明权限面，不动任何写口）；
   - 内网线索：配置里的内网后端地址进 `intranet-clue-pivot.md` 线索池。
5. **已知 CVE 一眼**：组件版本对上公开高危（匿名 RCE/未授权读类）时只做**探测级确认**（无害回显/版本特征），不当场打利用链——利用类漏洞过 minimal_verify 闸后再说。
6. **分诊收口**：整个组件漏斗按时间盒走（一组 ≤45 分钟）；「全走、命中低」是常态判据——全灭不恋战，组件面让位给业务面。

## 判成标准

- 匿名/默认口进台并读到真实配置凭据（过认钥闸）或敏感任务清单 → 高危候选。
- 只有台子暴露、进不去 → 不写（无密钥壳条）；留档「面在」。
- 探测级确认 CVE 存在但未读出任何数据 → 记线索，不单写。

## 止损与红线

- **禁止在组件台上做任何写操作**：不改配置、不删任务、不上传镜像、不触发构建（构建触发=在生产跑代码，红线）。
- 默认口一轮制：每组件 ≤5 组凭证尝试，禁止转为在线爆破。
- 组件面 429/封禁迹象立即记黑名单（黑名单纪律（`references/strategy/blacklist-hygiene.md`））。
- 内网地址只进线索池等授权扩展，不当场打。
- 组件 CVE 探测确认后不公开细节到短表以外渠道；利用留待授权与 minimal_verify 闸。
- 同类组件多实例时抽 1~2 台代表验证，不逐台全流程重放。
- 组件版本只从官方指纹特征认，不靠页面样式猜测，版本误判导致 CVE 错配。
- 多组件同主机（全家桶部署）时只做一次主机级限速，防叠加打挂。
- 探测请求 UA 用常规浏览器形态，不用扫描器默认 UA（`tool-fingerprint-hygiene`）。
- 组件台截图证据打码域名与内网地址后再归档。
- 「已走低预期」结论当日回写短表，隔周组件漏斗不重复进场。

## 关联

- references/scene/edu.md（组件漏斗素材）、知识库/info-leak-test.md §五（组件暴露面）
- references/playbooks/k8s-exposure-triage.md、ci-cd-surface.md、intranet-clue-pivot.md
- references/strategy/demo-env-hunting.md、rate-limit-and-ban-discipline.md
- `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）、credential-pending-queue.md
- references/strategy/attack-priority-ranking.md（组件面 vs 业务面排优先级）
- 知识库/打穿短表.md（组件行）、rules/hunt-iter.md（默认口清单迭代）
- references/strategy/wave-cadence-30min.md（组件漏斗时间盒）
- references/strategy/false-closure-prevention.md（已走低预期留档）
- references/strategy/tool-fingerprint-hygiene.md（探测 UA 卫生）
