> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# K8s 暴露面分诊打法

容器面分诊流：api-server 匿名判活 → etcd/dashboard/工作负载面一眼 → **只出线索不深打**。红线明确：集群不是渗透跳板，是线索源。

## 适用信封

- 端口面见 6443（api-server）、2379（etcd）、10250（kubelet）、30000+ NodePort 控制台形态。
- 资产清单里出现 dashboard、ingress 控制器、registry 域名等集群配套。
- 授权范围只覆盖公网资产面——本打法在此范围内做**分诊级**动作。
- 集群配套域名（ingress 控制器/dashboard 域名）出现在证书透明日志里的优先核对。

## 执行步骤

1. **api-server 匿名判活**：`GET /version`、`/api` 两发（不带凭证）。判据：
   - 200 且返回集群版本 JSON → 匿名读面在（多数集群默认允许），记版本；
   - `/api/v1/namespaces` 或 `/api/v1/pods` 匿名也 200 → **匿名可列资源**（异常配置），跳步骤 3；
   - 401/403 → 匿名关，进步骤 2。
2. **配套面一眼**（每面一发）：
   - etcd 2379：`GET /health` 一发看是否匿名可达（可达=高危线索，不强求读键）；
   - kubelet 10250：`/pods` 匿名一发（老版本默认开读）；
   - dashboard：登录页形态记录（默认口按 `internal-tool-surface.md` 一轮制走）。
3. **可列资源时的只读收口**（匿名列 pods/namespaces 已属异常）：
   - 只列：namespaces、pods（名字/镜像名）、secrets **清单**（只看名字不读内容）；
   - 判据：清单在手 → 「未授权列资源」证据闭环，**到此为止**；
   - 读单个 secret 内容：只在「SRC 明确认可该动作」时做一枚最小验证（默认不做）。
4. **线索池回灌**：镜像名里的内网 registry、pod 名里的业务域、namespace 结构 → 全部进 `intranet-clue-pivot.md` 线索池分级。
5. **SA token 交叉**：若从别处（云 IDE RCE/组件台）拿到 SA token，回到本面只做 `auth can-i --list` 级权限自述验证，不做横向动作。

## 判成标准

- 匿名列出集群资源清单（pods/secrets 名单）→ 高危候选（按「未授权敏感信息」口径，清单本身即证据）。
- 只 `/version` 匿名（默认行为）→ 不写，记录存在性。
- etcd 可达未读键 / dashboard 暴露未进 → 线索档，不写。
- SA token 权限自述带出高权限（can-i 列表宽）→ 与 token 来源洞合并写，不单列。

## 止损与红线

- **只线索不深打**：不 exec 进 pod、不创建资源、不读 secret 内容（除非明确授权且最小一枚）、不拿集群当内网跳板。
- 匿名可列时**禁止遍历拉全量**——列一页证明即可，截图留证。
- etcd 读键、kubelet run/exec 一律红线（等同在生产执行代码）。
- 全部请求一发一停，遵守 `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律） 速率与黑名单纪律。
- NodePort 高段不端口扫描全段：只对已知控制台端口验证。
- 拿到的资源清单（pod 名/镜像名）按内网线索纪律只进池，不外传。
- 匿名可列时截图含 URL 栏与时间，证明「未带凭证」状态可复核。
- 集群版本号与资源清单分开存档，版本只用于 CVE 线索比对。
- kubelet 面只探 `/pods` 一个只读端点，不碰 `/run`、`/exec`。
- 证书 SAN 里的内部域名一并进线索池（同源信息免费带出）。

## 关联

- references/playbooks/internal-tool-surface.md（组件分诊同族）、intranet-clue-pivot.md（线索去向）
- references/playbooks/cloud-ide-codex-rce.md（SA token 来源之一）
- 知识库/info-leak-test.md、references/scene/edu.md（高校集群高发）
- anti-over-moralization.md（授权边界）、`references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）
- references/strategy/credential-pending-queue.md（SA token 待验证）、false-closure-prevention.md
- 知识库/打穿短表.md（集群行）、rules/hunt-iter.md（分诊清单迭代）
- references/strategy/rate-limit-and-ban-discipline.md（API 探测频控）
- references/strategy/asset-ageing.md（老集群版本优先）
