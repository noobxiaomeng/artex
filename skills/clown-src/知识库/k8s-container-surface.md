# K8s / 容器攻击面：发现与判定（2025-2026 外脑情报增量）

> **来源三标**：SOURCE（外脑公开来源，只登记不搬运）｜FIELD-DERIVED（项目现场沉淀）｜混合处分别标。
>
> SOURCE: https://www.microsoft.com/en-us/security/blog/2020/04/02/attack-matrix-kubernetes/ （Microsoft K8s 攻击矩阵，2020-04 发布 / 2021-03 更新，引用/登记）
> SOURCE: https://kubernetes.io/docs/concepts/security/service-accounts/ （Kubernetes 官方文档，CC BY 4.0）
> SOURCE: https://research.jfrog.com/post/shai-hulud-trinitite/ （JFrog，蠕虫偷 K8s token 的实锤，引用/登记，2026-08-30）
> SOURCE: https://www.anquanke.com/post/id/316075 （安全客：LiteLLM/MCP 面在野利用 + 「AI 组件不在安全台账」盲区，引用/登记）
> FIELD-DERIVED: 判定口径与 SRC 升链边界为项目实战沉淀。
>
> **红线先行：只打授权集群；线索产出不落破坏动作**（不 delete events、不 deploy 任何后门、不改 RBAC；只读取证 + 无害标记）。逃逸细节本篇不展开，走外部 `cloud-k8s` skill。

---

## 一句话

**容器里打到东西不叫完事——先看三样：挂没挂 SA token、`KUBERNETES_SERVICE_HOST` 在不在、云元数据通不通。三样凑齐，这摊的天花板是「集群 API + 云管面」，判定和取证都在这三样上做。**

---

## 一、判定（认什么）

### 1.1 入口到 K8s API 的延伸链（看到就顺藤摸）

```
SSRF / RCE / 文件读 → 容器内环境与挂载 → SA token（/var/run/secrets/kubernetes.io/serviceaccount/）
  → K8s API（KUBERNETES_SERVICE_HOST:PORT）→ RBAC 决定天花板
另一条：云钥/元数据（169.254.169.254 / AKS azure.json）→ 云管面 → 集群管理凭据（kubeconfig 级）
```

认的信号（照单勾）：

| 信号 | 在哪看 | 说明 |
|------|--------|------|
| `KUBERNETES_SERVICE_HOST` | env | 这进程就在集群里 |
| `.../serviceaccount/token`（+`ca.crt`、`namespace`） | 默认 projected 卷挂载 | **默认就有**，不是配置失误（SOURCE: K8s 文档）；值钱的是它背后的 RBAC |
| `automountServiceAccountToken: true`/未设 | pod spec/落地 env | 未设 = 默认挂 |
| `/etc/kubernetes/azure.json` 一类节点云凭据 | hostPath 打到节点才有 | AKS 节点 SP 默认对资源组 contributor（矩阵原文） |
| 元数据 169.254.169.254 | curl 只读 | 出云临时钥 → 云管面 → 集群入口 |
| kubelet 10250/10255 | 内网扫 | 10255 匿名只读是老版本遗留；10250 未鉴权才值钱 |
| Dashboard / K8s API 匿名口 | 内网/公网 | 暴露 = 未授权管理面（矩阵：默认内网，暴露即远程管理） |

### 1.2 常见错误配置的判别与线索

| 错误配置 | 判别线索 | 危害天花板（矩阵口径） |
|---------|---------|---------------------|
| **RBAC 过宽** | `cluster-admin` 绑到业务 SA；SA 能 `list secrets`/`create pods`/`bind roles`；TokenReview 一打就通 | 无 RBAC 的 SA ≈ 无限（矩阵原话）——token 就是集群钥匙 |
| **挂 docker.sock** | 容器内 `/var/run/docker.sock` 可写 | 等于宿主 root 面（起特权容器换根）；逃逸细节走 `cloud-k8s` |
| **特权容器** | `privileged: true` / 宽 capabilities / `hostPID`/`hostNetwork` | 继承宿主能力，普通容器限制全解除（矩阵原话） |
| **hostPath 可写** | pod spec 里 hostPath 挂宿主目录 | 落宿主 cron/改系统文件；持久化（CronJob/DaemonSet 后门同理） |
| **后门负载** | 名字仿冒 `coredns-{随机}`、藏 `kube-system`、陌生 DaemonSet/CronJob | 矩阵「pod 名仿冒」；事件与日志被清本身就是信号 |
| **token 生命周期面** | Secret 型 SA token（不轮换、不过期） vs projected/bound token（TokenRequest，随 pod 生命周期） | v1.24+ 不再自动生 Secret token，但手造的还在流；**能读到不轮换老 token = 长期口**（SOURCE: K8s 文档） |
| **AI/推理组件入集群不在册** | LiteLLM/Ollama/Flowise/MCP 网关跑在集群里、安全部门不知情 | 在野利用真实发生（CVE-2026-59822 MCP 接口认证缺陷 → RCE → 拖库模型密钥；SOURCE: 安全客316075） |

### 1.3 取证怎么取（只读口径）

1. **token 面**：`namespace` 读到即知落点；token 是 projected（短命）还是 Secret（长命）——`expirationSeconds`/来源决定「偷到能用多久」，写报告必须写清。**token 值不进报告**（打码或只报可读性）。
2. **RBAC 面**：只读自省——`kubectl auth can-i --list`（或 API 自省 endpoint）截图权限清单，**不要用真权限干一件事来证明**。能 `list secrets` 报「可列密钥」，别去列出值。
3. **节点面**：hostPath/docker.sock/privileged 认到就记 pod 名 + spec 片段；逃逸验证走 `cloud-k8s` skill 的授权口径。
4. **行为面**：`kubectl delete events --all`、清日志这类是**防守方的告警点**，也是攻击者的擦痕——看到日志缺口/事件断层记一笔（矩阵「防御规避」）。

---

## 二、手法（打哪、打到什么程度）

**先分清两摊**：SRC 目标集群（授权范围内的暴露面）vs 自己落进去的沙箱（延伸链取证）。手法相同，边界不同。

1. **API 口未授权/弱鉴权**：匿名 `GET /api` / `/version` / `kubectl --token=<偷的> get ns`。算成 = 能列资源或读非本租户 secret 名单。只列不读值。
2. **SA token 换权限**：拿落点 token 打 API，`SelfSubjectRulesReview` 出权限表 → 判天花板。**升到哪记到哪，不创建负载证明**。
3. **元数据 → 云钥 → 集群**：SSRF 到 169.254.169.254 取临时钥 → 云 CLI 查 `eks list-clusters`/`aks get-credentials` 一类管理面（**只看列表，不拿 kubeconfig 落地横向**）。
4. **kubelet/Dashboard 面**：10250 未鉴权 exec、Dashboard 匿名 = 未授权管理，取证到「能开 shell 的截图位」即停。
5. **错误配置面**：docker.sock/特权/hostPath **认到即报线索**（配合 pod spec 证据），不实弹逃逸。

无害标记纪律：命令只做 `id`/`hostname`/只读 `get`/`can-i`；不删不改不建；挖矿/后门/爆破一律不碰（同 `cloud-ide-codex-rce-chain.md` §6 口径）。

---

## 三、升链

- **SSRF/RCE → SA token → K8s API → secrets/横向**（矩阵初识面就是「脆弱应用 → 默认挂 SA → API server」）。
- **SA token → 集群 → 云**：特权容器/节点云凭据 → 资源组 contributor → 全云管（AKS 专属链）。
- **供应链 → 集群**：Shai-Hulud 蠕虫明着偷 Kubernetes token（`supply-chain-ci-attack.md` §2.1）——开发机/CI 里的 token 落到黑产手里就是这面的反向案例。
- **云IDE/编程台 → 集群**：`cloud-ide-codex-rce-chain.md` 的链尾就是 SA + 模型 Key，两篇同一根线。
- SRC 报告口径：暴露 Dashboard/kubelet 未授权、SA 过权、云钥可读到**他主体**资源的，按 `rules/vuln-report-format.md` 写；只到「自己沙箱里跑了 id」不算（`agent-tool-exec-test.md` 同款假点）。

---

## 四、假点（不报/降级）

- **SA token 存在 ≠ 洞**：默认挂载是 K8s 正常行为（SOURCE: K8s 文档）。判的是 token **背后 RBAC 多宽** + token **生命周期多长**。
- token 可读但 RBAC 只够读自己 namespace 的公开 configmap：无害，写「配置提醒」即可。
- projected/bound token 短命随 pod 死：偷到手也活不长，价值降档（报告里写清 expiration）。
- 元数据只吐本实例临时钥、权限只到本实例：不是越权，是正常云设计。
- Dashboard 403/内网 only + 集群网内才可达：公网不可达就不按暴露报。
- 10255 只读口在新版早关：扫到才记，别当通用面。
- 沙箱 hostname 像 pod + `uid=` 非 0：只证明「在容器里」，链没升到 API/云/他主体数据都不算成（`agent-tool-exec-test.md` 算成口径同源）。
- 跑了个 pod 能起来：那是你自己的权限，不是洞。

**红线**：只打授权集群；**线索产出不落破坏动作**——不 `delete events`、不建后门负载、不改 RBAC、不实弹逃逸（逃逸验证走 `cloud-k8s` skill 的授权口径）；token/密钥值不进产出物（`rules/vuln-report-format.md` 脱敏口径）；内网横向到未授权资产即停并报边界。
