> 来源: FIELD-DERIVED（某多站探活任务提炼，已脱敏）

# 主动探活纪律：首探限量、间隔节流、指纹通道切换

## 何时用

- 种子清洗阶段要判断一批 host 活/死（去非存活，`dig-scope-workflow.md` §1.0.1）。
- 进站前对候选 host 做指纹识别（title/框架/组件版本）。
- 出口 IP 已有被封前科（对 rate-limit-and-ban-discipline.md 的预防层）。

## 探活参数表（保守默认值 · 按信号自适应）

| 参数 | 默认值 | 说明 |
|------|--------|------|
| 首探发包 | **默认 ≤3 发/host** | GET / + HEAD / + 一个特征 path，够判活判指纹；判据复杂（多端口/多应用）时按需加，不设硬上限 |
| 探活间隔 | ≥3s/发 | 规则下限 3s；实战校准 **6~8s/发更稳**，大批量时必用 |
| 单 host 连发 | 禁止并发轰炸 | 同 host 串行；不同 host 可小批量轮转 |
| 超时 | 5~8s | 探活超时算非存活线索；重试按信息增益（路径/参数变了才值得再探），默认不超 1 次 |
| 批量上限 | 每轮默认 ≤30 host | 超了分轮，轮间隔 ≥60s；目标响应良好且授权允许时可放宽 |

**自适应口径**：以上为保守默认（保护目标可用性），按目标响应、授权约束与平台 guard 实测调整——有信息增益且无 429/封禁迹象可适度放宽；触发 429/连接重置立即收紧并走 blacklist-hygiene。

**判活判死口径**（对齐 §1.2）：

- 探不通 / 超时 / 停放页 / 无业务响应 = 非存活 → 不挖，标 cold。
- 401 / 403 / 登录墙 / 管理台挑战页 = **存活**，不当死站丢。
- 仅根/www 连不上 ≠ 死：再查 crt/被动子域（业务常只挂 api/admin 子域）。

## 指纹被 403：通道切换链

现象：python（requests/httpx）首探直接 403/405，但浏览器打开正常 → 多半是工具指纹墙（UA/TLS 指纹识别）。

```
python 探活 → 403/405
  ① 同包换 UA（默认 python-requests 换常见浏览器 UA）→ 通 = UA 墙（低级）
  ② 不通 → 切 curl 通道（curl 的 HTTP 栈与 python 不同，不少 UA+TLS 双查的墙只拦 python 指纹）
  ③ curl 也 403 → 换 Edge 无头截图/DOM 只读快照做对照（自主完成；遇验证码用 ddddocr 过，扫码/实名才升交，见 gui-handoff-strategy）
  ④ 对照结论落盘：UA 墙 / TLS 指纹墙 / 真封 IP（edge-block-triage.md 三级判据）
```

## 同 host 换 UA 对照（判 UA 墙）

| 实验 | 结果 | 判定 |
|------|------|------|
| python 默认 UA → 403 | 换浏览器 UA → 200 | UA 墙，换 UA 后正常挖 |
| python 默认 UA → 403 | 换浏览器 UA → 403，curl → 200 | TLS/HTTP 栈指纹墙，固定用 curl 通道 |
| 任意通道 → 403 + 全 host 同拦 | — | 出口 IP 信誉级，停手（edge-block-triage.md） |

## 假点与踩坑

- 把 403 当死站：403 多半是存活+有墙，丢了就是丢资产；只有「连 403 都没有的超时/停放」才算非存活。
- python 指纹 403 后硬换 payload 磨 WAF：错方向。先判是不是工具指纹墙（切 curl 一发就知道），别在边缘设备上浪费注入编码。
- 首探就上扫描器全量 path：违反 ≤3 发纪律，40 发/3min 即触发出口封锁（rate-limit-and-ban-discipline.md 实测值）。
- 探活结果不落盘：下一波又对同一批 host 重探，重复触发限速。探活结论写 `资产/` 或 dig state，追加式。
- 大批量并发 + 无间隔：实战教训是「一次 200 并发探活，整出口 IP 进黑名单半小时」，恢复成本远高于省下的时间。

## 关联

- rules/dig-scope-workflow.md §1.2（活筛判死口径）
- strategy/rate-limit-and-ban-discipline.md（封禁恢复）
- strategy/edge-block-triage.md（403 三级判据）
- strategy/tool-fingerprint-hygiene.md（指纹卫生常态化）
- `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）（打点前速率闸，超纪律 exit 2）
