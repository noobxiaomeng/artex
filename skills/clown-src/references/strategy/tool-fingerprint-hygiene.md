> 来源: RECONSTRUCTED（按 rules 与 FIELD 探活纪律语义重构）

# 工具指纹卫生：默认 UA/TLS 指纹识别面、通道切换链

## 何时用

- 任何批量/自动化打点之前的通道选型（默认就该过一遍卫生检查）。
- 首探 403/405 且 edge-block-triage 排除 payload/IP 级时（指纹墙判定）。
- 复核重放要「像审核的浏览器」时。

## 识别面清单（目标能看见什么）

| 指纹面 | 默认暴露 | 识别成本（站方） |
|--------|----------|------------------|
| UA | `python-requests/x` / `Go-http-client` 等默认 UA | 极低（一条规则） |
| TLS 指纹（JA3 类） | python/默认库的握手序列与浏览器差异大 | 低（WAF 内置） |
| HTTP 语义 | header 顺序/大小写、缺少浏览器必备头 | 中 |
| 行为 | 无间隔连发、HEAD 滥用、无资源加载 | 中 |

**卫生基线**：批量打点 UA 必换常见浏览器 UA；headers 补齐（Accept/Accept-Language/Referer 对齐真实页面）；串行带间隔（速率纪律本身也是行为卫生）。

## 通道切换链（recon-active-probe 的常态化版本）

```
默认通道: python(requests/httpx) + 浏览器 UA + 补齐头
  ↓ 403/405（正常包也拦）
第 2 通道: curl（HTTP 栈指纹不同；不少「UA+TLS 双查」的墙只拦 python）
  ↓ 仍拦
第 3 通道: Edge 无头（真浏览器指纹：无头截图/DOM 只读快照；截图英文文件名+绝对路径）
  ↓ 仍拦 → 对照判定：
  真·指纹墙（浏览器通）→ 长期用 Edge 通道或 GUI 交接（gui-handoff-strategy）
  浏览器也拦 → 回 edge-block-triage（大概率 vhost/IP 级）
```

切换一次判明后，**该站固定用通的那个通道**，写进 host 备注（下窗口不重判）。

## 卫生纪律

1. 一任务内 UA 固定一套（与该任务首次成功的 UA 一致），不每包轮换（轮换=行为异常信号）。
2. 复核重放（report-verification）用与初次打穿**相同**通道/UA——审核复现环境按报告整包走，报告里整包头写齐（format 整包格的 UA 是固定示例串，照抄）。
3. 指纹判明结果留档：`{host} → python 拦 / curl 通（UA+TLS 双查）`，进 host 备注与 hypothesis 线索。
4. 浏览器自动化（Edge 无头优先）可截图可回传；工具过不去的真人关卡按 `gui-handoff-strategy.md` 升交，不硬磨。

## 假点与踩坑（反模式）

- 默认 UA 裸奔：批量探活全 `python-requests`——最便宜的墙都能拦；UA 卫生是成本最低的通行证。
- 把指纹墙当 WAF 磨编码：payload 换 8 种编码全 403，因为拦的是客户端不是内容——判级实验（首页正常包对照）先行。
- 通道来回横跳：python 不通换 curl、curl 不通又回 python 加 UA——链条按序走，判明即固定。
- 指纹墙误判成 IP 级封锁：换 Edge 无头一发就能区分（浏览器通=指纹问题），别急着停手换出口。
- 卫生过度变异常：每包随机 UA/随机头序——比默认指纹更显眼；稳定一致+像浏览器即可。

## 一句话

批量打点先换 UA 补齐头，403 按链切通道（python→curl→Edge 无头），判明即固定并留档；稳定一致胜过花式轮换。

## 关联

- strategy/recon-active-probe-discipline.md（探活时首次判明）
- strategy/edge-block-triage.md（三级判据）
- strategy/gui-handoff-strategy.md（真浏览器关卡交接）
- ddddocr skill（无头/截图分工）
- strategy/report-verification-methodology.md（复核通道一致性）
