# 云通道规则（远程侦察节点 · 通用）

> 职责：云上侦察通道与本地主线程的分工边界、SSH 连接方式、拉取口径、速率纪律。
> **本机已配好 `src-scout` 节点**（`~/.ssh/config` 免密，远端根 `/opt/src-scout`）。
> 另有 `api-new` / `api-new-root` 可用；需要时在命令里换别名即可。

## 0. 连接方式（SSH）

云节点一律通过 SSH 访问，agent 用 Bash 工具直接执行：

```bash
# 基本形态
ssh src-scout '<远端命令>'

# 指定密钥 / 端口
ssh -i <私钥路径> -p <端口> <用户>@<主机> '<远端命令>'

# 传输文件
scp  -i <私钥> -P <端口> <本地文件> <用户>@<主机>:<远端路径>
rsync -az -e "ssh -i <私钥> -p <端口>" <本地目录>/ <用户>@<主机>:<远端路径>/
```

**接入前置检查**（每次开工先做一次）：

```bash
ssh -o ConnectTimeout=8 src-scout 'echo ok; uname -a; uptime'
```

不可达 → 云通道本轮不可用，降级为本地直连抓取；**不要反复重试**。

**凭据纪律**：SSH 密钥路径与节点口令只放在 ARTEX 的工具/MCP 环境变量里，
**禁止**写进本 skill、对话或任何报告正文。

## 1. 分工边界（硬）

| 谁 | 做什么 |
|----|--------|
| **云节点** | 只产**线索**：新增 host / JS 清单 / 新 API 路径 / 存活面 / 证书新域 |
| **本地主线程** | 只做**进站深挖**：payload 矩阵、越权、逻辑、报告 |

- **云上不写正式报告**：云侧产出是线索清单，进报告前按 `vuln-report-format` 重写。
- **云上默认不进站、不打 payload**（自建节点资产保护：云出口被封即损失节点，防扩面假进度）；任务明确需要从云侧出网验证、或老大点名放开时例外，放行前确认授权出口与目标归属。
- **可视化 GUI / 验证码识别**：云上不做，交本地（见 `ddddocr` skill）。

## 2. 授权与范围（硬）

- 云端扫描的目标清单必须**先落盘**再开跑（`watch/<任务>.txt`，一行一个授权域名）。
- 清单之外不扫；拒绝 IP / CIDR / 泛域名的写法。
- 授权范围以**当次任务说明**为准（ARTEX 任务上下文 / `company_scope`）。
- **速率**：被动枚举不受限；主动探测（httpx / dnsx / 目录扫描）单目标并发 ≤10、
  每秒请求 ≤25。收到云厂商安全告警 → 立刻停该节点全部扫描任务。

## 3. 资产源（三路合流）

| 路 | 工具 | 何时用 |
|----|------|--------|
| 被动子域 | subfinder（`-all` 全源） | 常规扩面首选 |
| 主动词表 | dnsx 爆破 | 仅明确点名时，按 `brute/` 清单 |
| 证书源 | crt.sh（失败退 certspotter） | FOFA 额度耗尽时顶替 |

三源并集后再去重、去废、去非存活，**不要单靠一路判死**。

## 4. JS 策略：云只「发现」不「保管」

云节点抓 JS 后**不落正文**，只写清单：

```
outbox/{任务}/{日期}/js_manifest.tsv   # host | url | sha16 | size
```

需要看 JS 正文时**本地按需拉**。脚本在 skill 的 `bin/fetch_site_js.sh`：
把消息开头 `Base directory:` 那一行的路径记作 `<SKILL>`，按下面的命令跑。

```bash
# 本地直连（产物落当前任务目录的 js/<host>/）
bash <SKILL>/bin/fetch_site_js.sh <host>

# 走云出口
bash <SKILL>/bin/fetch_site_js.sh <host> --via-cloud

# 指定其他节点
bash <SKILL>/bin/fetch_site_js.sh <host> --via-cloud --ssh-host <别名>

# 指定输出目录
TASK_ROOT=/path/to/task bash <SKILL>/bin/fetch_site_js.sh <host>
```

产物落 `js/<host>/` + `_js_list.tsv`（含内联 `<script>` 段）。

## 5. 长任务与回收

- 云上长任务用 `nohup` / `setsid` 脱跑，跑完不会通知本地。
- 要自动接力：本地起后台哨兵轮询远端进程，进程消失即退出并触发完成通知。
- 哨兵只轮询状态，**不在云上发起新动作**。

```bash
# 哨兵模板
while ssh -o ConnectTimeout=8 src-scout 'pgrep -f "<任务标识>" >/dev/null'; do
  sleep 120
done
echo "远端任务结束"
```

## 6. 拉取口径

```bash
# 拉本轮新增主机
ssh src-scout 'cat /opt/src-scout/outbox/<任务>/<日期>/new_hosts.txt' > 资产/cloud_<日期>_新host.txt

# 拉 JS 清单
scp src-scout:/opt/src-scout/outbox/<任务>/<日期>/js_manifest.tsv ./

# 增量拉取（本地已最新则跳过）
rsync -az src-scout:/opt/src-scout/outbox/<任务>/ ./
```

## 7. 不可达时的降级

| 情况 | 降级 |
|------|------|
| SSH 不通 | 全走本地直连；FOFA / crt.sh 本地也能调 |
| 云端出网被限 | 本地代理出口 |
| 云上被目标封段 | 换本地 v4/v6 通道（通道判别法见 `知识库/打穿短表.md`） |
