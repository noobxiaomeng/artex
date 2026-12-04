# selfguard 部署与回滚手册（宝塔 nginx 站点自保 · 只读监控）

适用环境：Alibaba Cloud Linux 3（RHEL8 系，dnf/yum）、Python 3.6.8、宝塔面板 + nginx、firewalld。
本套件做三件事（都只读、都走项目自己的通知通道）：

1. `selfguard-files.py`：每小时比对站点文件基线，发现「新增 / 变更 / 消失」写 outbox 并通知；
2. `selfguard-logs.py`：按访问日志**时间戳**统计窗口内的 WordPress 登录 POST 与 404 扫描，超阈值写 outbox 并通知；
3. `selfguard-login.py`：**每 5 分钟**扫一遍访问日志，抓到「登录成功」（POST `/wp-login.php` → 302/303，且 action 为空或 `login`；lostpassword/register/logout 等 302 不算）立刻告警——这是"万一真被登进去"的第一信号。

> 底线：**对站点与主机永远只读**——不改 nginx / 宝塔配置，不写 `/www/wwwroot`，不动日志，不碰 fail2ban / firewalld / iptables。

---

## 0. 文件与落点

| 本目录文件 | 服务器落点 |
|---|---|
| `selfguard/selfguard-files.py` | `/opt/src-scout/selfguard-files.py`（bootstrap.sh 自动装） |
| `selfguard/selfguard-logs.py` | `/opt/src-scout/selfguard-logs.py`（bootstrap.sh 自动装） |
| `selfguard/selfguard-login.py` | `/opt/src-scout/selfguard-login.py`（bootstrap.sh 自动装） |
| `systemd/src-scout-selfguard.service` | `/etc/systemd/system/src-scout-selfguard.service`（files + logs，每小时） |
| `systemd/src-scout-selfguard.timer` | `/etc/systemd/system/src-scout-selfguard.timer` |
| `systemd/src-scout-login.service` | `/etc/systemd/system/src-scout-login.service`（登录成功告警，每 5 分钟） |
| `systemd/src-scout-login.timer` | `/etc/systemd/system/src-scout-login.timer` |

---

## 1. 当前服务器现状（2026-09-15 侦察；动手前先复核）

- **宝塔自带的 fail2ban 正在运行**：进程 `/www/server/panel/plugin/fail2ban/fail2ban-server`（btpython 起的），
  `ipset list -n` 能看到 `f2b-sshd`、`f2b-ftpd`，iptables 里已有对应 REJECT 规则 → SSH/FTP 爆破这层已经有产品在管；
- 宝塔 **HIDS（主机入侵检测）**、**微步 OneAV** 也在跑；
- 站点根目录：`/www/wwwroot/your-server.example.com/`；
- 站点访问日志：`/www/wwwlogs/your-server.example.com.log`（同目录另有 `access.log`、`nginx_error.log`）；
- 出口公网 IP：`203.0.113.10`（**动态，会变**）。

复核命令（全部只读）：

```bash
ps -ef | grep -v grep | grep fail2ban-server     # 宝塔那套 fail2ban 还在不在
ipset list -n                                    # f2b-sshd / f2b-ftpd 是否还在
systemctl status fail2ban 2>&1 | head -3         # 「Unit fail2ban.service could not be found」= 系统里没有第二套，正好
iptables -S | grep -i fail2ban; echo "----"      # 正常应无输出（宝塔的封禁走 ipset: f2b-*）
systemctl is-active firewalld
ls -l /www/wwwlogs/your-server.example.com.log
curl -s https://ifconfig.me; echo                # 你当前的实际出口 IP
```

---

## 2. 为什么不在本机再装 fail2ban（宝塔已托管）

宝塔面板已经自带并托管了 fail2ban（进程在 `/www/server/panel/plugin/fail2ban/` 下，ipset 集合与 iptables REJECT 规则都在它名下）。
如果再去 `dnf install fail2ban` 装一套系统包，两套 fail2ban 会各自维护 ipset 集合和 REJECT 规则：

- 谁的规则先生效、reload 之后谁覆盖谁，很难判断，排障成本高；
- 最坏情况是把自己的 IP 封在 SSH 外，只能上阿里云控制台 VNC 救。

所以**本套件不提供任何 fail2ban 配置文件**，也不往 `/etc/fail2ban/` 放东西。看封禁、解封、改规则都走宝塔这一套：

```bash
ipset list f2b-sshd | head -20    # 看当前被封的 IP（只读）
# 面板：在「安全 / 防爆破」相关页面里查看与解封（各版本入口略有差异，以实际菜单为准）
```

**若确需加固 WordPress 登录**（本套件只告警、不封禁），推荐在宝塔面板 UI 里做，而不是装第二套 fail2ban：

- 面板 →「网站」→ 选中 `your-server.example.com` → 找「网站防火墙 / WAF」入口
  （不同面板版本的位置和叫法略有差异，以实际菜单为准），在其中针对 `wp-login.php` 加拦截/限速规则；
- 面板 →「安全」页里的 SSH 防爆破等开关，和插件版 fail2ban 属于同一体系，改之前先确认白名单里有你当前的公网 IP；
- 具体按钮名各版本不一样，这里不写死；改完先用自己的 IP 验证一次没有被误封。

> 提醒：白名单/放行一律填**你当时的实际公网 IP**（见 §6，IP 变了要重新加）。

---

## 3. selfguard 部署

### 3.1 目录与脚本

```bash
install -d -m 0755 /opt/src-scout/logs /opt/src-scout/state /opt/src-scout/outbox
install -m 0755 selfguard/selfguard-files.py /opt/src-scout/selfguard-files.py
install -m 0755 selfguard/selfguard-logs.py  /opt/src-scout/selfguard-logs.py
install -m 0755 selfguard/selfguard-login.py /opt/src-scout/selfguard-login.py
```

（`bootstrap.sh` 会自动装这三个脚本 + 四个 systemd 单元并启用两个 timer：`src-scout-selfguard.timer` 每小时、`src-scout-login.timer` 每 5 分钟。手工安装只在不想重跑 bootstrap 时才需要。）

### 3.2 写 / 合并 .env

`/opt/src-scout/.env` 已存在（bootstrap 生成、600），**追加/补齐**缺的行，不要覆盖已有内容：

```ini
# ---- 自站防护（selfguard-files.py）----
SELFGUARD_WEBROOT=/www/wwwroot/your-server.example.com
SELFGUARD_EXTS=php,phtml,htaccess,js
SELFGUARD_EXCLUDE=cache,uploads,.git,node_modules,upgrade,backup,tmp,logs
# ---- 日志异常统计（selfguard-logs.py）----
SELFGUARD_ACCESSLOG=/www/wwwlogs/your-server.example.com.log
SELFGUARD_LOG_WINDOW_MIN=60
SELFGUARD_WP_THRESHOLD=20
SELFGUARD_404_THRESHOLD=300
# ---- 登录成功告警（selfguard-login.py）----
SELFGUARD_LOGIN_ALERT=1            # 0 = 只落盘不推送
SELFGUARD_LOGIN_WINDOW_MIN=15      # 每次回看分钟数（要大于 5 分钟的 timer 周期）
SELFGUARD_LOGIN_ALLOW_IPS=         # 你自己的固定 IP：这些来源登录只记录不告警
SELFGUARD_LOGIN_ALLOW_RANGES=      # 你自己的网段（家宽动态 IP 建议用这个，如 203.0.113.0/24）
```

（仓库 `.env.example` 里只有 files 那三项；logs 这四项按上面手工加。`SELFGUARD_WEBROOT` 不填，files 脚本会直接报错退出。）

### 3.3 安全试跑（--dry-run：不写 state/outbox、不通知、不落日志）

```bash
python3 /opt/src-scout/selfguard-files.py --dry-run
python3 /opt/src-scout/selfguard-logs.py  --dry-run
python3 /opt/src-scout/selfguard-logs.py  --dry-run --since-min 1440   # 拉长窗口回溯一天
```

第一次跑 files 脚本会提示「首次运行（无基线）」，属正常。

### 3.4 建基线（第一次正式跑）

```bash
python3 /opt/src-scout/selfguard-files.py          # 只建基线，不报警
head -c 300 /opt/src-scout/state/sitefiles.json; echo
```

### 3.5 装 systemd 单元并启用

```bash
cp systemd/src-scout-selfguard.service systemd/src-scout-selfguard.timer /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now src-scout-selfguard.timer
systemctl list-timers --all | grep src-scout
```

单元跑 `User=root`（要读 `/www/wwwroot` 与 `/www/wwwlogs`）；脚本对站点只读，只写 `/opt/src-scout` 下的 state / logs / outbox。

---

## 4. 验证

```bash
systemctl start src-scout-selfguard.service        # 手动触发一轮（先 files，后 logs）
journalctl -u src-scout-selfguard -n 60 --no-pager
tail -n 50 /opt/src-scout/logs/selfguard-$(date +%Y%m%d).log
find /opt/src-scout/outbox/_selfguard -name '*.md' | tail
```

完整链路演练（副本目录 + 临时 SCOUT_HOME，完全不碰真站点和真基线）：

```bash
mkdir -p /tmp/sg-demo-home /tmp/sg-demo-web
cp -a /www/wwwroot/your-server.example.com/index.php /tmp/sg-demo-web/ 2>/dev/null || true
SCOUT_HOME=/tmp/sg-demo-home python3 /opt/src-scout/selfguard-files.py --webroot /tmp/sg-demo-web   # 建临时基线
echo '<?php echo 1;' > /tmp/sg-demo-web/x-test.php
SCOUT_HOME=/tmp/sg-demo-home python3 /opt/src-scout/selfguard-files.py --webroot /tmp/sg-demo-web   # 应报「新增 x-test.php」
```

日志侧只读验证（不会封任何人）：`python3 /opt/src-scout/selfguard-logs.py --dry-run --since-min 1440`

登录成功告警自测（不碰真实日志也能验）：

```bash
# 1) 合成日志：一条成功(302) + 一条找回密码(302，应忽略) + 一条失败(200) + 一条 GET，应只命中 1 条
NOW=$(date '+%d/%b/%Y:%H:%M:%S')
printf '%s\n' \
 "203.0.113.9 - - [${NOW} +0800] \"POST /wp-login.php HTTP/1.1\" 302 1234 \"-\" \"curl\"" \
 "203.0.113.9 - - [${NOW} +0800] \"POST /wp-login.php?action=lostpassword HTTP/1.1\" 302 0 \"-\" \"curl\"" \
 "203.0.113.9 - - [${NOW} +0800] \"POST /wp-login.php HTTP/1.1\" 200 5678 \"-\" \"curl\"" \
 "203.0.113.9 - - [${NOW} +0800] \"GET /wp-login.php HTTP/1.1\" 302 0 \"-\" \"curl\"" \
 > /tmp/t.log
python3 /opt/src-scout/selfguard-login.py --logfile /tmp/t.log --since-min 60 --dry-run

# 2) 真实日志回溯一天（正常为 0 条）
python3 /opt/src-scout/selfguard-login.py --since-min 1440 --dry-run
```

**判据**：nginx 日志里 `POST /wp-login.php` 返回 **302/303**，且 query 的 `action` 为空或 `login` = 登录成功（失败一律 200；`lostpassword`/`register`/`logout` 等 302 不算）。想验收真实链路：自己在后台登一次，5 分钟内应该收到钉钉消息（不想被自己的登录打扰，就把你的网段填进 `SELFGUARD_LOGIN_ALLOW_RANGES`）。

注意 oneshot 语义：files 脚本以非 0 退出时，同一轮里的 logs 脚本不会执行——先看 `journalctl` 定位；要单跑 logs：`python3 /opt/src-scout/selfguard-logs.py`。

---

## 5. 回滚与卸载

```bash
systemctl disable --now src-scout-selfguard.timer
rm -f /etc/systemd/system/src-scout-selfguard.service /etc/systemd/system/src-scout-selfguard.timer
systemctl daemon-reload
# 数据按需保留或删除：/opt/src-scout/state、/opt/src-scout/logs、/opt/src-scout/outbox
# 全删（谨慎，会连带其它 src-scout 模块的产物）：rm -rf /opt/src-scout
```

本套件不装 fail2ban、不改防火墙、不动站点，因此**没有对应的回滚项**；宝塔那套 fail2ban 继续用面板管理。

---

## 6. 风险提示与说明

- **公网 IP 是动态的**：本手册记的 `203.0.113.10` 只是 2026-09-15 当时的值。以后要在宝塔防火墙/WAF、任何白名单里加自己，
  **先 `curl -s https://ifconfig.me` 看当时的实际 IP**，别抄旧值——抄错了要么白名单失效，要么把自己挡在外面。
- **与宝塔 HIDS 的分工**：HIDS 管主机层入侵特征、微步 OneAV 管病毒/恶意文件；
  本套件的价值是**站点文件的 sha256 基线比对**（能盯到 `wp-content` 里被改动的 php 这种粒度）+ **报告直接进项目自己的通知通道**
  （`pipeline.notify` → 企业微信/钉钉），**不是替代 HIDS**。两边告警可以互相印证。
- 对站点只读：只 stat/读文件、只读日志；不改 `/www/wwwroot`、不改 nginx、不动日志。
- 超过 5MB 的文件只比 size/mtime，不算 sha256（防拖慢）。
- 日志统计每次从文件头全量扫、按时间戳取窗口：logrotate 清空后，窗口内的旧数据会缺——有意的取舍（宁可少报，不臆造）。
- 去重：同一小时内同一 IP 同一类型只告警一次（`state/selfguard_logs.json`，保留最近 48 小时桶）。
- 阈值都可调：`SELFGUARD_LOG_WINDOW_MIN` / `SELFGUARD_WP_THRESHOLD` / `SELFGUARD_404_THRESHOLD`，改完下一次运行生效。
- 改过 `SELFGUARD_WEBROOT` 后，旧的 `state/sitefiles.json` 不再对应，建议删掉重建（下次运行即首次运行）。
- 脚本以 root 跑，产物默认 `root:root`；`scout` 只读没问题，要它也能改：
  `chown -R scout:scout /opt/src-scout/state /opt/src-scout/logs /opt/src-scout/outbox`
