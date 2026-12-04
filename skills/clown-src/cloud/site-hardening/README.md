# 站点加固（src-scout-hardening mu-plugin）

> 背景：2026-09-15 发现 `your-server.example.com` 正在被持续爆破——24 小时内 9 个 IP 打了 1,228 次 `wp-login.php`、`xmlrpc.php` 收了 1,024 次请求、14 个 IP 在做用户名枚举。核查结论：**未被攻破**（零次成功登录、无 webshell、无文件篡改、垃圾账号零发文），但暴露了几个必须处理的问题，遂做了这轮加固与清理。

---

## 一、文件与落点

| 本目录文件 | 服务器落点 |
|---|---|
| `src-scout-hardening.php` | `/www/wwwroot/your-server.example.com/wp-content/mu-plugins/src-scout-hardening.php`（属主 `www:www`，644） |

mu-plugin 是「必须使用」插件：放进目录即自动生效，不需要在后台启用，也不会被后台误停用。

## 二、它做了四件事

| 保护 | 实现 | 验证方式 |
|------|------|----------|
| ① 彻底停用 XML-RPC | `xmlrpc_enabled` / `xmlrpc_methods` 过滤 + 在 `init` 阶段对 `XMLRPC_REQUEST` 直接 403 | `curl -X POST https://your-server.example.com/xmlrpc.php` → **403** |
| ② 挡用户名枚举 | 未登录访问 `?author=N` → 301 跳首页；**作者归档页 `/author/<登录名>/` 同样 301**（2026-09-15 补：`?author` 挡住后发现该残留面）；未登录访问 REST `/wp/v2/users` 端点被摘除 | `curl -I "https://your-server.example.com/?author=1"` → **301**；`/index.php/author/admin-user/` → **301** |
| ③ 登录失败限速 | 同一 IP：600 秒窗口内失败 ≥10 次 → 锁 1800 秒（返回 429）；**登录成功即清零** | 连打错误密码，第 11 次起 **429** |
| ④ 统一登录报错 + 禁止后台改源码 | `login_errors` 固定文案；`DISALLOW_FILE_EDIT = true` | 登录失败不再泄露"用户名是否存在" |

阈值都在文件顶部常量里（`SRC_SCOUT_LOGIN_MAX` / `SRC_SCOUT_LOGIN_WINDOW` / `SRC_SCOUT_LOGIN_LOCK`），改完直接生效，不需要重启服务。

## 三、部署 / 验证 / 回滚

```bash
# 部署（本次已执行）
mkdir -p /www/wwwroot/your-server.example.com/wp-content/mu-plugins
install -o www -g www -m 0644 src-scout-hardening.php \
  /www/wwwroot/your-server.example.com/wp-content/mu-plugins/src-scout-hardening.php
/www/server/php/80/bin/php -l /www/wwwroot/your-server.example.com/wp-content/mu-plugins/src-scout-hardening.php

# 验证
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://your-server.example.com/xmlrpc.php      # 403
curl -s -o /dev/null -w '%{http_code}\n' "https://your-server.example.com/?author=1"            # 301
```

**回滚 = 删掉那一个文件**：

```bash
rm -f /www/wwwroot/your-server.example.com/wp-content/mu-plugins/src-scout-hardening.php
```

## 四、重要限制：宝塔「网站加速」页面缓存

站点启用了宝塔 **site_speed（网站加速）** 插件，用 nginx Lua shared dict 做页面缓存，**TTL 3600 秒**。
缓存命中的请求**不会进 PHP**，因此上面的加固对"已缓存页面"最多延后 1 小时生效。

- 想立刻生效：宝塔面板 → 网站 → `your-server.example.com` → 网站加速 → 清空缓存（或重启 nginx，会有 1～2 秒闪断）；
- 例外：`white.method` 已把 `POST/PUT/DELETE` 排除在缓存外，所以**登录请求永远走 PHP，限速不受缓存影响**；
- **验证技巧**：怀疑某个 URL 走的是旧缓存时，加个随机参数（`?nc=123`）强制穿透——穿透后拿到的是 PHP 的真实响应。实测：`/index.php/author/admin-user/` 无参数为 `x-cache: HIT` 的旧 200，加参数后稳定 **301**。
- **清缓存要用重启，不是 reload（2026-09-15 实测）**：`nginx -s reload` 之后旧副本**仍会命中**（`x-cache: HIT`）——缓存是 nginx Lua 的 shared dict，reload 不清它。必须 `systemctl restart nginx`（实测约 1 秒内恢复，站点无感）。重启后实测：`/index.php/author/admin-user/` 连续三次均 **301**，`/` 仍 200，页面缓存功能本身正常（未缓存 URL 照旧 MISS→HIT）。

## 五、与宝塔现有防护的分工

- 宝塔 **HIDS / 微步 OneAV**：主机层入侵检测与病毒查杀；
- 宝塔 **fail2ban 插件**：SSH/FTP 层的封禁（`f2b-sshd`/`f2b-ftpd`），**不要**再装一套系统版 fail2ban；
- **本 mu-plugin**：WordPress 应用层的登录限速与枚举封堵，只拦不封 IP；
- 想封 IP：宝塔面板 → 安全 → IP 黑名单（本次攻击 IP 清单见报告 `§12`）。

## 六、本次配套清理（2026-09-15）

| 项 | 处理 |
|---|---|
| `wp-config.php` 权限 666 | 已改 600（属主 `www:www`），站点自检 200 正常 |
| `users_can_register` 开放注册 | 已关闭（值为 0） |
| 垃圾账号 192 个（赌博站 SEO 号等） | 已删除，用户 194 → **2**（保留 `admin-user` 与朋友的 `friend-user`）；核对其评论/文章均为 0，无内容受影响 |
| 数据库备份 | `/root/backup-wp-20260915-174914/`（users + usermeta + options，600/root） |
| 全站 webshell / 后门特征扫描 | 无命中 |

> 回滚用户删除：用上面的备份导入 `wp_users` / `wp_usermeta` / `wp_options` 三张表即可。

## 七、还建议做（需要站长本人操作）

1. **二次验证**：装个 2FA 插件（如 Two Factor），或至少把管理员密码换成强密码；
2. **换登录地址**：WPS Hide Login 这类插件把 `/wp-login.php` 改到自定义路径——比任何拦截都省事；
3. **处理老插件**：目前唯一启用的插件 `wp-githuber-md 1.16.3`（2021 年版本）建议更新或替换；停用的 `a3-lazy-load`、`disable-big-image-threshold`、`wp-smushit` 如不再用可直接删目录；
4. **宝塔面板**：给 `wp-login.php` 加 WAF/限速规则 + 把攻击 IP 加进黑名单 + 点一次全站备份。
