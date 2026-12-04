> 写不写只认 `rules/vuln-report-format.md`。本篇管服务器侧「不该在 web 根的文件」：日志、备份、临时文件、编辑器残留。按拿到的东西定级（凭据 > 源码 > 他人 PII > 内网信息）；与 `info-leak-test.md`（接口/回包泄露）、`path-traversal-lfi-test.md`（穿越读）、`insecure-scm-test.md`（.git/.svn）互补不重复。

## 一、适用场景

- 站点有静态资源目录（/static、/assets、/upload、/backup）可探测同目录残留
- 抓包/回包/JS 注释里出现 `.bak`、`~`、`.swp`、时间戳文件名等线索
- FOFA 对出 rsync/FTP 端口开放（873/21，授权目标内）
- 报错页/响应头对出部署工具（jenkins、宝塔、rsync 定时脚本）

## 二、判定信号（认什么）

- URL/JS/页面注释里出现过一次 `.bak`/`.old`/`.orig`/`~` 结尾引用（有一次就有一片）
- 目录列表开（Options Indexes）：一开就能枚举备份包
- 响应头 `Server` + 部署特征（宝塔 `wwwlogs`、jenkins `X-Jenkins`）
- rsync 873 开且模块可列；FTP 21 匿名可登
- 上传/下载目录混业务文件与临时文件（`.tmp`、`.part`、`~$`）
- 响应头出现 `X-Powered-By: Express/PHP` + 报错栈把绝对路径带出来（`/www/wwwroot/xxx/`）——路径即备份包名素材
- 老站特征：`Index of /` 直接开目录；`server: Apache/2.2`、`X-Powered-By: ASP.NET` 版本老到没 WAF
- 定时任务痕迹（`/cron.log`、备份脚本名出现在 JS/注释里）

### 拿到东西怎么接打（定级后动作）

| 拿到 | 接哪个模块 | 一句话动作 |
|------|-----------|-----------|
| 库账密/AK-SK 实值 | `info-leak-test.md` 凭据档 / 短表簇二 | 假值对照后单发验证，能签才算活 |
| 源码包 | 白盒口径（`rules/researcher-blackbox-whitebox.md` Phase 0） | 只审授权范围，找硬编码钥与新面 |
| 他人 PII 文件 | `idor-test.md` 报告口径 | 行数+首行打码即停 |
| 日志含他人 token | 本篇枪 2 | 一枚只读验证 |
| 内网拓扑（用户名/路径） | 记 findings | 单独不成交，作链上旁证 |
| 源码 map 文件 | `sourcemap-leak-test.md` | 本篇只管非 map 的残留 |

## 三、测试步骤（授权口径）

1. **残留后缀探测**（对已知文件名做变换，逐个 GET 不做目录爆破开场）：
   ```text
   /config.js        → /config.js.bak  /config.js~  /config.bak  /config.old  /.config.js.swp
   /index.php        → /index.php.bak  /index.php~  /index.php.old  /index.php.save  /index.phps  /index.php.orig  /index.php.txt
   /web.config       → /web.config.bak  /web.config.old  /web.config.txt
   /application.yml  → /application.yml.bak  /application-prod.yml  /application-prod.yml.bak
   ```
   `.swp` 是 vim 交换文件：`.index.php.swp`（点前缀）与 `index.php.swp` 都试；`.swo`/`.swn` 同理
2. **备份包名思路**（组合模板思路，不内嵌字典）：`{域名}.zip`、`{域名}_www.tar.gz`、`site.zip`、`backup_20{24~26}{01~12}.zip`、`db.sql.gz`、`1.zip/2.zip`、`wwwroot.zip`、`dist.zip`、`html.rar`——模板=域名/项目名/日期/常见词四元组合；工具化时限速（≤5 req/s）且只对授权域
3. **rsync 匿名**：`rsync rsync://target/` 列模块 → `rsync --list-only rsync://target/{模块}/` 列文件 → 确认模块含 web 根/配置即成，抽样**一个非敏感文件**证可拉
4. **FTP 匿名**：anonymous 登录 → `ls` 列目录 → 同上只列不批量下
5. **日志类定位**：
   - 常见路径：`/logs/`、`/log/`、`/access.log`、`/error.log`、`/catalina.out`、`/wwwlogs/`（宝塔默认 `{域名}.log`）
   - 日志三看：URL query 里的 `token=`/`session=`/`JSESSIONID`（他人会话）、后台管理路径、`Authorization` 头值
   - 拿到日志后**只用其中一枚他人 token 做一次只读验证**（me 口出他人身份即停，最小伤害）
6. **临时文件**：上传目录 `.tmp`/`.part`、Office 锁文件 `~$xxx.xlsx`（文件属性含打开者用户名）、`Thumbs.db`/`.DS_Store`（目录结构解析按 `insecure-scm-test.md` §4，不重复）
7. **范围与速率**：只对授权域打；后缀/包名探测总请求控制在百级以内，探测完即收（对齐 `dig-scope` §2 反空转——本篇是顺手面，不整场耗在这）
8. **旧版本站核对**：教育/政府老站（ASP/JSP 时代）命中率高于新站；FOFA `body="index.php"`+老 CMS 指纹时可把本篇排进开场

## 四、现场枪

1. **编辑器残留 .bak/.swp**：认=站上有已知文件名（config.js/index.php/application.yml）；打=后缀变换逐个 GET；成=200 且内容含真实配置（库账密/密钥，接 `info-leak-test.md` 凭据档）；假=404、内容占位
2. **日志泄 token/session**：认=`/wwwlogs/`、`/logs/access.log` 可直下；打=日志 grep `token=|sessionid|Authorization`；成=一枚他人凭证只读验证过；假=日志可下但 query 全脱敏、只有静态资源请求
3. **rsync 模块匿名可列**：认=873 开且列得出模块；打=`--list-only` 列 web 根模块；成=列出 `.env`/配置/备份文件并抽样只读拉取；假=模块要密码、模块只有 pub 内容
4. **FTP 匿名整站**：认=21 匿名登录成功且根目录是 web 目录；打=`ls` 列 + 单文件抽样；成=列到配置/源码备份；假=匿名只见 incoming 空目录
5. **备份包名命中**：认=目录列表开或有线索文件名；打=组合模板低速率探测；成=zip/tar 可下且含源码或 `.sql` 备份（**只列文件清单+表结构抽样，不导他人数据**）；假=全 404、包是公开静态资源打包
6. **Office 锁文件泄用户名**：认=下载目录出现 `~$` 前缀文件；打=直接 GET 锁文件看属性；成=内网用户名（拼内网拓扑旁证）；假=锁文件 403/不生成

## 五、证据留存

- 命中文件：URL + 200 回包 + 关键内容打码截图（账密打一半留校验感）
- 日志证据：日志 URL + 含 token 的行（打码）+ 用 token 只读验证的 me 回包（打码）
- rsync/FTP：列目录输出全文 + 抽样文件哈希与首行（非敏感）
- 探测过程：模板与请求数记录（证明低速率授权口径）
- `.sql` 备份只留表结构截图（SHOW CREATE 级）与行数统计
- 接打动作（凭据验证/只读 token 验证）各留一对请求回包

## 六、报告要点

- 定级轴：**凭据实值 > 源码 > 他人 PII > 内网信息**；标题直接「XX 备份文件泄露（含数据库凭据）」式
- 日志泄 token 的主体=「日志可公开下载 + 日志含可复用会话凭证」，只读验证一枪写进复现步骤
- rsync/FTP 匿名按「未授权访问文件服务」成篇，敏感文件清单列进影响
- 备份包里的 `.sql` 不真导入分析；表结构与行数抽样即可
- 与 `.git` 泄露撞同一目标时合并一篇按大的写，不拆两篇凑数
- 目录列表开但只有公开静态文件：不成篇，留 findings（列表本身多数平台不收）
- 宝塔 `wwwlogs` 命中时补一句「面板部署特征」，给老大侧加固参考（不写整改建议细节）
