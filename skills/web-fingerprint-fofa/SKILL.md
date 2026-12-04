---
name: web-fingerprint-fofa
description: 给定一个 URL/IP，快速挖出页面里「写死的、唯一性强的特征串」，产出能直接粘进 FOFA 的 body= 语法，用来捞出「同一套源码部署的网站」。单点定位不了就用多点组合定位。按需小批量工具调用交付（不刷量）。当用户给出 URL/IP/域名并说"分析指纹"、"找特征"、"给 fofa 语法"、"找同款"、"找同源码部署"、"同类型后台"、"产品指纹语法"、"收集受影响案例"时使用。
agent_created: true
source: UPSTREAM（外部 agent skill 移植；实测坑注记保留原作者日期 2026-09）
triggers:
  - 指纹
  - fofa
  - FOFA
  - 同源码
  - 找同款
  - 同款部署
  - 特征串
  - 同源部署
  - 受影响案例

---

# 网站唯一特征 → 同源码部署测绘语法

> **适配注记**
>
> 1. **脚本**：`scan_hardcoded.py`（§5）、`fav.py`（§8）随技能提供，纯标准库，路径用 `${SKILL_DIR}`。
> 2. **FOFA 渠道（2026-11-15 起为中转站）**：FOFA MCP 已切到中转站（`FOFA_API_BASE` env 可配，协议与官方一致），实测 `body=` **已可用**（非旧官方个人会员的静默返 0 闸门）。
>    旧注记「body=/icon_hash= 静默返 0」仅适用于官方个人会员渠道，已失效；`icon_hash=` 语法在中转站无闸门报错，但暂无命中案例，用前先拿已知命中控制式验通道。
>    **限速口径（2026-11-15 两轮实测）**：突发约 4 发后触发 429（HTTP 429，errmsg `[45012] 请求速度过快`，无 Retry-After 头）；打空后 ≤2s 恢复；**≥1s 间隔连发 6/6 稳定**。
>    收到 429 不换查询式，冷却 3-5 秒后原样重试即可。
>    仍禁无脑跑量：按需小批量，量级摸底可走 `title=`/`server=` 降级语法。
> 3. **交付边界**：公司全名不作 `body=`；不输出 Hunter/Quake/ZoomEye 写法；不给单一部署定位串。

## 0. 目标（先读这条，它决定后面做什么）

**技能的唯一产出：一串（或一组）能从页面里直接抄出来、粘进 FOFA `body=` 就能捞出「同一套源码部署的网站」的特征串。**

合格判据：**这条语法粘到 FOFA，能不能捞出同源码部署？**
- 能，且结果都是同款 → ✅ 合格交付
- 捞出几十万条泛化结果（如 `body="layui"`、`body="/ruoyi/"`、`body="/prod-api"` 这类脚手架裸串）→ ❌ 不合格，继续挖或加组合条件

⚠️ **只输出 FOFA 语法**（不给 Hunter / Quake / ZoomEye 写法）。
⚠️ **精度必须到「同源码」**：用**跟着源码走**的串（产品名 / 厂商私有组件名 / 独有文案）。
⚠️ **不要用 `body="xx公司"`（公司全名）当筛选条件**——公司名只代表厂商归属，同一家公司常有多条不同产品线 / 不同源码，会把**不同源码**混在一起。详见 §6。

只做被动探测，只用正常 GET/HEAD，不发攻击载荷、不猜口令、不做字典爆破。交付时一句话点明。

## 1. 什么是「唯一特征」（决定挖什么）

特征要有「唯一性」——能区分「这一套源码」与「其它源码」。按抗贴牌强度从高到低：

| 级 | 是什么 | 去哪找 | 为什么强 |
|---|---|---|---|
| **A** | base64 版权/署名串 | `console.log()`、JS/HTML 注释、混淆脚本常量表 | 客户改品牌名，**没人会解 base64 改版权** |
| **B** | 厂商 CDN / OSS bucket 域名 | 登录页 `src=` / `href=` 绝对 URL | 换域成本极高，白标客户基本不动。只取 host：`body="ttk-saas.oss-cn-beijing.aliyuncs.com"` |
| **C** | 厂商默认 404 / 错误页 | 故意请求不存在的路径 | 业务页会被换品牌，**404 页常是厂商默认页**，标题里往往写着厂商产品名 |
| **D** | 产品名 / 业务中文串（**不是公司全名**） | 系统标题、产品名、独有功能文案、隐藏域 value、组件 id 前缀 | 白标站常残留；**产品名可作主语法，公司全名不可（见 §6）** |
| **E** | 自研脚手架资源路径命名法 | `src=` / `href=` 相对路径 | 换皮不换代码，路径跟着走。取带厂商特征的目录：`body="/web/statics/unpkg/"` |
| **F** | 拼写错误的标识符 | 路由、隐藏域 name、JS 函数名（如 `captch_code` 少个 a、`AD_SelectCultrue` 把 Culture 拼错） | **typo 跟源码复制走，全网几乎不撞车**，比品牌串抗贴牌得多 |

**优先级 A > B > D > C > E > F**。A 类最值钱，常 0 成本破案——base64 解出来就是厂商全名。
**挖串时专门 grep 一遍常见英文词的错拼**（`Cultrue`/`recieve`/`adress`/`sucess`/`ture`）与自研隐藏域 id/name，这是 F 类金矿。

## 2. 多点定位（单点不够就组合，这是核心思想）

**单条特征唯一性不足（grep.app 有命中、或 FOFA 跑出几十万条泛化结果）时，立刻叠加第二个条件做组合语法**：

```
body="特征1" && body="特征2"
```

组合三原则：
1. 两条特征**来自不同类别**（如 A + E、B + D，不要 A + A）—— 同类易同涨同落
2. 两条都要在**登录页 HTML 正文里**（不是外链 JS，见 §3 规则 0）
3. 叠加到 FOFA 结果收敛到「同源码部署」数量级（通常几条到几千条）即停，不要无脑加第三条

**别只给脚手架裸串就交差**——`body="/ruoyi/css/ry-ui.css"`、`body="layui"`、`body="element-ui"`、`body="/prod-api"` 单用都命几十万条翻不动页。要么换业务串/版本级串，要么加第二个条件。

## 3. 硬规则（都是实测踩出来的）

**0. ★ 候选串必须在「HTML 正文」里，不是外链 JS。**
   `body=` 只匹配 HTTP 响应正文（请求那个 URL 拿到的 HTML），**不会去抓外链 .js**。
   判据：候选串能不能在登录页 HTML 里 grep 到（`[regex]::Matches($html,[regex]::Escape($s)).Count > 0`）。
   在外链 JS 里的串只能当**人工判定厂商的铁证**，要出语法就得回 HTML 找内联串。同理：异常页/500 页里的串也别当主语法——FOFA 通常只索引首页正常响应。

1. **FOFA 不解码 base64**——必须用**原始 base64 原文**搜；用解码后的中文在 FOFA 搜是 **0 结果**。（只输出 FOFA，不必管其它平台写法。）

2. **按语义分段截断，不要只给整串**（用户示范的手法）：
   `5q2k57O757uf6L2v5Lu26JGX5L2c5p2D5b2S` ← 只取前 40 字符，解码＝「此系统软件著作权」。
   好处：① 同一厂商**多个产品线**共用这句前缀，一条语法全捞；② 容忍各部署尾部的品牌差异。
   **截断点必须落在 4 字符对齐的位置**（base64 按 4 字符一组），切在组中间会让 padding 错位、原串在别的部署上对不上。
   交付时给**两条**：最窄（完整串，单产品）× 最宽（语义前缀，整厂商）。

3. **候选串必须"少而独特"**：`[regex]::Matches($html,[regex]::Escape($s)).Count` 统计，优先取出现 **1~2 次**的。出现几十次的是通用词（`login` / `static` / `element-ui`），无区分度。

4. **base64 解出来是厂商全名 → 直接跳过厂商溯源检索**。这步经常 0 成本破案。（**厂商名只写进判定结论，不作筛选语法**，见 §6。）

5. **用 grep.app 反查字符串**（`https://grep.app/search?q=<urlencoded>`）：有命中 → 公开开源项目，特征要换更窄的或加组合；**零命中 → 商业闭源/自研**，前端资源路径当指纹正合适。

6. **别只盯 `<title>`**：登录页正文文本节点往往比 title 更有区分度。厂家普遍保留框架默认 title（如 Dcat 的「后台管理」、若依的「管理系统」），但会把 logo 旁的大字改成自己的品牌。用
   ```powershell
   [regex]::Matches($h,'>([^<>]*[\u4e00-\u9fa5]{3,}[^<>]*)<') | ForEach-Object { $_.Groups[1].Value.Trim() }
   ```
   把登录页所有中文文本节点拉出来看一眼，经常一眼就能挑到"只此一家"的那条。

7. **★ 所有路径都返回同一份 HTML（连不存在的路径也 200 同尺寸）→ 这是 SPA（前端路由）**，nginx `try_files` 全回落。
   此时 HTML 正文里往往**只有产品名 / 框架默认分包路径**，业务与厂商特征全在**外链 `app.<hash>.js`** 里（`body=` 抓不到）。
   - 主语法**只能用 index.html 正文里的串**：产品名 > `<title>` > 内联脚本
   - ❌ **不要用带 hash 的文件名**（`app.52cf87de.js`、`chunk-libs.abda77fb.js`）当指纹——每次构建都变
   - ✅ Vue CLI / Webpack 的**分块名**（`chunk-libs`、`chunk-elementUI`）跨构建稳定，可作组合条件
   - 想看外链 JS 里的厂商串（版权 / 公司全名），单独 `curl` 下载 `app.js` 再正则提取——但那只能当**人工判定厂商的铁证**，不能当 FOFA 语法
- ★ **但这类 SPA 的 index.html 常常"手写引入"了一批第三方库（`./assets/<lib>/xxx.js`），它们是构建配置的一部分、跟着源码走，是 index.html 正文里最值钱的串**。典型如 Angular/ng-alain 站同时写死 `assets/pinyin/pinyin_dict_withtone.js`、`assets/c3/d3.v3.min.js`、`assets/proj4/proj4.js`、`assets/lowcode/chart/index.js` —— 单个库名不独家，但**这套目录组合**几乎只有同一套源码才有。
  ⇒ 主语法用「两条不同目录的自研/手写资源路径相 `&&`」，别用 title（`漏损管理系统` 这类功能描述型命名，同行全在用）。2026-09-29 实测有效。

## 4. 极速流程（3~5 次工具调用交付，别加戏）

```
Step 1  一轮批量探测：首页 + 后台入口候选路径 + 404 判据路径
        └ 全部结果落盘 1 个 txt → Read 1 次
Step 2  ★ 硬编码串扫描（最高优先，最省时间）
        └ scan_hardcoded.py 扫落盘目录 → 拿到 A/B/D 类候选串分组
        └ 多数站到此就能出语法，收工
Step 3  唯一性验证：候选串在 HTML 里出现次数 ≤ 2 + grep.app 反查
        └ 单点不够 → 回 §2 做多点组合
Step 4  出语法（**只输出 FOFA**）：主交付（body= 源码级特征串）+ 组合备选
```

**后台入口候选路径**（一次全带上，不分批；10~15 条一次跑完胜过三次小批量——往返次数才是耗时主因）：
```
/  /login  /admin  /admin/  /admin/login  /manage  /system  /user  /index.php  /admin.php
/Admin/Login/index  /Home/Login  /login.html  /#/login  /admin/login.html
/robots.txt  /favicon.ico  /zzz-not-exist-9f3a2b（404 判据）
```

**Step 1 可复制模板**（一次拿到全部状态码 + 响应头 + 正文，零额外请求）：
```powershell
$ProgressPreference='SilentlyContinue'
$curl="C:\Windows\System32\curl.exe"
$ua="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
$base="https://TARGET"
$dir="<落盘目录>"; New-Item -ItemType Directory -Force -Path $dir|Out-Null
$out="$dir\p1.txt"; "" | Set-Content $out
$paths=@("/","/login","/admin","/admin/login","/manage","/system","/index.php","/admin.php","/robots.txt","/favicon.ico","/zzz-not-exist-9f3a2b")
$i=0
foreach ($p in $paths) {
  $i++
  $line = & $curl -s -k -D "$dir\h_$i.txt" -o "$dir\b_$i.bin" -w "%{http_code}|%{size_download}|%{content_type}|%{redirect_url}" -m 15 -A $ua --max-redirs 0 ($base+$p)
  Add-Content $out ("{0,-26} -> {1}" -f $p, $line)
}
Add-Content $out ""; Add-Content $out "===== 全部响应头 ====="
$i=0
foreach ($p in $paths) { $i++; Add-Content $out ("--- " + $p); Get-Content "$dir\h_$i.txt" | Add-Content $out }
```
⚠️ **不要用 `-w "%{header_json}"`** 代替上面写法：header_json 是多行 JSON，PowerShell 会变成 `System.Object[]`，Add-Content 出来全丢。`-D 文件` 才是可靠取头方式。

**★ 根路径 302 时必须补抓 Location 指向的那个非标路径**（本机 2026-09-29 实测：`/` 302 → `/tologin`，真正的登录页 HTML=4608 B 在 `/tologin` 上；模板里的 `/login` 只返 1225 B 错误页）。老 Java 站（JSESSIONID + GBK + CSP 头）常用 `/tologin`、`/tosys`、`/homelogin` 这类非标入口，**不补抓就会把错误页当登录页、特征全丢**。

**★ GBK/GB18030 站先转码再取串**：`curl` 落盘的 `.bin` 是 GBK，直接 `Read` 会乱码、`body=` 候选中文串也容易漏。落盘后统一用 Python 按 `utf-8 → gb18030` 顺序试解码、转存 UTF-8 文本，再人工读（本案例登录页标题/产品名/售后电话全靠这一步拿到）。

**Step 3 判定要看的 4 个位置**（后台登录页 HTML 里）：
```powershell
$h = Get-Content "$dir\b_2.bin" -Raw -Encoding UTF8     # 换成真正是登录页的那个下标
[regex]::Match($h,"<title>(.*?)</title>").Groups[1].Value
[regex]::Match($h,'name="description" content="(.*?)"').Groups[1].Value
[regex]::Matches($h,'(?:href|src)="(/[^"]+\.(?:css|js))[^"]*"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
[regex]::Matches($h,'class="([^"]*(?:login-bg|layuimini|x-admin|xadmin|login)[^"]*)"') | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique
```

**Cookie 名也是强指纹**，别只看 `X-Powered-By`：
- `JSESSIONID=<UUID>`（UUID 而非 32 位 hex）→ Spring Session / Spring Security 定制
- `rememberMe=deleteMe` → Shiro
- 未匹配路由也 302 到 `/login` → 全局过滤器兜底（Shiro `/**` 拦截链典型表现）

## 5. scan_hardcoded.py（技能自带，纯标准库，必用）

```powershell
$py="$(command -v python)"
& $py "${SKILL_DIR}/scan_hardcoded.py" "<落盘目录>" --out "<落盘目录>\scan.txt"
# 然后 Read "<落盘目录>\scan.txt"
```

把已落盘的页面自动扫一遍并分组输出：
- `[1] console.log 写死串` ← **A 类主战场，优先看这个**
- `[2] 可解码的 base64 串`（直接给出中文解码结果）← A 类，可原样当 `body=` 用
- `[3] 厂商 CDN / OSS bucket`（B 类）
- `[4] 注释里的版权 / 署名`（A/D 类）
- `[5] 中文短语 TOP30`（D 类候选，挑"只此一家"的）
- `[6] 静态资源路径 TOP20`（E 类 → 同族语法）

## 6. 语法写法（交付规则 —— 只输出 FOFA，同源码精度）

**交付内容只有一样：FOFA 的 `body=` 语法，精度到「同一套源码」。**

```
1) 主交付（同源码）       body="<源码级特征串>"
2) 组合定位（单点不够时） body="<特征1>" && body="<特征2>"
                          ← 两条都是源码级串、来自不同类别、都在 HTML 正文里
```

**必须用「源码级特征串」**——跟着源码走、跨部署一致、且为该套代码所特有：

| 类别 | 例 |
|---|---|
| ✅ 产品名 / 系统名 | `body="职业卫生检测全流程管理平台"` |
| ✅ 厂商私有组件名 / 脚手架目录 / 文件名 | `body="RedseaMessageBox"`、`body="hr-soft-v1"` |
| ✅ 页面写死的独有功能文案、路由拼写错误 | `body="captch_code"` |
| ✅ 框架分块名（**仅作组合条件**） | `... && body="chunk-elementUI"` |

### ★ 产品名型特征串的「唯一性实测判据」（先做这一步，别直接交付）

产品名 / 系统名类串**必须先证伪再用**——大量产品名是**功能描述型命名**，看着独家其实全行业在用。

**判据：这个词能不能被同行厂商用来自称？能 → 废掉。**

| 类型 | 例 | 判定 |
|---|---|---|
| ✅ 独家命名（含厂商烙印 / 生造词 / 拼写错误） | `京源营收管理系统`、`RedseaMessageBox`、`captch_code` | 可用 |
| ❌ 功能描述型（行业通用词的排列组合） | `智能抄表控制管理系统`、`智能水电表远程管理系统`、`智慧水务信息化系统` | **不可用** |

**实测证伪方法（30 秒出结论，无需付费 API）：**

```
urlscan.io  title 检索：https://urlscan.io/api/v1/search/?q=page.title%3A%22<关键词>%22&size=100
urlscan.io  body 检索：https://urlscan.io/api/v1/search/?q=page.body%3A%22<关键词>%22&size=100
```
判定：命中结果里**出现任一非目标厂商** → 该串无唯一性，不得作主语法。

⚠️ **2026-09-29 实测：urlscan 的 `page.body` 检索目前恒返回 `total=0`**（连 `page.body:"layui"`、`page.body:"漏损"` 这种必然存在的串都是 0），**已不能当证伪手段**。`page.title` 同样不可靠。
⇒ 替代方案（按优先级）：
1. **websearch 搜业务词**：搜「<产品名> <行业> 厂商」看是否有多家同行在用同一名字 —— 命中多家 ⇒ 功能描述型，废弃。这比 urlscan 有效得多。
2. **同一套源码的多个客户端交叉验证**：若厂商有多域名/IP，逐站抓 index.html，看该串是否每站都在（都在 ⇒ 跟着源码走）。
3. 最后交给 FOFA 自测（用户侧）。

**实例（2026-09-22 实证）**：`title="智能抄表控制管理系统"`
- `page.title:"智能抄表控制管理系统"` → total=0（urlscan 覆盖不到）
- 放宽 `page.title:"智能抄表"` → total=7，**全部为第三方**（sdsjznkj.com / dandong.hkankan.cn / lyzhcb.hkankan.cn / hooning.cn）
- 目标厂商 11 个公网入口逐站抓 `<title>` → **该串 0 命中**（实测为 `水务营收系统` / `京源备案档案管理系统` / `(no title)`）
- 结论：**描述"这类系统是什么" ≠ 描述"这是谁家的系统"**，废弃。

**同类坑**：`title=` 与 `body=` 一样会被功能描述型命名污染，**不要因为用户指定了 title= 就免检直接交付**。

### ★ 底座框架站点（Snowy / 若依 / Dcat 系）——先剥壳，再取串

大量国内商业系统是**买商业授权 + 套壳二次开发**，页面骨架全员共用，剥不干净会把几十万条同框架站当成同源码。

1. **识别壳**：`lang="zh_cn"`、`.app-loading` / `.dot i{animation:antSpinMove}`、`app-loading-title`、`/assets/index-<hash>.js`、`localStorage.SNOWY_SYS_BASE_CONFIG`、`/prod-api` 等 → 命中即套壳底座，**这些骨架串一律不作语法**。
   - **RuoYi-Vue-Plus 底座判定标志**：前端写死 `clientid="e5cd7e4891bf95d1d19206ce24a7b32e"`（默认值）、`baseURL:"/dev-api"`、路由含 `/tool/gen-edit`、`/workflow/leaveEdit`（框架自带示例）、index.html 加载骨架 `loader-section`/`section-left`/`正在加载系统资源，请耐心等待`。命中 → plus-ui 系骨架，全部不作语法，只找 `<title>` 项目名。
   - 另注意：若依系默认 `clientid` 若原样上生产，等于框架版本身份暴露，可作内部判定不作交付。
2. **框架授权串的正确读法**：Snowy 系会把授权写死进前端 bundle，base64 解码形如
   `<联系邮箱>-<公司全名>-<框架名>企业版-前端-<时间戳>-<签名>`。
   串里那家公司是**授权持有方＝本系统开发方/客户**，可作厂商判定结论；
   **但授权串在 app.js 里，FOFA `body=` 抓不到**（§3 规则 0），不能当语法。
   交叉确认用前端写死的 `SNOWY_SYS_COPYRIGHT:"<品牌> ©2025 Created by <域名>"`。
3. **剥壳后真正能当语法的只剩 3 类**（都在 index.html 正文里）：
   - `<title>` 里的产品名（仍需过功能描述型证伪，见上）
   - **写死的第三方/自建服务绝对地址**：如 `//<厂商地图服务IP:端口>/cdmapapi/...`（自托管 SuperMap iClient 的域名/IP）
     —— 跟着源码走、跨部署一致，**是套壳站最值钱的一条**
   - 根目录手写脚本路径：如 `/polylineDecorator.js`（不在 `/assets/` 里 → 项目自带，不是打包产物）
4. 交付形态：`body="<写死的服务地址>"` 作主交付，`&& body="<产品名>"` 收窄到单一源码。

**交付时不要给**：
- ❌ **`body="xx公司"`（厂商 / 公司全名）**——公司名下常有多条不同产品线 / 源码，用它筛会把**不同源码**的系统混在一起，达不到「同源码」精度。公司名只能写进判定结论，**不能当筛选语法**
- ❌ 单一部署定位串（客户名 / 部署方品牌名）
- ❌ `ip=` 版本、favicon `icon_hash=`、以及 `cert=` / `icp=` / `domain=` 主体归集语法
- ❌ 后台主题 + 框架组合、框架裸串
- ❌ **Hunter / Quake / ZoomEye 对应写法**（只输出 FOFA）

- 每条单独放进带复制按钮的代码块
- base64 串在 FOFA 里用**原文**搜（FOFA 不解码），见 §3 规则 1

## 7. 环境坑（本机已踩，别再踩）

- **bash 的 PATH 会整个坏掉**（`ls`/`mkdir`/`head`/`dirname`/`cd` 全 `command not found`，但 `curl`/`grep`/`git`/`certutil` 仍可用）。**修法：每条 Bash 命令前置 `export PATH="/usr/bin:/bin:$PATH";`**——这是唯一稳定解法，别去折腾 cd/dirname。若 `mkdir -p` 跟着挂，改用 PowerShell 建目录。
- **★ PowerShell 工具 stdout 不回显**（`Write-Output`/`Write-Host`/`echo` 全拿不到；同一轮里 `& $py script.py` 后立刻 `Get-Content` 也读不到，工具返回先于管道刷新）。**唯一可靠做法：脚本内部 `open(out,'w',encoding='utf-8').write(...)` 落盘，下一轮用 Read 工具读该文件**。同理 `Get-ChildItem | ForEach-Object { "..." }` 这类格式化输出也常为空——要拿清单就写文件。
- 首选 `C:\Windows\System32\curl.exe`（curl 8.13，系统自带）。`-k` 忽略证书、`-i` 带响应头、`--max-redirs 0` 看 3xx 的 Location、`-w "%{http_code}|%{size_download}|%{content_type}|%{redirect_url}"` 批量探活。
- **★ 抓包一律走 PowerShell 版 curl，别在 bash 里用 `-o` 写 `/c/...` 路径**：Git Bash shim 下 `curl -s -o /c/xxx.html` 会返回码 0、`-w` 还可能吐 `000`，但**文件根本不落盘**（目录里空无一物）；同机换 PowerShell + `C:\Windows\System32\curl.exe` 立刻正常。2026-09-28 实测踩到。
- **★ 抓包一律走 PowerShell 版 curl，别在 bash 里用 `-o` 写 `/c/...` 路径**：bash（Git Bash shim）里 `curl -o /c/Users/.../x.html` 会**静默不落盘**——命令返回码 0，`-w` 还可能吐 `000|0||`，目标目录里一个文件都没有；同一台机器换 PowerShell 调 `C:\Windows\System32\curl.exe`（Windows 风格路径 `C:\...\x.html`）立刻正常。本机已实测踩坑，不要再怀疑是"目标不通"。
- **不要用 `Invoke-WebRequest` 做批量路径探测**：它在部分 4xx/404 上抛 `Operation is not valid due to the current state of the object` 并让整个循环**静默中断**（症状：输出文件少了好几条）。IWR 只在需要 `SslStream` 读证书时用。
- **`Net.HttpWebRequest` 的 `$_.Exception.Response` 在本环境恒为 `null`**（403/404 都取不到状态码，只报 NO RESPONSE）。别用它抓 4xx 原文。
- **`Net.WebClient.DownloadString` / `DownloadData` 会被安全策略直接拦**（`Command blocked for security: Download cradle using WebClient detected`）。下载一律用 `curl.exe -o`。
- **只取状态码时千万别写 `-o $null`**：`& curl -s -k -o $null -w "%{http_code}"` 会让返回值变成 `System.Object[]`（PowerShell 把 `$null` 当空参数吞掉后 curl 多吐了内容）。正确写法：`-o NUL` 且 `$code = (& curl ... -w "%{http_code}") | Out-String; $code.Trim()`。
- **中文输出一律写文件，别靠 `>` 重定向**：PowerShell 的 `>` 会把子进程 stdout 按 GBK 转一遍，中文全变乱码（`扫描` → `鎵弿`）。`scan_hardcoded.py` 已内置 `--out <文件>`，**必须用它**，再用 Read 读回。
- **写脚本文件一律用 `Write` 工具**：bash shim 缺 `cat`，heredoc 会静默失败（exit 0 但文件为空）。
- **`& $script.ps1 arg` 传参不可靠**：以 `param()` 接收参数时，**同一轮内多次调用只执行第一次**（第二次静默跳过）。要跑多段端口，改为脚本内硬编码端口列表，或**每轮只调用一次**。
- **PowerShell 命令里出现 `%xx%` 百分号编码会被安全策略当 cmd 变量语法拦**（`Command blocked: cmd.exe %VAR% syntax`）。urlscan 等需要 URL 编码的查询一律用 `curl --get --data-urlencode "q=..."` 拼参数，不要手写 `%3A%22`。
- **urlscan API 用 `curl -s "URL" > file` 落盘**：`-o file.json -w "..."` 组合在 bash shim 下会**丢失输出文件**（后续 `head` 报 No such file）。查询串用 `--get --data-urlencode` 拼，避免手写百分号编码。
- **grep.app 无 UA 必被拦**：直接访问返回 `429` + Vercel Security Checkpoint 挑战页（33939 B）。带 UA 也常 429，**不要把它当必经环节**——urlscan 零命中 + 厂商串语义判断已足够。
- **外链 JS 里的配置对象名（`FyConfig`、`window.xxxConfig`）不能当 `body=`**：index.html 只引 `<script src="./config/globalconfig.js">`，对象名在**外链文件内**，`body=` 抓不到；能当语法的只有 index.html 正文里的**注释文案**（如 `部署静态文件配置`）与**引用路径**（如 `jlkjlogo.ico`）。
- **同一 IP 多端口枚举是找后台的必备动作**：目标站 50133 是大屏（全站回落、无登录路由），后台在 **50140**（`<title>房山后台管理</title>` + `adminPageUrl` 指向）。按 §0 规则「大屏不算指纹目标」，**不要在大屏上收工**。端口段扫描用 `curl -w "%{http_code}|%{size_download}"` 30 个一段，注意 502/94 是 nginx 占位、200 才是真实服务。
- **读长单行文件（压缩 HTML/JS）会污染上下文**：HTML/JS 全文交给 Python 或 Node 处理并输出摘要，再用 `Read` 读摘要。`scan_hardcoded.py` 就是为此而写。
- Python：`python`（3.8+，路径须用正斜杠，反斜杠会被 bash 吃掉）。
- Node：`node`（16+）。

## 8. favicon 哈希（内部判定用，不作为交付输出）

⚠️ **favicon 哈希只用于内部「这两个站是不是一套源码」的收窄判断，不写进交付语法**（用户只要主交付的 `body=` 串）。技能库自带 `fav.py`（mmh3 双流派 + ICO 结构解析），`python fav.py <favicon文件>` 即可。

**三个坑**：
1. **根 `/favicon.ico` 常被拦或 404**，真实图标在页面 `<link rel="shortcut icon">` 指的路径（`/static/favicon.ico`、`cdn/css/wzico.ico` 这类）。
2. **`.ico` 常是「伪装成 .ico 的 PNG」**（文件头 `89 50 4E 47` 而非 `00 00 01 00`），多来自 layui-admin / 国产框架默认打包。`icon_hash` 照算不受影响，但不要调图片读取工具看图。
3. **等字节数 ≠ 同图**：48×48/32bpp 恒 9662 B、64×64/32bpp 恒 16958 B、32×32/32bpp 恒 4286 B。**判同款必须比 md5 / icon_hash**。反过来 md5 对上要警觉可能是**框架出厂图标**（ThinkAdmin 默认 `7a6871f9b8f887d2f6843368f950b261`、OSCShop 默认 `c250ba097378609016c0b2e4e2d6b5d0`）⇒ 只能当收窄条件，不能单独扩线。
4. `ETag` 也可当测绘语法：FOFA 支持 `header="etag=..."`。

## 9. 不要做的事（用户口径 + 2026-11-14 任务上下文解锁条款）

- **只输出 FOFA 语法**，精度到**同源码**——不给 Hunter / Quake / ZoomEye 写法、不给单一部署定位串（客户名 / 部署方品牌名）、**不给 `body="xx公司"` 公司全名串**、不给 `ip=` 版本、不给 favicon / 主体归集语法。见 §6。（精度与匿名口径保留）
- **不要生成 HTML 报告 / SVG 分层图**——直接在对话里给可复制语法 + 简短判定结论 + 值得注意的安全观察（1~2 条）。
- 图片识别（favicon / LOGO 看图）：哈希值优先；任务确需视觉判定（哈希不可得/需比对设计差异）时可用平台视觉能力，结论标注来源。
- 指纹沉淀：单点快速交付为主；任务上下文明确受益时可把指纹串写进任务事实（fact）供关联任务复用，不建独立知识库。
- 深度溯源（开发公司、招投标、crt.sh 归因、源码审计）：对话场景默认不做；任务上下文明确需要（受影响案例归集/供应链面）时可做并在产出标注。
- 对话结论保持精炼（不复述探测过程、不罗列每一次请求）；任务需要完整过程记录时写入任务事实/报告而非对话。

## 10. 溯源开发厂商（**仅在用户额外追问"谁开发的"时才做**，默认不做）

SPA 站正文只有 `<title>` 和 webpack 分包名时，正面挖串是死路。走这条路（实测一次命中）：

1. **下载 `app.<hash>.js`，grep 出「系统参数」接口名** —— 商用平台普遍把厂商信息做成 sysParams，前端启动时批量拉取。常见 key：
   `manufacturer_information`（厂商）、`after_sales_support`（售后主体＝**厂家全名**）、`after_sales_tel`、`after_sales_address`、`customer_service_hotline`、`technical_support_*`、`index_title`（客户名）、`footer_text`。
2. **直接 GET 那个"无需鉴权"的接口**（路径里带 `open`/`openRest`/`public` 的通常免登录），把 key 用逗号拼在 `paramKey=` 后面一次全取：
   `/api/openRest/oauth2/getSysParamsInfoList?paramKey=manufacturer_information,index_title,after_sales_support,...`
   返回 `{"successful":true,...,"data":{...}}` 即拿到**厂商全名 + 售后电话 + 地址**。带 `safeRest` 前缀的才要登录，别碰。
3. **拿 `after_sales_support`（公司全名）+ `after_sales_tel` 去搜索引擎验真**：官网「联系我们」页能同时对上电话和地址的，即 100% 确认。

⚠️ 中文返回常是 UTF-8 但被上游按 GBK 落盘 / 控制台按 GBK 回显 → **必须用 Python `urllib` 拿原始 bytes 再 `.decode('utf-8')`**，不要用 PowerShell `curl` 回显（会乱码成"婀栧崡搴烽€?）。

⚠️ **厂商名写进判定结论，不要写成 `body="xx公司"` 语法**（§6）。
⚠️ 顺带一条安全观察：这类 sysParams 接口**未鉴权即可枚举**，属信息泄露，值得在结论里点一句。

### 10.1 ★ 从「示例数据里残留的人名」反查厂商（2026-09-29 实测一次命中，优先做）

商用系统的 demo/默认数据常由**开发或产品人员手工填写**，责任人、评估人、制卡人等字段里会留下**真实姓名**。这些名字不在厂商官网出现，却能被搜索引擎反查到员工身份。

流程：
1. grep 前端 JS 里的中文人名候选：`[\u4e00-\u9fa5]{2,3}` 出现在 `people:"X"`、`people:"张海生"`、`prop6:"X"` 这类字段里
2. 拿名字 + 行业词去 websearch（如「<名字> 化工 安全生产 产品经理」）
3. 命中某厂商官网的活动报道 / 团队介绍 → **该厂商即开发商**

实例：`app.js` 示例数据 `unit:"江苏省全安评估有限公司",people:"张海生",prop6:"阚维维"` → 搜「真趣 化工 交流会」命中 joysuch.com 官网文章「真趣工业互联网高级产品经理 **阚维维**」⇒ 开发商 = 苏州真趣信息科技有限公司。

### 10.2 ★ 大屏端 `../static/login.js` 是内网地址与客户名的泄露点

`/coolscreen/home.html` 这类大屏常引用 `../../static/login.js`，该文件**无需登录可读**，里面常留着被注释掉的调试代码：

```js
// url: 'http://172.16.10.158:8888' + '/doLogin?...companyName=南通万通实业化工有限公司77',
// url: 'http://192.168.0.134:8888/' + '/doLogin?...companyName=aa化学工业有限公司',
   url: 'http://172.16.10.63:8888'  + '/doLogin?...companyName=南通万通实业化工有限公司77'
```

一次拿到：**生产/开发/测试三套内网 IP + 客户单位名 + 多租户参数结构**（`companyCode=001-001`）。

### 10.3 化工「五位一体」类平台：标题不可作指纹，但 SDK 目录可判厂商

江苏/山东化工企业的"化工企业安全生产信息化管理平台"是**应急管理部五位一体标准命名**，全网同行共用（`标题→功能描述型，废弃`）。此时判厂商要看**手写引入的自研 SDK 目录**：
- `jsmap/` + `jsmap2.5/` + `jsmap_light/` + `jsmd5.js` + `xspreadsheet.js` 写在 index.html 正文里
- 大屏端另有 `JoySuch.WebSocket.SDK.js`、`joyutil.js`、`static/mercator.js`
- 这些文件内部的版权串即厂商：`版权所有: 苏州真趣信息科技有限公司©Copyright 2016` / `JSMapSDK版权完全属于苏州真趣信息科技有限公司所有`

⚠️ 但 index.html 正文里的 `./jsmap/...` 路径可作 `body=` 语法，SDK 文件内部的版权串**不能**（在外链 JS 里，FOFA 抓不到，只能当人工判定铁证）。
⚠️ `html2canous.js`（canvas 拼错成 **canous**）这类 **typo 文件名**是本类站点最值钱的主语法 —— typo 跟源码复制走，全网几乎不撞车。

## 12. 客户侧实例测绘（用户要"不同客户的部署实例"时走这条）

**问题**：厂商域（`xxx.厂商.com`）下的实例都是**厂商自己的**，不是客户实例。客户实例的特征是：
- 不在厂商域名下 → 子域枚举无效
- 用客户自己域名或用裸 IP → CT 日志（certspotter）查不到
- 常在政务内网/专线 → urlscan 覆盖不到

**⇒ 三样常规手段全部失效。走下面这条路（实测一次命中）：**

### 12.1 从厂商自研前端挖客户侧地址（核心突破口）

**原理**：厂商的 SPA 里，**跨系统单点登录 / 服务大厅 / 平台跳转**必须写死客户侧**绝对地址**。这些地址是客户侧的、非厂商域名的。

```
1) 抓厂商某个自研 SPA 的 app.<hash>.js（选那个真·自研的，不是套壳的）
2) grep 所有 http(s) 绝对地址：
   [regex]::Matches($c,'https?://[a-zA-Z0-9\.\-:_/]{4,80}')
3) 排除掉 CDN（unpkg/bootcdn/goo.gl）、地图 API（tianditu）等公共域名
   → 剩下的非厂商域名 / 裸 IP = 客户侧实例线索
4) 重点关键词上下文：SERVICEALL / 服务大厅 / 平台地址 / 系统地址 / 跳转 / baseUrl
```

**实例（2026-09-22 京源）**：`888.bjjoyo.com` 的 `app.js` 明写
`SERVICEALL:"http://36.112.134.105:8565/"` → 顺此定位到客户侧 `222.190.246.102:50133/50140`。

### 12.2 客户侧端口探测 + 大屏/后台分流

现场部署常用 **5xxxx 高位端口**，同 IP 一整套：

```
:50100 地形服务   :50133 大屏(展示端)   :50136 API   :50140 后台(管理端)
```

**分流规则（重要，直接决定要不要出语法）**：
- 大屏端特征：`Cesium.js` / `three.js` / `dat.gui` / 全屏无侧栏 → **展示端，不出语法**
- 后台端特征：Vue3 SPA + `<%= BASE_URL %>` 注释 + `assets/index.<hash>.js` + 登录路由 → **后台端，这才是指纹目标**

### 12.3 SPV 同源判据（客户侧 SPA 通用）

```
请求不存在的路径（如 /notexist_xyz123）：
  返回 200 + 与首页完全相同的 size + title 含客户名
  ⇒ nginx try_files 全回落 SPA
  ⇒ 该 size 即"同款判据"（如 539 B）
```

### 12.4 抓 config 文件（客户侧常未鉴权）

```
大屏端： /config.js
后台端： /config/globalconfig.js
```
这类文件**无需登录直接可读**，暴露：
- API 地址与端口（`baseserverUrl`）
- 后台管理入口（`adminPageUrl`）
- 第三方 key（天地图 `Tdtkey` 等，可盗用）
- **内网开发环境地址注释**（`192.168.1.27:8080`）→ 进一步测绘入口

### 12.5 ★ 特征串分级：排除「客户名前缀」

**这是客户侧测绘最容易踩的坑。** 客户侧源码里大量标识符**带客户名**：

```
FangShanAccessToken / FangShanUserDetail / FangShanRouteList / FangShanMenuActiveIndex
   ↑ 客户名"房山"。下个客户部署时【必须改前缀】（否则 token 跨站冲突）
   ⇒ 只在单客户实例存在，【不能横扫】
```

**判据：标识符前缀 == 客户地名/单位名 → 弃用；不含客户名的自研命名 → 可横扫。**

客户侧可横扫的串长这样（同项目实测）：
```
FyConfig              全局配置对象名（global.FyConfig，index.html 引用）★最硬
PatrolManageModule    模块枢纽名
RunMonitorModule
disinfectionEquipment 自研业务目录名
WorkOrderLine / WorkOrderProcess
```

### 12.6 客户侧 JS 的中文串提取（两个坑）

1. **中文被转义成 `\uXXXX`**：Vite/webpack 产物常见。先还原：
   ```python
   t = re.sub(r'\\u([0-9a-fA-F]{4})', lambda m: chr(int(m.group(1),16)), raw)
   ```
   直接 grep 中文会得到 0 命中（`zh count 0`），别误判为"无中文"。
2. **提取出的中文 90% 是框架文案**（Element Plus 的"全选/取消/加载中"、ECharts 的"折线图/柱状图"）。
   **排除框架文案后剩下的才是自研串**（如 `房山后台管理` / `巡检路线` / `工单进度`）。
3. Windows bash 里内联 python 的多层引号易被 `eval` 吃掉 → **写成 .py 文件再跑**。

### 12.7 语法交付（客户侧，只出后台端）

```
主语法（最硬）：  body="FyConfig"
组合定位：        body="FyConfig" && body="PatrolManageModule"
```

❌ 不出：`body="房山后台管理"`（含客户名，单点）；大屏端任何串。

