> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# 缓存投毒打法

四段流：键探测 → unkeyed 输入定位 → 毒化验证 → 影响面评估。缓存键分析是地基，unkeyed 头是入口，投毒命中只是中点，能落到别人浏览器才算成。

## 适用信封

- 响应头见 `X-Cache`、`CF-Cache-Status`、`Age`、`Via`、`X-Cache-Status` 任一，或 CDN/反代明显（静态资源与动态页同域）。
- 目标有全局页面（首页、公共 JS 引用页）值得投毒；纯 API JSON 面优先转打越权，不当投毒首选。
- 进站清单里该 host 已过基础面（登录/越权/注入三件套）再开本打法。
- 站点在 CDN 后但应用自拼绝对链接（页面里域名来自请求头）的优先。

## 执行步骤

1. **键行为确认**：同 URL 连发两次（隔 ≥5 秒），看 `X-Cache` 从 MISS 转 HIT、`Age` 递增。判据：有 MISS→HIT 翻转 → 缓存在位且键含该 URL；全程 MISS → 缓存对该路径不生效，换路径或收队。
2. **unkeyed 头矩阵**：对每个候选头注入唯一标记值（`xcpt-<头名>-<随机>`）请求一次，随后**干净请求**同 URL，看标记是否出现在响应里。候选清单：`X-Forwarded-Host`、`X-Forwarded-Scheme`、`X-Forwarded-Proto`、`X-Original-URL`、`X-Rewrite-URL`、`X-Host`、`X-Forwarded-Server`、`Accept-Language`、fat 参数（utm_source 类）。判据：干净请求响应含标记 → 该输入 unkeyed 且被反射，记录命中头。
3. **反射点定危害类型**：看标记落在响应哪个位置：
   - 落在 `<script src>` / `<link href>` 等资源 URL → 脚本劫持型（最高价值）；
   - 落在正文 HTML → 存储型 XSS 型；
   - 落在跳转 Location / 链接 → 开放重定向型；
   - 落在错误页标题 / meta → 影响面弱，评估是否值得；
   - 同站多路径重复验证一次：单路径反射可能是边缘节点特例，主站不中就降级。
4. **毒化验证**：用步骤 2 命中的头构造一次真实投毒请求（资源 URL 指到自控协作域或无害标记域），确认响应被缓存（HIT 出现），再**干净请求**验证拿到毒化内容。判据：干净请求返回投毒内容 → 毒化闭环。验证完立即请求带 `Cache-Control: no-cache` 变体或等 TTL 过期自然恢复，不留毒给真实用户。
5. **路由型投毒**（X-Original-URL 族）：`GET /normal` + `X-Original-URL: /admin/secret`，若缓存把 /normal 键存了后端路由内容 → 记录；这条只证明路由混乱，影响面看被缓存内容本身。
6. **影响面评估**：毒化 URL 的真实流量多大（首页 > 深层页）、毒化窗口多长（TTL 多少）、能否持续重投。三问都弱（深层页 / TTL 30 秒 / 一次性）→ 按低价值处理，转 `references/strategy/low-value-cut.md`。
7. **落证据**：MISS 基线包、投毒包、干净请求中毒包三件进 evidence，走 `rules/vuln-report-format.md` 证据链要件自查。

## 判成标准

- 干净请求拿到含攻击者控制内容的缓存响应，且 URL 有真实用户流量 → 成洞（危害按脚本劫持/存储 XSS 实际形态写）。
- 只有 unkeyed 反射但缓存不存该路径 → 不成，记录头名留档。
- 只能投毒自己（键含 Cookie/UA）→ 不成。
- 投毒窗口 <60 秒且无法重投 → 按低价值处理，留档不写。

## 止损与红线

- **验证后必须清场**：投毒内容只放无害标记，验证完确认 TTL 过期或用 purge/变参覆盖；禁止投放真实恶意脚本、禁止长时间留毒。
- 步骤 2 头矩阵一轮 ≤10 个请求，间隔 ≥3 秒（`references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律））。
- 连续 3 个路径都不入缓存 → 该站缓存策略对本打法关闭，转 `cache-deception-playbook.md` 换角度。
- 密码重置类 Host 毒化不在本篇，走 `host-header-playbook.md`（那是邮件链不是缓存链）。
- 投毒请求全部留底（时间+URL+头值），审核要能复核清场是否完成。
- CDN 节点不一致时只用一个边缘节点验证，不跨节点重投。
- 投毒内容里不出现目标真实品牌词，防被风控系统当攻击页面拦截误伤。
- 发现 `Cache-Control: private/no-store` 全站在位 → 缓存面直接关闭，记录即走。
- 每轮投毒前重新确认 MISS 基线（缓存策略随时可能被运维调整）。
- 同一 URL 验证与清场之间不再插入第三方请求，防污染窗口拉长。
- 投毒命中后如收到目标告警页面/封禁提示，立即终止本打法并记黑名单。

## 关联

- 知识库/cache-poisoning-test.md（unkeyed 头清单 / 路由混淆 / 工具）
- references/playbooks/host-header-playbook.md、cache-deception-playbook.md
- references/strategy/low-value-cut.md、evidence-chain-policy.md
- references/strategy/waf-evasion-strategy.md（头被拦时换位）、rate-limit-and-ban-discipline.md
- `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）、`rules/vuln-report-format.md` 证据链自查
- references/strategy/verify-code-measurement.md（TTL/命中率度量法）
- 知识库/401-403-bypass.md（X-Original-URL 路由族交叉）
- references/strategy/false-closure-prevention.md（unkeyed 反射留档防漏判）
- references/strategy/wave-cadence-30min.md（缓存面波次节奏）
