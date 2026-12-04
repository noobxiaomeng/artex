> 来源: FIELD-DERIVED（某零售/中台SRC任务提炼，已脱敏）

# Nuxt3 runtime 配置打法

## 适用信封

- 目标前端是 Nuxt3：HTML 里有 `__NUXT__` 注入块、`/_nuxt/` 资源路径、payload 请求（`/_payload.json` 形态）。
- 怀疑点：runtime 配置（`runtimeConfig`）把**本应服务端私有的盐/AppKey/内部端点**注进了客户端可见层。

## 执行步骤

1. **__NUXT__ 注入块抽取**：
   - 拉首页与关键路由 HTML，定位 `window.__NUXT__=` 或 `<script>` 里的内联配置对象；
   - 结构化解析（非正则硬抠）：把对象树展开成键值清单，重点键：`publicConfig`/`config`、`apiBase`、`appKey`、`signKey`、`upload`、`oss`；
   - 判据：出现 `secretKey`/`signKey`/`privateKey` 语义键即私钥面命中（public 段本该只有公钥，混入私钥是配置错位）。
2. **payload 抽取**：
   - 对每个路由试 `/_payload.json`（SSR 数据包），里面常有服务端渲染时带出的额外配置、内部枚举、用户态数据；
   - payload 里的字段与 __NUXT__ 合并去重成「客户端可见配置全集」。
3. **三类产出排查**：
   - **盐/AppKey**：命中即按 `same-origin-gateway-whitelist.md` 第 4 步本地复现签名验证；
   - **内部端点**：配置里的内部 API base（pre 环境、内部网关域）→ 记线索池，可达性测试在授权面内做；
   - **对象存储/上传直参**：oss 配置（bucket、region、有时带 STS）→ 转 `file-upload-test.md` OSS 支线。
4. **订单签名伪造链（经典做实路径）**：
   - 若抽到订单/支付签名盐：本地按前端 JS 里的签名函数（JS 源可读）+ 抽出的盐构造签名；
   - 验证场景选**自己账号的无害操作**（查询类接口、下单到不付款）证明「客户端可控签名被服务端信任」；
   - 危害措辞：签名机制失效（任意请求可伪造）+ 该签名保护的敏感操作清单。
5. **横向检查**：同集团其他 Nuxt 站点按同手法过一遍（配置错位常是模板级问题，一族全有）。

## 判成标准

- 成 = runtime 配置里抽出私钥语义材料并本地复现验证通过；或内部端点/STS 凭证做实可达。
- 只抽到公钥类配置（本该公开的）→ 非洞，关线。

## 止损与红线

- 签名验证走只读/无害业务；下单类测试停在「订单创建不支付」，测完取消订单。
- 内部端点只做授权面内可达性判断（回 401/403 也算线索），不打内部业务。
- STS 凭证按 OSS 支线纪律：只读列一次。

## 常见误判与假点

- **public 段当私钥**：`runtimeConfig.public` 本就下发客户端，只有 private 语义键（signKey/secretKey）混入才是配置错位。
- **payload 里的数据当配置**：payload 多为页面渲染数据，与配置混读会把业务字段当密钥线索。
- **「没有 __NUXT__ = 非 Nuxt」**：Nuxt2/3 注入形态不同（__NUXT__ vs __NUXT_DATA__），按两种都查。
- **盐命中但不验证就报**：盐必须过签名复现（下游打法第 4 步），「疑似盐」单独报会被降格处理。
- **内部端点直接探测**：pre 环境域是否在授权面先裁决（同 APK 打法纪律），探测出圈是事故不是战果。
- **下单测试留单**：订单签名验证用「创建不支付」路径，测完取消订单并留取消凭证。

## 节奏与产出物

- 抽取 10 分钟（HTML 注入块 + payload 双路）；三类产出排查 20 分钟；验证转下游。
- 产出物：客户端可见配置全集表（键/值语义/公私属性）；命中私钥材料清单（转验证流）；内部端点线索池条目。
- 同集团 Nuxt 站横向检查各 5 分钟（只抽配置块不重全流程）。
- 配置全集表记版本（前端构建 hash），复测时先比对 hash 决定是否重抽。
- 订单签名验证的「创建不支付」路径复用本站既有测试号，不新开账号。

## 关联

- 知识库/`js-reverse-guide.md`、`sourcemap-leak-test.md`（Nuxt 站常伴 sourcemap）
- references/playbooks/`sourcemap-full-chain.md`（上游面）、`same-origin-gateway-whitelist.md`（签名下游）、`hardcoded-cloud-creds.md`
- rules/`vuln-report-format.md`
