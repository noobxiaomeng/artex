> source: RECONSTRUCTED

> **3.0 注**：旧版流程中的 `scripts\*.py` 编排/闸门脚本已退役。接口收集用 `api-recon` skill 及其中的 `harvest_static.py` / `runtime_harvest.js`；会话/身份观察复用任务已提供的授权会话。平台工具按用途分工：`insert_assets` 登记服务/端点/凭据等资产，`record_fact` 记录侦察事实，`report_finding` 登记已确认漏洞；具体准入按 `rules\` 执行。随包可跑脚本 = `scripts\` 轻校验 4 件（task_ledger / validate_report / check_task_dir / kb_ref_check）。

# recon-js-intel — 侦察与 JS 逆向情报

信息收集与前端情报面：Web JavaScript、source map、接口与前端凭据线索抽取；
产出（method + path + 参数 + 来源 + 脱敏凭据线索）喂 `src-hunt-lane`、`api-security` 与业务逻辑 lane。

## 何时进这条 lane

- 触发词：JS 逆向、找接口、sourcemap、前端凭证提取、授权会话观察、侦察方法论
- `api-security` 抽接口遇前端强混淆 / 接口抓不全 → 转来
- 主链进站前需要把 Web 前端情报画全，或需要从授权会话补齐服务端菜单/对象流程
- 拿到 .map 文件 / Web 打包产物，要还原源码与隐藏面

## 入口流程

1. **JS 逆向**：开 `知识库\js-reverse-guide.md`；使用本轮实际可见的浏览器工具、截图/DOM 与网络记录建立页面基线。工具支持的导航、登录流程、点击和表单观察可自主完成；仅遇必须由用户提供的一次性凭据、人机输入或工具无法完成的步骤时，说明具体阻塞，并继续其它可验证路径。
2. **sourcemap**：`知识库\sourcemap-leak-test.md` 走 .map 泄露全链
   （原文件还原 → 接口 / 注释 / 钥匙）
3. **接口与钥匙抽取**：按 `api-recon` 的静态 harvest 与运行时观察流程，产出 method + path + 参数 + 来源。根据手头条件选择 `discovery_mock`（补齐前端路由/组件触发）或 `authenticated_observe`（复用任务已提供的授权会话，观察实际菜单、对象和异步流程）；记录里标明请求是否发往真实后端、响应是否为 mock 或改写。抽取前端硬编码凭据线索时记录位置与脱敏指纹，并将其送入授权内的后续验证。
4. **侦察方法论**：`知识库\recon-methodology.md`（FOFA 语法最短备忘在文首）；
   行业形态对号 `references/scene\`
5. **情报归档**：接口清单写入任务产物并登记为 endpoint 资产；测试观察写入 `record_fact`，确认漏洞写入 `report_finding`。凭据线索登记到凭据/服务资产，保留来源和验证状态，报告与普通摘要中脱敏。
6. **衔接**：将 method/path、参数、凭据线索引用、证据状态和下一步假设写入任务黑板，附产物路径供当前/关联任务复用；直接进入 `src-hunt-lane`（进站）或 `api-security`（鉴权矩阵）。线程必读.md / state 文件仅为可选附属材料，沿用已有文件即可。

## 进退边界

- 抽完接口要打点 / 进站 → `src-hunt-lane`；要做鉴权矩阵差分 → `api-security`；复用任务黑板的接口清单、会话/证据引用与产物。
- 页面交互按当前可见工具完成；需要用户输入时说明缺少哪一步、已有证据和可继续路径，不把全部 GUI 操作设为人工交接。
- 纯资产发现 / 归类 / 子公司域 / 回扫 → `target-profiling`（本 lane 只出 Web 前端情报）
- 抽出的接口面暴露资产新域 → 域名登记交 `target-profiling`，不在本 lane 扩测绘
- 前端凭据疑似可用时，按任务授权和证据缺口规划验证。根据凭据权限、目标响应与具体业务后果调整验证深度；如某个动作会造成真实业务影响，替换该动作并继续其它可验证路径。

## 红线提醒

1. **凭据核验**：根据授权、凭据作用范围和待证主张选择观察或验证动作；记录请求、响应、身份/权限线索和未验证部分。出现明确业务副作用时，停止该动作并沿其它证据路径继续。
2. **凭证呈现**：原始凭据不得写入普通摘要或报告；受控任务证据按凭据资产流程保存，面向报告时使用脱敏值和来源说明。
3. **浏览器观察**：无头截图 / DOM 快照和任务提供的授权会话均可用于补齐 Web 功能面；记录所用会话/模拟模式，区分真实响应与客户端 stub。

## 配套脚本速查（本 lane 挂载）

| 脚本 | 用在哪个动作 |
|---|---|
| `python3 <任务目录>/harvest_static.py <BASE_URL> <OUTDIR>` | 静态 JS、endpoint path 与前端路由 |
| `node <任务目录>/runtime_harvest.js <OUTDIR>/config.json` | 运行时 method、参数、响应来源及路由触发 |
| `python3 <SKILL>/bin/js_deobf.py <混淆.js> -o <还原.js>` | 强混淆 JS 可见性还原（转义/字符串数组/轮转三档；接口发现仍走 snoweyes，本工具服务于人读与签名定位） |
| `insert_assets` / `record_fact` / `report_finding` | 分别登记资产、侦察事实和已确认漏洞 |
