> 来源: FIELD-DERIVED（某金融/政务SRC任务提炼，已脱敏）

# openapi.json 未鉴权打法

## 适用信封

- 站点出现 swagger/openapi 文档端点：`/v2/api-docs`、`/v3/api-docs`、`/openapi.json`、`/swagger-resources`、`/docs`、`/redoc`。
- 或前端 JS 里硬编码了这些路径、报错页暴露 springdoc/swagger-ui 资源。
- 核心判断：文档**本身**未鉴权可读（很多站业务口有鉴权但文档裸奔）。

## 执行步骤

1. **文档端点探测**：
   - 并发 GET 上述端点族 + 常见变体（`/swagger-ui.html`、`/swagger/index.html`、`/api-docs?group=xxx`、`/actuator/gateway/routes` 顺带）；
   - 判据：200 且 body 是 JSON/YAML 规格（含 `paths`、`openapi`/`swagger` 字段）才算命中；302 跳登录不算。
   - 注意 group 形态：`/swagger-resources` 先拉，里面列的每个 group 都有一个独立 api-docs，**逐 group 拉全**。
2. **规格全读与解析**：
   - 解析出「方法 + path + 参数 + 响应模型 + security 定义」全表，落盘 `资产/openapi_*.json`；
   - 标注三类口：A 声明无 security 的口、B 有 security 但业务语义敏感的口、C deprecated 但仍注册的口。
3. **逐口实测矩阵（把「文档泄露」升成「接口可打」）**：
   - A 类口：无凭证直打，敏感语义（用户信息/导出/内部工具）优先；
   - B 类口：假 Token 打一轮（`Bearer test`），看网关是否真验签——文档声明 security 但网关没挂是常见缺口；
   - C 类口：老接口常遗留守旧鉴权，按 A/B 各一发；
   - 全部按「基线-对照」两发留证（见 `api-rest.md` 第 5 步，不重复）。
4. **响应模型里的信息差**：规格的 schema 定义常比文档页多——字段名暴露内部模型（脱敏字段、内部状态位），转线索；`description` 里常有内部系统名/开发者备注，一并归档。
5. **报告升级写法**：单报「swagger 未授权访问」按中低危起；只要矩阵里打出一个未鉴权业务口，**主体洞改为那个业务口**，文档泄露并成「入口」段落，定级按数据敏感度。

## 判成标准

- 成 = 规格可匿名读全 + 矩阵至少一口做实（未鉴权回业务数据）。
- 只有文档裸奔、所有口都鉴权完好 → 按「接口文档泄露」单报（定级按暴露面：含内网 host/敏感模型的抬一档）。

## 止损与红线

- 文档拉取与逐口测试压速率；矩阵先打 10 个高价值口，不通再铺面。
- B 类口打管理语义时禁写操作（同 `api-rest.md` 红线）。
- 规格里出现的内网 host/第三方 key 只脱敏引用，不拿 key 直接打第三方。

## 常见误判与假点

- **「swagger-ui.html 404 = 无文档」**：UI 禁了但 JSON 规格口常开着，探测要打规格口族不是只打 UI 页。
- **group 漏拉**：只拉默认 group 漏掉一半接口，`/swagger-resources` 列出的每个 group 都是独立规格。
- **文档声明 security = 真有鉴权**：文档写归写，网关挂没挂要实测（B 类口假 Token 打一轮就是为此）。
- **deprecated 口跳过**：老口常守旧鉴权逻辑，反而是富矿。
- **把「文档泄露」硬抬成「接口可打」**：矩阵没打出来就按泄露档如实报，升级要靠证据。
- **响应 schema 当数据实据**：schema 是结构描述，报告引用时区分「结构暴露」与「数据可达」。

## 节奏与产出物

- 探测 5 分钟、规格解析 10 分钟、矩阵首轮 10 个高价值口 15 分钟。
- 产出物：口清单矩阵表（方法/path/security 声明/实测结果四列）落 `资产/`；规格原文落 `extracted/`；命中口对照证据。
- 矩阵首轨全绿时补一轮 B/C 类口，仍绿则按文档泄露交报收线。
- 规格原文带版本号归档，复测先比规格 hash，未变不重跑矩阵。
- 文档泄露单报时附「暴露面规模」（口数/敏感模型数），是定级主论据。

## 关联

- 知识库/`api-gateway-test.md`、`info-leak-test.md`
- references/playbooks/`api-rest.md`（矩阵与判成模板）、`nuxt-runtime-config-recon.md`（同族「配置面泄露」）
- references/strategy/`attack-priority-ranking.md`
- rules/`vuln-report-format.md`
