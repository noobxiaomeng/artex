> 来源: FIELD-DERIVED（某出行/电商集团SRC任务提炼，已脱敏）

# APK 拆包扩面打法

## 适用信封

- 目标集团有 Android 客户端（官网/应用市场可得 APK），web 面暂无突破口或需要扩资产面。
- 任务处于自由跳/集团资产盘点阶段，APK 是「资产情报密度最高」的单点。
- 产出目标：URL/路径常量、内网/测试线索、硬编码凭证、sourcemap 姊妹面。

## 执行步骤

1. **拆包双轨**：
   - 轨 A：`apktool d` 拿资源面——AndroidManifest（组件导出、deeplink scheme）、assets/、res/raw 下的配置文件；
   - 轨 B：`jadx` 拿代码面——dex 全量反编译，重点包名（api/、net/、config/、util/sign 之类）。
2. **常量抽取（核心步）**：
   - 跑 URL/路径正则（http(s)://、host:port、/api/、scheme://）扫全量 java + assets 文本；
   - 单任务量级参考：一次拆包可抽出 **2 千～3 千条量级 URL/路径常量**（曾单任务 269 条去重域 + 2737 条路径），先全量落盘 `资产/apk_consts_*.txt` 再分类，不边看边丢。
3. **三类产出分拣**：
   - **sourcemap 姊妹面**：抽出的 H5 域名清单逐个跑 `sourcemap-full-chain.md` 的面探测；
   - **内网/测试线索**：常量里的内网 IP 段、`test`/`pre`/`dev`/`gray` 前缀 host、内部系统名 → 记线索池（打不打按 `dig-scope-workflow` 锁面口径判断）；
   - **硬编码凭证**：AK/SK、appsecret、签名密钥、第三方 key → 命中即转 `hardcoded-cloud-creds.md` 验证流。
4. **签名/加密逻辑定位**：jadx 里搜 sign/encrypt/hmac 调用链，定位常量盐与算法（常和 web 端共用），转 `same-origin-gateway-whitelist.md` / `nuxt-runtime-config-recon.md` 打签名面。
5. **回灌资产清单**：去重后把活域/host 回灌任务根 `资产/`，标「APK 来源、可信度」；出圈的域按锁面/自由跳口径裁决，不自动开打。
6. **deeplink 面**：Manifest 里的导出 activity + scheme，给 H5 漏洞链（开放重定向→deeplink 进敏感页）留素材。

## 判成标准

- 成 = 常量抽取落盘完成且三类产出至少一类有实货：可打的域清单（进资产）、可验证的凭证（进验证流）、可复现的签名盐（进网关面）。
- APK 加固导致 dex 抽不出 → 降级只走资源轨 + 抓包轨，记录「已加固」事实。

## 止损与红线

- APK 下载走官方渠道；第三方市场来源标注可信度。
- 抽出的内网 IP/测试 host 只入线索池，**不主动扫测**（出圈判据认 `dig-scope-workflow` §0.1）。
- 凭证验证遵循下游打法的止损（本地复现签名/只读一次）。
- 单 APK 拆包 + 抽取控制在半天内；同集团多 APK 先拆主包，子包同皮不重拆。

## 常见误判与假点

- **「加固 = 拆不动」**：资源轨（assets/Manifest）不受加固影响，先走资源轨再判死；加固只封 dex 轨。
- **常量里的「死 URL」误判**：抽出的 URL 三成是废弃/下线 host，全量活性筛过再回灌，不把死链当资产。
- **测试 host 直接开打**：test/pre 前缀 host 是否在授权面内先过 `dig-scope` §0.1 裁决，先入线索池不是先扫描。
- **签名盐「看着像」就报**：常量像盐不等于是盐，必须按下游打法本地复现验证通过才算产出。
- **deeplink 只记 scheme 不记 activity**：没有导出组件的 scheme 无意义，配对记录才有利用价值。
- **多渠道包全拆**：渠道包代码 99% 同，拆主包+抽一个渠道包对照即可，其余只抽 Manifest 差异。

## 节奏与产出物

- 拆包半天封顶（拆 1h + 抽取 1h + 分拣 2h）；抽取脚本一次写成复用。
- 产出物：常量全量表（URL/路径两列，原样落 `资产/apk_consts_*.txt`）；三类产出分拣表；回灌资产清单（标 APK 来源与活性）。
- 拆包日志（apktool/jadx 输出摘要）留档，复测时可对版本。
- 抽取正则脚本随任务沉淀，新 APK 直接复跑产出同构常量表。
- 版本升级复测时 diff 两次常量表，新增 host 单独标记进资产。

## 关联

- 知识库/`js-reverse-guide.md`（签名/加密逆向方法）、`recon-methodology.md`
- references/playbooks/`sourcemap-full-chain.md`、`hardcoded-cloud-creds.md`、`same-origin-gateway-whitelist.md`
- references/scene/`ride-hailing-h5apk.md`（H5+APK 混合场景）
- rules/`dig-scope-workflow.md` §0.1（出圈裁决）、`dig-scope-workflow.md`（资产/落盘）
