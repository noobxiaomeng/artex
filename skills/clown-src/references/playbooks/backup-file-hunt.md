> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# 备份文件猎取打法

流：后缀字典探测 → 内容分级（源码/库/配置）→ 按内容定级。与 .git 暴露同属源码面；命中后处置纪律相同。

## 适用信封

- 目标有下载/上传功能、发布系统痕迹，或 URL 路径暴露文件名规律（`/upload/2024/xxx.zip` 形态）。
- 探活阶段响应头/报错里出现绝对路径或部署目录形态。
- 锁面任务清单全量走一遍；自由跳任务对高价值 host 走。
- 备份扩展名随发布栈变化：先看响应头/报错认栈再定后缀族。

## 执行步骤

1. **候选名构造**：基于已知路径/文件名生成变体——
   - 域名/项目名 + 后缀族：`.zip`、`.rar`、`.tar.gz`、`.7z`、`.bak`；
   - 目录级：`/backup/`、`/bak/`、`/old/`、`/www.zip`、`/web.zip`（站点根压缩习惯名）；
   - 时间戳变体（对上发布周期的日期格式）。
2. **字典探测**：按 `endpoint-fuzz-discipline.md` 纪律跑（字典选小型高命中表、速率对齐 recon-active-probe-discipline、软 404 判真）。判据：200 + 内容型 Content-Type + 非空体 → 候选命中；同长 HTML 错误页 → 排除。
3. **内容分级**（下载到本地后立即做，防止大文件浪费时间）：
   - **源码级**：解包出项目树/配置 → 最高价值，走 `.git 暴露打法` 步骤 4-6 同款审读流；
   - **数据库级**：.sql dump → 看表结构与数据样本（用户表字段名+行数即可证明，不导全量）；
   - **配置级**：单配置文件（连接串/钥）→ 认钥闸流程；
   - **资源级**：只有静态资源 → 低价值，cut。
4. **证明与定级**：
   - 源码/配置：引用关键文件路径 + 脱敏片段作证据；
   - 数据库：表清单 + 一两行样本（手机号等打码展示但留可复核性说明）；
   - 判据：内容含凭据或他人数据 → 高危候选；纯业务源码 → 中档看平台口味。
5. **收尾**：下载副本存任务 `samples/`（不散落桌面）；解包产物进 `extracted/`；大文件验证完及时清理临时副本。

## 判成标准

- 备份含可用凭据（过闸）/他人敏感数据/完整业务源码 → 成洞，按内容最高敏感级定。
- 只有静态资源或公开文档 → 不写。
- 命中但文件损坏/加密 → 记录线索档（密码可从源码其它线索找）。

## 止损与红线

- 字典轮次：每 host 一轮小字典（≤200 项）+ 一轮构造变体，不跑万级大字典刷日志。
- 下载体积自控：>500MB 的先拉 HEAD/Range 探内容再决定全量；不镜像超大数据。
- 数据库 dump 不全量导出留存——样本级取证即止（最小化持有他人数据）。
- 命中的备份文件不删不改（那是别人的生产资产）。
- 下载走的 UA/速率按 recon-active-probe-discipline 纪律，命中大文件时降并发防打满带宽。
- 加密压缩包不暴力破解口令（转源码线索找密码），一轮字典封顶。
- 命中即改名留证：下载副本名加时间戳，防止后续同字典命中覆盖旧证。
- 内容分级在本地隔离目录做，解包脚本不复用线上路径。
- 同一备份多版本（.zip/.bak 并存）取最新一份全量分析，旧版只记差异。
- 站点地图（sitemap）里的归档 URL 是备份命中的高优来源，先于字典。

## 关联

- 知识库/info-leak-test.md（文件/目录泄露清单）、insecure-scm-test.md（§4 其它泄露）
- references/playbooks/git-exposure-playbook.md（源码审读同流）、endpoint-fuzz-discipline.md（探测纪律）
- references/strategy/low-value-cut.md、credential-pending-queue.md
- `references/strategy/recon-active-probe-discipline.md`（速率/黑名单纪律）、rules/vuln-report-format.md（定级与不写条）
- references/strategy/demo-env-hunting.md（备份常带环境面线索）
- 知识库/打穿短表.md（备份行）、rules/hunt-iter.md（后缀族迭代）
- references/strategy/false-closure-prevention.md（加密包留档待密码线索）
- references/strategy/coverage-metrics.md（备份面覆盖记账）
