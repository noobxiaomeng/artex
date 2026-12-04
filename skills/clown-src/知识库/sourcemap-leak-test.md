# 前端生产 sourcemap 未关 → 源码树还原（手法模块）

> 来源：实战沉淀。进站对得上「前端是 Next.js/Vue CLI/webpack 构建」就当开场几枪打。

## 认什么

- 任一生产 chunk 文件尾带 `//# sourceMappingURL=<name>.js.map`
- Next.js：`/_next/static/chunks/<name>.js`、`/_next/static/pages/**`、app router 的 `app/[locale]/**`；Build ID 在 HTML 或 `/_next/static/<BuildID>/_buildManifest.js` 里
- Vue CLI/webpack：manifest 或 index.html 里的 chunk hash 表

## 打哪（不登录）

1. 收集 chunk 清单：首页+登录页 HTML `<script src>`、`_buildManifest.js`（翻出**页面级** map，别只扫首页 chunk）
2. 逐个 GET 同目录 `.js.map`（串行 ≤1req/s）。**CDN 返回 201/{} 占位别放弃**，回源站域名拉（本例 CDN 无、源站全有）
3. 每 map 查 `sourcesContent` 是否带原文（`sources` 是 `webpack://_N_E/./src/**` 一方路径才算）

## 出什么算成

- 还原源码树（python 解 sourcesContent 按相对路径落盘）：一方 TS/TSX 源码 + 内部 npm 包全量
- 从源码树挖：未公开内部/管理口契约（/internal/*、/admin/* 参数与响应结构）、鉴权与降级常量（写死的兜底 token、失效码、加密公钥、密码策略）、内部拓扑（APM/风控/埋点域名、后台路由）
- 源码含敏感契约/逻辑 → 高危档「可利用源代码泄露」；只有无敏感信息的一方源码 → 低危参考

## 假点 / 边界

- 只有第三方库（node_modules）的 sourcesContent、无一方 src → 降参考
- map 404 且 buildManifest 也无页面级 map → 收
- 源码树本身 ≠ 抄到凭证；挖出 key 仍要过认钥闸才写

## 补充差分（全站清扫）

- **扁平化路径**：非 Next.js 的 webpack 产物 map 直接在 chunk 同目录（`/static/js/<name>.chunk.js.map`），从 index.html 引用清单照打。
- **CDN 工件网关三态对照**：`assets(2).cdn.shop-b.example.com/webassets/{app}/{ver}/{ver}/` 覆盖 40+ app；乱路径 404、好 JS 200、`.map` 回 **201 空 {} 占位** = 桶里有占位对象 → 免回源站即可判定 CDN 侧无 map，别浪费回源请求。
- **eis 型收益**：无 Next buildManifest 时，把 index.html 全部 chunk 引用列全再逐个试 .map，漏一个 chunk 就漏一坨源码。

## LEGO statics 成片模式 + 契约可达性对照（2026-09-11 ebmp 案例）

- LEGO 应用的 map 集中在 `/statics/` 目录（main + 编号 chunk + chunk-{lib}），从 index.html 引用清单照拉。
- **契约可达性决定成篇方式**：源码挖出的契约口先各打一发探可达——不可达（404/IP 白名单）→ 只按源码泄露本身成篇（中危）；**可达**（回业务错误码/token not valid 而非 404）→ 契约口单独验证功能滥用（如签名 oracle 可对任意 URL 签发），可另成一篇。
- 一个站的 map 挖掘可裂变两篇：源码泄露篇 + 契约功能滥用篇（ebmp 案例）。
