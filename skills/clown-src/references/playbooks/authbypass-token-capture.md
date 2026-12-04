> 来源: FIELD-DERIVED（某门户/中台SRC任务提炼，已脱敏）

# 登录链 token 抓取打法

## 适用信封

- 登录链是多跳的：SSO → 中间跳转 → 业务域落地，token 在跳转链中一闪而过；
- token 进了 JS 变量/localStorage 但业务请求里看不到明文使用点（加密/封装）；
- 需要在**浏览器运行时**把 token 截下来供后续越权测试用。

## 执行步骤

1. **localStorage 持久钩子**：
   - 登录前先在控制台注入存储劫持：重写 `localStorage.setItem`，把每次写入的 key/value 落到 `window.__captured__` 数组；
   - 代码骨架（注入时机在登录动作**之前**）：
     ```js
     const _set = localStorage.setItem.bind(localStorage);
     localStorage.setItem = (k, v) => { (window.__captured__ ??= []).push({k, v, t: Date.now()}); return _set(k, v); };
     ```
   - 走完登录流后统一收割 __captured__，找 token 语义条目（长随机串/JWT）。
2. **PerformanceObserver 监听图片类请求**：
   - 有些链路用图片像素/信标把 token 送出（或 token 在图片 URL 参数里回传），网络面板容易被快速跳转刷掉；
   - 登录前注入：
     ```js
     new PerformanceObserver(list => {
       for (const e of list.getEntries()) if (/token|code|ticket/i.test(e.name)) (window.__req__ ??= []).push(e.name);
     }).observe({ entryTypes: ['resource'] });
     ```
   - 跳转链再多跳，资源条目会被持续记录（跨页面前记得把数据存 sessionStorage 带走）。
3. **三迭代纪律（两个已踩坑点写进步骤）**：
   - **坑 1：注入时机晚于登录动作** → setItem 已被原始调用，token 没进钩子。对策：钩子必须在提交登录表单**前**注入完成；多跳链路要在每跳页面都确认钩子仍在（跳转即丢环境，用 Tampermonkey/overrides 级持久注入）。
   - **坑 2：token 在跳转 URL 的 hash/参数里且页面自动清理** → hook `location.replace` 与 `history.pushState` 同步记录入参；纯被动观察会错过被立即消费并移除的参数。
   - **迭代 3（收尾迭代）**：抓到疑似 token 后，回放验证——带它调一个已知鉴权口，200 即确认是活 token；不是则回第 1 步换钩子位（sessionStorage/IndexedDB/内存全局变量 `window.__INITIAL_STATE__`）。
4. **token 分类归档**：抓到的按用途标注（会话凭证/一次性 code/刷新令牌），一次性 code 记有效期（时间戳已有），供链路复放测试排序。

## 判成标准

- 成 = 抓到活 token 且带它调鉴权口复验通过（200 + 业务数据）。
- 只抓到已消费的一次性 code → 记录链路形态，供外带/重放类测试用，不算直接产出。

## 止损与红线

- 钩子只跑自己的会话；控制台注入不落任何公共页面/共享环境。
- 抓到的 token 不外发第三方域；验证只用授权站自己的口。
- 注入脚本测完清掉（overrides 还原），不留持久后门形态代码在浏览器。

## 常见误判与假点

- **钩子晚了（坑 1 复述）**：登录动作先于注入，token 没进钩子——注入时机是流程第一步，多跳链路每跳确认钩子存活。
- **被立即消费的参数漏抓（坑 2 复述）**：URL 参数被页面消费后即清理，被动观察错过——hook location.replace/pushState 主动记。
- **一次性 code 当活 token**：code 有消费窗口，抓到先标时效再决定复放顺序，拿过期 code 复放误判「无效」。
- **跨页丢环境**：普通控制台注入在跳转后即失，多跳链路用持久注入位（Tampermonkey/overrides），不然每跳重打。
- **内存全局变量漏查**：token 不一定进 storage，`window.__INITIAL_STATE__` 等内存位是第三钩点位。
- **复放口选错**：拿 token 打错接口（无需鉴权的口）得 200 就当「验证通过」，先确认该口基线要鉴权。

## 节奏与产出物

- 钩子注入 + 登录流走完 10 分钟一轮；迭代二（换钩点位）再 10 分钟；迭代三复放验证 5 分钟。
- 产出物：捕获记录表（来源钩子/键名/时效/分类）；复放验证证据（带 token 200 vs 不带 401 对照）；注入脚本留 `js/` 复用。
- 三迭代未果即关线，不在浏览器里无限换姿势。

## 关联

- 知识库/`js-reverse-guide.md`、`authbypass-test.md`
- references/playbooks/`wx-scan-login-hijack.md`（扫码链外带面）、`sso-federation-face.md`
- references/strategy/`gui-handoff-strategy.md`（需要 GUI 操作时交老大）
- rules/`ddddocr skill`（控制台/DOM 只读快照分工）
