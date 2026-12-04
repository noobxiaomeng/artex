> 来源: RECONSTRUCTED（按类型层模块与上游语义重构）

# CORS 不挖政策落地打法

本篇不是测试流，是**转打决策流**：识别到 CORS 面时如何按规则停手、转哪、怎么留记录。规则依据：CORS 不单独挖（`rules/src-value-hunting.md` §2.2 与知识库 cors 模块头部口径）。

## 适用信封

- 任意阶段撞到 CORS 面：响应头出现 `Access-Control-Allow-Origin` 反射/泛化、预检 OPTIONS 行为异常、报错文案提到跨域。
- 资产标记「有 CORS / 跨域接口」时（SKILL.md 路由表该行明确「跳过」）。
- 审计/复盘时需要说明「为什么这条 CORS 没挖」。
- JS 提取阶段发现跨域配置代码（`Access-Control-Allow-Origin` 赋值逻辑、`cors` 中间件配置）。
- 接口返回头同时带 `Access-Control-Allow-Credentials: true` 与反射 Origin 的「经典高危形态」——形态再高危也走本决策流，不豁免。
- 子线程问「CORS 要不要打」时，本文件即回答依据。

## 执行步骤

1. **识别并停手**：确认这是 CORS 面。常见形态三种：
   - 反射型：`Access-Control-Allow-Origin` 原样回显请求 Origin；
   - 泛化型：`ACAO: *` 或子域通配，且 `Allow-Credentials: true`；
   - 预检宽松：OPTIONS 放行任意头/方法组合。
   判据：命中任一形态 → **不进入任何利用验证**（不发带凭据跨域读取 PoC、不构造 evil 页拉数据）。
2. **禁开教材**：不打开 `知识库/cors-test.md` 当工作文档（该文件仅技术资料、SRC 禁用；SKILL.md 路由表原话「勿开」）。
3. **转打决策**（按面分流，二选一）：
   - 该接口本身有读写语义 → 转**注入/越权**打法：同接口直接打 IDOR（`知识库/idor-test.md`）、参数注入、写口逻辑——跨域只是同一接口的另一条利用路径，直接打接口更硬；
   - 该接口只是跨域搬运数据、无独立语义 → 转**同域下的其它面**：登录/JS 提取/接口枚举，本条记观察。
4. **记录禁挖依据**：在短表/工作记录里写一行「CORS 面识别（host+接口），按 CORS 不挖纪律处理，转打 X」。判据：记录含「识别形态 + 不挖依据 + 转向」三要素，防后续线程误以为漏挖。
5. **例外通道**：若 CORS 配置缺陷是**另一洞的利用组件**（如子域接管后借白名单域打 XSS——见 takeover 打法影响面段），CORS 只作为危害链背景写进那个洞，**不单独立篇**。
6. **复盘口径**：他人报告/平台工单里出现 CORS 洞时，按本项目规则同样不跟进复测，除非平台明确改口径（那要等规则文件改，不是个案放开）。

## 判成标准

- 本打法无独立「判成」；产出是决策记录与转向后的洞（按转向打法各自的判成标准）。
- 把 CORS 单独写成报告 → 违规（报告不收 CORS 条），复盘会被打回。

## 止损与红线

- 禁止任何 CORS PoC 验证动作（evil 页跨域带凭据读取 = 打真用户数据）。
- 禁止把 cors-test.md 内容复制进任务笔记当操作手册。
- 已撞到 CORS 反射时不要「顺手验证一下」——顺手即违规。
- 转打后的动作按转向打法的红线走；CORS 本身不再消耗任何请求预算。
- 子线程/复测线程问起「这站 CORS 要不要打」时，回答指向本文件与规则原文，不口头放开。
- 转打记录当日写，隔日补记要标「回溯」，防复盘时误判当时已决策。
- 「CORS 面 + 越权洞」同接口并存的报告里，CORS 一词不出现（避免审核误归类）。
- 复测线程看到历史 CORS 观察行：只确认转打结论是否仍成立，不重开验证。
- 平台工单里若审稿人主动问 CORS：回答引用规则原文，不自行展开技术细节。
- 跨域报错（前端 console 的 CORS 错误）不算「撞到 CORS 面」，那是功能层噪音。
- 工具自动扫描（nuclei 类）产出的 CORS 告警同样跳过，不进工作清单。
- 「跳过」动作本身也记时间戳，与转打记录同一行。

## 关联

- src-value-hunting.md（不挖规则唯一来源）、知识库/cors-test.md（仅资料·禁用）
- 转向目标：知识库/idor-test.md、injection-test.md；references/playbooks/subdomain-takeover-playbook.md（例外链）
- rules/vuln-report-format.md（不写条含 CORS）、references/strategy/false-closure-prevention.md（记录防漏挖误判）
- references/strategy/blacklist-hygiene.md（CORS 观察行的记录卫生）、rules/hunt-iter.md（短表行迭代）
- 知识库/打穿短表.md（CORS 不挖口径）、rules/src-value-hunting.md（挖什么口径）
- references/strategy/false-closure-prevention.md（转打记录防误判漏挖）
- references/strategy/experience-replay.md（CORS 误交复盘素材）
- references/strategy/submission-feedback-learning.md（平台不收反馈回写规则）
