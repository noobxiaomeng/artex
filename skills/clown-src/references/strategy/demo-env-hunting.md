> 来源: FIELD-DERIVED（某跨国集团/大集团 SRC 任务提炼，已脱敏）

# demo 环境猎法：demo-* 前端面批量暴露形态与打法

## 何时用

- 大集团/跨国主体站群侦察时，主动搜 demo / test / uat / pre / staging / dev / trial / experience 类前缀子域与路径。
- 已见一个 demo 面时，按形态批量搜同族（demo 与生产混布是集团资产特征，不是孤例）。
- demo 面常缺鉴权、常连真实后端——属于优先级最高的「钥匙可得性 3」面。

## 搜索语法（FOFA / crt / JS 三路）

```
FOFA:  domain="example.com" && (host="demo" || title="demo" || body="demo环境")
       cert.subject / title 组 "测试环境|体验环境|预发|staging"
crt:   crt.sh 反查 demo.*/test.*/uat.*/pre.* 子域
JS:    已进站 JS 里 baseURL/apiHost/env 配置常带 demo 域；env.js/config.js 直接列环境清单
路径:  /demo /trial /experience /preview 入口页
```

## demo 面三种暴露形态与打法

| 形态 | 特征 | 打法 |
|------|------|------|
| **裸 demo 前端** | 无登录/演示账号自动登录，标题带 demo/体验 | 直接全矩阵：未授权→换 id→四件套；演示自动会话当钥匙（§4.2.3） |
| **demo 连真实后端** | demo 前端调的 API 与生产同网关/同库（回包数据是真人真单） | 未授权+换 id 直接出他主体数据；注意只读优先，写口走安全红线（先加后删自己的） |
| **demo 与生产混布** | 同 host 不同 path（/demo/ 与 /prod/），或同证书 SAN 挂 demo+prod | demo path 打穿后对照 prod path 是否同洞（same-shell-differencing.md 壳指纹） |

## 打 demo 面的纪律

1. **数据当真的对待**：demo 后端出的手机号/订单常是生产真数据，验证最小化、批量遍历不打（报告里举一两个实值即可，format 危害格）。
2. **先判后端真假**：demo 面造的数据特征（如订单号 99999xxx、测试租户名）vs 真人数据；判断结论写进报告描述。
3. **demo 打穿 ≠ 终点**：按 src-value §2「文件通道开了转业务」精神，demo 进去后走完整矩阵+升链，别只交个「demo 未授权访问」。
4. **同族批量**：一个 demo 域命中 → 该集团全部环境前缀子域批量过一遍活筛（§1.2），常一锅端。

## 假点与踩坑

- demo 数据全是假数据白忙：确实存在纯 mock 的 demo，判据——造数据特征明显（全同数字占位手机号、测试租户名）且接口改动无副作用。先一发判真假再投矩阵。
- demo 面当低价值跳过：「反正是演示环境」是错误直觉；某出行类任务中 demo 面连生产库，未授权出全量订单。
- 把 demo 域当出圈：demo 子域仍要过股权闸（§3.2.0），第三方供应商部署的 demo 域不算本集团。
- 在 demo 面上真改真删：即使缺鉴权，写口仍走「先加自己→删自己」，demo 后端常连生产消息队列，写操作会真的流转。
- 只搜 demo 不搜兄弟前缀：uat/pre/staging/exposure/trial 是同一族，漏搜等于漏一半。

## 环境前缀词表（搜索时逐个过一遍）

| 前缀 | 变体 |
|------|------|
| demo | demo-、-demo、demo2、demoadmin |
| test | test-、testing、testapp |
| uat / sit | 预发、集成环境常用 |
| pre / staging / gray | 预发/灰度，常连生产配置 |
| dev / debug | 开发面，调试口概率高 |
| trial / experience / 体验 | 演示注册入口 |
| admin-demo / open / guest | 免登录演示台 |

## 关联

- strategy/same-shell-differencing.md（demo/prod 同壳差分）
- strategy/recon-passive-board.md（侦察板搜索路）
- rules/src-value-hunting.md §1.1（未登录他主体最优先）/ §2（别停在半截）
- rules/dig-scope-workflow.md §3.2.0（demo 域也要过股权闸）
- 知识库/recon-methodology.md（类型层语法备忘）

## 一句话

demo/test/uat 面是钥匙可得性最高的肥面：批量搜环境前缀 → 判后端真假 → 演示会话当钥匙走全矩阵；数据当真的对待，别停在「未授权访问 demo」。
