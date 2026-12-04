# JS 逆向配合接口挖掘指南

> 进站强制步骤见 `dig-scope` §4.1：**不只抽 `/api/` path**。盐、密文 id 公钥、hidden/admin 路由、写死的演示号有就进清单，没有写「无」。演示号当钥匙，不是登录框字典。

## 使用场景

- 页面接口有加密参数，无法直接用 curl 重放
- 需要从前端 JS 发现隐藏 API 接口
- 需要了解签名/token 生成逻辑以构造任意请求
- 路由表里 hidden/admin、webpack 异步 chunk、写死演示号/测试租户

---

## 流程一：接口发现

### 1. 查看网络请求

JS/接口采集走 `api-recon` skill：静态采集 `harvest_static.py`（全量 JS 抽路径/密钥）+ 运行时采集 `runtime_harvest.js`（复用授权会话，authenticated_observe 模式，XHR/fetch 自动落 `runtime_api.json`）；浏览器内网络面板等价观察用 playwright-cli（浏览器工具的 network/snapshot）。

### 2. 从 JS 源码批量提取接口

```javascript
// 浏览器内取 script 列表（playwright-cli 的 eval/snapshot 等效），提取页面所有 XHR 路径
 => {
  const scripts = Array.from(document.querySelectorAll('script[src]'))
    .map(s => s.src);
  return scripts;
}
```

```bash
# 下载所有 JS 文件，grep 接口路径
for url in $(cat js_files.txt); do
  curl -s "$url" | grep -oP '"(/api/[^"]+)"' | tr -d '"'
done | sort -u > discovered_apis.txt

# 关键词搜索
grep -E "(userId|uid|token|sign|order|payment)" discovered_apis.txt
```

### 3. 对已采集的 JS 目录做来源检索

```bash
# 在 api-recon 采集产物目录上 grep（等价于旧 search_in_sources）
grep -rEn "userId|/api/|Authorization|signature" js/ | head -50
# 密钥/签名类再配合 js-secret-sweep 常量抽取（值+文件+行号三元组）
```

---

## 流程二：加密参数分析

适用于请求中有 `sign`/`_token`/`x-sign` 等加密参数。

### Step 1: XHR 断点定位（等效路径）

本机无 chrome-devtools MCP；等效定位法：

```
1. runtime_harvest.js 记录该端点的真实请求（含完整 headers/参数）→ 对比出
   哪些字段是页面动态生成的（sign/timestamp/nonce）
2. 在已采集 JS 里 grep 该端点路径与生成字段名：
   grep -rn "target-endpoint\|signRequest\|signature" js/
3. 定位到设置加密参数的函数（等价于旧 XHR 断点的调用栈定位）
```

### Step 2: 分析调用链

```
调用链示例（从 grep 命中处人工串起，等价于旧 get_paused_info 的调用栈）:
  Frame 0: setRequestHeader (XMLHttpRequest)
  Frame 1: signRequest (utils.js:342)     ← 关注这里
  Frame 2: sendApiRequest (api.js:89)
  Frame 3: onClick (page.js:234)
```

定位到 Frame 1，读取源码：

```
sed -n '335,355p' js/utils.js   #（api-recon 采集产物目录内）
```

### Step 3: 提取签名逻辑

常见签名算法模式：

```javascript
// 模式 1: 参数排序 + MD5
function signRequest(params) {
  const sorted = Object.keys(params).sort.map(k => `${k}=${params[k]}`).join('&');
  return md5(sorted + SECRET_KEY);
}

// 模式 2: timestamp + nonce + HMAC
function sign(data) {
  const ts = Date.now();
  const nonce = Math.random().toString(36).substr(2);
  return hmacSha256(ts + nonce + JSON.stringify(data), APP_SECRET);
}

// 模式 3: 固定 salt 拼接
const sign = md5(userId + ':' + timestamp + ':' + SALT);
```

### Step 4: 在浏览器中执行签名函数

```javascript
// evaluate_script 直接调用页面内的签名函数
 => {
  // 如果函数在全局作用域
  return window.signRequest({userId: "victim_id", action: "getInfo"});
}
```

### Step 5: Python 复现签名

```python
import hashlib
import hmac
import time
import random
import string

# MD5 签名复现
def sign_request(params: dict, secret_key: str) -> str:
    sorted_str = '&'.join(f"{k}={params[k]}" for k in sorted(params.keys()))
    return hashlib.md5((sorted_str + secret_key).encode()).hexdigest()

# HMAC-SHA256 签名复现
def sign_hmac(data: str, app_secret: str) -> str:
    ts = str(int(time.time() * 1000))
    nonce = ''.join(random.choices(string.ascii_lowercase, k=8))
    msg = ts + nonce + data
    return hmac.new(app_secret.encode(), msg.encode(), hashlib.sha256).hexdigest()

# 验证：Python 结果应与浏览器 JS 执行结果一致
```

---

## 流程三：隐藏接口发现

### 从 Webpack chunk 中提取

```bash
# 找 chunk 文件
curl -s "https://target.com" | grep -oP 'chunk\.[a-z0-9]+\.js'

# 下载所有 chunk
for chunk in $(curl -s "https://target.com" | grep -oP '"/static/js/[^"]+\.js"' | tr -d '"'); do
  curl -s "https://target.com$chunk" >> all_js.txt
done

# 提取路径
grep -oP '"(/[a-z]+){1,5}"' all_js.txt | sort -u | grep -v node_modules
```

### 从路由配置提取

```bash
# Vue/React 路由配置
grep -oP 'path:\s*["\x27][^"'\'']+' all_js.txt
grep -oP '"route":\s*["\x27][^"'\'']+' all_js.txt

# Axios 基础 URL
grep -oP 'baseURL:\s*["\x27][^"'\'']+' all_js.txt
grep -oP 'BASE_API\s*=\s*["\x27][^"'\'']+' all_js.txt
```

---

## 流程四：API 参数枚举

发现接口后，枚举参数找越权/注入点：

```python
import requests

# 对发现的接口逐个测试
discovered_apis = [
    "/api/v1/user/info",
    "/api/v1/order/list",
    "/api/v2/account/profile",
]

session = requests.Session()
session.headers.update({"Authorization": "Bearer YOUR_TOKEN"})

for api in discovered_apis:
    r = session.get(f"https://target.com{api}")
    print(f"[{r.status_code}] {api} - {len(r.text)} bytes")
    if r.status_code == 200:
        # 记录响应中的 ID 字段，用于后续越权测试
        data = r.json()
        print(f"  响应字段: {list(data.keys()) if isinstance(data, dict) else 'array'}")
```

## 强混淆处理（js_deobf.py）

前端 SDK/验证码 JS 常见三类混淆与对应处理（工具：`bin/js_deobf.py`，标准库零依赖，
先 `python bin/js_deobf.py --self-test` 确认健康）：

| 混淆形态 | 处理档 | 效果 |
|---|---|---|
| `\x2fapi\x2f...` / `\u002f...` 转义 | `--unescape`（默认含） | 转义归一为明文 |
| `var _0xNNN=["a","b",...]` + `_0xNNN[123]` 纯字面量下标 | `--array`（默认含） | 数组内联，业务标识符/URL/路径明文可见（58 系 SDK 实测：2545 项数组 16631 处引用全部还原，acorn 可解析） |
| 数组轮转 IIFE / selfDefending（obfuscator.io call-style） | `--vm`（需 node） | vm 沙箱限时执行取数组终态后内联 |

```bash
python3 <SKILL>/bin/js_deobf.py <混淆.js> -o <还原.js> [--vm]
```

边界纪律：
- **接口发现仍走 snoweyes**（其正则本就能直扫数组字面量与转义串，替换前后接口集合一致）；
  本工具增益在**人读与签名函数定位**（关键标识符可见数 7→293 量级）。
- 控制流平坦化 / proxy 函数 / RC4 解码链不在覆盖范围，遇到转 Web 端 webcrack 级
  工具思路（当前离线不可装），如实记录混淆形态进 fact。
- 输出仅离线分析用，不回灌目标执行。
