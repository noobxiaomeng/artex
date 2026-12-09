# 本机适配说明（Windows 11 / 2026-10-02）

## 安装位置与版本

| 项 | 值 |
|---|---|
| exe | `%USERPROFILE%\.ddddocr_cache\ddddocr.exe` |
| 版本 | v6.0.6（release 2026-04-30，`x86_64-pc-windows-msvc-inline.zip`） |
| 缓存标记 | `%USERPROFILE%\.ddddocr_cache\.version` = v6.0.6 |
| 技能目录 | 本 skill 根目录（`${SKILL_DIR}`） |
| 服务 | 127.0.0.1:8000，features: ocr / det / slide / mcp |

## 启动 / 停止

```bash
python scripts/service.py start
python scripts/service.py status
python scripts/service.py stop   # 校验进程名 ddddocr.exe 后 taskkill
```

exe 直接启动（等价）：

```bash
"%USERPROFILE%\.ddddocr_cache\ddddocr.exe" --address 127.0.0.1:8000 --ocr --det --slide --mcp
```

## 升级（需代理）

本安装为手动下载版（未用上游 `start_ddddocr.py` 自动更新——它直连 GitHub，无代理会失败）。升级步骤：

1. 开代理（proxy-manager，127.0.0.1:7897）
2. 取最新 release：`https://api.github.com/repos/86maid/ddddocr/releases/latest`，选 `x86_64-pc-windows-msvc-inline.zip`
3. 解压覆盖 `%USERPROFILE%\.ddddocr_cache\`，更新 `.version`
4. `python scripts/service.py stop && python scripts/service.py start`

## 浏览器自动化联动（本机现状）

- Chrome：`C:\Program Files\Google\Chrome\Application\chrome.exe`
- 双槽：`${SKILL_DIR}/../clown-src/bin/playwright-dual-slot.mjs`（文件锁 + CDP 9222/9223，零 npm 依赖）
- Python playwright 1.58.0 已装，`connect_over_cdp("http://127.0.0.1:9222")` 直连零新依赖
- 桥用法：`python scripts/bridge.py shot --cdp http://127.0.0.1:9222 --selector "#captcha" ...`
- 注：dual-slot 的 Edge 兜底路径指向 x86 目录而本机 Edge 亦在 x86（Chrome 命中无碍）；若 Chrome 缺失需补 Edge 路径

## 已验证（2026-10-02 冒烟 + 端到端）

**服务 API（仓库测试图）**
- `/status` 200，四特征 enabled
- `/ocr` 3.png → `8A62N1`；1.png → `一KY面`
- `/slide_match`(a/b) → target `[215,45,261,91]`；`/slide_comparison`(c/d) → `x=144,y=76`
- `/slide-match` 连字符 → 404（上游文档差异，已在 api.md 与 slide.py 修正）

**浏览器端到端（本地验证码页 → 双槽 CDP → 识别，全绿）**
- img 直取原图路径 → `8A62N1` ✅
- 强制 CDP 原生截图（`--no-prefer-src --scale 2`）→ `8A62N1` ✅
- JSON 输出 `{"text": "8A62N1"}` ✅；上游 `ocr.py` 文件模式 → `8A62N1` ✅
- 滑块 `bridge.py slide --algorithm comparison` → `x=144,y=76` ✅
- 点选点击（`click --det`，2.png 4 框）→ 页面回显 `clicked 131,85` ✅
- 滑块拖拽（`drag --bg-selector`，su/bg 缺口 x=126）→ 页面回显 `unlocked x:126` ✅（拖前自动禁用元素原生 HTML5 拖拽）

**两个实测坑（桥已修复）**
1. `connect_over_cdp` 外接模式下 Playwright `locator.screenshot()`/`page.screenshot()` 会卡"waiting for fonts/element to be stable"超时 → 桥改用 CDP 原生 `Page.captureScreenshot`。
2. CSS 缩放（280x44 原图显示为 220x34）会把截图识别带偏（`b2o` vs `8A62N1`）→ 桥对 img 直取原图，非 img 走截图 + 可按 `--scale` 放大。

**环境注意**
- 8899 端口被项目靶场 `labs/micro-api-lab` 占用，本地测试页用 8898 等空闲端口。

## 排查

- 服务不通：`python scripts/service.py status`；再 `start`；端口占用看 `netstat -ano | findstr :8000`
- 识别空串：换 `--charset` / `--color-filter` 重试；先用 `det` 看目标框；图片太小/干扰线太多会掉点
- shot 连不上槽：先 `curl http://127.0.0.1:9222/json/version` 确认槽在跑
- **不要混淆**：pip 装的 `ddddocr`（sml2h3 Python 版）与本服务是两套实现；本技能一律走 Rust 服务 HTTP API

## 边界（2026-10-02 裁决）

- 图形验证码识别与点击 / 拖拽全交 agent（本技能）。交互页面走 Playwright MCP（`browser-division-of-labor.md`）
- 过闸不算漏洞（不作为 finding 上报），限次不穷举
- 服务仅本机回环；图片不出网
- 目标须在授权范围内

## Linux VPS（2026-12-04 实测环境）

| 项 | 值 |
|---|---|
| 二进制 | `/opt/pentools/ddddocr/ddddocr`（v6.0.6，`linux-x86_64-inline.zip`，按 GitHub 发布页的 sha256 核对） |
| 服务 | systemd `ddddocr.service`（用户 `artex`，`--address 127.0.0.1:8000 --ocr --det --slide --mcp`，开机自启） |
| 技能目录 | `/opt/artex/skills/ddddocr/` |
| 脚本 | `python3 scripts/ocr.py …`、`det.py`、`slide.py` 照常可用；`service.py status` 可用，`start` 会报 already running；**`stop` 用不了也不要用**（它是按 Windows 的 netstat / taskkill 写的，而且那是系统服务） |
| 浏览器联动 | 没有——CDP 双槽依赖本机的 Chrome 与 `clown-src/bin/playwright-dual-slot.mjs`。要用浏览器过验证码走 browser MCP：截图存成文件，再调本服务 |
| 执行者沙箱 | 服务在沙箱外常驻；沙箱里的命令访问 `127.0.0.1:8000` 没问题（网络不隔离），自己起后台进程则活不过一条命令 |

升级：换新版本的包名与 sha256 后重跑运维工作区的 `samples/wf-logs/i49-vps-scripts/22-ddddocr.sh`；测试图留在 `/opt/pentools/ddddocr/test/`。
