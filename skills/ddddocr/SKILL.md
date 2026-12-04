---
name: ddddocr
description: 本地验证码识别（86maid Rust 版 ddddocr）：字符 OCR / 点选目标检测 / 滑块匹配，含浏览器桥（CDP 双槽 9222/9223）与点击 / 拖拽过闸（click/drag）。遇到图形验证码、点选、滑块时用它识别并自动完成（2026-10-02 裁决：全交 agent）；过闸不算漏洞；图片不出本机。
triggers:
  - 验证码
  - 点选
  - 滑块
  - OCR
  - 图形码
  - 过闸
  - 人机验证

---

# ddddocr（86maid Rust 版 · 本地服务）

本地验证码识别服务 + 浏览器联动桥。纯本机回环（127.0.0.1:8000），离线推理，图片不出网。

## 前置：二进制需单独安装

本 skill **只含脚本与文档，不含模型二进制**（`ddddocr.exe` 约 116MB，超出分发上限）。
首次使用前需自行放置到：

```
%USERPROFILE%\.ddddocr_cache\ddddocr.exe
```

并写版本标记文件 `%USERPROFILE%\.ddddocr_cache\.version`（内容为版本号，如 `v6.0.6`）。

来源：86maid ddddocr Rust 版 release，取 `x86_64-pc-windows-msvc-inline.zip` 解压即得。
缺失时 `scripts/service.py start` 会直接报错退出；此时先按 `references/local-env.md` 自检安装（缓存目录自动下载），仍不可用则把该阻塞记为事实并转其它可验证路径——**不作为硬性人工依赖**，需要人工的只有工具真过不去的真人关卡（见 clown-src `gui-handoff-strategy.md` 升交判据）。

完整安装/升级说明见 `references/local-env.md`。

**Linux VPS（2026-12-04 起）**：服务由 systemd 常驻（`ddddocr.service`，127.0.0.1:8000，开机自启），不用自己起——先 `python3 scripts/service.py status`，是 running 就直接调脚本；**不要 `service.py stop`**（那是系统服务）。浏览器联动（CDP 双槽）只有 Windows 本机有，VPS 上把验证码图存成文件再调本服务。

## 快速上手

```bash
# 1. 起服务（默认 127.0.0.1:8000，ocr/det/slide/mcp 全开）
python scripts/service.py start

# 2. 识别图片文件
python scripts/ocr.py captcha.png --charset 0 --text-only
python scripts/bridge.py ocr captcha.png --color-filter green --json

# 3. 点选验证码（返回点击目标 bbox）
python scripts/bridge.py det captcha.png --json

# 4. 滑块（target + 背景 → 偏移）
python scripts/bridge.py slide --target slide.png --background bg.png --algorithm comparison --json

# 5. 浏览器联动：从 CDP 槽截元素 → 自动识别
python scripts/bridge.py shot --cdp http://127.0.0.1:9222 --page-url http://target/login --selector "#captchaImg" --text-only
python scripts/bridge.py shot --cdp http://127.0.0.1:9223 --selector "img.captcha" --mode det --json --save shot.png
#    非 img 元素自动走 CDP 原生截图；--scale 2 放大输出（提升小图识别率）；--no-prefer-src 强制截图

# 6. 点选验证码：det 自动算框并逐个点击
python scripts/bridge.py click --cdp http://127.0.0.1:9222 --selector "#captcha" --det --json

# 7. 滑块验证码：自动算偏移并拖拽（滑件 + 背景图）
python scripts/bridge.py drag --cdp http://127.0.0.1:9222 --selector "#piece" --bg-selector "#bg" --json
#    也可 --offset-x 手工像素；拖前自动禁用元素原生 HTML5 拖拽

# 8. 停止
python scripts/service.py stop
```

## 端点（v6.0.6 实测）

| 端点 | 方法 | 用途 | 关键参数 |
|---|---|---|---|
| `/status` | GET | 健康检查 | — |
| `/ocr` | POST | 字符识别 | `image`(b64) / `charset_range`(0-7 或自定义串) / `color_filter` |
| `/det` | POST | 目标检测 | `image` → `bboxes` |
| `/slide_match` | POST | 滑块匹配 | `target_image` / `background_image` / `simple_target` |
| `/slide_comparison` | POST | 滑块对比 | `target_image` / `background_image` |
| `/mcp` | POST | MCP 协议 | 见 references/mcp.md |

> 注意：上游文档写 `/slide-match`（连字符），实测 v6.0.6 是**下划线**；本包已修正。

## 字符范围（charset_range）

0=纯数字 1=小写 2=大写 3=大小写 4=小写+数字 5=大写+数字 6=全字母数字 7=默认（含中文）

## 浏览器集成（本机环境）

- **CDP 双槽**：`node ${SKILL_DIR}/../clown-src/bin/playwright-dual-slot.mjs` 拉起可见 Chrome（9222 然后 9223）；`bridge.py shot` 直接连槽截图识别。交互点击、填表优先走平台浏览器工具（Playwright MCP / playwright-cli）；其不可用或需要坐标级精click时，可用 bridge 的点击参数（`--points/--bboxes`）补位。
- **shot 双路径（实测踩坑后的设计）**：
  - img 元素 → 直取 `src` 原图（免疫 CSS 缩放，最保真）；
  - 其它元素 → **CDP 原生 `Page.captureScreenshot`**（Playwright 的 `locator.screenshot`/`page.screenshot` 在 `connect_over_cdp` 外接模式下会卡在"等待字体/元素稳定"，勿用）；
  - 截图质量不够时 `--scale 2` 放大后再识别。
- **playwright MCP**：会话截图已落盘时，直接 `bridge.py ocr --image <path>`。
- **过闸动作**：`click`（点选，--det 自动算框）/ `drag`（滑块，--bg-selector 自动算偏移；拖前自动禁用元素原生 HTML5 拖拽）。
- 连接不占 MCP 席位、不与槽互斥；桥内避免 `browser.close()`，外部槽浏览器不被关闭。

## 边界（务必遵守 · 2026-10-02 老大裁决）

- **图形验证码全交 agent**：识别（ocr/det/slide）与点击 / 拖拽（click/drag）都由本技能完成。登录、填表、点按钮优先平台浏览器工具（`playwright-cli` skill / MCP）；其不可用时可用本技能 bridge 的点击参数补位。
- **过闸是手段不是成果**：验证码可被 OCR / 自动化识别或自动通过——**不算漏洞**，不得作为 finding 上报；限次不穷举。
- 单站单号、不批量；目标须在授权范围内（SRC / 渗透测试授权场景）。
- 服务只绑 127.0.0.1；不要用 `--address 0.0.0.0` 暴露到内网。

## 文件说明

- `scripts/service.py` — 服务管理（start/stop/status，Windows 适配，不走 GitHub 自动更新）
- `scripts/bridge.py` — 统一桥（ocr/det/slide/shot，JSON 输出可选）
- `scripts/ocr.py` `scripts/det.py` `scripts/slide.py` — 上游单功能脚本（slide.py 端点已修正）
- `references/local-env.md` — 本机安装位置、版本、升级、排查
- `references/api.md` — REST API 全表（已修正 v6.0.6 端点）
- `references/mcp.md` — MCP 协议（POST /mcp）

## 环境前提

- exe：`%USERPROFILE%\.ddddocr_cache\ddddocr.exe`（v6.0.6，116MB）
- Python 3.11 + requests + playwright（本机已具备）
- 首次安装/升级需代理（见 references/local-env.md）
