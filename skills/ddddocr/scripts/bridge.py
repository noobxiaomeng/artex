#!/usr/bin/env python3
"""ddddocr 桥：本地识别服务 ↔ 浏览器自动化环境（CDP，双槽 9222/9223）。

子命令:
  ocr    识别图片文件的字符（可选 --charset / --color-filter）
  det    目标检测（点选验证码 → bbox 列表）
  slide  滑块匹配（target + background → 缺口坐标）
  shot   从 CDP 浏览器截取元素 → 自动送 ocr/det
  click  在 CDP 浏览器里点击（点选验证码：--det 自动算框并点；也支持 --bboxes / --points）
  drag   在 CDP 浏览器里拖拽（滑块验证码：--bg-selector 自动算偏移并拖；也支持 --offset-x）

示例:
  python bridge.py ocr captcha.png --charset 0 --text-only
  python bridge.py det captcha.png --json
  python bridge.py slide --target slide.png --background bg.png --algorithm comparison --json
  python bridge.py shot  --cdp http://127.0.0.1:9222 --page-url http://127.0.0.1:8899/ --selector "#captcha" --text-only
  python bridge.py click --cdp http://127.0.0.1:9222 --selector "#captcha" --det --json
  python bridge.py drag  --cdp http://127.0.0.1:9222 --selector "#piece" --bg-selector "#bg" --json

边界（2026-10-02 老大裁决，项目 rules 同步）:
- 图形验证码的识别与点击/拖拽：全交由 agent（本桥），归 `rules/browser-division-of-labor.md`。
- 「验证码可被 OCR 自动识别/自动通过」不构成漏洞，不得作为 finding 上报。
- 登录、注册、填表、点按钮走 Playwright MCP，不用本桥顶替。
- 服务与浏览器均本机回环，图片不出网（离线推理）。
"""
import argparse
import base64
import io
import json
import os
import sys
import time

import requests

ENDPOINT = os.environ.get("DDDDOCR_ENDPOINT", "http://127.0.0.1:8000")


# ---------------------------------------------------------------- 服务接口

def _b64_file(path):
    with open(path, "rb") as f:
        return base64.b64encode(f.read()).decode()


def _post(path, payload, timeout=30):
    r = requests.post(ENDPOINT + path, json=payload, timeout=timeout)
    r.raise_for_status()
    js = r.json()
    if js.get("code") != 200:
        raise RuntimeError(js.get("msg", "unknown error"))
    return js.get("data", {})


def do_ocr(image_b64, charset=None, color_filter=None):
    payload = {"image": image_b64}
    if charset:
        payload["charset_range"] = charset
    if color_filter:
        payload["color_filter"] = color_filter
    return _post("/ocr", payload, timeout=60)


def do_det(image_b64):
    return _post("/det", {"image": image_b64}, timeout=60)


def do_slide(target_b64, bg_b64, algorithm="match", simple_target=False):
    if algorithm == "match":
        payload = {"target_image": target_b64, "background_image": bg_b64}
        if simple_target:
            payload["simple_target"] = True
        return _post("/slide_match", payload, timeout=60)
    return _post("/slide_comparison",
                 {"target_image": target_b64, "background_image": bg_b64}, timeout=60)


# ---------------------------------------------------------------- 浏览器会话

def _open(cdp, page_url=None, timeout_ms=30000):
    """连上 CDP，返回 (browser, page)。不 close：外部槽浏览器保持运行。"""
    from playwright.sync_api import sync_playwright
    p = sync_playwright().start()
    browser = p.chromium.connect_over_cdp(cdp)
    ctx = browser.contexts[0] if browser.contexts else browser.new_context()
    page = ctx.pages[0] if ctx.pages else ctx.new_page()
    if page_url:
        page.goto(page_url, wait_until="domcontentloaded", timeout=timeout_ms)
    return p, browser, page


def _element_image(page, loc, selector, scale=1.0, prefer_src=True):
    """元素图像字节：img 优先直取 src 原图；否则 CDP 原生截图。
    返回 (png_bytes, iw, ih)：iw/ih 是 png 的像素尺寸。"""
    png = None
    if prefer_src:
        info = page.evaluate(
            """(sel) => {
                const el = document.querySelector(sel);
                if (el && el.tagName === 'IMG' && el.src) {
                    return {src: el.src};
                }
                return null;
            }""", selector)
        if info and info.get("src"):
            try:
                png = page.request.get(info["src"]).body()
            except Exception:
                png = None
    if png is None:
        bb = loc.bounding_box()
        if not bb:
            raise RuntimeError("element has no box: %s" % selector)
        cdp_sess = page.context.new_cdp_session(page)
        res = cdp_sess.send("Page.captureScreenshot", {
            "format": "png",
            "clip": {"x": bb["x"], "y": bb["y"],
                     "width": bb["width"], "height": bb["height"], "scale": scale},
        })
        png = base64.b64decode(res["data"])
    from PIL import Image
    im = Image.open(io.BytesIO(png))
    return png, im.size[0], im.size[1]


def _element_geo(page, loc, selector):
    """(css_box, natural_w, natural_h)：非 img 用 client 尺寸兜底。"""
    info = page.evaluate(
        """(sel) => {
            const el = document.querySelector(sel);
            if (!el) return null;
            if (el.tagName === 'IMG') return {w: el.naturalWidth, h: el.naturalHeight};
            if (el.tagName === 'CANVAS') return {w: el.width, h: el.height};
            return {w: el.clientWidth, h: el.clientHeight};
        }""", selector)
    box = loc.bounding_box()
    if not box:
        raise RuntimeError("element has no box: %s" % selector)
    w = (info or {}).get("w") or 0
    h = (info or {}).get("h") or 0
    return box, w, h


# ---------------------------------------------------------------- 截图 / 点击 / 拖拽

def cdp_screenshot(cdp, selector, page_url=None, save=None, timeout_ms=30000,
                   scale=1.0, prefer_src=True):
    """从 CDP 浏览器截取元素。img 直取原图；否则 CDP 原生截图
    （Playwright 截图管线在 connect_over_cdp 外接模式下会卡"等待字体/元素稳定"，勿用）。"""
    p, browser, page = _open(cdp, page_url, timeout_ms)
    loc = page.locator(selector).first
    loc.wait_for(state="attached", timeout=timeout_ms)
    png, _, _ = _element_image(page, loc, selector, scale=scale, prefer_src=prefer_src)
    if save:
        with open(save, "wb") as f:
            f.write(png)
    return base64.b64encode(png).decode()


def cdp_click(cdp, selector=None, points=None, bboxes=None, use_det=False,
              page_url=None, save=None, timeout_ms=30000, scale=1.0, gap_ms=350):
    """点击。三种模式：
    - points:  页面 CSS 坐标直点 [(x,y), ...]
    - use_det: 对元素图跑 det，把检测框中心映射到页面坐标逐个点击
    - bboxes:  手工图像坐标框 [(x1,y1,x2,y2), ...]，同上映射
    - 都给不出: 点击元素中心
    """
    p, browser, page = _open(cdp, page_url, timeout_ms)
    loc = None
    if selector:
        loc = page.locator(selector).first
        loc.wait_for(state="attached", timeout=timeout_ms)

    clicked, boxes = [], None
    if points:
        for (x, y) in points:
            page.mouse.click(x, y)
            clicked.append([x, y])
            time.sleep(gap_ms / 1000.0)
    elif use_det and loc:
        png, iw, ih = _element_image(page, loc, selector, scale=scale)
        if save:
            with open(save, "wb") as f:
                f.write(png)
        boxes = do_det(base64.b64encode(png).decode()).get("bboxes", [])
        clicked = _click_boxes(page, loc, selector, boxes, iw, ih, gap_ms)
    elif bboxes and loc:
        _, iw, ih = _element_image(page, loc, selector, scale=scale)
        clicked = _click_boxes(page, loc, selector, bboxes, iw, ih, gap_ms)
    elif loc:
        box, _, _ = _element_geo(page, loc, selector)
        cx, cy = box["x"] + box["width"] / 2.0, box["y"] + box["height"] / 2.0
        page.mouse.click(cx, cy)
        clicked = [[round(cx, 1), round(cy, 1)]]
    else:
        raise RuntimeError("click: 需要 --points / --bboxes / --det / --selector 其一")
    return {"clicked": clicked, "bboxes": boxes}


def _click_boxes(page, loc, selector, boxes, iw, ih, gap_ms):
    box, _, _ = _element_geo(page, loc, selector)
    clicked = []
    for (x1, y1, x2, y2) in boxes:
        cx = (x1 + x2) / 2.0
        cy = (y1 + y2) / 2.0
        px = box["x"] + cx * (box["width"] / float(iw))
        py = box["y"] + cy * (box["height"] / float(ih))
        page.mouse.click(px, py)
        clicked.append([round(px, 1), round(py, 1)])
        time.sleep(gap_ms / 1000.0)
    return clicked


def cdp_drag(cdp, selector, bg_selector=None, offset_x=None, offset_y=0.0,
             algorithm="match", simple_target=False, steps=25, delay_ms=12,
             page_url=None, timeout_ms=30000):
    """拖拽滑块。两种模式：
    - --offset-x: 手工页面像素偏移
    - --bg-selector: 取「滑块件 + 背景图」自动调 slide 算偏移；
      拖拽距离 = (缺口x - 裁切起点x) × 背景显示缩放比（源码语义：target[0]-target_x）。
    """
    p, browser, page = _open(cdp, page_url, timeout_ms)
    kn = page.locator(selector).first
    kn.wait_for(state="attached", timeout=timeout_ms)
    # 禁用元素原生 HTML5 拖拽：img 上 mousedown+move 会触发浏览器原生 drag，
    # 劫持后续 mousemove/mouseup（表现为只动了几个像素）。真实滑块站点同样依赖
    # 阻止默认拖拽，这里统一兜底。
    page.evaluate(
        """(sel) => {
            const el = document.querySelector(sel);
            if (el) {
                el.setAttribute('draggable', 'false');
                el.addEventListener('dragstart', (e) => e.preventDefault());
            }
        }""", selector)
    kb = kn.bounding_box()
    if not kb:
        raise RuntimeError("element has no box: %s" % selector)

    slide_info = None
    if offset_x is None:
        if not bg_selector:
            raise RuntimeError("drag: 需要 --offset-x 或 --bg-selector")
        bg_loc = page.locator(bg_selector).first
        bg_loc.wait_for(state="attached", timeout=timeout_ms)
        bg_png, bw, _ = _element_image(page, bg_loc, bg_selector)
        piece_png, _, _ = _element_image(page, kn, selector)
        slide_info = do_slide(base64.b64encode(piece_png).decode(),
                              base64.b64encode(bg_png).decode(),
                              algorithm, simple_target)
        t = slide_info.get("target") or [0, 0, 0, 0]
        dx_img = float(t[0]) - float(slide_info.get("target_x") or 0)
        bg_box, _, _ = _element_geo(page, bg_loc, bg_selector)
        dx = dx_img * (bg_box["width"] / float(bw))
        dy = 0.0
    else:
        dx = float(offset_x)
        dy = float(offset_y)

    sx, sy = kb["x"] + kb["width"] / 2.0, kb["y"] + kb["height"] / 2.0
    page.mouse.move(sx, sy)
    page.mouse.down()
    time.sleep(0.05)
    for i in range(1, steps + 1):
        page.mouse.move(sx + dx * i / steps, sy + dy * i / steps)
        time.sleep(delay_ms / 1000.0)
    page.mouse.up()
    return {"start": [round(sx, 1), round(sy, 1)],
            "end": [round(sx + dx, 1), round(sy + dy, 1)],
            "dx": round(dx, 2), "dy": round(dy, 2),
            "slide": slide_info}


# ---------------------------------------------------------------- CLI

def _parse_pairs(s, n):
    if not s:
        return None
    out = []
    for part in s.split(";"):
        part = part.strip()
        if not part:
            continue
        vals = [float(v) for v in part.split(",")]
        if len(vals) != n:
            raise SystemExit("坐标段格式错误（应 %d 个数）: %r" % (n, part))
        out.append(tuple(vals))
    return out


def main():
    ap = argparse.ArgumentParser(description="ddddocr bridge (service <-> browser automation)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_ocr = sub.add_parser("ocr")
    p_ocr.add_argument("--image", required=True)
    p_ocr.add_argument("--charset")
    p_ocr.add_argument("--color-filter")
    p_ocr.add_argument("--text-only", action="store_true")
    p_ocr.add_argument("--json", action="store_true")

    p_det = sub.add_parser("det")
    p_det.add_argument("--image", required=True)
    p_det.add_argument("--json", action="store_true")

    p_slide = sub.add_parser("slide")
    p_slide.add_argument("--target", required=True)
    p_slide.add_argument("--background", required=True)
    p_slide.add_argument("--algorithm", choices=["match", "comparison"], default="match")
    p_slide.add_argument("--simple-target", action="store_true")
    p_slide.add_argument("--json", action="store_true")

    p_shot = sub.add_parser("shot")
    p_shot.add_argument("--cdp", required=True, help="http://127.0.0.1:9222 或 :9223")
    p_shot.add_argument("--selector", required=True)
    p_shot.add_argument("--page-url")
    p_shot.add_argument("--mode", choices=["ocr", "det"], default="ocr")
    p_shot.add_argument("--scale", type=float, default=1.0,
                        help="非 img 元素时的 CDP 截图缩放（CSS 像素 → 输出像素）")
    p_shot.add_argument("--no-prefer-src", action="store_true",
                        help="img 元素也不直取原图，强制走 CDP 截图")
    p_shot.add_argument("--save")
    p_shot.add_argument("--charset")
    p_shot.add_argument("--color-filter")
    p_shot.add_argument("--text-only", action="store_true")
    p_shot.add_argument("--json", action="store_true")

    p_click = sub.add_parser("click")
    p_click.add_argument("--cdp", required=True)
    p_click.add_argument("--selector")
    p_click.add_argument("--page-url")
    p_click.add_argument("--det", action="store_true", help="对元素图跑 det 并点击检测框")
    p_click.add_argument("--bboxes", help='图像坐标框，如 "10,10,30,30;40,40,60,60"')
    p_click.add_argument("--points", help='页面 CSS 坐标直点，如 "100,120;140,160"')
    p_click.add_argument("--gap-ms", type=int, default=350)
    p_click.add_argument("--scale", type=float, default=1.0)
    p_click.add_argument("--save")
    p_click.add_argument("--json", action="store_true")

    p_drag = sub.add_parser("drag")
    p_drag.add_argument("--cdp", required=True)
    p_drag.add_argument("--selector", required=True, help="滑块/拖拽件元素")
    p_drag.add_argument("--bg-selector", help="背景图元素；给出则自动调 slide 算偏移")
    p_drag.add_argument("--offset-x", type=float)
    p_drag.add_argument("--offset-y", type=float, default=0.0)
    p_drag.add_argument("--algorithm", choices=["match", "comparison"], default="match")
    p_drag.add_argument("--simple-target", action="store_true")
    p_drag.add_argument("--steps", type=int, default=25)
    p_drag.add_argument("--delay-ms", type=int, default=12)
    p_drag.add_argument("--page-url")
    p_drag.add_argument("--json", action="store_true")

    args = ap.parse_args()

    if args.cmd == "shot":
        image_b64 = cdp_screenshot(args.cdp, args.selector, args.page_url, args.save,
                                   scale=args.scale, prefer_src=not args.no_prefer_src)
        data = do_ocr(image_b64, args.charset, args.color_filter) if args.mode == "ocr" else do_det(image_b64)
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
        elif args.mode == "det":
            print("bboxes:", data.get("bboxes", []))
        else:
            print(data.get("text", "") if args.text_only else "text: %s" % data.get("text", ""))
        return 0

    if args.cmd == "click":
        data = cdp_click(cdp=args.cdp, selector=args.selector,
                         points=_parse_pairs(args.points, 2),
                         bboxes=_parse_pairs(args.bboxes, 4),
                         use_det=args.det, page_url=args.page_url, save=args.save,
                         scale=args.scale, gap_ms=args.gap_ms)
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
        else:
            print("clicked:", data.get("clicked"))
        return 0

    if args.cmd == "drag":
        data = cdp_drag(args.cdp, args.selector, bg_selector=args.bg_selector,
                        offset_x=args.offset_x, offset_y=args.offset_y,
                        algorithm=args.algorithm, simple_target=args.simple_target,
                        steps=args.steps, delay_ms=args.delay_ms, page_url=args.page_url)
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
        else:
            print("dx=%s dy=%s %s -> %s" % (data["dx"], data["dy"], data["start"], data["end"]))
        return 0

    if args.cmd == "ocr":
        data = do_ocr(_b64_file(args.image), args.charset, args.color_filter)
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
        elif args.text_only:
            print(data.get("text", ""))
        else:
            print("text: %s" % data.get("text", ""))
        return 0

    if args.cmd == "det":
        data = do_det(_b64_file(args.image))
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
        else:
            print("bboxes:", data.get("bboxes", []))
        return 0

    data = do_slide(_b64_file(args.target), _b64_file(args.background),
                    args.algorithm, args.simple_target)
    if args.json:
        print(json.dumps(data, ensure_ascii=False))
    elif "target" in data:
        bbox = data["target"]
        print("x=%s y=%s bbox=%s" % (data.get("target_x", bbox[0]), data.get("target_y", bbox[1]), bbox))
    elif "x" in data:
        print("x=%s y=%s" % (data["x"], data["y"]))
    else:
        print(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
