import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

// ui 基础组件的钉子：Progress 直接 SSR 渲染看无障碍属性，Toaster 与窄屏侧边栏读源码。
const require = createRequire(import.meta.url);
const Module = require("node:module");
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10", jsx: "react-jsx" },
});
// tsconfig 的 paths（"@/*" → "./src/*"）在 node 里没有生效，这里按同一张表解析。
const SRC = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const resolveFilename = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request.startsWith("@/")) return resolveFilename.call(this, path.join(SRC, request.slice(2)), ...rest);
  return resolveFilename.call(this, request, ...rest);
};

const React = require("react");
const { renderToStaticMarkup } = require("react-dom/server");
const { Progress } = require("../components/ui/progress.tsx");

const read = (p) => readFileSync(new URL(p, import.meta.url), "utf8");

test("Progress：value 回到 Radix Root 上，进度条不再一律是不确定进度", () => {
  const html = renderToStaticMarkup(React.createElement(Progress, { value: 42 }));
  assert.match(html, /role="progressbar"/);
  assert.match(html, /aria-valuenow="42"/, "role=progressbar 上必须有 aria-valuenow");
  assert.match(html, /data-state="loading"/, "有值时 data-state 不能是 indeterminate");
  assert.doesNotMatch(html, /data-state="indeterminate"/);
  // 没有 value 时仍然是「不确定进度」。
  const indeterminate = renderToStaticMarkup(React.createElement(Progress, {}));
  assert.match(indeterminate, /data-state="indeterminate"/);
  assert.doesNotMatch(indeterminate, /aria-valuenow/);
});

test("Progress：越界的 value 夹到 0..100，不报警告、视觉位置也按夹过的值算", () => {
  const errors = [];
  const original = console.error;
  console.error = (...args) => {
    errors.push(args.map(String).join(" "));
  };
  let over;
  let under;
  try {
    over = renderToStaticMarkup(React.createElement(Progress, { value: 150 }));
    under = renderToStaticMarkup(React.createElement(Progress, { value: -20 }));
  } finally {
    console.error = original;
  }
  assert.deepEqual(errors, [], `越界值不该让 Radix 报警告：${errors.join(" | ")}`);
  assert.match(over, /aria-valuenow="100"/);
  assert.match(over, /data-state="complete"/);
  assert.match(under, /aria-valuenow="0"/);
  // 原来 150 会算出 translateX(--50%) 这种非法值，-20 会算出 -120%。
  assert.match(over, /translateX\(-0%\)/);
  assert.match(under, /translateX\(-100%\)/);
});

test("Toaster 的主题跟着应用自己的偏好 store，不是 next-themes 的 system", () => {
  const sonner = read("../components/ui/sonner.tsx");
  // 应用里没有 next-themes 的 ThemeProvider，useTheme() 在 provider 外只返回空对象，
  // theme 恒为 system，sonner 就按 prefers-color-scheme 选配色，与 toast 实际用的 --popover 对不上。
  assert.doesNotMatch(sonner, /next-themes/, "不能再用 next-themes 的 useTheme");
  assert.doesNotMatch(sonner, /theme\s*=\s*"system"/, "theme 不能兜底成 system");
  assert.match(
    sonner,
    /const resolvedThemeMode = usePreferencesStore\(\(s\) => s\.resolvedThemeMode\)/,
    "主题必须取自应用自己的偏好 store",
  );
  assert.match(sonner, /<Sonner\s+theme=\{resolvedThemeMode/, "theme 要传给 sonner");
  // store 的 provider 在 layout 里包住 Toaster，否则 usePreferencesStore 会抛。
  const layout = read("../app/layout.tsx");
  const provider = layout.indexOf("<PreferencesStoreProvider");
  const toaster = layout.indexOf("<Toaster />");
  const providerEnd = layout.indexOf("</PreferencesStoreProvider>");
  assert.ok(
    provider > 0 && toaster > provider && toaster < providerEnd,
    "Toaster 必须在 PreferencesStoreProvider 里面",
  );
});

test("窄屏侧边栏：换页后收起抽屉，唯一的 ✕ 关闭按钮不被藏掉", () => {
  const sidebar = read("../components/ui/sidebar.tsx");
  // [&>button]:hidden 把 SheetContent 里那个 ✕ 也 display:none 了，只剩点遮罩或按 Esc 能关。
  assert.doesNotMatch(sidebar, /\[&>button\]:hidden/, "不能再把 SheetContent 的关闭按钮藏掉");
  // 换页（点导航链接）时把抽屉收起来。
  assert.match(sidebar, /const pathname = usePathname\(\)/, "SidebarProvider 要读当前路径");
  assert.match(
    sidebar,
    /React\.useEffect\(\(\) => \{\s*setOpenMobile\(false\);?\s*\}, \[pathname\]\)/,
    "路径变化后要 setOpenMobile(false)",
  );
});
