# bin\ 配套工具

| 文件 | 用途 | 用法要点 |
|------|------|----------|
| `playwright-dual-slot.mjs` | CDP 双槽 Playwright MCP 包装（9222 / 9223 双席） | 与 playwright MCP 二选一或配合；供 ddddocr 桥接线与无头取证用。起法与边界见 `ddddocr` skill（浏览器/GUI 分工口径）；排障见 `知识库/排障特征库.md` |
| `js_deobf.py` | JS 反混淆（转义归一 / 字符串数组还原 / node vm 轮转解包三档，标准库零依赖） | `python bin/js_deobf.py <in.js> [-o out.js] [--vm]`；先 `--self-test` 验健康；覆盖边界与纪律见模块 docstring | 

> 3.0 注：本目录只放**工具脚本**，不放闸门/编排逻辑（机器强制层已退役，语义见 `rules/`）。
