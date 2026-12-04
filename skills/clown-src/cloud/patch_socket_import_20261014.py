# -*- coding: utf-8 -*-
"""P0-7 自环守卫 socket NameError 修复（2026-10-14）。

背景：2026-10-02 的 P0-7 补丁在 pipeline.py 加了 _self_loop_ips()/split_self_loop()，
两函数引用模块级 socket，但 import socket 只存在于 is_wildcarddomain() 函数体内 ——
watch 任务 09-26 起全暂停，守卫代码从未被执行；2026-10-14 bilibili 首轮 full 在
主动枚举完成后进探活前调用 split_self_loop() 即抛 NameError: name 'socket' is not defined。
（该补丁当时也漏了云→本地回同步，本次一并补齐。）

修复：顶部 import 块按字母序插入 `import socket`（幂等：已存在则不动）。
回滚：cp /opt/src-scout/pipeline.py.bak-socket-imp-20261014 /opt/src-scout/pipeline.py
"""
import re
import shutil
import sys

PATH = "/opt/src-scout/pipeline.py"
BAK = "/opt/src-scout/pipeline.py.bak-socket-imp-20261014"

src = open(PATH, encoding="utf-8").read()

if re.search(r"^import socket$", src, re.M):
    print("已有模块级 import socket，幂等跳过（不写备份、不改文件）")
    sys.exit(0)

shutil.copy2(PATH, BAK)
print("备份 ->", BAK)

old = "import re\nimport sqlite3"
new = "import re\nimport socket\nimport sqlite3"
assert src.count(old) == 1, f"锚点异常：import re/import sqlite3 出现 {src.count(old)} 次"
src = src.replace(old, new, 1)

open(PATH, "w", encoding="utf-8").write(src)
print("已插入 import socket（import re 与 import sqlite3 之间）")

import py_compile
py_compile.compile(PATH, doraise=True)
print("py_compile OK")
