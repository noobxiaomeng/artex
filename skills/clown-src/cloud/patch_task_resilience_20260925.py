#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patch_task_resilience_20260925.py —— 单个任务失败不再终止整轮侦察

【为什么改】
2026-09-25 13:04:52 `src-scout-light.service` 连续失败告警，journal 里是：

    pipeline.py:1003 write_report → (date_dir / "新增.md").write_text(...)
    PermissionError: [Errno 13] Permission denied:
        '/opt/src-scout/outbox/某乳业集团/2026-09-25/新增.md'

成因：该任务的 outbox 产物是 **root 属主**（有人以 root 手动跑过 pipeline），而服务以
`User=scout` 运行 ⇒ scout 写不进去 ⇒ 异常一路穿出 `run_task` → `main()` → `sys.exit(main())`
⇒ 进程 exit 1 ⇒ systemd `failed` ⇒ `OnFailure=` 推飞书。

真正的问题不是「某乳业集团写不进去」，而是**一个任务写不进去会把整轮剩余任务一起带走**，而飞书只有
一条「unit 失败」，看不出是哪个任务拖死的（同型事故 2026-09-16 06:24 已发生过一次：
`state/last/某就业平台21校_批1.json` 权限被拒）。今天没丢数据只是运气——某乳业集团排在轮次靠后。

【改法】pipeline.py 两处（不动其它逻辑、不动 DB、不动报告格式）
  A. 补 `import traceback`
  B. main() 的任务循环：把 `run_task` 包进 try/except —— 记一行日志 + 打印完整栈 +
     （非 --no-notify 时）推一条带任务名的失败通知，然后**继续跑后面的任务**。
     退出码语义：**1 = 进程级硬崩（旧行为）；2 = 有任务失败但整轮跑完（新增）**。
     末尾另记一行汇总「本轮 N/M 个任务失败：<名单>」。
  * 失败通知走既有的 `notify(task, summary_md)`，与正常变更通知同一通道；用 `--no-notify`
    跑的手动轮不会推失败通知（保持「静默跑」语义）。

【用法】云上：sudo python3 /tmp/patch_task_resilience_20260925.py [--dry-run]
  幂等：已打过则输出「已是目标状态」并退出 0。
  安全闸：先写临时文件 → py_compile 通过 → 才 os.replace 原子替换（编译失败原文件不动）。
  备份：pipeline.py.bak-taskresilience-20260925（首次执行创建，已存在不覆盖）

【回滚】
  sudo cp /opt/src-scout/pipeline.py.bak-taskresilience-20260925 /opt/src-scout/pipeline.py
  （本机侧：用 scripts/cloud/pipeline.py.bak-taskresilience-20260925 覆盖 scripts/cloud/pipeline.py）

【顺带记住】手动跑 pipeline 一律降权：
  sudo -u scout env SCOUT_HOME=/opt/src-scout python3 /opt/src-scout/pipeline.py --task X --mode light
  用 root 裸跑会留下 root 属主的 outbox/state 产物，就是本次事故的起点。
"""

import os
import pathlib
import py_compile
import shutil
import sys

SCOUT_HOME = pathlib.Path(os.environ.get("SCOUT_HOME", "/opt/src-scout"))
TARGET = SCOUT_HOME / "pipeline.py"
BAK = SCOUT_HOME / "pipeline.py.bak-taskresilience-20260925"
MARKER = "failed_tasks"
DRY = "--dry-run" in sys.argv

OLD_1 = '''import subprocess
import sys
import urllib.error
'''
NEW_1 = '''import subprocess
import sys
import traceback
import urllib.error
'''

OLD_2 = '''    rc = 0
    for t in tasks:
        rc |= run_task(t, args.mode, do_notify=not args.no_notify)
    return rc
'''
NEW_2 = '''    rc = 0
    failed_tasks = []
    for t in tasks:
        try:
            rc |= run_task(t, args.mode, do_notify=not args.no_notify)
        except Exception:
            # 单个任务异常（权限 / IO / 解析等）不得终止整轮：记栈、标记失败、继续后面的任务。
            # 退出码语义：1 = 进程级硬崩（旧行为）；2 = 有任务失败但整轮跑完（2026-09-25 加）。
            failed_tasks.append(t)
            rc |= 2
            why = traceback.format_exc().strip().splitlines()[-1]
            log(t, "任务失败但本轮继续：%s" % why)
            traceback.print_exc()
            if not args.no_notify:
                try:
                    notify(t, "**src-scout 任务失败**：`%s`（本轮继续跑其余任务）\\n\\n```\\n%s\\n```\\n"
                              % (t, why))
                except Exception as exc2:
                    log(t, "失败通知发送失败：%s" % exc2)
    if failed_tasks:
        log("_pipeline", "本轮 %d/%d 个任务失败（已跑完其余任务）：%s"
            % (len(failed_tasks), len(tasks), ", ".join(failed_tasks)))
    return rc
'''


def main():
    if not TARGET.exists():
        print("[err] 找不到 %s" % TARGET)
        return 2

    src = TARGET.read_text(encoding="utf-8")

    if MARKER in src:
        print("[ok] 已是目标状态（源码已含 %s），跳过" % MARKER)
        return 0

    for name, old in (("A(import traceback)", OLD_1), ("B(main 循环容错)", OLD_2)):
        if old not in src:
            print("[err] 改动 %s 的锚点未命中 —— 源码与补丁预期不一致，拒绝改动（原文件未动）" % name)
            return 2

    out = src.replace(OLD_1, NEW_1, 1).replace(OLD_2, NEW_2, 1)
    if out.count(MARKER) < 3 or "import traceback" not in out:
        print("[err] 替换结果自检不通过（%s 计数异常），拒绝改动" % MARKER)
        return 2

    if DRY:
        print("[dry-run] 两处锚点均命中；编译与替换未执行")
        print("[dry-run] 改动面：import traceback + main() 循环 try/except（退出码 2 = 部分任务失败）")
        return 0

    if not BAK.exists():
        shutil.copy2(str(TARGET), str(BAK))
        print("[ok] 已备份 %s" % BAK)
    else:
        print("[ok] 备份已存在，不覆盖：%s" % BAK)

    tmp = TARGET.with_suffix(".py.patchtmp")
    tmp.write_text(out, encoding="utf-8")
    try:
        py_compile.compile(str(tmp), cfile=str(tmp) + ".pyc", doraise=True)
    except py_compile.PyCompileError as exc:
        tmp.unlink()
        print("[err] 临时文件语法检查失败，原文件未动：%s" % exc)
        return 3
    print("[ok] 临时文件语法检查通过")

    st = TARGET.stat()
    os.replace(str(tmp), str(TARGET))          # 原子替换，避免被并发启动的轮次读到半截文件
    try:
        os.chown(str(TARGET), st.st_uid, st.st_gid)
    except Exception as exc:
        print("[warn] chown 失败（不影响读取）：%s" % exc)
    os.chmod(str(TARGET), st.st_mode & 0o777)
    try:
        os.unlink(str(tmp) + ".pyc")
    except OSError:
        pass
    print("[ok] pipeline.py 已更新")

    print("")
    print("生效方式：pipeline.py 每次启动时重新加载 → 下一轮生效（不影响已在跑的轮次）")
    print("负向冒烟（stub run_task 抛异常，验证整轮继续 + 退出码 2）:")
    print("  sudo -u scout env SCOUT_HOME=%s python3 -c \""
          "import sys;sys.path.insert(0,'%s');import pipeline;c=[];"
          "pipeline.run_task=lambda t,m,do_notify=True:(c.append(t),(_ for _ in ()).throw(PermissionError('smoke')))[1];"
          "rc=pipeline.main();print('rc=',rc,'visited=',len(c))\""
          % (SCOUT_HOME, SCOUT_HOME))
    print("回滚：sudo cp %s %s" % (BAK, TARGET))
    return 0


if __name__ == "__main__":
    sys.exit(main())
