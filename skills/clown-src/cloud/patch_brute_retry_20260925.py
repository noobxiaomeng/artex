#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""patch_brute_retry_20260925.py — 主动 DNS 枚举：加可控重试（BRUTE_RETRY，默认 3）+ 漏报告警落日志

【为什么改这个，不改限速】
2026-09-25 在云上对 univ-a.example.edu.cn 做了对照实测（词表 = 1454 个从 history.db 取出的已知存在子域标签
+ 11 万词表前 1 万条 = 11043 查询；阳性对照 = 1453 个先用 -rl 20 复验存活的真实子域）：

  配置                                     耗时     有效qps  对照丢失   dnsx 警告
  -t 100 -rl 150（原配置，retry=2 默认）     77.2s    143      2/1453     26 domains failed
  -t 100 -rl 150 -retry 3                   93.6s    118      0/1453     2 domains failed
  -t 100 -rl 150 -retry 5                  152.4s     72      0/1453     无
  -t 25  -rl 150                           200s 超时  55    313/1453     —
  -t 300 -rl 1500                           62.2s    178     98/1453     666 domains failed
  -t 100 -rl 600 -retry 3 -r 三解析器        62.6s    176      2/1453     4 domains failed

  （全量词表 20986 查询那组：rl150→156.5s/134qps/丢3；rl500→134.9s/156qps/丢2；rl1500→128.5s/163qps/丢1）

结论：
  1) `-rl` 是无效旋钮：150→1500 只快 14~18%，吞吐天花板死卡 160~178 qps，与 -rl / -t / 解析器数量
     都无关（多解析器轮换也没突破）。所以本次**不动 BRUTE_RL=150**。
  2) 推吞吐会掉覆盖率：-t 300 丢 6.7%，-t 25 丢 21%。所以**不动线程数**（保持 dnsx 默认 -t 100）。
  3) 保覆盖率的正确旋钮是 `-retry`：retry=2 每轮静默丢 ~0.14% 真实子域（随机超时丢包，每次丢的
     名字都不同），retry=3 即归零，代价 +21% 时间。故本次把默认重试提到 3。
  4) 附带盲点修复：dnsx 会打 `[WRN] N domains failed to resolve (consider increasing -retry or
     reducing -threads)`，但原代码只在「输出完全为空」时才读 stderr，正常有结果时这条警告被丢弃
     → 漏报在日志里不可见。本次起按域记录该警告。

【改动】pipeline.py 的 run_brute()，两处（不碰函数签名、不碰 DB、不碰报告格式）
  A. dnsx 命令行加 `-retry <BRUTE_RETRY>`（env，默认 3；env_int 保证非正数回默认）
  B. 解析 stderr 里的 "failed to resolve" 并 log 一行（含 -retry 提示）
  另：云上 .env 追加 BRUTE_RETRY=3（幂等；仅追加，不重写文件，避免动到 scout 属主/权限）

【用法】云上：sudo python3 /tmp/patch_brute_retry_20260925.py [--dry-run]
  幂等：重复跑输出「已是目标状态」并退出 0。
  安全闸：先写临时文件 → py_compile 通过 → 才 os.replace 原子替换（编译失败则原文件不动）。
  备份：pipeline.py.bak-bruteretry-20260925（首次执行时创建，已存在则不覆盖）

【回滚】
  sudo cp /opt/src-scout/pipeline.py.bak-bruteretry-20260925 /opt/src-scout/pipeline.py
  （本地侧同步：git 无仓库，按 scripts/cloud/README.md §十二 2026-09-25 行，把备份文件 scp 回来覆盖
    scripts/cloud/pipeline.py 并核对 md5）
"""

import os
import pathlib
import py_compile
import shutil
import sys

SCOUT_HOME = pathlib.Path(os.environ.get("SCOUT_HOME", "/opt/src-scout"))
TARGET = SCOUT_HOME / "pipeline.py"
BAK = SCOUT_HOME / "pipeline.py.bak-bruteretry-20260925"
ENV_FILE = SCOUT_HOME / ".env"
MARKER = "BRUTE_RETRY"
DRY = "--dry-run" in sys.argv

OLD_1 = '''    rl = env_int("BRUTE_RL", 150)
    found = set()
'''
NEW_1 = '''    rl = env_int("BRUTE_RL", 150)
    retry = env_int("BRUTE_RETRY", 3)
    found = set()
'''

OLD_2 = '''        log(task, "主动 DNS 枚举: %s（词表 %s，限速 %s qps）" % (d, use_wl.name, rl))
        rc, out, err = sh([str(DNSX), "-d", d, "-w", str(use_wl), "-silent", "-rl", str(rl)],
                          timeout=3600)
        if (err or "").strip() and ("flag provided" in err or "unknown flag" in err):
            rc, out, err = sh([str(DNSX), "-d", d, "-w", str(use_wl), "-silent"], timeout=3600)
        if not out and (err or "").strip():
'''
NEW_2 = '''        log(task, "主动 DNS 枚举: %s（词表 %s，限速 %s qps，重试 %s）" % (d, use_wl.name, rl, retry))
        rc, out, err = sh([str(DNSX), "-d", d, "-w", str(use_wl), "-silent",
                           "-rl", str(rl), "-retry", str(retry)], timeout=3600)
        if (err or "").strip() and ("flag provided" in err or "unknown flag" in err):
            rc, out, err = sh([str(DNSX), "-d", d, "-w", str(use_wl), "-silent"], timeout=3600)
        warn = ""
        for _ln in (err or "").splitlines():
            if "failed to resolve" in _ln:
                warn = _ln.strip()
                break
        if warn:
            log(task, "dnsx 漏报风险 %s: %s（本轮该域可能有子域未解出；BRUTE_RETRY 现为 %s，"
                      "2026-09-25 实测 retry=2 每轮约丢 0.14%% 已知子域，retry=3 归零）" % (d, warn, retry))
        if not out and (err or "").strip():
'''


def main():
    if not TARGET.exists():
        print("[err] 找不到 %s" % TARGET)
        return 2

    src = TARGET.read_text(encoding="utf-8")

    if MARKER in src:
        print("[ok] 已是目标状态（源码已含 %s），跳过 A/B 两处改动" % MARKER)
    else:
        for name, old in (("A", OLD_1), ("B", OLD_2)):
            if old not in src:
                print("[err] 改动 %s 的锚点未命中 —— 源码与补丁预期不一致，拒绝改动（原文件未动）" % name)
                return 2
        out = src.replace(OLD_1, NEW_1, 1).replace(OLD_2, NEW_2, 1)
        if out.count("-retry") < 1 or out.count(MARKER) < 2:
            print("[err] 替换结果自检不通过（-retry 或 %s 计数异常），拒绝改动" % MARKER)
            return 2

        if DRY:
            print("[dry-run] 两处改动锚点均命中，编译与替换未执行")
        else:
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

            # 保持原属主/权限（os.replace 会让新文件归当前 euid）
            try:
                owner = pathlib.Path(ENV_FILE).stat()
                os.chown(str(TARGET), owner.st_uid, owner.st_gid)
            except Exception as exc:
                print("[warn] chown 失败（不影响读取）：%s" % exc)
            os.chmod(str(TARGET), st.st_mode & 0o777)
            try:
                os.unlink(str(tmp) + ".pyc")
            except OSError:
                pass
            print("[ok] pipeline.py 已更新")

    # .env：仅追加，不重写（避免动到 scout 属主/权限）；已有键则跳过
    if ENV_FILE.exists():
        content = ENV_FILE.read_text(encoding="utf-8", errors="ignore")
        if "BRUTE_RETRY" in content:
            print("[ok] .env 已含 BRUTE_RETRY，跳过")
        elif DRY:
            print("[dry-run] 将在 .env 追加 BRUTE_RETRY=3")
        else:
            prefix = "" if (not content or content.endswith("\n")) else "\n"
            with open(str(ENV_FILE), "a", encoding="utf-8") as fh:
                fh.write(prefix + "\n# 2026-09-25: 主动枚举重试次数（2→3，实测漏报 0.14%→0，耗时 +21%）\nBRUTE_RETRY=3\n")
            print("[ok] .env 已追加 BRUTE_RETRY=3")
    else:
        print("[warn] 未找到 %s，仅依赖代码内默认值 3" % ENV_FILE)

    print("")
    print("生效方式：pipeline.py 每次启动时重新加载 → 下一轮 full 生效（不影响已在跑的轮次）")
    print("冒烟：sudo -u scout env SCOUT_HOME=%s python3 -c "
          "\"import sys;sys.path.insert(0,'%s');import pipeline;"
          "print(pipeline.env_int('BRUTE_RETRY',3));print(pipeline.read_brute_list('__nope__'))\""
          % (SCOUT_HOME, SCOUT_HOME))
    print("回滚：sudo cp %s %s" % (BAK, TARGET))
    return 0


if __name__ == "__main__":
    sys.exit(main())
