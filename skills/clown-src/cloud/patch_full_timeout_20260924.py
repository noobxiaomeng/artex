#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""幂等补丁：src-scout-full 超时 12600 -> 28800（8h）  [2026-09-24]

事项：full 每日 02:40 全量（light + crt.sh 证书源）跑不完 —— 02:44 起跑、
      06:14 被 TimeoutStartSec=12600 正点掐断（Result: timeout / signal=TERM）。
      根因：12600 是 2026-09-16 建 drop-in 时按旧负载定的；09-21 加了证书源
      （重试 2 / 退避 5s·15s，crt.sh 502 高发）与 subfinder -all 后负载已超窗口。
      新值 28800 = 8h，约为被杀时长 2.3 倍，仍是有界超时（防真挂死占住 flock
      阻断后续所有轮次）；02:40 起跑最晚 10:40 收工，只挡 06:20 一轮 light
      （full 本身含 light 口径，可接受）。

用法：sudo python3 patch_full_timeout_20260924.py        （可重复跑，幂等）
回滚：sudo cp /opt/src-scout/state/backup/timeout-full.conf.bak-fulltimeout-20260924 \
      /etc/systemd/system/src-scout-full.service.d/timeout.conf && sudo systemctl daemon-reload

范围：只动 systemd drop-in，**不改 pipeline.py**（两侧 md5 无需同步）。
若 8h 仍超时，下一步是 pipeline 断点续跑（代码改动，需另行授权）。

v2（2026-09-24 同日）：云上 python3 = 3.6，subprocess.run(capture_output=)
  是 3.7+ 参数 —— v1 写文件成功但 daemon-reload 起崩。改为 stdout/stderr=PIPE
  + universal_newlines，兼容 3.6；并清理一处冗余三元。
"""
import pathlib
import shutil
import subprocess
import sys

DROPIN = pathlib.Path("/etc/systemd/system/src-scout-full.service.d/timeout.conf")
BACKUP = pathlib.Path("/opt/src-scout/state/backup/timeout-full.conf.bak-fulltimeout-20260924")
PIPELINE = pathlib.Path("/opt/src-scout/pipeline.py")
WANT = "28800"
KEY = "TimeoutStartSec="


def sh(*cmd):
    print("+", " ".join(cmd))
    r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       universal_newlines=True)  # 兼容 py3.6（云上无 capture_output）
    if r.stdout.strip():
        print(r.stdout.strip())
    if r.returncode != 0 and r.stderr.strip():
        print(r.stderr.strip())
    return r


# 1) 备份（只备一次，保住原始 12600 版本）
BACKUP.parent.mkdir(parents=True, exist_ok=True)
if DROPIN.exists() and not BACKUP.exists():
    shutil.copy2(DROPIN, BACKUP)
    print(f"[bak] {DROPIN} -> {BACKUP}")
else:
    print(f"[bak] 跳过（备份已存在或 drop-in 缺失）：{BACKUP}")

# 2) 幂等写入：保留其它行，只改/补 TimeoutStartSec
cur = DROPIN.read_text(encoding="utf-8") if DROPIN.exists() else "[Service]\n"
lines, seen = [], False
for ln in cur.splitlines():
    if ln.strip().startswith(KEY):
        lines.append(KEY + WANT)
        seen = True
    else:
        lines.append(ln)
if not seen:
    if not any(l.strip() == "[Service]" for l in lines):
        lines.insert(0, "[Service]")
    lines.append(KEY + WANT)
new = "\n".join(lines) + "\n"

if DROPIN.exists() and cur == new:
    print(f"[ok] 已是目标值 {KEY}{WANT}，无需改动（幂等）")
else:
    DROPIN.parent.mkdir(parents=True, exist_ok=True)
    DROPIN.write_text(new, encoding="utf-8")
    print(f"[set] {DROPIN} <- {KEY}{WANT}")
    print("[set] 内容如下：")
    print(new.rstrip())

# 3) 生效 + 校验
sh("systemctl", "daemon-reload")
r = sh("systemctl", "show", "src-scout-full.service",
       "-p", "TimeoutStartUSec", "-p", "TimeoutStopUSec")
out = (r.stdout or "").replace(" ", "")
ok = ("TimeoutStartUSec=8h" in (r.stdout or "")) or (f"TimeoutStartUSec={WANT}" in out) \
    or (f"TimeoutStartUSec={WANT}s" in out)
print("[verify]", "PASS（生效 8h）" if ok else "FAIL（生效值不含 8h/28800，请人工核对）")

# 4) pipeline.py 未动证明（两侧 md5 应一致：7bbd30776b0780b5f7124116206bc444）
sh("md5sum", str(PIPELINE))

sys.exit(0 if ok else 1)
