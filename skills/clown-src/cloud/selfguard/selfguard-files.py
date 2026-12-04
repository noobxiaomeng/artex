#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selfguard-files.py — 站点目录「新增 / 变更 / 消失」文件监控（Python 3.6.8 兼容）。

用途
    监控 SELFGUARD_WEBROOT（例如 /www/wwwroot/your-server.example.com）下符合扩展名规则的文件，
    作为「后门、被挂马、被改配置」的第一信号。只告警，不封禁（封禁交给宝塔面板那套）。

行为
    - 首次运行：只写基线 {SCOUT_HOME}/state/sitefiles.json，不报警。
    - 之后运行：与基线比对，发现变化则写
      {SCOUT_HOME}/outbox/_selfguard/{YYYY-MM-DD}/{HHMM}.md，
      并调用 pipeline.notify("selfguard", 摘要)；pipeline 不存在或没配 webhook 也不会崩。
    - 对站点永远只读：只 stat / 读文件算 sha256，绝不写入、修改、移动、删除站点内文件。

配置（{SCOUT_HOME}/.env，SCOUT_HOME 默认 /opt/src-scout；非空的进程环境变量优先，.env 只补缺）
    SELFGUARD_WEBROOT=/www/wwwroot/your-server.example.com   # 必填，无默认值；不填 / 目录不存在 → 打印原因并退出 0
                                             # （软失败：不刷 failed unit；纯侦察场景不启用本 timer 即可）
    SELFGUARD_EXTS=php,phtml,htaccess,js              # 可选，默认即这串；
                                                      # .htaccess 这类无后缀文件按去掉
                                                      # 前导点的名字（htaccess）匹配
    SELFGUARD_EXCLUDE=cache,uploads,.git,node_modules,upgrade,backup,tmp,logs
                                                      # 可选，相对路径任意一段命中即跳过

退出码
    0 = 正常，以及「未配置 SELFGUARD_WEBROOT / 该目录不存在」两类软失败（原因写在 stderr 与日志里）
    1 = 真错误：基线写失败、outbox 写失败等

用法
    python3 selfguard-files.py                                   # 正常跑（timer 每小时触发）
    python3 selfguard-files.py --dry-run                         # 只看结果，不写任何文件
    python3 selfguard-files.py --dry-run --webroot /www/wwwroot/your-server.example.com
    python3 selfguard-files.py --max-report 20                   # 每类最多列 20 条（默认 50）

大文件策略
    单个文件超过 5MB 时不算 sha256（避免拖慢），只记 size/mtime；
    这类文件的「变更」判定退化为 size/mtime 比对。
"""

import argparse
import hashlib
import json
import os
import re
import stat
import sys
import time

SCOUT_HOME = os.environ.get("SCOUT_HOME", "/opt/src-scout")
ENV_PATH = os.path.join(SCOUT_HOME, ".env")
STATE_PATH = os.path.join(SCOUT_HOME, "state", "sitefiles.json")
OUTBOX_DIR = os.path.join(SCOUT_HOME, "outbox", "_selfguard")
LOG_DIR = os.path.join(SCOUT_HOME, "logs")

MAX_HASH_SIZE = 5 * 1024 * 1024   # 5MB：超过只记 size/mtime，不算 sha256
HASH_BLOCK = 1024 * 1024

DEFAULT_EXTS = "php,phtml,htaccess,js"
DEFAULT_EXCLUDE = "cache,uploads,.git,node_modules,upgrade,backup,tmp,logs"

LOG_FILE = None   # 正常模式打开的日志句柄；--dry-run 下保持 None（不落盘）


def _write(stream, text):
    """写 stdout/stderr；LANG=C 等 ascii 环境下退化为替换字符，绝不因输出编码而崩。"""
    try:
        stream.write(text)
    except UnicodeEncodeError:
        stream.write(text.encode("ascii", "replace").decode("ascii"))


def log(message):
    """带 [YYYY-MM-DD HH:MM:SS] 前缀：stdout（进 journal）+ 当天日志文件。"""
    line = "[{0}] {1}".format(time.strftime("%Y-%m-%d %H:%M:%S"), message)
    _write(sys.stdout, line + "\n")
    if LOG_FILE is not None:
        try:
            LOG_FILE.write(line + "\n")
            LOG_FILE.flush()
        except (OSError, IOError):
            pass


def fail(message):
    """致命/重要错误：stderr + 日志文件（若有），不走 stdout 以免和正常输出混淆。"""
    _write(sys.stderr, message + "\n")
    if LOG_FILE is not None:
        try:
            LOG_FILE.write("[{0}] {1}\n".format(time.strftime("%Y-%m-%d %H:%M:%S"), message))
            LOG_FILE.flush()
        except (OSError, IOError):
            pass


def parse_env(path):
    """极简 .env 解析：KEY=VALUE，#/; 开头跳过，去掉成对引号，兼容 CRLF、丢弃行内注释。

    与另两个 selfguard 脚本、pipeline.py、mailcode.py、smscode.py 用同一份实现，
    避免同一个 .env 被不同脚本读出两种结果。读失败按「没有配置」处理，不抛异常。
    """
    env = {}
    try:
        fh = open(str(path), "r", encoding="utf-8", errors="replace")
    except (OSError, IOError):
        return env
    with fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if line.startswith("export "):
                line = line[7:].strip()
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            stripped = value.strip()
            if stripped[:1] in ("'", '"'):
                # 引号包起来的值：取引号内的内容，里面的 # 不当注释
                end = stripped.find(stripped[0], 1)
                value = stripped[1:end] if end > 0 else stripped[1:]
            else:
                # 引号外的「空白 + #」之后是行内注释（与 bash source 一致）：
                # `KEY=   # 待确认` 因此得到空串 —— 不能把注释本身当成值
                value = re.split(r"\s+#", value, 1)[0].strip()
            if key:
                env[key] = value
    return env


def load_env():
    """把 {SCOUT_HOME}/.env 合入 os.environ。

    优先规则（全仓库统一）：非空的进程环境变量优先，.env 只补缺；空字符串按「未设置」处理——
    免得 systemd 里写 Environment=KEY= 这类占位把 .env 里的值静默废掉。配置一律从 os.environ 读。
    """
    for key, value in parse_env(ENV_PATH).items():
        if not os.environ.get(key):
            os.environ[key] = value


def _clean_list(text, strip_dot):
    items = []
    for part in text.split(","):
        part = part.strip()
        if strip_dot:
            part = part.lstrip(".")
        part = part.lower()
        if part:
            items.append(part)
    return items


def split_list(value, default, strip_dot=False):
    """逗号分隔列表；空值/全无效值回落到默认。"""
    items = _clean_list((value or "").strip(), strip_dot)
    if not items:
        items = _clean_list(default, strip_dot)
    return items


def file_ext(name):
    """返回小写扩展名；.htaccess 这类文件返回去掉前导点后的名字（htaccess）。"""
    base = name.lower()
    if base.startswith("."):
        base = base[1:]
    if "." not in base:
        return base
    return base.rsplit(".", 1)[1]


def is_excluded(rel_path, excludes):
    """相对路径任意一段命中排除词即跳过（大小写不敏感）。"""
    for part in rel_path.replace("\\", "/").split("/"):
        if part.lower() in excludes:
            return True
    return False


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(HASH_BLOCK)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def scan_tree(webroot, exts, excludes):
    """只读遍历 webroot；返回 (files, skipped)，files 为 {相对路径: {sha256,size,mtime}}。"""
    files = {}
    skipped = []

    def on_error(err):
        skipped.append(str(err))

    for dirpath, dirnames, filenames in os.walk(webroot, onerror=on_error):
        rel_dir = os.path.relpath(dirpath, webroot)
        if rel_dir == os.curdir:
            rel_dir = ""
        # 原地裁剪，排除目录不往下走
        dirnames[:] = sorted(d for d in dirnames if d.lower() not in excludes)
        for name in filenames:
            rel_path = name if rel_dir == "" else rel_dir + "/" + name
            if is_excluded(rel_path, excludes):
                continue
            if file_ext(name) not in exts:
                continue
            full_path = os.path.join(dirpath, name)
            try:
                st = os.stat(full_path)
            except OSError as exc:
                skipped.append("{0} ({1})".format(full_path, exc))
                continue
            if not stat.S_ISREG(st.st_mode):
                continue   # 设备/FIFO/套接字等一律不碰，避免读阻塞
            entry = {"sha256": "", "size": int(st.st_size), "mtime": int(st.st_mtime)}
            if st.st_size <= MAX_HASH_SIZE:
                try:
                    entry["sha256"] = sha256_file(full_path)
                except (OSError, IOError) as exc:
                    skipped.append("{0} ({1})".format(full_path, exc))
                    # 读失败就退化为 size/mtime 比对
            files[rel_path] = entry
    return files, skipped


def entry_changed(old_entry, new_entry):
    old_sha = old_entry.get("sha256") or ""
    new_sha = new_entry.get("sha256") or ""
    if old_sha and new_sha:
        return old_sha != new_sha
    # 大文件（>5MB）或读失败没有 sha256 时，退化为 size/mtime 比对
    return (old_entry.get("size") != new_entry.get("size")
            or old_entry.get("mtime") != new_entry.get("mtime"))


def compare(old_files, new_files):
    """返回 (added, changed, removed)，均为排序后的相对路径列表。"""
    added = sorted(set(new_files) - set(old_files))
    removed = sorted(set(old_files) - set(new_files))
    changed = []
    for rel_path in sorted(set(old_files) & set(new_files)):
        if entry_changed(old_files[rel_path], new_files[rel_path]):
            changed.append(rel_path)
    return added, changed, removed


def load_baseline():
    """返回基线 dict；文件不存在或损坏返回 None（按首次运行处理）。"""
    if not os.path.isfile(STATE_PATH):
        return None
    try:
        with open(STATE_PATH, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
    except (OSError, IOError, ValueError) as exc:
        log("警告：基线读取失败，按首次运行处理：{0}".format(exc))
        return None
    if not isinstance(data, dict):
        log("警告：基线格式异常，按首次运行处理：{0}".format(STATE_PATH))
        return None
    return data


def save_baseline(files):
    parent = os.path.dirname(STATE_PATH)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = STATE_PATH + ".tmp"
    with open(tmp_path, "w", encoding="utf-8", errors="replace", newline="\n") as fh:
        json.dump(files, fh, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        fh.write("\n")
    os.replace(tmp_path, STATE_PATH)


def render_section(title, rel_paths, sizes, max_report):
    lines = ["## {0} ({1})".format(title, len(rel_paths)), ""]
    if not rel_paths:
        lines.append("（无）")
        lines.append("")
        return lines
    shown = rel_paths[:max_report] if max_report > 0 else []
    for rel_path in shown:
        size = sizes.get(rel_path)
        if size in (None, ""):
            size = "?"
        lines.append("- {0} ({1} B)".format(rel_path, size))
    remaining = len(rel_paths) - len(shown)
    if remaining > 0:
        lines.append("- 还有 {0} 条".format(remaining))
    lines.append("")
    return lines


def build_report(now_struct, webroot, total, added, changed, removed, sizes, max_report):
    lines = [
        "# selfguard 文件变更报告",
        "",
        "- 时间：{0}".format(time.strftime("%Y-%m-%d %H:%M:%S", now_struct)),
        "- 监控目录：{0}".format(webroot),
        "- 本次命中文件数：{0}".format(total),
        "- 汇总：新增 {0} / 变更 {1} / 消失 {2}".format(len(added), len(changed), len(removed)),
        "",
    ]
    lines.extend(render_section("新增", added, sizes, max_report))
    lines.extend(render_section("变更", changed, sizes, max_report))
    lines.extend(render_section("消失", removed, sizes, max_report))
    return "\n".join(lines) + "\n"


def write_outbox(now_struct, report_text):
    out_dir = os.path.join(OUTBOX_DIR, time.strftime("%Y-%m-%d", now_struct))
    os.makedirs(out_dir, exist_ok=True)
    stamp = time.strftime("%H%M", now_struct)
    path = os.path.join(out_dir, stamp + ".md")
    if os.path.exists(path):
        # 同一分钟重复跑（手动触发等）时加秒数后缀，避免覆盖
        path = os.path.join(out_dir, stamp + "-" + time.strftime("%S", now_struct) + ".md")
    with open(path, "w", encoding="utf-8", errors="replace", newline="\n") as fh:
        fh.write(report_text)
    return path


def notify(summary):
    """调用 SCOUT_HOME 下 pipeline.notify("selfguard", 摘要)；失败/缺失一律忽略。"""
    try:
        sys.path.insert(0, str(SCOUT_HOME))
        import pipeline
        if hasattr(pipeline, "load_env"):
            pipeline.load_env()
        pipeline.notify("selfguard", summary)
        return True
    except Exception as exc:
        log("提示：pipeline.notify 不可用或失败，已跳过（outbox 报告不受影响）：{0}".format(exc))
        return False


def build_parser():
    parser = argparse.ArgumentParser(
        description="selfguard：站点目录新增/变更/消失文件监控（只读，Python 3.6+）")
    parser.add_argument("--dry-run", action="store_true",
                        help="只打印结果：不写 state/outbox、不发通知、不落日志")
    parser.add_argument("--webroot", default="",
                        help="覆盖 .env 里的 SELFGUARD_WEBROOT（建议配合 --dry-run 安全试跑）")
    parser.add_argument("--max-report", type=int, default=50,
                        help="报告里每类最多列出多少条，默认 50，超出显示「还有 N 条」")
    return parser



def acquire_overlap_lock(name):
    """P0-9 重叠锁：非阻塞 flock。拿不到 = 上一轮还没跑完 → 本轮直接跳过（不排队）。

    返回持锁句柄（进程存活期间保持）；拿不到返回 None。fcntl 延迟导入——
    本脚本只部署在云上 Linux，但 Windows 下被 import 做单元测试时不能炸（放行空对象）。
    """
    try:
        import fcntl
    except ImportError:
        return object()
    lock_path = os.path.join(SCOUT_HOME, ".%s.lock" % name)
    try:
        fh = open(lock_path, "a")
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except (OSError, IOError):
        return None

def main(argv):
    global LOG_FILE
    args = build_parser().parse_args(argv)

    _lock = acquire_overlap_lock("selfguard-files")
    if _lock is None:
        _write(sys.stderr, "[skip] 上一轮 selfguard-files 未结束，本轮跳过\n")
        return 0

    load_env()
    configured_root = (os.environ.get("SELFGUARD_WEBROOT") or "").strip()
    webroot = (args.webroot or "").strip() or configured_root

    if not webroot:
        # 软失败：未配置就安静退出（退出码 0），避免被手动启用的 timer 每轮刷一个 failed unit
        fail("跳过（软失败，退出码 0）：未配置 SELFGUARD_WEBROOT，本脚本没有可监控的目录。")
        fail("  纯侦察场景（服务器上没有自己的站点）属正常：本 timer 不应启用，可执行")
        fail("      systemctl disable --now src-scout-selfguard.timer")
        fail("  要启用：在 {0} 里写入（示例）".format(ENV_PATH))
        fail("      SELFGUARD_WEBROOT=/www/wwwroot/your-server.example.com")
        fail("  临时试跑：--webroot /www/wwwroot/你的域名（建议配合 --dry-run）。")
        return 0

    webroot = os.path.normpath(os.path.abspath(webroot))
    if not os.path.isdir(webroot):
        # 软失败：路径不存在多为「站点已下线 / .env 写错 / 挂载未就绪」，同样退出 0（原因写清楚）
        fail("跳过（软失败，退出码 0）：SELFGUARD_WEBROOT 指向的目录不存在或不是目录：{0}".format(webroot))
        fail("  常见原因：站点已下线 / .env 里的路径写错 / 挂载还没就绪。")
        fail("  确认不再监控该站点可停用本 timer：systemctl disable --now src-scout-selfguard.timer")
        return 0

    override_warning = ""
    if args.webroot and configured_root:
        if os.path.normpath(os.path.abspath(configured_root)) != webroot:
            override_warning = (
                "注意：--webroot 覆盖了配置值（配置={0} / 本次={1}）；"
                "非 --dry-run 时基线会被本次目录覆盖！".format(configured_root, webroot))
    elif args.webroot and not configured_root:
        override_warning = "注意：未读到 SELFGUARD_WEBROOT，本次完全依赖 --webroot；建议先 --dry-run。"

    if not args.dry_run:
        try:
            os.makedirs(LOG_DIR, exist_ok=True)
            log_name = "selfguard-{0}.log".format(time.strftime("%Y%m%d"))
            LOG_FILE = open(os.path.join(LOG_DIR, log_name), "a",
                            encoding="utf-8", errors="replace", newline="\n")
        except (OSError, IOError) as exc:
            _write(sys.stderr, "警告：日志文件打不开（{0}），本次只输出到 stdout\n".format(exc))

    if not os.path.isfile(ENV_PATH):
        log("提示：未找到 {0}，使用默认扩展名/排除规则（可用 --webroot 指定目录）。".format(ENV_PATH))
    if override_warning:
        log(override_warning)

    exts = split_list(os.environ.get("SELFGUARD_EXTS"), DEFAULT_EXTS, strip_dot=True)
    excludes = split_list(os.environ.get("SELFGUARD_EXCLUDE"), DEFAULT_EXCLUDE)

    started = time.localtime()
    log("开始扫描：{0}".format(webroot))
    log("扩展名规则：{0}".format(",".join(exts)))
    log("排除段：{0}".format(",".join(excludes)))

    current, skipped = scan_tree(webroot, exts, excludes)
    log("扫描完成：命中 {0} 个文件；跳过/读失败 {1} 条".format(len(current), len(skipped)))
    for item in skipped[:10]:
        log("  - 跳过：{0}".format(item))

    baseline = load_baseline()
    if baseline is None:
        if args.dry_run:
            log("首次运行（无基线）：--dry-run 下只提示，不写基线。")
        else:
            try:
                save_baseline(current)
            except (OSError, IOError) as exc:
                fail("错误：基线写入失败：{0}".format(exc))
                return 1
            log("首次运行：已建立基线 {0}（{1} 个文件），不报警。".format(STATE_PATH, len(current)))
        return 0

    added, changed, removed = compare(baseline, current)
    if not added and not changed and not removed:
        log("未发现变化。")
        return 0

    sizes = {}
    for rel_path in added + changed:
        sizes[rel_path] = current[rel_path].get("size", "")
    for rel_path in removed:
        sizes[rel_path] = (baseline.get(rel_path) or {}).get("size", "")

    report_text = build_report(started, webroot, len(current), added, changed, removed,
                               sizes, args.max_report)

    _write(sys.stdout, report_text)
    try:
        sys.stdout.flush()
    except (OSError, IOError, ValueError):
        pass

    log("发现变化：新增 {0} / 变更 {1} / 消失 {2}".format(len(added), len(changed), len(removed)))

    if args.dry_run:
        log("--dry-run：不写 outbox、不更新基线、不发通知。")
        return 0

    try:
        report_path = write_outbox(started, report_text)
    except (OSError, IOError) as exc:
        fail("错误：outbox 报告写入失败：{0}（本次不更新基线，下次会重新报告）".format(exc))
        return 1
    log("报告已写入：{0}".format(report_path))

    try:
        save_baseline(current)
    except (OSError, IOError) as exc:
        fail("警告：基线更新失败：{0}（下次会重复报告本次变化）".format(exc))
        return 1
    log("基线已更新：{0}".format(STATE_PATH))

    summary = "新增 {0} / 变更 {1} / 消失 {2}（{3}）".format(
        len(added), len(changed), len(removed), webroot)
    notify(summary)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
