# -*- coding: utf-8 -*-
"""src-scout pipeline.py B 方案补丁（2026-09-20，老大拍板）：host diff 改以 history.db 为准。

背景（09-20 排查「疑似泛解析复发」的实际结论：不是泛解析，是 diff 基线被冲）：
- save_state 无差别覆盖 state/last/{任务}.json，light（每天 3~4 轮、只被动枚举）会把
  full 的基线冲成被动-only 快照 → 每轮 full 虚报 新增 677~802 / 主动枚举新增 838~994；
- 「消失 200」也是同一污染（light 基线里探过、本轮没探到的）。

改动：
1. hosts 表加列 last_full（最近一次 full 模式探活日；幂等 ALTER，旧库自动迁移）。
   gone 只认 last_full，light 被动源的抖动不再搅浑 full 视角的存活集。
2. 新增 diff_from_db(conn, task, cur, mode)：
   - 新增 = hosts 表无此 host（first_seen 由 db_upsert_hosts 落库时定）
   - 变化 = 与库中最近一次探测值比对 status/title/hash/tech
     （库内 tech 是 ", ".join 串，还原成 list 再比，否则全体 host 因 list != str 误报变化）
   - 消失 = 仅 full：上次 full 运行日（runs 表）有 last_full、本轮未出现；light 不产 gone
3. run_task：diff 块改调 diff_from_db；db_upsert_hosts 传 mode；brute_new 收窄为
   「本轮首次入库」的 brute host（原先每轮 full 把全部存活 brute host 都当新增推送，
   即「主动枚举新增 800+」洪水的本体）。
4. 收尾回填：用今晚 full 的快照（state/last/{任务}.json 即最近一次 full 的存活集）
   把 last_full 回填为该快照日期，让明天 02:43 的 full 立即有精确 gone，无空窗。
5. load_state/save_state 与快照文件原样保留（只写不读，兼容回滚与 cloud_backup.sh）。

验证：
- python3 -m py_compile /opt/src-scout/pipeline.py（补丁内自检）
- python3 /opt/src-scout/pipeline.py --task 自站冒烟 --mode light --no-notify（1 host 实跑）
- 下一轮 full 后看 runs 表：new_hosts/brute_new 应从 800+ 掉到正常水位

回滚：cp /opt/src-scout/pipeline.py.bak-20260920 /opt/src-scout/pipeline.py
用远端 python3 执行：python3 patch_db_diff_20260920.py
"""
import json
import pathlib
import py_compile
import shutil
import sqlite3

P = pathlib.Path("/opt/src-scout/pipeline.py")
BAK = pathlib.Path("/opt/src-scout/pipeline.py.bak-20260920")

if "diff_from_db" in P.read_text(encoding="utf-8"):
    raise SystemExit("已打过本补丁（检测到 diff_from_db），退出")

src = P.read_text(encoding="utf-8")
shutil.copy2(P, BAK)


def lf(s):
    return s.replace("\r\n", "\n")


# ---- 1) db_connect：hosts 表幂等加列 last_full ----
OLD_CONN = """    conn.commit()
    return conn"""
NEW_CONN = """    try:
        conn.execute("ALTER TABLE hosts ADD COLUMN last_full TEXT")
        conn.commit()
    except sqlite3.OperationalError:
        pass  # 列已存在（幂等重跑）
    conn.commit()
    return conn"""
assert src.count(OLD_CONN) == 1, "db_connect 收尾锚点不唯一"
src = src.replace(OLD_CONN, lf(NEW_CONN), 1)

# ---- 2) db_upsert_hosts：接收 mode，full 时刷 last_full ----
OLD_UPSERT = """def db_upsert_hosts(conn, task, records):
    today = now().strftime("%Y-%m-%d")"""
NEW_UPSERT = """def db_upsert_hosts(conn, task, records, mode="light"):
    today = now().strftime("%Y-%m-%d")"""
assert src.count(OLD_UPSERT) == 1, "db_upsert_hosts 签名锚点不唯一"
src = src.replace(OLD_UPSERT, lf(NEW_UPSERT), 1)

OLD_UPSERT_TAIL = """                (r.get("url", ""), r.get("status"), r.get("title", ""),
                 ", ".join(r.get("tech") or []), r.get("webserver", ""), r.get("hash", ""),
                 today, task, host))"""
NEW_UPSERT_TAIL = """                (r.get("url", ""), r.get("status"), r.get("title", ""),
                 ", ".join(r.get("tech") or []), r.get("webserver", ""), r.get("hash", ""),
                 today, task, host))
            if mode == "full":
                # last_full = 最近一次 full 模式探活日；gone 判定只认它，
                # light 的被动源抖动不再把 full 视角的存活集搅浑
                conn.execute("UPDATE hosts SET last_full=? WHERE task=? AND host=?",
                             (today, task, host))"""
assert src.count(OLD_UPSERT_TAIL) == 1, "db_upsert_hosts 尾部锚点不唯一"
src = src.replace(OLD_UPSERT_TAIL, lf(NEW_UPSERT_TAIL), 1)

# ---- 3) 新增 diff_from_db（插在 diff_records 之后、http_get 之前）----
FN = '''def diff_from_db(conn, task, cur, mode):
    """B 方案（2026-09-20）：host diff 以 history.db hosts 表为准，快照只写不读（兼容保留）。

    - 新增 = 库中无此 host
    - 变化 = 与库中最近一次探测值比对；库内 tech 是 ", ".join 串，须还原成 list 再比
    - 消失 = 仅 full 模式：上次 full 运行日仍有 last_full、本轮未出现。
      light 只有被动源探测面，对 brute 域判消失全是误报，故 light 不产 gone。
    """
    prev_hosts = {}
    for host, status, title, tech, hsh, last_full in conn.execute(
            "SELECT host, status, title, tech, hash, last_full FROM hosts WHERE task=?",
            (task,)).fetchall():
        prev_hosts[host] = {
            "status": status,
            "title": title,
            "tech": [t.strip() for t in (tech or "").split(",") if t.strip()],
            "hash": hsh or "",
            "last_full": last_full,
        }
    new_hosts, changed = [], []
    for host, rec in sorted(cur.items()):
        old = prev_hosts.get(host)
        if not old:
            new_hosts.append((host, rec))
            continue
        for field in ("status", "title", "hash", "tech"):
            a, b = old.get(field), rec.get(field)
            if a != b:
                changed.append((host, field, a, b))
                break
    gone = []
    if mode == "full":
        row = conn.execute(
            "SELECT date(ts) FROM runs WHERE task=? AND mode='full' ORDER BY ts DESC LIMIT 1",
            (task,)).fetchone()
        if row and row[0]:
            gone = sorted(h for h, v in prev_hosts.items()
                          if v.get("last_full") == row[0] and h not in cur)
    return new_hosts, changed, gone


'''

ANCHOR_FN = "def http_get(url, limit=262144):"
assert src.count(ANCHOR_FN) == 1, "http_get 锚点不唯一"
src = src.replace(ANCHOR_FN, lf(FN) + ANCHOR_FN, 1)

# ---- 4) run_task：换 diff 调用 + brute_new 收窄 + upsert 传 mode ----
# prev = load_state(task) 在 save_state 里还有一处同名行，
# 用唯一的 diff_records 调用点定位整块（含 P0-6 注释与 brute_new 行）做索引手术。
CALL = "new_hosts, changed, gone = diff_records(prev, cur)"
assert src.count(CALL) == 1, "diff_records 调用点不唯一"
BRUTE = "brute_new = [(h, cur[h]) for h in sorted(brute_hosts) if h in cur]"
i_call = src.index(CALL)
i_start = src.rindex("    prev = load_state(task)", 0, i_call)
i_bn = src.index(BRUTE, i_call)
i_end = i_bn + len(BRUTE)
if i_end < len(src) and src[i_end] == "\n":
    i_end += 1
old_block = src[i_start:i_end]
assert "上一轮状态不可用" in old_block, "截取块不含 P0-6 注释，锚点漂移"
NEW_BLOCK = lf("""    # B 方案（2026-09-20）：diff 以 history.db 为准（diff_from_db）；快照照常落盘但不再参与 diff。
    # brute_new 收窄为「本轮首次入库」的 brute host：原先每轮 full 把全部存活 brute host
    # 都当新增推送（主动枚举新增 800+ 洪水，09-20 误报泛解析的根源）。
    new_hosts, changed, gone = diff_from_db(conn, task, cur, mode)
    first_seen_new = {h for h, _ in new_hosts}
    brute_new = [(h, cur[h]) for h in sorted(brute_hosts) if h in cur and h in first_seen_new]
""")
src = src[:i_start] + NEW_BLOCK + src[i_end:]

OLD_CALL_UPSERT = "    db_upsert_hosts(conn, task, cur)\n"
assert src.count(OLD_CALL_UPSERT) == 1, "db_upsert_hosts 调用点不唯一"
src = src.replace(OLD_CALL_UPSERT, "    db_upsert_hosts(conn, task, cur, mode)\n", 1)

P.write_text(src, encoding="utf-8")
py_compile.compile(str(P), doraise=True)
print("patched OK: last_full 列 + diff_from_db + run_task 换基线 + brute_new 收窄")
print("备份: %s" % BAK)

# ---- 5) 回填 last_full：今晚 full 的快照即最近一次 full 的存活集 ----
# 注意：last_full 列的迁移在 pipeline.db_connect() 首跑时才执行，回填前先就地幂等 ALTER
conn = sqlite3.connect("/opt/src-scout/state/history.db")
try:
    conn.execute("ALTER TABLE hosts ADD COLUMN last_full TEXT")
    conn.commit()
except sqlite3.OperationalError:
    pass  # 列已存在
for snap in pathlib.Path("/opt/src-scout/state/last").glob("*.json"):
    if snap.name.endswith(".tmp"):
        continue
    task = snap.stem
    data = json.loads(snap.read_text(encoding="utf-8"))
    day = (data.get("updated") or "")[:10]
    hosts = list((data.get("hosts") or {}).keys())
    if day and hosts:
        conn.executemany("UPDATE hosts SET last_full=? WHERE task=? AND host=?",
                         [(day, task, h) for h in hosts])
        print("回填 last_full=%s：%s（%d host）" % (day, task, len(hosts)))
conn.commit()
conn.close()
print("done")
