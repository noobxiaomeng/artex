package server

import (
	"fmt"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// newTestManager 是所有「真的连隔离库」的 server 测试的统一入口。
//
// 它替测试做三件事，顺序不能换：
//  1. dbtest.DSN(t)：测试只认 ARTEX_PG_DSN，库名不是 artex_test 就直接失败、不回退
//     config.json（这正是「把 ARTEX_PG_DSN 指向生产 artex 再裸调 NewManager」那条回退
//     的测试期门）。
//  2. NewManager(dir, "")：失败即 Fatal，不许「连不上就跳过」。
//  3. 核验 NewManager 真连上的库就是 artex_test（current_database()）。NewManager 走
//     的是 db.DSN() → db.Open()，后者不核对库名；只钉住环境变量文本还不够，夹具必须
//     证明实际会话落在隔离库上。
//
// dir 由调用方给（通常是 t.TempDir()）：数据目录属于用例的所有权，不做默认值。
// 关库由 cleanup 负责（后进先出 → 删行的 Cleanup 先跑，关库最后跑），调用方不必再
// 自己登记 Close。
func newTestManager(t *testing.T, dir string) *Manager {
	t.Helper()
	dbtest.DSN(t)
	m, err := NewManager(dir, "")
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = m.Close() })
	dbtest.AssertCurrentDatabase(t, m.pg)
	return m
}

// assertIsolatedPostgres 核验一个 fixture 自己开的池（db.Open(…)、NewManager 等）
// 真的连在 artex_test 上。测试进程把 ARTEX_PG_DSN 指向生产库时，这一步会先红。
func assertIsolatedPostgres(t *testing.T, pg *db.DB) {
	t.Helper()
	if pg == nil {
		t.Fatal("postgres unavailable (nil pool)")
	}
	dbtest.AssertCurrentDatabase(t, pg)
}

// clampRestoreBoundary 把「走 server.New 的用例」的启动全量恢复夹到本用例自己的任务上。
//
// 为什么必须夹：server.New → restoreTaskRuntimes（server/server.go:350）会对隔离库里
// 每一条行跑 LoadExisting（全表）、ResetRunningIntents（把别家残留 running 意图改回
// open）、再给每条非终态任务起 planner/worker/deadline 循环。隔离库是共享的、带着
// 上千条别家任务，于是每次构造 Server 都会把它们装进 Manager、改写它们的意图、替它们
// 起循环——引擎槽位解析失败时还会 emitActivity 把「模型不可用…」写进别家任务的图
// （server/engine.go 的 reportSlotAvailability）。这就是「全量恢复不拿共享隔离库里的
// 无关任务做实验」那条登记项没收口的地方。
//
// 夹法：在 New 之前就把库里「不属于本用例」的任务按终态/已暂停/未排队的展示态塞进
// Manager 内存（LoadExisting 只装「不在 Manager 里」的行，manager.go:1431-1433；两个
// 恢复循环和 reconcileConcurrency 都跳过终态任务；scheduler 按 id 从 Manager 取，取到
// 的也是这份视图）。预置只活在内存里，一个字节都不写库；本用例结束时把预置的任务连同
// 引擎状态一起摘掉。
//
// owned 是本用例自己建/拥有的任务 id（可为空）。空时不预置任何行——调用方在 New 之前
// 还没建任务，夹具只负责挡住别家任务。清理一律只删本用例自己数据：这里从不删库里的行。
func clampRestoreBoundary(t *testing.T, m *Manager, owned ...string) {
	t.Helper()
	ownedSet := map[string]bool{}
	for _, id := range owned {
		ownedSet[id] = true
	}
	rows, err := m.pg.ListTasks()
	if err != nil {
		t.Fatalf("列出库内任务以夹住启动恢复边界: %v", err)
	}
	seeded := []string{}
	m.mu.Lock()
	for _, row := range rows {
		id := strconv.FormatInt(row.ID, 10)
		if ownedSet[id] {
			continue
		}
		if _, ok := m.tasks[id]; ok {
			continue
		}
		// 只改内存副本的展示态：终态 + 已暂停 + 未排队 → 恢复路径与第二循环都不会碰它。
		row.Status = "done"
		row.Paused = true
		row.Queued = false
		m.tasks[id] = taskFromPG(row, m.pg.Exploration(row.ExplorationID), m.interceptor, m.pg, m.scopeSource())
		seeded = append(seeded, id)
	}
	m.mu.Unlock()
	t.Cleanup(func() {
		m.mu.Lock()
		for _, id := range seeded {
			delete(m.tasks, id)
		}
		m.mu.Unlock()
	})
}

// settingsRestore 按「键是否存在」还原一组全局设置，而不是按「读到的现值」。
//
// 只写回现值会把库里的污染值原样再提交一次：键本来不存在（应用走内置默认）时，
// SetSetting 会凭空留下这一行；键已存在且是别处留下的脏值时，写回等于承认它。
// 正确形态与本仓库既有的 preserveEgressProbeSetting / restoreConcurrencySetting 一致：
// 开始时存在就写回旧值，不存在就 DELETE，让库回到「没设过」。
//
// 用法：snapshot := captureSettings(t, pg, keys...); 改设置; defer snapshot.restore(t)
// 或 t.Cleanup(snapshot.restore)。快照必须在改设置之前取。
//
// 快照还把「测试自己留下的探针残留」当作「没设过」处理，判据只有一份：
// dbtest.IsTestLeftoverSetting（internal/dbtest/residue.go）。目前唯一认的残留是
// intercept_enabled_tools 的值整个都是 mcp__deferredprobe__ 探针名（server/
// deferred_guard_test.go 的 deferredProbe*）——上一轮用例跑完没清掉时，库里的键就
// 只剩探针名，应用永远走这份白名单。这种键在快照时被清掉、记为 absent，restore 再按
// absent 走 DELETE，应用随之回到 intercept/intercept.go 的内置默认集合。
// 判据只认这个键、这个前缀、且数组每项都满足：管理员的自定义工具配置（哪怕也是
// mcp__*）原样保留，其余键的还原语义不变。
func captureSettings(t *testing.T, pg *db.DB, keys ...string) settingsSnapshot {
	t.Helper()
	snap := settingsSnapshot{pg: pg, keys: keys}
	for _, key := range keys {
		old, had, err := pg.GetSetting(key)
		if err != nil {
			t.Fatalf("读取设置 %s 以做还原快照: %v", key, err)
		}
		if had && dbtest.IsTestLeftoverSetting(key, old) {
			// 已存在的探针残留不是「旧配置」：经受控 fixture 清掉（它自己复读核验真的删掉了），
			// 记为 absent，让 restore 走 DELETE。用例随后若再写这个键，restore 同样把它删回
			// 「没设过」。
			cleared, cerr := dbtest.ClearTestLeftoverSetting(t, pg, key)
			if cerr != nil {
				t.Fatalf("清理设置 %s 的测试残留: %v", key, cerr)
			}
			if !cleared {
				t.Fatalf("设置 %s 读时判为测试残留，清理时却又没删（判据不一致）: %q", key, old)
			}
			had = false
		}
		if had {
			snap.existed = append(snap.existed, key)
			snap.values = append(snap.values, old)
		} else {
			snap.absent = append(snap.absent, key)
		}
	}
	return snap
}

type settingsSnapshot struct {
	pg      *db.DB
	keys    []string
	existed []string
	values  []string
	absent  []string
}

// restore 把设置还原到快照时的状态：原来存在的写回旧值，原来不存在的 DELETE。
func (s settingsSnapshot) restore(t *testing.T) {
	t.Helper()
	for i, key := range s.existed {
		if err := s.pg.SetSetting(key, s.values[i]); err != nil {
			t.Errorf("还原设置 %s: %v", key, err)
		}
	}
	for _, key := range s.absent {
		if _, err := s.pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Errorf("删除测试期间新写入的设置 %s: %v", key, err)
		}
	}
}

// TestCaptureSettingsRestoresAbsenceNotValue 钉住 captureSettings/restore 的判别力：
// 一个「开始时不存在」的键，测试期间被写入，restore 之后必须重新不存在（DELETE），
// 而不是被写回某个值。若 restore 退化成「按现值写回」（旧写法），这里会红——它会留下
// 一行 settings(key=…) 而不是把键删掉。这就是「全局设置还原按存在性、不按现值」的机器门。
//
// 键名带随机后缀避免与真实设置冲突；用例前后都把该键删干净，无论断言成败都不留行。
func TestCaptureSettingsRestoresAbsenceNotValue(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	key := fmt.Sprintf("test.settings_snapshot.absence.%d", time.Now().UnixNano())
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		t.Fatalf("清理测试键前置: %v", err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key) })

	// 开始时不存在 → 快照应把该键记为 absent。
	snap := captureSettings(t, m.pg, key)
	if err := m.pg.SetSetting(key, "polluted-value"); err != nil {
		t.Fatalf("测试期间写入设置: %v", err)
	}
	snap.restore(t)

	got, had, err := m.pg.GetSetting(key)
	if err != nil {
		t.Fatalf("还原后读设置: %v", err)
	}
	if had {
		t.Fatalf("开始时不存在的键在 restore 之后仍然存在（值=%q）：还原是按现值写回而不是按存在性删除", got)
	}
}
