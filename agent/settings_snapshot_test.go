package agent

import (
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// settingsSnapshot 让测试按「键是否设过」还原一组全局设置，而不是按「读到的现值」。
//
// 只写回现值会把库里的污染值原样再提交一次：键本来不存在（应用走内置默认）时，
// SetSetting 会凭空留下这一行；键已存在且是别处留下的脏值时，写回等于承认它。
// 正确形态与本仓库既有的 preserveEgressProbeSetting / restoreConcurrencySetting 一致：
// 开始时存在就写回旧值，不存在就 DELETE，让库回到「没设过」。
type settingsSnapshot struct {
	pg      *db.DB
	existed []string
	values  []string
	absent  []string
}

// captureSettings 在改动设置之前取存在性快照。必须用在写设置之前。
//
// 快照同时把「测试自己留下的探针残留」当作「没设过」：判据只有一份，
// dbtest.IsTestLeftoverSetting（internal/dbtest/residue.go），目前只认
// intercept_enabled_tools 的值整个都是 mcp__deferredprobe__ 探针名。上一轮用例跑完
// 没清掉时，库里的键就只剩探针名，按存在性写回等于承认它；清掉并记为 absent 后
// restore 走 DELETE，应用回到 intercept/intercept.go 的内置默认白名单。
// 其余键、其余值（含管理员自定义的 mcp__* 工具）一律按原口径还原。
func captureSettings(t *testing.T, pg *db.DB, keys ...string) settingsSnapshot {
	t.Helper()
	snap := settingsSnapshot{pg: pg}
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

// restoreEnabledToolsKey 按快照（original/had）还原白名单键，不按「读到的现值」。
//
// 这条分支的形状与 server 侧 restoreInterceptEnabledTools 同口径：快照时不存在、
// 或快照本身就是本仓库探针残留，两种情况都不该留「旧配置」——把用例期间写进去的值
// 一起删掉。为什么不能委托给 dbtest.ClearTestLeftoverSetting：它只在**当前值**仍是
// 探针形态时才删；快照是残留、用例又把它改成了自定义/混合配置时，当前值是管理员
// 形态，那个函数判定「不是残留」直接返回 false，什么都不做，用例自己写的配置就永久
// 留在了共享隔离库里，成了下一轮的旧配置。单独成函数是为了让还原结果可被用例断言。
func restoreEnabledToolsKey(t *testing.T, d *db.DB, original string, had bool) error {
	t.Helper()
	const key = "intercept_enabled_tools"
	if had && !dbtest.IsTestLeftoverSetting(key, original) {
		return d.SetSetting(key, original)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		return err
	}
	if _, stillThere, err := d.GetSetting(key); err != nil {
		return err
	} else if stillThere {
		return fmt.Errorf("%s 还原为「没设过」之后仍存在", key)
	}
	return nil
}

// preserveEnabledToolsOriginal 记下白名单键的真实状态，结束时按 restoreEnabledToolsKey
// 还原。快照必须在用例第一次写这个键之前取。
func preserveEnabledToolsOriginal(t *testing.T, d *db.DB) {
	t.Helper()
	const key = "intercept_enabled_tools"
	original, had, err := d.GetSetting(key)
	if err != nil {
		t.Fatalf("读取 %s 的原始状态: %v", key, err)
	}
	t.Cleanup(func() {
		if rerr := restoreEnabledToolsKey(t, d, original, had); rerr != nil {
			t.Errorf("还原 %s: %v", key, rerr)
		}
	})
}

// TestRestoreEnabledToolsKeyDropsTestValueWhenSnapshotWasResidue 钉住「快照是探针残留」
// 这一支：用例期间写进去的值在还原之后必须跟着消失，不能留在共享隔离库里。
//
// 红证据（缺修复时）：旧收尾把这一支交给 ClearTestLeftoverSetting，当前值已不是探针
// 形态，它返回 (false,nil) 什么都不做，键上留着用例写的 custom -> 本用例断言
// 「还原之后键必须不存在」变红。agent 侧与 server 侧是两份同名口径的辅助，
// server 的红绿证据在 server/settings_residue_test.go；这里防的是 agent 这一份漂移。
func TestRestoreEnabledToolsKeyDropsTestValueWhenSnapshotWasResidue(t *testing.T) {
	d, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	dbtest.AssertCurrentDatabase(t, d)

	const key = "intercept_enabled_tools"
	// 用例自己的收尾按「没设过」处理：这里制造的状态就是残留，不许被写回。
	preserveEnabledToolsOriginal(t, d)

	if err := d.SetSetting(key, `["mcp__deferredprobe__ask"]`); err != nil {
		t.Fatalf("预置探针白名单: %v", err)
	}
	original, had, err := d.GetSetting(key)
	if err != nil {
		t.Fatalf("读取 %s 作为快照: %v", key, err)
	}
	if !had || !dbtest.IsTestLeftoverSetting(key, original) {
		t.Fatalf("前置没造出探针残留：had=%v value=%q", had, original)
	}
	if err := d.SetSetting(key, `["Bash","mcp__customserver__scan"]`); err != nil {
		t.Fatalf("用例期间写自定义配置: %v", err)
	}
	if err := restoreEnabledToolsKey(t, d, original, had); err != nil {
		t.Fatalf("还原 %s: %v", key, err)
	}

	got, stillThere, err := d.GetSetting(key)
	if err != nil {
		t.Fatalf("还原之后读 %s: %v", key, err)
	}
	if stillThere {
		t.Fatalf("快照是探针残留、用例期间写入的值在还原之后仍留在库里（%s=%q）："+
			"这一支必须把键删回「没设过」，否则测试自己写的配置会变成下一轮的旧配置", key, got)
	}
}

// TestCaptureSettingsTreatsProbeResidueAsAbsent 钉住 agent 侧 captureSettings 与 server
// 侧同口径：开始时库里就有上一轮留下的探针白名单，快照必须把它按「没设过」处理，
// restore 之后键消失（应用回到内置默认白名单）。server 侧的主门在
// server/settings_residue_test.go；这里是防两份同名辅助各自漂移的那一半。
//
// 用例开始先记下键的真实状态、结束按同一口径还原（原值是探针残留就直接删），
// 不用手工 SQL 改库：清理走 dbtest.ClearTestLeftoverSetting 这个受控入口。
func TestCaptureSettingsTreatsProbeResidueAsAbsent(t *testing.T) {
	d, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	dbtest.AssertCurrentDatabase(t, d)

	const key = "intercept_enabled_tools"
	// 收尾统一走 preserveEnabledToolsOriginal：起手是探针残留就删回「没设过」，不用手工 SQL。
	preserveEnabledToolsOriginal(t, d)

	if err := d.SetSetting(key, `["mcp__deferredprobe__ask"]`); err != nil {
		t.Fatalf("预置探针白名单: %v", err)
	}
	snap := captureSettings(t, d, key)
	snap.restore(t)

	got, stillThere, err := d.GetSetting(key)
	if err != nil {
		t.Fatalf("restore 之后读 %s: %v", key, err)
	}
	if stillThere {
		t.Fatalf("探针残留被当成旧配置原样保留（%s=%q）：agent 侧 captureSettings 没走「按存在性还原」", key, got)
	}
}

// TestCaptureSettingsPreservesCustomEnabledTools 是上面的反方向：既有配置不是探针形态时
// 必须原样保留（管理员可以出于合理用途配任意自定义工具）。
func TestCaptureSettingsPreservesCustomEnabledTools(t *testing.T) {
	d, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	dbtest.AssertCurrentDatabase(t, d)

	const key = "intercept_enabled_tools"
	// 收尾统一走 preserveEnabledToolsOriginal：起手是探针残留就删回「没设过」。
	preserveEnabledToolsOriginal(t, d)

	const custom = `["Bash","mcp__customserver__scan"]`
	if err := d.SetSetting(key, custom); err != nil {
		t.Fatalf("预置自定义白名单: %v", err)
	}
	snap := captureSettings(t, d, key)
	snap.restore(t)

	got, stillThere, err := d.GetSetting(key)
	if err != nil {
		t.Fatalf("restore 之后读 %s: %v", key, err)
	}
	if !stillThere || got != custom {
		t.Fatalf("既有自定义白名单没有被原样保留：had=%v got=%q want %q", stillThere, got, custom)
	}
}
