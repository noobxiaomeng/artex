package server

// 这一组用例钉住一条与 captureSettings 有关的事实：上一轮测试跑完留在隔离库里的
// intercept_enabled_tools 探针白名单（每项都是本仓库测试专用的 mcp__deferredprobe__
// 前缀工具名）不是「管理员的旧配置」，不能被 restore 原样保留；同时任何一项不满足
// 这个前缀的既有配置都必须逐字节保留——白名单缩小/自定义是管理员的正常操作。
//
// 红证据（缺修复时）：TestInterceptEnabledToolsProbeResidueIsCleanedNotPreserved 的
// restore 会把开始时就存在的探针值写回，断言「restore 之后这一行必须消失」变红。
// 修法只在测试层：captureSettings 通过 dbtest 的判定把这个键按「没设过」处理，
// restore 走既有的 DELETE 分支；生产实现（intercept/intercept.go 的
// defaultEnabledTools 与 loadLocked）一行不动。

import (
	"fmt"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// openSettingsProbe 为这组用例开一个自己的池，并用 dbtest 的两道门核验：DSN 指向
// artex_test（dbtest.DSN 拒绝别的库），实际会话也落在 artex_test（AssertCurrentDatabase）。
//
// 不走 newTestManager：那会经 server.New 的全量恢复把库里别家的任务装进内存（见
// testmanager_fixture_test.go:49-66）。本组用例只读写 settings 的一个键，不需要
// Manager，也不该碰别人的任务。
func openSettingsProbe(t *testing.T) *db.DB {
	t.Helper()
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	return pg
}

// preserveInterceptEnabledToolsOriginal 在用例开始前记下白名单键的真实状态，结束时还原。
//
// 还原口径与 captureSettings 一致：原来存在且不是测试残留的写回旧值，原来不存在、或原值
// 本身就是探针残留的，都 DELETE 回「没设过」——残留不值得被还原（本组用例存在的意义
// 就是清掉它），而且用例期间写进去的值也必须一并清掉，不能变成下一轮的旧配置。
// 它先于用例自己的其它 Cleanup 注册，因此最后执行，不会和用例内的删键抢顺序。
func preserveInterceptEnabledToolsOriginal(t *testing.T, pg *db.DB) {
	t.Helper()
	const key = "intercept_enabled_tools"
	original, had, err := pg.GetSetting(key)
	if err != nil {
		t.Fatalf("读取 %s 的原始状态: %v", key, err)
	}
	t.Cleanup(func() {
		if rerr := restoreInterceptEnabledTools(t, pg, original, had); rerr != nil {
			t.Errorf("还原 %s: %v", key, rerr)
		}
	})
}

// restoreInterceptEnabledTools 按快照（original/had）把白名单键还原，不按「读到的现值」。
//
// 单独成函数而不是写在 Cleanup 闭包里，是为了让「还原之后库里到底剩下什么」可以被用例
// 直接断言——t.Cleanup 里的行为没法在用例体内观察，泄漏就只能在下一轮跑测试时才暴露。
func restoreInterceptEnabledTools(t *testing.T, pg *db.DB, original string, had bool) error {
	t.Helper()
	const key = "intercept_enabled_tools"
	if had && !dbtest.IsTestLeftoverSetting(key, original) {
		return pg.SetSetting(key, original)
	}
	// 快照时不存在，或者快照本身就是探针残留：两种都不该有「旧配置」，把用例期间写进去的
	// 值一起删掉，让应用回到内置默认白名单。
	if _, err := pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		return err
	}
	if _, stillThere, err := pg.GetSetting(key); err != nil {
		return err
	} else if stillThere {
		return fmt.Errorf("%s 还原为「没设过」之后仍存在", key)
	}
	return nil
}

// TestInterceptEnabledToolsProbeResidueIsCleanedNotPreserved 是这条修复的主门：
// 开始时库里就有探针白名单（模拟上一轮遗留），captureSettings 必须把它当「没设过」，
// restore 之后这个键要消失，应用随之回到内置默认白名单。
func TestInterceptEnabledToolsProbeResidueIsCleanedNotPreserved(t *testing.T) {
	pg := openSettingsProbe(t)
	const key = "intercept_enabled_tools"
	preserveInterceptEnabledToolsOriginal(t, pg)

	// 上一轮 server/deferred_guard_test.go 的 deferredProbeAsk 就是这个名字。
	if err := pg.SetSetting(key, `["mcp__deferredprobe__ask"]`); err != nil {
		t.Fatalf("预置探针白名单: %v", err)
	}

	snap := captureSettings(t, pg, key)
	snap.restore(t)

	got, had, err := pg.GetSetting(key)
	if err != nil {
		t.Fatalf("restore 之后读 %s: %v", key, err)
	}
	if had {
		t.Fatalf("上一轮测试留下的探针白名单在 restore 之后仍被原样保留（%s=%q）：captureSettings 把测试残留当成了正常旧配置。\n"+
			"修法：键的既有值是「每项都带 mcp__deferredprobe__ 前缀的数组」时按「没设过」处理，restore 时 DELETE。", key, got)
	}

	// 键没了，应用必须落到内置默认白名单：默认集合里的工具仍进拦截，探针名不再进。
	ic := intercept.New(pg)
	if !ic.IsToolEnabled("Bash") {
		t.Fatalf("清掉残留后 Bash 应回到内置默认拦截范围（intercept/intercept.go defaultEnabledTools）")
	}
	if ic.IsToolEnabled("mcp__deferredprobe__ask") {
		t.Fatalf("清掉残留后 mcp__deferredprobe__ask 不应再进入拦截范围：键还在，应用没回到默认白名单")
	}
}

// TestRestoreInterceptEnabledToolsDropsTestValueWhenSnapshotWasResidue 钉住还原函数在
// 「快照时就是探针残留」这一支上的行为：用例期间写进去的任何值都要跟着清掉，不能留在库里。
//
// 为什么需要它：旧写法把这一支委托给 dbtest.ClearTestLeftoverSetting，而那个函数只在
// **当前值**仍然是探针形态时才删。快照时是残留、用例先把它改成自定义/混合配置时，还原
// 时刻的当前值是管理员形态的值，ClearTestLeftoverSetting 判定为「不是残留」直接返回
// false、什么都不做——于是用例自己写的 custom 被永久留在共享隔离库里，下次跑就成了别人
// 的「旧配置」。这条用例把那一支直接钉死：起手是残留，结束时键必须是「没设过」。
func TestRestoreInterceptEnabledToolsDropsTestValueWhenSnapshotWasResidue(t *testing.T) {
	pg := openSettingsProbe(t)
	const key = "intercept_enabled_tools"
	// 用例自己的收尾按「没设过」处理：这里制造的状态就是残留，不许被写回。
	preserveInterceptEnabledToolsOriginal(t, pg)

	const residue = `["mcp__deferredprobe__ask"]`
	if err := pg.SetSetting(key, residue); err != nil {
		t.Fatalf("预置探针白名单: %v", err)
	}
	// 模拟用例期间写入了非探针形态的值（管理员式配置），再看快照还原怎么处理。
	original, had, err := pg.GetSetting(key)
	if err != nil {
		t.Fatalf("读取 %s 作为快照: %v", key, err)
	}
	if !had || !dbtest.IsTestLeftoverSetting(key, original) {
		t.Fatalf("前置没造出探针残留：had=%v value=%q", had, original)
	}
	if err := pg.SetSetting(key, `["Bash","mcp__customserver__scan"]`); err != nil {
		t.Fatalf("用例期间写自定义配置: %v", err)
	}
	if err := restoreInterceptEnabledTools(t, pg, original, had); err != nil {
		t.Fatalf("还原 %s: %v", key, err)
	}

	got, stillThere, err := pg.GetSetting(key)
	if err != nil {
		t.Fatalf("还原之后读 %s: %v", key, err)
	}
	if stillThere {
		t.Fatalf("快照是探针残留、用例期间写入的值在还原之后仍留在库里（%s=%q）："+
			"这一支必须把键删回「没设过」，否则测试自己写的配置会变成下一轮的旧配置", key, got)
	}
}

// TestInterceptEnabledToolsCustomConfigIsPreserved 是反方向的门：不是探针形态的既有配置
// 必须原样保留——管理员可以出于合理用途配任意自定义工具，测试不能因为「看起来像测试」
// 就删掉他的配置。
func TestInterceptEnabledToolsCustomConfigIsPreserved(t *testing.T) {
	pg := openSettingsProbe(t)
	const key = "intercept_enabled_tools"
	preserveInterceptEnabledToolsOriginal(t, pg)

	const custom = `["Bash","mcp__customserver__scan"]`
	if err := pg.SetSetting(key, custom); err != nil {
		t.Fatalf("预置自定义白名单: %v", err)
	}
	snap := captureSettings(t, pg, key)
	// 测试期间写入的值（探针形态）只是本用例制造的中间态，restore 必须回到 custom，
	// 而不是把中间态留下、也不是把整行删掉。
	if err := pg.SetSetting(key, `["mcp__deferredprobe__ask"]`); err != nil {
		t.Fatalf("测试期间改白名单: %v", err)
	}
	snap.restore(t)

	got, had, err := pg.GetSetting(key)
	if err != nil {
		t.Fatalf("restore 之后读 %s: %v", key, err)
	}
	if !had || got != custom {
		t.Fatalf("既有自定义白名单没有被原样保留：had=%v got=%q want %q", had, got, custom)
	}
}

// TestInterceptEnabledToolsMixedConfigIsNotResidue 钉住判据的「全部项」限定：
// 只要有一项不是本仓库探针前缀，整份配置就是管理员的，不能删。
func TestInterceptEnabledToolsMixedConfigIsNotResidue(t *testing.T) {
	pg := openSettingsProbe(t)
	const key = "intercept_enabled_tools"
	preserveInterceptEnabledToolsOriginal(t, pg)

	const mixed = `["mcp__deferredprobe__ask","Bash"]`
	if err := pg.SetSetting(key, mixed); err != nil {
		t.Fatalf("预置混合白名单: %v", err)
	}
	snap := captureSettings(t, pg, key)
	snap.restore(t)

	got, had, err := pg.GetSetting(key)
	if err != nil {
		t.Fatalf("restore 之后读 %s: %v", key, err)
	}
	if !had || got != mixed {
		t.Fatalf("混合白名单（含一项非探针工具）被当成测试残留删/改了：had=%v got=%q want %q", had, got, mixed)
	}
}

// TestInterceptEnabledToolsResidueIsGone 是这条修复的收口用例（一次性清理 + 不变式）：
// 隔离库里只要还留着探针白名单，就经受控入口 dbtest.ClearTestLeftoverSetting 清掉；
// 清理之后这个键要么不存在（应用走内置默认），要么是管理员自己的配置——绝不能是
// 只剩 mcp__deferredprobe__ 探针名的那份。
//
// 幂等：库干净时它只读不做任何写；残留存在时清一次，重复跑也是干净的。它不清管理员
// 的自定义配置，也不碰别的键（判据只在 dbtest.IsTestLeftoverSetting）。
func TestInterceptEnabledToolsResidueIsGone(t *testing.T) {
	pg := openSettingsProbe(t)
	const key = "intercept_enabled_tools"
	preserveInterceptEnabledToolsOriginal(t, pg)

	raw, had, err := pg.GetSetting(key)
	if err != nil {
		t.Fatalf("读取 %s: %v", key, err)
	}
	if had && dbtest.IsTestLeftoverSetting(key, raw) {
		cleared, cerr := dbtest.ClearTestLeftoverSetting(t, pg, key)
		if cerr != nil {
			t.Fatalf("一次性清理 %s 的测试残留: %v", key, cerr)
		}
		if !cleared {
			t.Fatalf("%s 判为测试残留却没被清掉（判据不一致）: %q", key, raw)
		}
	}

	raw, had, err = pg.GetSetting(key)
	if err != nil {
		t.Fatalf("清理后读 %s: %v", key, err)
	}
	if had && dbtest.IsTestLeftoverSetting(key, raw) {
		t.Fatalf("隔离库里仍留着测试探针白名单 %q：应用会一直按它决定拦截范围，不会回落到内置默认", raw)
	}
}

// TestDeferredProbeWhitelistVerdict 把判据的边界逐条钉住，包括必须判为「不是残留」的
// 形态：显式空数组（用户主动全关）、非法 JSON（实现会 fail-closed 回落默认，不是可删
// 的残留）、单个字符串（不是数组）、含空格或大小写变体等。
func TestDeferredProbeWhitelistVerdict(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		want bool
	}{
		{"single probe", `["mcp__deferredprobe__ask"]`, true},
		{"several probes", `["mcp__deferredprobe__act","mcp__deferredprobe__noRule"]`, true},
		{"probe with surrounding spaces in json", " [\"mcp__deferredprobe__ask\"] ", true},
		{"explicitly empty means all-off", `[]`, false},
		{"null is not an array of names", `null`, false},
		{"bare string is not an array", `"mcp__deferredprobe__ask"`, false},
		{"default whitelist", `["Bash","WebFetch","web_search"]`, false},
		{"mixed probe and builtin", `["mcp__deferredprobe__ask","Bash"]`, false},
		{"administrator's custom mcp server", `["mcp__customserver__scan"]`, false},
		{"prefix only as substring", `["x__mcp__deferredprobe__ask"]`, false},
		{"uppercase variant is a different name", `["MCP__DEFERREDPROBE__ASK"]`, false},
		{"invalid json fails closed, not deletable", `[mcp__deferredprobe__ask]`, false},
		{"empty string", ``, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := dbtest.IsDeferredProbeWhitelist(tc.raw); got != tc.want {
				t.Fatalf("IsDeferredProbeWhitelist(%q)=%v, want %v", tc.raw, got, tc.want)
			}
		})
	}
	// 键名限定：同样的探针形态落到别的键上也不许当成残留（判据只认这一个键）。
	for _, key := range []string{"intercept_enabled_tools", "intercept_enabled_tools_other", "other"} {
		want := key == "intercept_enabled_tools"
		if got := dbtest.IsTestLeftoverSetting(key, `["mcp__deferredprobe__ask"]`); got != want {
			t.Fatalf("IsTestLeftoverSetting(%q, probe)=%v, want %v", key, got, want)
		}
	}
	if dbtest.IsTestLeftoverSetting("intercept_enabled_tools", `["Bash"]`) {
		t.Fatalf("非探针形态的既有配置不能被判成残留")
	}
}
