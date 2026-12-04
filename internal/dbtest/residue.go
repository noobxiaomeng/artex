package dbtest

// 本文件的判据与受控清理只服务于「测试自己留下的全局设置残留」这一类问题，纯测试辅助：
// 不开库、不读配置文件、不 import 任何生产包（生产包也不许 import 本包，见 db/db.go:100-105）。
//
// 为什么需要它：隔离库 artex_test 是共享的，上一轮用例写进 settings 的探针白名单
// （server/deferred_guard_test.go 的 deferredProbe* 工具名）会留在库里。按「键是否设过」
// 还原的 captureSettings 会把这种残留当成「管理员设过」原样保留，于是应用永远走的是
// 只剩探针名的白名单——测试把自己的临时配置变成了对方的旧配置。
//
// 判据刻意收窄：只认本仓库测试专用的 mcp__deferredprobe__ 前缀，且数组里每一项都必须
// 满足、数组非空。管理员配的自定义工具（哪怕名字里带 mcp__）不满足这个前缀，一律不动。

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

const (
	// SettingInterceptEnabledTools 是拦截工具白名单的设置键（intercept/intercept.go:202）。
	SettingInterceptEnabledTools = "intercept_enabled_tools"

	// TestProbeToolPrefix 是本仓库测试专用的 MCP 探针工具名前缀，对应
	// server/deferred_guard_test.go 的 deferredProbeTool / deferredProbeAsk /
	// deferredProbeOther。只认这个前缀：换一个 mcp 服务名的自定义配置不是本仓库测试留下的。
	TestProbeToolPrefix = "mcp__deferredprobe__"
)

// IsDeferredProbeWhitelist 判断 raw 是否「一个非空的字符串数组，且每项都带
// TestProbeToolPrefix 前缀」。以下形态必须为 false：
//   - 空数组（用户主动全关拦截）、null、非数组、非字符串元素；
//   - 非法 JSON（应用会 fail-closed 回落默认集合，但那不是测试可以替他删掉的配置）；
//   - 任何一项不满足前缀（管理员的自定义工具）。
func IsDeferredProbeWhitelist(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false
	}
	var names []string
	if err := json.Unmarshal([]byte(trimmed), &names); err != nil {
		return false
	}
	if len(names) == 0 {
		return false
	}
	for _, n := range names {
		if !strings.HasPrefix(n, TestProbeToolPrefix) {
			return false
		}
	}
	return true
}

// IsTestLeftoverSetting 是「这个键的这个值属于测试残留」的唯一判据：键名限定在
// SettingInterceptEnabledTools，值必须整体满足 IsDeferredProbeWhitelist。其它键、
// 其它值一律 false——测试辅助不替管理员清理他可能有意设的东西。
func IsTestLeftoverSetting(key, raw string) bool {
	return key == SettingInterceptEnabledTools && IsDeferredProbeWhitelist(raw)
}

// SettingStore 是受控清理所需的最小读写面：*db.DB 满足它（db/settings.go:13 的
// GetSetting、:25 的 SetSetting，以及内嵌 *sql.DB 的 Exec）。
type SettingStore interface {
	GetSetting(key string) (value string, ok bool, err error)
	Exec(query string, args ...any) (res sql.Result, err error)
}

// ClearTestLeftoverSetting 是唯一的受控清理入口：只有 IsTestLeftoverSetting 判为真时才
// DELETE，否则什么都不做并返回 false。删完复读一次，键必须真的不存在——不走「删了就算」
// 的静默路径（并发写入或口径漂移会在这里报错而不是被吞掉）。
func ClearTestLeftoverSetting(t testing.TB, st SettingStore, key string) (cleared bool, err error) {
	t.Helper()
	raw, had, err := st.GetSetting(key)
	if err != nil {
		return false, err
	}
	if !had || !IsTestLeftoverSetting(key, raw) {
		return false, nil
	}
	if _, err := st.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
		return false, err
	}
	if _, stillThere, err := st.GetSetting(key); err != nil {
		return false, err
	} else if stillThere {
		return false, fmt.Errorf("settings 键 %s 删除后仍存在", key)
	}
	return true, nil
}
