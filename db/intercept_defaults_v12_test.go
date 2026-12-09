package db

import (
	"encoding/json"
	"testing"
)

// TestSeedInterceptMonitorV12 钉住 Monitor 对存量库只补录一次，且尊重后续人工移除。
func TestSeedInterceptMonitorV12(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	t.Cleanup(preserveSetting(t, d, "intercept_enabled_tools"))
	t.Cleanup(preserveSetting(t, d, "intercept_default_rules_v12"))
	reset := func() {
		if _, err := d.Exec(`DELETE FROM settings WHERE key IN ('intercept_default_rules_v12','intercept_enabled_tools')`); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	t.Cleanup(reset)
	seed := func() {
		t.Helper()
		if err := d.seedDefaultInterceptRulesV12(); err != nil {
			t.Fatalf("Monitor 补录：%v", err)
		}
	}
	cases := []struct {
		name, before string
		set, wantSet bool
		want         []string
	}{
		{name: "未保存范围时不替管理员建行", wantSet: false},
		{name: "缺 Monitor 时追加", before: `["Bash","WebFetch"]`, set: true, wantSet: true, want: []string{"Bash", "WebFetch", "Monitor"}},
		{name: "已有 Monitor 不重复", before: `["Monitor","Bash"]`, set: true, wantSet: true, want: []string{"Monitor", "Bash"}},
		{name: "空清单首次也补录", before: `[]`, set: true, wantSet: true, want: []string{"Monitor"}},
		{name: "null 与空清单一致", before: `null`, set: true, wantSet: true, want: []string{"Monitor"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			reset()
			if tc.set {
				if err := d.SetSetting("intercept_enabled_tools", tc.before); err != nil {
					t.Fatal(err)
				}
			}
			seed()
			got, exists, err := d.GetSetting("intercept_enabled_tools")
			if err != nil || exists != tc.wantSet {
				t.Fatalf("设置存在性=%v err=%v", exists, err)
			}
			if !tc.wantSet {
				return
			}
			var names []string
			if err := json.Unmarshal([]byte(got), &names); err != nil {
				t.Fatal(err)
			}
			if len(names) != len(tc.want) {
				t.Fatalf("工具清单=%v，期望 %v", names, tc.want)
			}
			for i := range names {
				if names[i] != tc.want[i] {
					t.Fatalf("工具清单=%v，期望 %v", names, tc.want)
				}
			}
		})
	}
	t.Run("坏 JSON 不改写，沿用 v6 的跳过口径", func(t *testing.T) {
		reset()
		if err := d.SetSetting("intercept_enabled_tools", "not-json"); err != nil {
			t.Fatal(err)
		}
		seed()
		got, _, err := d.GetSetting("intercept_enabled_tools")
		if err != nil || got != "not-json" {
			t.Fatalf("坏值被改写：%q err=%v", got, err)
		}
		var marker string
		if err := d.QueryRow(`SELECT value FROM settings WHERE key='intercept_default_rules_v12'`).Scan(&marker); err != nil || marker != "done" {
			t.Fatalf("v12 应沿用 v6 对坏值的记录口径：%q err=%v", marker, err)
		}
	})
	t.Run("人工移除后不复活", func(t *testing.T) {
		reset()
		if err := d.SetSetting("intercept_enabled_tools", `["Bash"]`); err != nil {
			t.Fatal(err)
		}
		seed()
		if err := d.SetSetting("intercept_enabled_tools", `["Bash"]`); err != nil {
			t.Fatal(err)
		}
		seed()
		got, _, err := d.GetSetting("intercept_enabled_tools")
		if err != nil || got != `["Bash"]` {
			t.Fatalf("管理员后续移除被覆盖：%q err=%v", got, err)
		}
	})
}
