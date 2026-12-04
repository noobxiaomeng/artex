package db

import (
	"strings"
	"testing"
)

// TestSeedDefaultInterceptRulesV6 钉住「对话写入 PoC 库须人工审批」这条规则的落库形态与可重复性，
// 以及它对老库拦截范围的一次性补录。
//
// db.Open 已经在 seedBuiltins 里跑过 v6（规则与 flag 通常都已存在），所以每个子用例开头先把 flag、
// 规则、拦截范围清回「未播种」；Cleanup 再清一次（下次 Open 会自动补回）。拦截范围是全局设置，
// 用 preserveSetting 记下原值、收尾时还原，不把用例里的值留给别的用例。
func TestSeedDefaultInterceptRulesV6(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	t.Cleanup(preserveSetting(t, d, "intercept_enabled_tools")) // 后进先出：先 reset 清掉，再把原值还原

	reset := func() {
		keys := []string{"intercept_default_rules_v6", "intercept_enabled_tools"}
		if _, err := d.Exec(`DELETE FROM settings WHERE key = ANY($1)`, keys); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name = $1`, PocAddRuleName); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	t.Cleanup(reset) // 先 reset，再关库（Close 已先登记）
	seed := func(t *testing.T) {
		t.Helper()
		if err := d.seedDefaultInterceptRulesV6(); err != nil {
			t.Fatalf("播种: %v", err)
		}
	}

	t.Run("规则的落库形态，播种两次只有一条", func(t *testing.T) {
		reset()
		seed(t)
		seed(t)
		var count int
		if err := d.QueryRow(`SELECT count(*) FROM intercept_rules WHERE name=$1`, PocAddRuleName).Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count != 1 {
			t.Fatalf("规则应恰好一条，实际 %d 条（第二次播种不得新增）", count)
		}
		var (
			class, action, matchTarget, matchType, pattern, message, timeoutAction string
			priority                                                               int
			enabled, timeoutEnabled                                                bool
			timeoutSeconds                                                         int
		)
		err := d.QueryRow(`SELECT class, action, priority, enabled, match_target, match_type, pattern,
			timeout_enabled, timeout_seconds, timeout_action, message
			FROM intercept_rules WHERE name=$1`, PocAddRuleName).Scan(
			&class, &action, &priority, &enabled, &matchTarget, &matchType, &pattern,
			&timeoutEnabled, &timeoutSeconds, &timeoutAction, &message)
		if err != nil {
			t.Fatalf("读规则: %v", err)
		}
		// 按工具名匹配、动作 ask：add_poc 的每次调用都进人工审批。class 是 custom——三档都按规则原样，
		// 不被档位的动作覆盖改掉。超时开着：600 秒没人批按拒绝（没人值守的任务不会永远卡在审批上）。
		if class != ClassCustom || action != "ask" || priority != BuiltinV6Priority || !enabled {
			t.Errorf("class=%q action=%q priority=%d enabled=%v", class, action, priority, enabled)
		}
		if matchTarget != "tool_name" || matchType != "regex" || pattern != `^add_poc$` {
			t.Errorf("匹配面 = %s / %s / %q", matchTarget, matchType, pattern)
		}
		if !timeoutEnabled || timeoutSeconds != 600 || timeoutAction != "deny" {
			t.Errorf("超时 = (%v, %d, %q)，期望 (true, 600, deny)", timeoutEnabled, timeoutSeconds, timeoutAction)
		}
		if !strings.Contains(message, "人工审批") {
			t.Errorf("说明应告诉审批人与模型这是人工审批：%q", message)
		}
		var flag string
		if err := d.QueryRow(`SELECT value FROM settings WHERE key='intercept_default_rules_v6'`).Scan(&flag); err != nil {
			t.Fatalf("读 flag: %v", err)
		}
		if flag != "done" {
			t.Fatalf("flag 应为 done，实际 %q", flag)
		}
	})

	t.Run("人工改动不被覆盖、被停用的不复活", func(t *testing.T) {
		seed(t)
		const disable = `UPDATE intercept_rules SET enabled=false, message='管理员改过的说明' WHERE name=$1`
		if _, err := d.Exec(disable, PocAddRuleName); err != nil {
			t.Fatal(err)
		}
		// 只清标记（模拟还没写过标记的库），规则留着；再播一次不得覆盖、不得复活。
		if _, err := d.Exec(`DELETE FROM settings WHERE key = 'intercept_default_rules_v6'`); err != nil {
			t.Fatal(err)
		}
		seed(t)
		var enabled bool
		var message string
		const read = `SELECT enabled, message FROM intercept_rules WHERE name=$1`
		if err := d.QueryRow(read, PocAddRuleName).Scan(&enabled, &message); err != nil {
			t.Fatal(err)
		}
		if enabled || message != "管理员改过的说明" {
			t.Errorf("再次播种覆盖了人工改动：enabled=%v message=%q", enabled, message)
		}
	})

	t.Run("老库的拦截范围只补一次", func(t *testing.T) {
		tests := []struct {
			name     string
			before   string
			wasSet   bool
			want     string
			wantSets bool
		}{
			{name: "没保存过拦截范围：不替管理员写这个设置", wasSet: false, wantSets: false},
			{
				name:     "保存过且没有 add_poc：补在最后，其余与顺序不变",
				before:   `["Bash","web_search"]`,
				wasSet:   true,
				want:     `["Bash","web_search","add_poc"]`,
				wantSets: true,
			},
			{
				// 管理员把拦截范围清空过：这个新工具他从没决定过排除，也补一次。
				name:     "管理员主动全关过：也补一次",
				before:   `[]`,
				wasSet:   true,
				want:     `["add_poc"]`,
				wantSets: true,
			},
			{
				// 值是 null：运行期同样按「一个都没启用」生效，与空数组同样补一次。
				name:     "值是 null：与空数组同样补一次",
				before:   `null`,
				wasSet:   true,
				want:     `["add_poc"]`,
				wantSets: true,
			},
			{
				name:     "已经有 add_poc：原样不动",
				before:   `["add_poc", "Bash"]`,
				wasSet:   true,
				want:     `["add_poc", "Bash"]`,
				wantSets: true,
			},
			{name: "设置值坏了：不动它", before: `not json`, wasSet: true, want: `not json`, wantSets: true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				reset()
				if tt.wasSet {
					if err := d.SetSetting("intercept_enabled_tools", tt.before); err != nil {
						t.Fatal(err)
					}
				}
				seed(t)
				got, exists, err := d.GetSetting("intercept_enabled_tools")
				if err != nil {
					t.Fatal(err)
				}
				if exists != tt.wantSets || got != tt.want {
					t.Errorf("拦截范围 = %q（存在=%v），期望 %q（存在=%v）", got, exists, tt.want, tt.wantSets)
				}
			})
		}
		// 管理员之后在拦截页取消了 add_poc：标记已写，重启不再补回去。
		reset()
		if err := d.SetSetting("intercept_enabled_tools", `["Bash"]`); err != nil {
			t.Fatal(err)
		}
		seed(t)
		if got, _, err := d.GetSetting("intercept_enabled_tools"); err != nil || got != `["Bash","add_poc"]` {
			t.Fatalf("第一次应把 add_poc 补进去，实际 %q err=%v", got, err)
		}
		if err := d.SetSetting("intercept_enabled_tools", `["Bash"]`); err != nil {
			t.Fatal(err)
		}
		seed(t)
		if got, _, err := d.GetSetting("intercept_enabled_tools"); err != nil || got != `["Bash"]` {
			t.Errorf("管理员移除后不该再补回去，实际 %q err=%v", got, err)
		}
	})
}

// TestPocToolNames 是两个 PoC 工具名的唯一出处（agent 包里的常量是它们的别名，由 server 包的用例对着比）：
// 拦截层只 import db，工具定义在 agent / server，名字各写各的就会对不上。
func TestPocToolNames(t *testing.T) {
	if PocToolName != "search_poc" || PocAddToolName != "add_poc" {
		t.Fatalf("工具名 = %q / %q", PocToolName, PocAddToolName)
	}
}
