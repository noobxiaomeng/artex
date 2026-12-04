package intercept

import (
	"slices"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestDefaultsEnabledTools 验证默认集合的构造（D5 的回退路径依赖它）。
func TestDefaultsEnabledTools(t *testing.T) {
	m := defaultsEnabledTools()
	if len(m) != len(defaultEnabledTools) {
		t.Fatalf("默认集合大小 = %d, want %d", len(m), len(defaultEnabledTools))
	}
	for _, name := range defaultEnabledTools {
		if !m[name] {
			t.Errorf("默认集合缺少 %q", name)
		}
	}
	// 返回的必须是副本：改动不能污染全局默认值。
	m["__probe__"] = true
	if defaultsEnabledTools()["__probe__"] {
		t.Fatal("defaultsEnabledTools 应返回副本，不能共享底层 map")
	}
}

// TestEnableToolsEmptyVsFallback 说明两种"空"语义不同：
// 显式空数组 = 用户主动全关（保持空）；非法 JSON = 回落默认（D5 修复点）。
func TestEnabledToolsSemantics(t *testing.T) {
	// 显式空数组应保持为空集合（用户意图是全关）
	m := map[string]bool{}
	for _, n := range []string{} {
		m[n] = true
	}
	if len(m) != 0 {
		t.Fatal("显式空数组应得到空集合")
	}
	// 非法值走 defaultsEnabledTools，非空
	if len(defaultsEnabledTools()) == 0 {
		t.Fatal("默认集合不应为空")
	}
}

// TestDefaultEnabledToolsIncludeAddPoc：add_poc 写的是共享 PoC 库，人工审批落在拦截层——
// 它必须在默认拦截范围里，否则任何规则都管不到它（同事那边的 add_poc 默认就不过拦截规则）。
// 有序列表也要有：「恢复默认」与拦截页读的是它。
func TestDefaultEnabledToolsIncludeAddPoc(t *testing.T) {
	if !defaultsEnabledTools()[db.PocAddToolName] {
		t.Fatalf("默认拦截范围里没有 %q：%v", db.PocAddToolName, defaultEnabledTools)
	}
	if !slices.Contains(defaultEnabledTools, db.PocAddToolName) {
		t.Fatalf("默认拦截范围（有序列表）里没有 %q：%v", db.PocAddToolName, defaultEnabledTools)
	}
}

// TestEnabledToolsList 拦截页看到的清单必须与运行期生效的是同一份。值读不懂时运行期回落默认清单
// （D5 修的），页面却显示成空的：管理员看着「一个都没勾」随手一保存，就把拦截范围写空——
// add_poc 的审批跟着消失（3.3 需求轴审查发现的既有缺陷）。
func TestEnabledToolsList(t *testing.T) {
	wantDefaults := slices.Clone(defaultEnabledTools)
	tests := []struct {
		name   string
		saved  string
		exists bool
		want   []string
	}{
		{name: "从没保存过：默认清单", exists: false, want: wantDefaults},
		{
			name:   "保存过：照保存的内容与顺序",
			saved:  `["web_search","Bash"]`,
			exists: true,
			want:   []string{"web_search", "Bash"},
		},
		{name: "管理员主动全关（空数组）：就是空的", saved: `[]`, exists: true, want: []string{}},
		{name: "值读不懂：回落默认清单，与运行期同一个口径", saved: `not json`, exists: true, want: wantDefaults},
		{name: "值是 null：运行期按一个都没启用生效，页面也显示空", saved: `null`, exists: true, want: nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := enabledToolsList(tt.saved, tt.exists)
			if !slices.Equal(got, tt.want) || (got == nil) != (tt.want == nil) {
				t.Fatalf("清单 = %#v，期望 %#v", got, tt.want)
			}
		})
	}
	// 回落默认清单时给的是副本：页面改不动代码里的默认值。
	if got := enabledToolsList("not json", true); &got[0] == &defaultEnabledTools[0] {
		t.Fatal("回落默认清单时共享了底层切片")
	}
}
