package taskprofile

import "testing"

// 类别可见性只用来把「利用类」挡在没配它的档位之外（现在是 SRC 档；通用档 2026-12-10 起放开）；
// 没挂档位、档位没配置、条目未分类时都不限——否则导入进来的条目在分类之前对这些档位全看不到，库等于空的。
func TestPocCategoryVisible(t *testing.T) {
	src := &Runtime{PocVisibleCategories: []string{"recon", "verify"}}
	redteam := &Runtime{PocVisibleCategories: []string{"recon", "verify", "exploit"}}
	tests := []struct {
		name     string
		rt       *Runtime
		category string
		want     bool
	}{
		{name: "没挂档位：不限", rt: nil, category: "exploit", want: true},
		{name: "档位没配置类别（3.3 之前的快照）：不限", rt: &Runtime{}, category: "exploit", want: true},
		{name: "SRC：测绘类可见", rt: src, category: "recon", want: true},
		{name: "SRC：验证类可见", rt: src, category: "verify", want: true},
		{name: "SRC：利用类不可见", rt: src, category: "exploit", want: false},
		{name: "SRC：未分类可见", rt: src, category: "", want: true},
		{name: "红队：利用类可见", rt: redteam, category: "exploit", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.rt.PocCategoryVisible(tt.category); got != tt.want {
				t.Fatalf("PocCategoryVisible(%q) = %v，期望 %v", tt.category, got, tt.want)
			}
		})
	}
}
