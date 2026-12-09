package db

import (
	"strings"
	"testing"
)

// TestBuildDSLNotEqualsEmitsNullSafeSQL 钉住「排除」编译出的 SQL 形态：字符串字段的
// != 必须对 NULL 列也成立（COALESCE），数字字段的 != 必须显式带 IS NULL 分支。否则
// 列值为 NULL 的行会被 WHERE 丢弃（SQL 三值逻辑），`page_title!=x` 静默漏掉没标题的资产。
func TestBuildDSLNotEqualsEmitsNullSafeSQL(t *testing.T) {
	cases := []struct {
		dsl  string
		want []string
		deny []string
	}{
		{"page_title!=login", []string{"COALESCE(page_title,'')", "NOT ILIKE"}, []string{"page_title NOT ILIKE"}},
		{"port!=443", []string{"port IS NULL", "port <>"}, nil},
	}
	for _, c := range cases {
		node, err := ParseDSL(c.dsl)
		if err != nil {
			t.Fatalf("%s: parse: %v", c.dsl, err)
		}
		where, _, err := buildDSLWhere(node)
		if err != nil {
			t.Fatalf("%s: build: %v", c.dsl, err)
		}
		for _, want := range c.want {
			if !strings.Contains(where, want) {
				t.Fatalf("%s 编译出的 SQL 缺少 %q：%s", c.dsl, want, where)
			}
		}
		for _, deny := range c.deny {
			if strings.Contains(where, deny) {
				t.Fatalf("%s 编译出的 SQL 仍是 NULL 不安全的 %q：%s", c.dsl, deny, where)
			}
		}
	}
}
