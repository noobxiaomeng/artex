package db

import (
	"testing"
	"unicode/utf8"
)

// DSL 结构本身是 ASCII，只有值里会有中文。分词必须只认 ASCII 空白：按单字节
// unicode.IsSpace(rune(s[i])) 判空白会把 UTF-8 续字节 0x85 / 0xA0 当成空白，
// 在汉字中间把 token 切断（内 / 仅 / 你 / 标 / 码 / 入 / 加 / 几 / 传），值停在
// 续字节上还会生成非法 UTF-8 参数。
func TestParseDSLKeepsCJKValuesWhole(t *testing.T) {
	for _, tc := range []struct {
		name, dsl, field, value string
	}{
		// 内 = e5 86 85，续字节 0x85
		{"含 0x85 续字节的汉字", `title=内网系统`, "title", "内网系统"},
		// 标 = e6 a0 87，续字节 0xA0
		{"含 0xA0 续字节的汉字", `title=标题`, "title", "标题"},
		// 加 = e5 8a a0，末字节 0xA0（旧分词会把值截在它前面，留下半个字）
		{"0xA0 在值尾", `domain=加`, "domain", "加"},
		// 你 = e4 bd a0，末字节 0xA0
		{"0xA0 在裸词尾", `接口你`, "", "接口你"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			node, err := ParseDSL(tc.dsl)
			if err != nil {
				t.Fatalf("ParseDSL(%q) 报错：%v", tc.dsl, err)
			}
			if node == nil || node.kind != "leaf" || node.expr == nil {
				t.Fatalf("ParseDSL(%q) = %+v，期望单个 leaf", tc.dsl, node)
			}
			if node.expr.Field != tc.field || node.expr.Value != tc.value {
				t.Fatalf("ParseDSL(%q) = field %q value %q，期望 field %q value %q",
					tc.dsl, node.expr.Field, node.expr.Value, tc.field, tc.value)
			}
			if !utf8.ValidString(node.expr.Value) {
				t.Fatalf("ParseDSL(%q) 的值不是合法 UTF-8：%q", tc.dsl, node.expr.Value)
			}
		})
	}
	// 多子句里的中文值也一样，且 ASCII 空白照旧切分。
	node, err := ParseDSL("title=内网系统 AND domain=example.test")
	if err != nil {
		t.Fatalf("ParseDSL 报错：%v", err)
	}
	if node.kind != "and" || len(node.children) != 2 ||
		node.children[0].expr.Value != "内网系统" || node.children[1].expr.Value != "example.test" {
		t.Fatalf("两个子句的中文值应各自完整：%+v", node)
	}
}
