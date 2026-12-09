package server

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// 模型给的 skill 名会原样落进 skill_usage.skill（TEXT，UTF8 库）。截断必须落在 rune 边界上：
// 按字节切会把 3 字节的中文劈开，PostgreSQL 拒绝整行 INSERT，这条用量/未命中记录静默丢失。
func TestCapLedgerSkillNameCutsOnRuneBoundary(t *testing.T) {
	// 128 不是 3 的倍数：前缀放 127 个 ASCII 字符后接中文，切点正好落在中文中间。
	name := strings.Repeat("a", maxLedgerSkillName-1) + "中文技能名"
	got := capLedgerSkillName(name)
	if len(got) > maxLedgerSkillName {
		t.Fatalf("截断后仍有 %d 字节，超过上限 %d", len(got), maxLedgerSkillName)
	}
	if !utf8.ValidString(got) {
		t.Fatalf("截断产生了非法 UTF-8（PG 会拒收整行）：%q", got)
	}
	if !strings.HasPrefix(name, got) {
		t.Fatalf("截断必须是原串的前缀：%q", got)
	}
}

// 不需要截断的名字原样返回；刚好落在边界上的名字不丢字符。
func TestCapLedgerSkillNameKeepsShortNames(t *testing.T) {
	for _, name := range []string{"api-recon", strings.Repeat("中", 42) + "ab"} {
		if got := capLedgerSkillName(name); got != name {
			t.Fatalf("短名字被改动：%q -> %q", name, got)
		}
	}
	// 恰好 maxLedgerSkillName 字节（且是合法 rune 边界）的串不应被削。
	exact := strings.Repeat("中", maxLedgerSkillName/3) // 126 字节
	if got := capLedgerSkillName(exact); got != exact {
		t.Fatalf("边界内的名字被削：%d 字节 -> %d 字节", len(exact), len(got))
	}
}

// 极端情况：整个串都是 3 字节中文且上限落在第一个字符中间时，结果允许为空但不能是非法 UTF-8。
func TestCapLedgerSkillNameNeverEmitsInvalidUTF8(t *testing.T) {
	for _, n := range []string{"中", "中中", strings.Repeat("中", 50)} {
		for limit := 1; limit <= len(n); limit++ {
			got := capLedgerSkillNameLimit(n, limit)
			if !utf8.ValidString(got) {
				t.Fatalf("limit=%d 时截断出非法 UTF-8：%q", limit, got)
			}
			if len(got) > limit {
				t.Fatalf("limit=%d 时结果 %d 字节超限", limit, len(got))
			}
			if !strings.HasPrefix(n, got) {
				t.Fatalf("limit=%d 时结果不是前缀：%q", limit, got)
			}
		}
	}
}
