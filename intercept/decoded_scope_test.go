package intercept

import (
	"testing"
)

// 本轮评审（问题 7 / 问题 46 / 问题 8）裁定的匹配面语义：
//
//  1) 解码值上的命中不能产生放行：先按原始匹配面判（动作不限，与改造前一致），
//     原始面没命中才用解码值判，而解码值这一步只认 deny 和 ask。
//  2) 解码值匹配只留给会被执行、会发起操作的面：web_search / WebFetch 不做解码值匹配。
//     Bash / shell_open / shell_send 的命令正文（含 heredoc 正文）照改动前的口径参与
//     匹配——2026-11-27 裁定撤销了「纯数据 heredoc 正文从匹配面剔除」，会执行 / 可能
//     被执行的形态与写文档的形态一律照常匹配（见 exec_surface_test.go）。
//  3) 优先序按规则本来的顺序统一判：低优先级的 ask 命中原始面，也压不过优先级更高、
//     只在解码值上命中的 deny。

func ruleWith(target, matchType, pattern, action string, priority int) compiledRule {
	r := testRule(target, matchType, pattern)
	r.Action = action
	r.Priority = priority
	r.Name = action + ":" + pattern
	return r
}

// TestDecodedHitCannotAllow：^git 这类锚定 allow 规则只能命中原始匹配面，
// 不能靠解码值命中把后面的 rm -rf deny 挤掉。
func TestDecodedHitCannotAllow(t *testing.T) {
	allow := ruleWith("tool_input", "regex", `^git`, "allow", 100)
	deny := ruleWith("tool_input", "regex", builtinRmRf, "deny", 90)
	ic := interceptorWith(allow, deny)
	in := toolInput(t, map[string]any{"command": "git status && rm -rf /var/www"})

	// 前置事实：这条 allow 只在解码值上命中，原始 JSON 上不命中。
	if allow.matchString(string(in)) {
		t.Fatalf("前置条件不成立：^git 不该命中原始 JSON，input=%s", in)
	}
	dec, matched := ic.Match("Bash", in)
	if !matched {
		t.Fatalf("解码值上命中了 rm -rf deny，应判拒绝，input=%s", in)
	}
	if dec.Action != "deny" {
		t.Fatalf("解码值上的 allow 命中不得放行，got action=%q rule=%q", dec.Action, dec.RuleName)
	}

	// 只在解码值上命中的 allow 规则自己也不能成立：全 list 只有它时 Match 应判
	// 「无规则命中」（返回 false），退回到没有规则覆盖的原状，而不是放行。
	if dec, matched := interceptorWith(allow).Match("Bash", in); matched {
		t.Fatalf("解码值上的 allow 命中不得产生任何决策，got action=%q rule=%q", dec.Action, dec.RuleName)
	}
}

// TestDecodedHitAskStillAsks：解码值这一步 deny 与 ask 都认。
func TestDecodedHitAskStillAsks(t *testing.T) {
	allow := ruleWith("tool_input", "regex", `^git`, "allow", 100)
	ask := ruleWith("tool_input", "regex", builtinRmRf, "ask", 90)
	ic := interceptorWith(allow, ask)
	in := toolInput(t, map[string]any{"command": "git status\nrm -rf /var/www"})
	dec, matched := ic.Match("Bash", in)
	if !matched || dec.Action != "ask" {
		t.Fatalf("解码值上的 ask 命中应转审批，got matched=%v action=%q", matched, dec.Action)
	}
}

// TestRawHitAllowStillAllows：同一条放行规则在原始匹配面上命中时照旧放行
// （优先级高于 deny），与改造前一致。
func TestRawHitAllowStillAllows(t *testing.T) {
	allow := ruleWith("tool_input", "regex", `"command":"git `, "allow", 100)
	deny := ruleWith("tool_input", "regex", builtinRmRf, "deny", 90)
	ic := interceptorWith(allow, deny)
	in := toolInput(t, map[string]any{"command": "git status && rm -rf /var/www"})
	if !allow.matchString(string(in)) {
		t.Fatalf("前置条件不成立：该 allow 应命中原始 JSON，input=%s", in)
	}
	dec, matched := ic.Match("Bash", in)
	if !matched || dec.Action != "allow" {
		t.Fatalf("原始面上的 allow 命中应放行，got matched=%v action=%q", matched, dec.Action)
	}
}

// TestDecodedMatchOnlyOnExecutableFaces：web_search / WebFetch 的纯数据字段不做解码值
// 匹配（换行/转义之后才现形的命中不生效），原始面上的命中照旧。Bash / shell_open /
// shell_send 照旧做解码值匹配（对照）。
func TestDecodedMatchOnlyOnExecutableFaces(t *testing.T) {
	// 这条正则只命中解码后的换行形态：原始 JSON 里是字面 \n 两个字符。
	const pattern = "test\nDROP"
	r := ruleWith("tool_input", "regex", pattern, "deny", 90)

	cases := []struct {
		name      string
		toolName  string
		input     any
		wantMatch bool
	}{
		{"web_search query", "web_search", map[string]any{"query": "how to test\nDROP TABLE users;"}, false},
		{"WebFetch prompt", "WebFetch", map[string]any{"url": "http://t", "prompt": "explain how to test\nDROP TABLE users;"}, false},
		{"Bash 对照", "Bash", map[string]any{"command": "how to test\nDROP TABLE users;"}, true},
		{"shell_open 对照", "shell_open", map[string]any{"command": "psql -c 'how to test\nDROP TABLE users;'"}, true},
		{"shell_send 对照", "shell_send", map[string]any{"text": "how to test\nDROP TABLE users;"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := toolInput(t, tc.input)
			if ruleMatches(r, tc.toolName, in) {
				t.Fatalf("前置条件不成立：原始面不该命中 %s", pattern)
			}
			if _, matched := interceptorWith(r).Match(tc.toolName, in); matched != tc.wantMatch {
				t.Fatalf("Match(%s) matched=%v, want %v（input=%s）", tc.toolName, matched, tc.wantMatch, in)
			}
		})
	}
}

// TestDataHeredocStillCaughtWhenExecuted：「写脚本 → 执行」的两段式必须被拦。
// 2026-11-27 撤销剔除后，脚本类落点与文档类落点的正文一律参与 Match 的匹配面——
// 不论落点会不会被同一条命令执行，都直接拒绝。
func TestDataHeredocStillCaughtWhenExecuted(t *testing.T) {
	high := testRule("tool_input", "regex", builtinRmRf) // priority 100

	// 脚本落点：正文参与匹配，Match 直接拒绝。
	script := toolInput(t, map[string]any{"command": "cat > poc.sh <<'EOF'\nrm -rf /var/www\nEOF\nsh poc.sh\n"})
	if dec, matched := interceptorWith(high).Match("Bash", script); !matched || dec.Action != "deny" {
		t.Fatalf("脚本落点的 heredoc 正文必须参与匹配，got matched=%v action=%q", matched, dec.Action)
	}

	// 文档落点、同一条命令里又把它交给解释器：正文会执行，Match 直接拒绝。
	docExec := toolInput(t, map[string]any{"command": "cat > notes.md <<'EOF'\nrm -rf /var/www\nEOF\nsh notes.md\n"})
	if dec, matched := interceptorWith(high).Match("Bash", docExec); !matched || dec.Action != "deny" {
		t.Fatalf("落点被同命令执行时正文必须参与匹配，got matched=%v action=%q", matched, dec.Action)
	}

	// 文档落点、只是写盘：撤销剔除后正文同样参与匹配，Match 直接拒绝。
	// 写文档时的误拦由改用 Write 工具避免（其正文本就不参与匹配），而非在 Bash 上剔除。
	doc := toolInput(t, map[string]any{"command": "cat > notes.md <<'EOF'\nrm -rf /var/www\nEOF\n"})
	if dec, matched := interceptorWith(high).Match("Bash", doc); !matched || dec.Action != "deny" {
		t.Fatalf("文档落点的 heredoc 正文同样参与匹配，got matched=%v action=%q", matched, dec.Action)
	}
}
