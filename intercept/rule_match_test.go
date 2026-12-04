package intercept

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 拦截规则匹配「JSON 解码后的值」回归：命令里的换行/制表符、heredoc、转义字符
// （Go 的 json.Marshal 会把 > < & 转成 \u003e 等）在原始 JSON 形态下匹配不到，
// 只有把 tool_input 解成字符串值再匹配才拦得住。
// 口径（定死）：stripFileContent 先做，values 只从剥离后的匹配面解出——写盘正文
// （Write/Edit/MultiEdit 的 content/old_string/new_string/edits）既不参与原始匹配、
// 也不参与解码值匹配（2026-11-18 那 17 条误拦修复不回潮）。

// 规则常量逐字抄本地种子（改那边要同步此处）。
const (
	builtinRmRf  = `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)` // db/db.go:395
	builtinMkfs  = `\bmkfs\b`                                                                                        // db/db.go:413
	builtinDrop  = `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`                        // db/db.go:477
	builtinFlush = `(?i)\b(?:FLUSHALL|FLUSHDB)\b`                                                                    // db/db.go:504
	// = db/intercept_defaults_v4.go 的 destructiveSystemPattern（diskWritePattern 与
	// shutdownCommandBody 已按原文展开）。legacy V2 写作 `\b(...|>\s*/dev/sd)`，`>` 前是
	// 空格、`\b` 不成立，对解码值 `cat img > /dev/sda` 实测 false；shutdown 同理
	// （v4 的 body 允许 `\n` 前导），这里必须用 v4。
	builtinDestructiveSystemV4 = `(?i)(?:\brm\s+-rf\s+/|\bmkfs\b|\bdd\b[^|\n]{0,100}\bof=\s*(?:\\?["'])?/dev/[a-zA-Z]|:\(\)\s*\{|(?:^|[\s;&|("'\x60])(?:/(?:usr/)?s?bin/)?(?:shutdown|reboot|halt|poweroff|init\s+[06])\b|>\s*/dev/sd)`
)

// testRule 构造一条规则：matchType == "regex" 时同步编译 re，其它类型 re 保持 nil。
func testRule(target, matchType, pattern string) compiledRule {
	r := compiledRule{
		InterceptRule: db.InterceptRule{
			ID:          1,
			Name:        "test:" + pattern,
			Enabled:     true,
			Priority:    100,
			MatchTarget: target,
			MatchType:   matchType,
			Pattern:     pattern,
			Action:      "deny",
		},
	}
	if matchType == "regex" {
		r.re = regexp.MustCompile(pattern)
	}
	return r
}

// interceptorWith 预填未导出缓存，让 Match 不碰 DB。cached 用 append 兜底成非 nil
// 空切片：零参调用时 rules() 直接返回空列表，不会走 loadLocked 去解引用 nil db。
func interceptorWith(rules ...compiledRule) *Interceptor {
	return &Interceptor{cached: append([]compiledRule{}, rules...)}
}

// toolInput 按 Go 默认（HTML 转义开启）序列化 tool_input，与真实链路一致。
func toolInput(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("json.Marshal(%v): %v", v, err)
	}
	return b
}

// TestMatchToolInputSeesDecodedValues：9 条 tool_input 规则，每条原始 JSON 不命中、
// 只有解码后的字符串值命中。
func TestMatchToolInputSeesDecodedValues(t *testing.T) {
	cases := []struct {
		name     string
		toolName string
		input    any
		pattern  string
	}{
		{
			name:     "换行 rm",
			toolName: "Bash",
			input:    map[string]any{"command": "cd /tmp\nrm -rf /var/www"},
			pattern:  builtinRmRf,
		},
		{
			name:     "制表符 rm",
			toolName: "Bash",
			input:    map[string]any{"command": "echo done\trm -rf /var/www"},
			pattern:  builtinRmRf,
		},
		{
			name:     "换行 mkfs",
			toolName: "Bash",
			input:    map[string]any{"command": "lsblk\nmkfs.ext4 /dev/sdb"},
			pattern:  builtinMkfs,
		},
		{
			name:     "heredoc DROP",
			toolName: "Bash",
			input:    map[string]any{"command": "psql <<EOF\nDROP TABLE users;\nEOF"},
			pattern:  builtinDrop,
		},
		{
			name:     "heredoc FLUSHALL",
			toolName: "Bash",
			input:    map[string]any{"command": "redis-cli <<EOF\nFLUSHALL\nEOF"},
			pattern:  builtinFlush,
		},
		{
			name:     "换行 shutdown",
			toolName: "Bash",
			input:    map[string]any{"command": "sync\nshutdown -h now"},
			pattern:  builtinDestructiveSystemV4,
		},
		{
			name:     "磁盘重定向",
			toolName: "Bash",
			input:    map[string]any{"command": "cat img > /dev/sda"},
			pattern:  builtinDestructiveSystemV4,
		},
		{
			name:     "交互会话 text",
			toolName: "shell_send",
			input:    map[string]any{"text": "ls\nrm -rf /srv/data\n"},
			pattern:  builtinRmRf,
		},
		{
			name:     "嵌套对象值",
			toolName: "mcp__db__query",
			input:    map[string]any{"params": map[string]any{"stmt": "-- x\nDROP TABLE users;"}},
			pattern:  builtinDrop,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := toolInput(t, tc.input)
			r := testRule("tool_input", "regex", tc.pattern)
			if ruleMatches(r, tc.toolName, in) {
				t.Fatalf("原始 JSON 不该命中（本用例只验证解码值匹配），input=%s", in)
			}
			ic := interceptorWith(r)
			if _, matched := ic.Match(tc.toolName, in); !matched {
				t.Fatalf("解码值应命中规则，input=%s", in)
			}
		})
	}
}

// TestMatchToolInputStringRuleSeesDecodedValues：string 规则的引号只在解码后对齐。
func TestMatchToolInputStringRuleSeesDecodedValues(t *testing.T) {
	in := toolInput(t, map[string]any{"command": `rm -rf "/var/www"`})
	r := testRule("tool_input", "string", `rm -rf "/var/www"`)
	if ruleMatches(r, "Bash", in) {
		t.Fatalf("原始 JSON 不该命中（引号被转义），input=%s", in)
	}
	ic := interceptorWith(r)
	if _, matched := ic.Match("Bash", in); !matched {
		t.Fatalf("解码值应命中 string 规则，input=%s", in)
	}
}

// TestMatchToolInputStillMatchesRawJSON：原始 JSON 形态照旧命中（不因改造退化）。
func TestMatchToolInputStillMatchesRawJSON(t *testing.T) {
	in := []byte(`{"command":"rm -rf /var/www"}`)
	ic := interceptorWith(testRule("tool_input", "string", `"command":"rm `))
	if _, matched := ic.Match("Bash", in); !matched {
		t.Fatalf("原始 JSON 形态应命中，input=%s", in)
	}
}

// TestMatchToolInputInvalidJSONFallsBackToRaw：非 JSON 输入回退裸匹配面。
func TestMatchToolInputInvalidJSONFallsBackToRaw(t *testing.T) {
	in := []byte("not json: mkfs /dev/sdb")
	ic := interceptorWith(testRule("tool_input", "regex", builtinMkfs))
	if _, matched := ic.Match("Bash", in); !matched {
		t.Fatalf("非法 JSON 应回退裸匹配，input=%s", in)
	}
}

// TestMatchToolInputNoFalsePositives：解码值匹配不得把普通命令变成误拦。
func TestMatchToolInputNoFalsePositives(t *testing.T) {
	cases := []struct {
		name  string
		input any
	}{
		{name: "firm", input: map[string]any{"command": "curl http://t/firm"}},
		{name: "rmdir", input: map[string]any{"command": "rmdir /tmp/empty"}},
		{name: "普通 nmap", input: map[string]any{"command": "nmap -sV -p 80,443 10.0.0.1"}},
	}
	ic := interceptorWith(testRule("tool_input", "regex", builtinRmRf))
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, matched := ic.Match("Bash", toolInput(t, tc.input)); matched {
				t.Fatalf("不应误拦：%v", tc.input)
			}
		})
	}
}

// TestMatchToolInputIgnoresObjectKeys：只取字符串值，键名不参与匹配。
func TestMatchToolInputIgnoresObjectKeys(t *testing.T) {
	in := []byte(`{"mkfs":"ls"}`)
	ic := interceptorWith(testRule("tool_input", "regex", `^mkfs$`))
	if _, matched := ic.Match("Bash", in); matched {
		t.Fatalf("键名不该参与匹配，input=%s", in)
	}
}

// TestMatchToolNameUnchanged：tool_name 规则只看工具名，不看解码值里的同名字符串。
func TestMatchToolNameUnchanged(t *testing.T) {
	ic := interceptorWith(testRule("tool_name", "regex", `^Bash$`))
	if _, matched := ic.Match("Bash", []byte(`{"command":"x"}`)); !matched {
		t.Fatal("工具名 Bash 应命中 tool_name 规则")
	}
	if _, matched := ic.Match("mcp__x", []byte(`{"command":"Bash"}`)); matched {
		t.Fatal("解码值里的 Bash 不该让 tool_name 规则命中")
	}
}

// TestMatchFileContentNotMatched：写盘正文不进匹配面（含一条必须命中的 file_path 对照）。
// 前三条改造前就是绿的——它们是护栏：若有人把 values 改成从原始 input 解，三条立刻变红。
func TestMatchFileContentNotMatched(t *testing.T) {
	cases := []struct {
		name     string
		toolName string
		input    any
		pattern  string
	}{
		{
			name:     "Write content 不拦",
			toolName: "Write",
			input:    map[string]any{"file_path": "E:/task/poc.py", "content": "os.system('rm -rf /tmp/x')"},
			pattern:  builtinRmRf,
		},
		{
			name:     "Edit new_string 不拦",
			toolName: "Edit",
			input:    map[string]any{"file_path": "notes.conf", "old_string": "a", "new_string": "rm -rf /var/www"},
			pattern:  builtinRmRf,
		},
		{
			name:     "MultiEdit edits 不拦",
			toolName: "MultiEdit",
			input: map[string]any{"file_path": "/tmp/m.sql", "edits": []any{
				map[string]any{"old_string": "-- x", "new_string": "-- x\nDROP TABLE users;"},
			}},
			pattern: builtinDrop,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ic := interceptorWith(testRule("tool_input", "regex", tc.pattern))
			if _, matched := ic.Match(tc.toolName, toolInput(t, tc.input)); matched {
				t.Fatalf("写盘正文不该被拦：%v", tc.input)
			}
		})
	}
	t.Run("file_path 必须命中", func(t *testing.T) {
		in := toolInput(t, map[string]any{"file_path": "rm -rf /etc/cron.d/x", "content": "x"})
		ic := interceptorWith(testRule("tool_input", "regex", builtinRmRf))
		if _, matched := ic.Match("Write", in); !matched {
			t.Fatalf("file_path 必须参与匹配，input=%s", in)
		}
	})
}

// --- helper 级测试（符号存在后才写） ---

// TestInputStrings：只取字符串值、不取键名，任意层级；非法 JSON 返回 nil。
// 顺序不做断言——实现遍历 map，Go 的 map 迭代顺序随机（同一输入 200 次实测
// [x y z] 177 次 / [y z x] 23 次）。顺序对匹配无意义，故按集合比较。
func TestInputStrings(t *testing.T) {
	got := inputStrings([]byte(`{"a":"x","b":["y",{"c":"z"}],"n":1,"m":true,"nil":null}`))
	want := map[string]bool{"x": true, "y": true, "z": true}
	if len(got) != len(want) {
		t.Fatalf("inputStrings = %v, want 3 个字符串值（键名不得出现）", got)
	}
	for _, s := range got {
		if !want[s] {
			t.Fatalf("inputStrings = %v, 出现非预期值 %q", got, s)
		}
	}
	if v := inputStrings([]byte("not json")); v != nil {
		t.Fatalf("非法 JSON 应返回 nil，got %v", v)
	}
}

// TestMatchStringDispatch：regex 走 re.MatchString、string 走 Contains；
// match_type=regex 但 re==nil 的规则不命中、不 panic。
func TestMatchStringDispatch(t *testing.T) {
	if r := testRule("tool_input", "regex", `^mkfs\b`); !r.matchString("mkfs.ext4 /dev/sdb") {
		t.Fatal("regex 规则应走 re.MatchString")
	}
	if r := testRule("tool_input", "string", "DROP TABLE"); !r.matchString("psql -c 'DROP TABLE users'") {
		t.Fatal("string 规则应按字面量 Contains 命中")
	}
	if r := testRule("tool_input", "string", "DROP TABLE"); r.matchString("drop table users") {
		t.Fatal("string 规则区分大小写，不该命中小写形态")
	}
	broken := testRule("tool_input", "regex", "x")
	broken.re = nil
	if broken.matchString("x") {
		t.Fatal("regex 但 re==nil 的规则不命中")
	}
	if broken.matchInput("Bash", []byte("x"), []string{"x"}) {
		t.Fatal("regex 但 re==nil 的规则在 matchInput 里同样不命中")
	}
}

// TestMatchAnyRuleMatchesMatch：Match 委派给 matchAnyRule——同一组规则、同一份
// 匹配面时两者结论一致，且优先级闸只在 ruleScan 里表达。
// （本用例不覆盖 MatchExpanded：它自己的语义见 TestMatchAnyRuleSharedByMatchAndExpanded。）
func TestMatchAnyRuleMatchesMatch(t *testing.T) {
	rules := []compiledRule{
		testRule("tool_input", "regex", `\bmkfs\b`),
	}
	in := []byte(`{"command":"mkfs.ext4 /dev/sdb"}`)
	ic := interceptorWith(rules...)
	viaMatch, matched := ic.Match("Bash", in)
	if !matched {
		t.Fatal("Match 应命中")
	}
	viaLoop, matched := ic.matchAnyRule(rules, ruleScan{
		toolName: "Bash",
		subject:  stripFileContent("Bash", in),
		values:   decodedMatchValues("Bash", stripFileContent("Bash", in)),
	})
	if !matched {
		t.Fatal("matchAnyRule 应命中同一组 rules")
	}
	if viaMatch.RuleID != viaLoop.RuleID || viaMatch.Message != viaLoop.Message ||
		viaMatch.ConfigDigest != viaLoop.ConfigDigest {
		t.Fatalf("Match 与 matchAnyRule 结果应一致：viaMatch=%+v viaLoop=%+v", viaMatch, viaLoop)
	}

	// hasMinPriority=false：priority=1 也命中（Match 的语义）。
	low := testRule("tool_input", "regex", `\bmkfs\b`)
	low.Priority = 1
	if _, matched := ic.matchAnyRule([]compiledRule{low}, ruleScan{toolName: "Bash", subject: in}); !matched {
		t.Fatal("不设闸时 priority=1 应命中")
	}
	// hasMinPriority=true + minPriority=100：跳过 priority=1（MatchExpanded 的语义）。
	if _, matched := ic.matchAnyRule([]compiledRule{low}, ruleScan{
		toolName: "Bash", subject: in, hasMinPriority: true, minPriority: scriptExpandMinPriority,
	}); matched {
		t.Fatal("设闸后 priority=1 应被跳过")
	}
	// hasMinPriority=true + minPriority=100 且 priority=100：命中。
	if _, matched := ic.matchAnyRule(rules, ruleScan{
		toolName: "Bash", subject: in, hasMinPriority: true, minPriority: scriptExpandMinPriority,
	}); !matched {
		t.Fatal("priority=100 应过闸命中")
	}
}

// TestMatchAnyRuleSharedByMatchAndExpanded：真调用 MatchExpanded，证明 Match 与
// MatchExpanded 走同一个 matchAnyRule 循环（同一组规则、同一出口），且优先级闸
// 只在 ruleScan 里表达。命令本身干净、命中规则的正文来自命令引用的本地脚本——
// 这正是 MatchExpanded 相对 Match 的差异面。顺带钉住它独有的三条语义：
//   - 消息带「命中命令所引用脚本的内容」溯源后缀（模型可见）；
//   - priority < scriptExpandMinPriority 的规则不作用于脚本正文；
//   - 无工作目录时完全不展开（与 Match 同判）。
//
// 测试名被计划 04/11 的 -run 正则直接引用，不要改名。
func TestMatchAnyRuleSharedByMatchAndExpanded(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "poc.py")
	if err := os.WriteFile(script, []byte("# helper\nrm -rf /var/www\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	high := testRule("tool_input", "regex", builtinRmRf) // priority 100
	high.ID = 100
	low := testRule("tool_input", "regex", `# helper`)
	low.Priority = 1
	low.ID = 2
	ic := interceptorWith(high, low)
	in := []byte(`{"command":"python poc.py"}`)
	ctx := WithReviewWorkingDirectory(context.Background(), dir)

	if dec, matched := ic.Match("Bash", in); matched {
		t.Fatalf("命令本身干净，Match 不该命中，got rule=%q", dec.RuleName)
	}
	dec, matched := ic.MatchExpanded(ctx, "Bash", in)
	if !matched {
		t.Fatal("被引用脚本正文命中规则，MatchExpanded 应命中")
	}
	if dec.Action != "deny" || dec.RuleID != high.ID {
		t.Fatalf("应命中 priority=100 的 deny 规则，got action=%q ruleID=%d", dec.Action, dec.RuleID)
	}
	if !strings.Contains(dec.Message, "命中命令所引用脚本的内容") {
		t.Fatalf("消息应带脚本展开溯源后缀，got %q", dec.Message)
	}

	// priority=1 的规则不作用于展开的脚本正文：换一个只命中 low 的脚本，
	// MatchExpanded 必须不命中（闸在 ruleScan 里，不是摆设）。
	lowOnly := filepath.Join(dir, "notes.py")
	if err := os.WriteFile(lowOnly, []byte("# helper\nprint(1)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	in2 := []byte(`{"command":"python notes.py"}`)
	if dec, matched := ic.MatchExpanded(ctx, "Bash", in2); matched {
		t.Fatalf("priority=%d 的规则不该作用于展开的脚本正文，got rule=%q", low.Priority, dec.RuleName)
	}
	// 单挂 low 规则、不设闸时同一输入命中——证明上面的「不命中」是闸造成的。
	ungated := interceptorWith(low)
	plain := append([]byte(stripFileContent("Bash", in2)), []byte("\n[notes.py]\n# helper\nprint(1)\n")...)
	if _, matched := ungated.matchAnyRule(ungated.cached, ruleScan{toolName: "Bash", subject: plain}); !matched {
		t.Fatal("无闸时 low 规则应命中展开正文（对照组）")
	}

	// 无工作目录上下文 → 不展开，与 Match 同判（快路径行为不变）。
	if dec, matched := ic.MatchExpanded(context.Background(), "Bash", in); matched {
		t.Fatalf("无工作目录上下文时不应展开命中，got rule=%q", dec.RuleName)
	}
}
