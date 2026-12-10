package guard

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
	"github.com/Autumn-27/norma/hook"
)

// fakeScope 是内存版 ScopeSource，记录被调用次数，供白名单/闸门次序断言使用。
type fakeScope struct {
	rows  []intercept.ScopeRow
	err   error
	calls int
}

func (f *fakeScope) ListTaskScope(taskID int64) ([]intercept.ScopeRow, error) {
	f.calls++
	return f.rows, f.err
}

// policyOf 把固定策略包成 scopePolicy 回调。
func policyOf(p *ScopePolicy) func(context.Context) (*ScopePolicy, error) {
	return func(context.Context) (*ScopePolicy, error) { return p, nil }
}

// mustPolicy 从内嵌档位取一条 ScopePolicy。
func mustPolicy(t *testing.T, key string) *ScopePolicy {
	t.Helper()
	def, err := taskprofile.Load(key)
	if err != nil {
		t.Fatalf("load %s: %v", key, err)
	}
	return ScopePolicyFromDefinition(def)
}

// taskCtx 造一个带 task id 的 ctx。
func taskCtx() context.Context {
	return intercept.WithTaskContext(context.Background(), "123", "", nil)
}

// callGate 走公开的 PreToolUse 入口（带 task id），返回 block 与消息。
func callGate(t *testing.T, g *Guard, tool, input string) (bool, string) {
	t.Helper()
	b, msg, _ := g.Hooks().PreToolUse(taskCtx(), tool, []byte(input))
	return b, msg
}

type auditRec struct {
	status string
	msg    string
}

// collectAudit 注入一个记录型 sink，返回其切片指针。
func collectAudit(g *Guard) *[]auditRec {
	recs := &[]auditRec{}
	g.scopeAudit = func(_ context.Context, dec intercept.Decision, _ string, _ []byte, status string) {
		*recs = append(*recs, auditRec{status: status, msg: dec.Message})
	}
	return recs
}

func TestScopeDecisionFor(t *testing.T) {
	deny := &ScopePolicy{OutOfScopeAction: "deny"}
	ask := &ScopePolicy{OutOfScopeAction: "ask"}
	record := &ScopePolicy{OutOfScopeAction: "record"}
	empty := &ScopePolicy{OutOfScopeAction: ""}
	unknown := &ScopePolicy{OutOfScopeAction: "whatever"}
	cases := []struct {
		name string
		v    intercept.ScopeVerdict
		p    *ScopePolicy
		want ScopeGateDecision
	}{
		{"in_passes", intercept.ScopeIn, deny, ScopeGatePass},
		{"unknown_passes", intercept.ScopeUnknown, deny, ScopeGatePass},
		{"out_deny", intercept.ScopeOut, deny, ScopeGateDeny},
		{"out_ask", intercept.ScopeOut, ask, ScopeGateAsk},
		{"out_record", intercept.ScopeOut, record, ScopeGateRecord},
		{"out_empty_record", intercept.ScopeOut, empty, ScopeGateRecord},
		{"out_unknown_action_record", intercept.ScopeOut, unknown, ScopeGateRecord},
		{"out_nil_policy_deny", intercept.ScopeOut, nil, ScopeGateDeny},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ScopeDecisionFor(c.v, c.p); got != c.want {
				t.Fatalf("ScopeDecisionFor(%v, %+v) = %v, want %v", c.v, c.p, got, c.want)
			}
		})
	}
}

func TestScopePolicyFromDefinition(t *testing.T) {
	type want struct {
		out, load      string
		askSecs        int
		askAct         string
		exemptNonEmpty bool
	}
	profiles := map[string]want{
		// 通用档 2026-12-10 起：转人工的审批等 1 秒没人答就放行（老大定，任务 #30 复盘 R2）。
		"general": {out: "record", load: "allow", askSecs: 1, askAct: "allow", exemptNonEmpty: true},
		"src":     {out: "deny", load: "deny", askSecs: 0, askAct: "", exemptNonEmpty: true},
		"redteam": {out: "ask", load: "deny", askSecs: 600, askAct: "deny", exemptNonEmpty: false},
	}
	for key, w := range profiles {
		t.Run(key, func(t *testing.T) {
			def, err := taskprofile.Load(key)
			if err != nil {
				t.Fatalf("load %s: %v", key, err)
			}
			p := ScopePolicyFromDefinition(def)
			if p == nil {
				t.Fatal("nil policy")
			}
			if p.OutOfScopeAction != w.out || p.LoadFailureAction != w.load {
				t.Fatalf("actions = %q/%q, want %q/%q", p.OutOfScopeAction, p.LoadFailureAction, w.out, w.load)
			}
			if p.AskTimeoutSeconds != w.askSecs || p.AskTimeoutAction != w.askAct {
				t.Fatalf("timeout = %d/%q, want %d/%q", p.AskTimeoutSeconds, p.AskTimeoutAction, w.askSecs, w.askAct)
			}
			if (len(p.ExemptDomains) > 0) != w.exemptNonEmpty {
				t.Fatalf("exemptNonEmpty = %v, want %v (%v)", len(p.ExemptDomains) > 0, w.exemptNonEmpty, p.ExemptDomains)
			}
		})
	}
	if ScopePolicyFromDefinition(nil) != nil {
		t.Fatal("nil definition must yield nil policy")
	}
}

func TestScopePolicyFromRuntime(t *testing.T) {
	for _, key := range []string{"general", "src", "redteam"} {
		t.Run(key, func(t *testing.T) {
			def, err := taskprofile.Load(key)
			if err != nil {
				t.Fatalf("load %s: %v", key, err)
			}
			fromDef := ScopePolicyFromDefinition(def)
			fromRt := ScopePolicyFromRuntime(taskprofile.RuntimeFromDefinition(def))
			if fromRt == nil {
				t.Fatal("nil runtime policy")
			}
			if fromDef.OutOfScopeAction != fromRt.OutOfScopeAction ||
				fromDef.LoadFailureAction != fromRt.LoadFailureAction ||
				fromDef.AskTimeoutSeconds != fromRt.AskTimeoutSeconds ||
				fromDef.AskTimeoutAction != fromRt.AskTimeoutAction {
				t.Fatalf("FromRuntime mismatch with FromDefinition: %+v vs %+v", fromRt, fromDef)
			}
			if len(fromDef.ExemptDomains) != len(fromRt.ExemptDomains) {
				t.Fatalf("exempt len %d != %d", len(fromRt.ExemptDomains), len(fromDef.ExemptDomains))
			}
		})
	}
	if ScopePolicyFromRuntime(nil) != nil {
		t.Fatal("nil runtime must yield nil policy")
	}
}

func TestGuardScopeGateInAndEmptyPass(t *testing.T) {
	t.Run("in_passes", func(t *testing.T) {
		src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
		g := NewWithScope(nil, src, policyOf(mustPolicy(t, "src")), nil)
		recs := collectAudit(g)
		block, msg := callGate(t, g, "Bash", `{"command":"curl http://10.0.0.5/"}`)
		if block {
			t.Fatalf("In candidate must pass, got block: %s", msg)
		}
		if len(*recs) != 0 {
			t.Fatalf("In candidate must not audit, got %d", len(*recs))
		}
	})
	t.Run("empty_rows_unknown_passes", func(t *testing.T) {
		src := &fakeScope{rows: nil}
		g := NewWithScope(nil, src, policyOf(mustPolicy(t, "src")), nil)
		recs := collectAudit(g)
		block, msg := callGate(t, g, "Bash", `{"command":"curl http://10.9.9.9/"}`)
		if block {
			t.Fatalf("empty rows (Unknown) must pass, got block: %s", msg)
		}
		if len(*recs) != 0 {
			t.Fatalf("Unknown must not audit, got %d", len(*recs))
		}
	})
}

func TestGuardScopeGateMixedInAndUnknownPasses(t *testing.T) {
	t.Run("in_plus_unknown_passes", func(t *testing.T) {
		// 空 rows（Unknown）+ 豁免域 pypi.org（In）→ 混合 In+Unknown → 放行。
		p := mustPolicy(t, "src")
		p.ExemptDomains = []string{"pypi.org"}
		src := &fakeScope{rows: nil}
		g := NewWithScope(nil, src, policyOf(p), nil)
		recs := collectAudit(g)
		block, msg := callGate(t, g, "Bash", `{"command":"curl https://pypi.org/simple https://other.example.com/"}`)
		if block {
			t.Fatalf("In+Unknown must pass, got block: %s", msg)
		}
		if len(*recs) != 0 {
			t.Fatalf("In+Unknown must not audit, got %d", len(*recs))
		}
	})
	t.Run("in_plus_out_blocks", func(t *testing.T) {
		p := mustPolicy(t, "src")
		p.ExemptDomains = []string{"pypi.org"}
		src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
		g := NewWithScope(nil, src, policyOf(p), nil)
		block, msg := callGate(t, g, "Bash", `{"command":"curl https://pypi.org/ http://192.168.1.5/"}`)
		if !block {
			t.Fatalf("In+Out must block, got pass")
		}
		if !strings.Contains(msg, "范围") {
			t.Fatalf("block message should mention 范围: %q", msg)
		}
	})
}

func TestGuardScopeGateRecordPersists(t *testing.T) {
	src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
	g := NewWithScope(nil, src, policyOf(mustPolicy(t, "general")), nil)
	recs := collectAudit(g)
	block, msg := callGate(t, g, "Bash", `{"command":"curl http://192.168.1.5/"}`)
	if block {
		t.Fatalf("record policy must not block, got block: %s", msg)
	}
	if len(*recs) != 1 {
		t.Fatalf("want exactly 1 audit record, got %d", len(*recs))
	}
	r := (*recs)[0]
	if r.status != "allowed" && r.status != "denied" {
		t.Fatalf("status must be allowed/denied, got %q", r.status)
	}
	if !strings.Contains(r.msg, "范围外") {
		t.Fatalf("record message should mention 范围外: %q", r.msg)
	}
}

func TestGuardScopeGateDenyBlocks(t *testing.T) {
	src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
	g := NewWithScope(nil, src, policyOf(mustPolicy(t, "src")), nil)
	block, msg := callGate(t, g, "Bash", `{"command":"curl http://192.168.1.5/"}`)
	if !block {
		t.Fatal("deny policy must block out-of-scope host")
	}
	if !strings.Contains(msg, "范围") {
		t.Fatalf("block message should mention 范围: %q", msg)
	}
}

func TestGuardScopeGateCIDRCandidate(t *testing.T) {
	t.Run("within_passes", func(t *testing.T) {
		src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
		g := NewWithScope(nil, src, policyOf(mustPolicy(t, "src")), nil)
		block, msg := callGate(t, g, "Bash", `{"command":"nmap 10.0.0.0/24"}`)
		if block {
			t.Fatalf("candidate network within registered range must pass, got block: %s", msg)
		}
	})
	t.Run("wider_blocks", func(t *testing.T) {
		src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/24"}}}
		g := NewWithScope(nil, src, policyOf(mustPolicy(t, "src")), nil)
		block, msg := callGate(t, g, "Bash", `{"command":"nmap 10.0.0.0/16"}`)
		if !block {
			t.Fatal("candidate network wider than registered range must block")
		}
		if !strings.Contains(msg, "范围") {
			t.Fatalf("block message should mention 范围: %q", msg)
		}
	})
	t.Run("host_only_rows_network_blocks_like_bare_ip", func(t *testing.T) {
		// 安全复核问题 1：SRC 档任务只有 root_domain 行（没有 ip/cidr 行）时，
		// 网段候选必须与裸 IP 同等被拒——不能让 10.9.9.0/24 这种写法绕过「范围外拒绝」。
		rows := []intercept.ScopeRow{{Kind: "root_domain", Domain: "corp.internal"}}
		g := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "src")), nil)
		bareBlock, _, _ := g.Hooks().PreToolUse(taskCtx(), "Bash", []byte(`{"command":"nmap 10.9.9.9"}`))
		if !bareBlock {
			t.Fatal("bare out-of-range IP under SRC deny must block (baseline)")
		}
		block, msg := callGate(t, g, "Bash", `{"command":"nmap 10.9.9.0/24"}`)
		if !block {
			t.Fatalf("network candidate must block like a bare IP when task has host rows, got pass: %s", msg)
		}
		if !strings.Contains(msg, "范围") {
			t.Fatalf("block message should mention 范围: %q", msg)
		}
	})
	t.Run("host_only_rows_network_ask_and_record", func(t *testing.T) {
		// 同一条目在红队档（ask）与通用档（record）也要与裸 IP 对称，不再是 Unknown→静默放行。
		rows := []intercept.ScopeRow{{Kind: "root_domain", Domain: "corp.internal"}}
		rt := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "redteam")), nil)
		if block, msg := callGate(t, rt, "Bash", `{"command":"nmap 10.9.9.0/24"}`); !block {
			t.Fatalf("network candidate under ask-without-interceptor must block, got pass: %s", msg)
		}
		gen := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "general")), nil)
		recs := collectAudit(gen)
		if block, msg := callGate(t, gen, "Bash", `{"command":"nmap 10.9.9.0/24"}`); block {
			t.Fatalf("network candidate under record must pass with audit, got block: %s", msg)
		}
		if len(*recs) != 1 {
			t.Fatalf("record policy must audit the out-of-range network once, got %d", len(*recs))
		}
		if !strings.Contains((*recs)[0].msg, "范围外") {
			t.Fatalf("audit message should mention 范围外: %q", (*recs)[0].msg)
		}
	})
}

func TestGuardScopeGateLocalFilenamesNotBlocked(t *testing.T) {
	// 安全复核问题 2：SRC 档（deny）下，运行/读取自己的本地脚本与配置不能被范围
	// 闸门拦下——文件名不是「将要触达的目标」（设计 §10.8）。
	hostOnly := []intercept.ScopeRow{{Kind: "root_domain", Domain: "corp.internal"}}
	g := NewWithScope(nil, &fakeScope{rows: hostOnly}, policyOf(mustPolicy(t, "src")), nil)
	for _, input := range []string{
		`{"command":"python poc.py"}`,
		`{"command":"bash run.sh"}`,
		`{"command":"cat config.yaml"}`,
		`{"command":"tar xf tool.tar.gz"}`,
		`{"command":"git clone https://github.com/foo/bar.git"}`,
	} {
		block, msg := callGate(t, g, "Bash", input)
		if block {
			t.Fatalf("%s must not be blocked as out-of-scope target, got block: %s", input, msg)
		}
	}
	// 归档文件名与「同一串里的真实目标 IP」要分开看：10.0.0.5 落在已登记网段内，
	// tool.tar.gz 不该被当成额外主机。
	inRange := []intercept.ScopeRow{
		{Kind: "root_domain", Domain: "corp.internal"},
		{Kind: "cidr", Net: "10.0.0.0/8"},
	}
	g2 := NewWithScope(nil, &fakeScope{rows: inRange}, policyOf(mustPolicy(t, "src")), nil)
	if block, msg := callGate(t, g2, "Bash", `{"command":"wget http://10.0.0.5/tool.tar.gz"}`); block {
		t.Fatalf("archive filename must not be judged as a host, got block: %s", msg)
	}
	// 对照：真正范围外的目标仍被拒（不因上面的放宽而失效）。
	block, msg := callGate(t, g, "Bash", `{"command":"nmap 10.9.9.9"}`)
	if !block {
		t.Fatalf("real out-of-scope host must still block, got pass: %s", msg)
	}
	if !strings.Contains(msg, "范围") {
		t.Fatalf("block message should mention 范围: %q", msg)
	}
}

func TestGuardScopeGateAskWithoutInterceptorBlocks(t *testing.T) {
	src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
	g := NewWithScope(nil, src, policyOf(mustPolicy(t, "redteam")), nil)
	block, msg := callGate(t, g, "Bash", `{"command":"curl http://192.168.1.5/"}`)
	if !block {
		t.Fatal("ask policy without interceptor must fail closed (block)")
	}
	if !strings.Contains(msg, "审批通道不可用") {
		t.Fatalf("block message should mention 审批通道不可用: %q", msg)
	}
}

func TestGuardScopeGateAskCarriesProfileTimeout(t *testing.T) {
	p := mustPolicy(t, "redteam")
	dec := buildScopeAsk("10.9.9.9", p)
	if dec.Action != "ask" {
		t.Fatalf("Action = %q, want ask", dec.Action)
	}
	if dec.RuleName != intercept.ScopeAskRuleName {
		t.Fatalf("RuleName = %q, want %q", dec.RuleName, intercept.ScopeAskRuleName)
	}
	if dec.TimeoutSeconds != 600 {
		t.Fatalf("TimeoutSeconds = %d, want 600", dec.TimeoutSeconds)
	}
	if dec.TimeoutAction != "deny" {
		t.Fatalf("TimeoutAction = %q, want deny", dec.TimeoutAction)
	}
	if dec.RuleID != 0 {
		t.Fatalf("RuleID = %d, want 0", dec.RuleID)
	}
}

func TestGuardScopeGatePolicyErrorBlocks(t *testing.T) {
	src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
	t.Run("error_blocks", func(t *testing.T) {
		g := NewWithScope(nil, src, func(context.Context) (*ScopePolicy, error) {
			return nil, context.DeadlineExceeded
		}, nil)
		block, msg := callGate(t, g, "Bash", `{"command":"curl http://10.0.0.5/"}`)
		if !block {
			t.Fatal("policy error must block")
		}
		if !strings.Contains(msg, "档位") {
			t.Fatalf("block message should mention 档位: %q", msg)
		}
	})
	t.Run("nil_nil_passes", func(t *testing.T) {
		g := NewWithScope(nil, src, func(context.Context) (*ScopePolicy, error) {
			return nil, nil
		}, nil)
		block, msg := callGate(t, g, "Bash", `{"command":"curl http://192.168.1.5/"}`)
		if block {
			t.Fatalf("(nil,nil) old task must pass, got block: %s", msg)
		}
	})
}

func TestGuardScopeGateSourceReadFailure(t *testing.T) {
	t.Run("allow_passes_with_audit", func(t *testing.T) {
		src := &fakeScope{err: context.DeadlineExceeded}
		g := NewWithScope(nil, src, policyOf(&ScopePolicy{LoadFailureAction: "allow", OutOfScopeAction: "deny"}), nil)
		recs := collectAudit(g)
		block, msg := callGate(t, g, "Bash", `{"command":"curl http://10.0.0.5/"}`)
		if block {
			t.Fatalf("load-failure allow must pass, got block: %s", msg)
		}
		if len(*recs) != 1 {
			t.Fatalf("want 1 audit record, got %d", len(*recs))
		}
		r := (*recs)[0]
		if r.status != "allowed" && r.status != "denied" {
			t.Fatalf("status must be allowed/denied, got %q", r.status)
		}
		if !strings.Contains(r.msg, "范围读取失败") {
			t.Fatalf("audit message should mention 范围读取失败: %q", r.msg)
		}
	})
	for _, action := range []string{"deny", ""} {
		t.Run("block_"+action, func(t *testing.T) {
			src := &fakeScope{err: context.DeadlineExceeded}
			g := NewWithScope(nil, src, policyOf(&ScopePolicy{LoadFailureAction: action}), nil)
			block, msg := callGate(t, g, "Bash", `{"command":"curl http://10.0.0.5/"}`)
			if !block {
				t.Fatalf("load-failure action %q must block", action)
			}
			if !strings.Contains(msg, "范围读取失败") {
				t.Fatalf("block message should mention 范围读取失败: %q", msg)
			}
		})
	}
}

func TestGuardScopeGateExemptDomains(t *testing.T) {
	p := mustPolicy(t, "src")
	p.ExemptDomains = []string{"pypi.org"}
	src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
	g := NewWithScope(nil, src, policyOf(p), nil)
	block, msg := callGate(t, g, "Bash", `{"command":"curl https://pypi.org/simple https://files.pypi.org/x"}`)
	if block {
		t.Fatalf("exempt domains must pass under deny policy, got block: %s", msg)
	}
	block2, _ := callGate(t, g, "Bash", `{"command":"curl http://192.168.1.5/"}`)
	if !block2 {
		t.Fatal("non-exempt out-of-range host still blocked under deny")
	}
}

func TestGuardScopeGateIgnoresToolWhitelist(t *testing.T) {
	src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
	g := NewWithScope(nil, src, policyOf(mustPolicy(t, "src")), nil)
	block, _ := callGate(t, g, "mcp__x__y", `{"command":"curl http://192.168.1.5/"}`)
	if !block {
		t.Fatal("gate must run before tool whitelist; mcp__x__y out-of-range should block")
	}
	if src.calls != 1 {
		t.Fatalf("gate must consult scope source once before whitelist, calls=%d", src.calls)
	}
}

func TestScopeGateDisabledWhenNoSource(t *testing.T) {
	for _, g := range []*Guard{New(), NewWithInterceptor(nil)} {
		block, msg := callGate(t, g, "Bash", `{"command":"curl http://192.168.1.5/"}`)
		if block {
			t.Fatalf("no scope source must not gate, got block: %s", msg)
		}
	}
}

func TestScopeGateReturnValueContract(t *testing.T) {
	// 直接调未导出的 scopeGate，逐分支断言「hook.Result.Decision + bool」。
	ev := func(cmd string) hook.Event {
		return hook.Event{ToolName: "Bash", Input: []byte(`{"command":"` + cmd + `"}`)}
	}
	cases := []struct {
		name      string
		rows      []intercept.ScopeRow
		policy    *ScopePolicy
		polErr    error
		cmd       string
		wantBool  bool
		wantBlock bool
	}{
		{"in", []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}, mustPolicy(t, "src"), nil, "curl http://10.0.0.5/", false, false},
		{"empty_unknown", nil, mustPolicy(t, "src"), nil, "curl http://10.9.9.9/", false, false},
		{"record", []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}, mustPolicy(t, "general"), nil, "curl http://192.168.1.5/", false, false},
		{"deny", []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}, mustPolicy(t, "src"), nil, "curl http://192.168.1.5/", true, true},
		{"ask_without_ic", []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}, mustPolicy(t, "redteam"), nil, "curl http://192.168.1.5/", true, true},
		{"policy_err", []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}, nil, context.DeadlineExceeded, "curl http://10.0.0.5/", true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src := &fakeScope{rows: c.rows}
			pol := policyOf(c.policy)
			if c.polErr != nil {
				pol = func(context.Context) (*ScopePolicy, error) { return nil, c.polErr }
			}
			g := NewWithScope(nil, src, pol, nil)
			res, decided := g.scopeGate(taskCtx(), ev(c.cmd))
			if decided != c.wantBool {
				t.Fatalf("decided = %v, want %v", decided, c.wantBool)
			}
			gotBlock := res.Decision == "block"
			if gotBlock != c.wantBlock {
				t.Fatalf("block = %v, want %v (res=%+v)", gotBlock, c.wantBlock, res)
			}
			if !c.wantBool && res.Decision != "" {
				t.Fatalf("pass/record must return empty Decision, got %q", res.Decision)
			}
		})
	}
	// ExemptDomains 命中分支：返回 (hook.Result{}, false)。
	t.Run("exempt", func(t *testing.T) {
		p := mustPolicy(t, "src")
		p.ExemptDomains = []string{"pypi.org"}
		g := NewWithScope(nil, &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}, policyOf(p), nil)
		res, decided := g.scopeGate(taskCtx(), ev("curl https://pypi.org/"))
		if decided {
			t.Fatalf("exempt hit must return decided=false, got true (res=%+v)", res)
		}
		if res.Decision != "" {
			t.Fatalf("exempt hit must return empty Decision, got %q", res.Decision)
		}
	})
}

func TestGuardScopeGateInvalidCIDRCandidateBlocks(t *testing.T) {
	// R5 第 1 条：候选网段解析失败按范围外处理。
	rows := []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}
	input := `{"command":"nmap 10.0.0.0/33"}`
	t.Run("src_deny_blocks", func(t *testing.T) {
		g := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "src")), nil)
		block, msg := callGate(t, g, "Bash", input)
		if !block {
			t.Fatalf("invalid CIDR under deny must block, got pass: %s", msg)
		}
	})
	t.Run("redteam_ask_no_ic_blocks", func(t *testing.T) {
		g := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "redteam")), nil)
		block, msg := callGate(t, g, "Bash", input)
		if !block {
			t.Fatalf("invalid CIDR under ask-without-interceptor must block, got pass: %s", msg)
		}
	})
	t.Run("general_record_passes_with_audit", func(t *testing.T) {
		g := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "general")), nil)
		recs := collectAudit(g)
		block, msg := callGate(t, g, "Bash", input)
		if block {
			t.Fatalf("invalid CIDR under record must pass, got block: %s", msg)
		}
		if len(*recs) != 1 {
			t.Fatalf("want 1 audit record, got %d", len(*recs))
		}
		r := (*recs)[0]
		if r.status != "allowed" && r.status != "denied" {
			t.Fatalf("status must be allowed/denied, got %q", r.status)
		}
		if !strings.Contains(r.msg, "范围外") {
			t.Fatalf("audit message should mention 范围外: %q", r.msg)
		}
	})
}

// TestScopeGateRequireInitialScopeTreatsUnknownAsOut 钉住 2026-11-29 验收确认的缺口：
// 档位要求「先登记范围才启动」（红队档），而任务一条可判边界都没有时，落空的候选不能按
// Unknown 放行——这样的任务本来不该在跑，但主 Agent 聊天、恢复入口这些旁路仍可能让它执行
// 工具。落空的候选按 Out 处理，交给档位自己的越界动作（红队是审批）。
func TestScopeGateRequireInitialScopeTreatsUnknownAsOut(t *testing.T) {
	redteam := mustPolicy(t, "redteam")
	if !redteam.RequireInitialScope {
		t.Fatalf("红队档应要求初始范围（require_initial_scope），否则这条用例没有意义")
	}
	// 只有一条 company 行：行数不为 0，但执行侧判不了任何主机。
	companyOnly := NewWithScope(nil, &fakeScope{rows: []intercept.ScopeRow{{Kind: "company"}}}, policyOf(redteam), nil)
	if block, msg := callGate(t, companyOnly, "Bash", `{"command":"curl -s http://198.51.100.7/"}`); !block {
		t.Fatalf("红队档没有可判范围行时，落空的候选必须拦下（转审批），got pass: %q", msg)
	}
	empty := NewWithScope(nil, &fakeScope{rows: nil}, policyOf(redteam), nil)
	if block, msg := callGate(t, empty, "Bash", `{"command":"ssh db01"}`); !block {
		t.Fatalf("红队档空范围时 ssh db01 必须拦下（转审批），got pass: %q", msg)
	}
	// 回环地址在查范围行之前就判 In，不受影响。
	if block, msg := callGate(t, empty, "Bash", `{"command":"curl -s http://127.0.0.1:8080/health"}`); block {
		t.Fatalf("回环地址不应被拦，got block: %s", msg)
	}
	// 没有目标候选的调用（本地操作、写回）不受影响。
	if block, msg := callGate(t, empty, "Bash", `{"command":"ls -la"}`); block {
		t.Fatalf("没有目标候选的调用不应被拦，got block: %s", msg)
	}
	// 对照：不要求初始范围的档位（SRC）空范围仍是 Unknown → 放行，既有行为不变。
	src := NewWithScope(nil, &fakeScope{rows: nil}, policyOf(mustPolicy(t, "src")), nil)
	if block, msg := callGate(t, src, "Bash", `{"command":"curl -s http://198.51.100.7/"}`); block {
		t.Fatalf("SRC 档空范围应维持 Unknown 放行，got block: %s", msg)
	}
	// 红队档有了可判范围行之后：范围内的照常放行，范围外的照常转审批。
	scoped := NewWithScope(nil, &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}, policyOf(redteam), nil)
	if block, msg := callGate(t, scoped, "Bash", `{"command":"curl -s http://10.0.0.5/"}`); block {
		t.Fatalf("红队档登记范围后，范围内目标应放行，got block: %s", msg)
	}
	if block, msg := callGate(t, scoped, "Bash", `{"command":"curl -s http://198.51.100.7/"}`); !block {
		t.Fatalf("红队档登记范围后，范围外目标应转审批，got pass: %q", msg)
	}
}

// ScopeHostVerdict 给「人直接发包」的入口（Repeater 留档）用：判法要和闸门对单个主机的判法一致。
func TestScopeHostVerdict(t *testing.T) {
	rows := []intercept.ScopeRow{
		{Kind: "root_domain", Domain: "corp.internal"},
		{Kind: "cidr", Net: "10.0.0.0/8"},
	}
	// 老任务（策略为 nil）：不读范围行，直接算范围内。
	src := &fakeScope{rows: rows}
	if v, err := ScopeHostVerdict(src, nil, 123, "198.51.100.7"); v != intercept.ScopeIn || err != nil || src.calls != 0 {
		t.Fatalf("nil 策略应直接判 In 且不读范围行：v=%v err=%v calls=%d", v, err, src.calls)
	}
	// 没装范围源：同上。
	if v, err := ScopeHostVerdict(nil, &ScopePolicy{}, 123, "198.51.100.7"); v != intercept.ScopeIn || err != nil {
		t.Fatalf("nil 范围源应直接判 In：v=%v err=%v", v, err)
	}
	pol := &ScopePolicy{OutOfScopeAction: "deny"}
	cases := map[string]intercept.ScopeVerdict{
		"app.corp.internal":        intercept.ScopeIn,
		"corp.internal":            intercept.ScopeIn,
		"app.corp.internal:8443":   intercept.ScopeIn,
		"10.1.2.3":                 intercept.ScopeIn,
		"198.51.100.7":             intercept.ScopeOut,
		"evil.example":             intercept.ScopeOut,
		"notcorp.internal.example": intercept.ScopeOut,
	}
	for host, want := range cases {
		if v, err := ScopeHostVerdict(&fakeScope{rows: rows}, pol, 123, host); v != want || err != nil {
			t.Fatalf("%s：v=%v want %v err=%v", host, v, want, err)
		}
	}
	// 非目标表（ExemptDomains）算范围内，子域也算。
	exempt := &ScopePolicy{ExemptDomains: []string{"mirror.example"}}
	if v, _ := ScopeHostVerdict(&fakeScope{rows: rows}, exempt, 123, "cn.mirror.example"); v != intercept.ScopeIn {
		t.Fatalf("非目标表的子域应判 In，got %v", v)
	}
	// 档位要求先登记范围（红队档）而任务一条可判边界都没有：落空按越界算；其它档位维持 Unknown。
	companyOnly := &fakeScope{rows: []intercept.ScopeRow{{Kind: "company"}}}
	if v, _ := ScopeHostVerdict(companyOnly, &ScopePolicy{RequireInitialScope: true}, 123, "198.51.100.7"); v != intercept.ScopeOut {
		t.Fatalf("要求先登记范围的档位没有可判行时应判 Out，got %v", v)
	}
	if v, _ := ScopeHostVerdict(companyOnly, pol, 123, "198.51.100.7"); v != intercept.ScopeUnknown {
		t.Fatalf("不要求先登记范围的档位没有可判行时应维持 Unknown，got %v", v)
	}
	// 读范围行失败：原样报错，由调用方按档位的读失败动作决定。
	if _, err := ScopeHostVerdict(&fakeScope{err: errors.New("boom")}, pol, 123, "app.corp.internal"); err == nil {
		t.Fatal("读范围行失败应报错")
	}
	// 空主机名判不出来：Unknown（不是 In），调用方自己决定怎么办。
	if v, _ := ScopeHostVerdict(&fakeScope{rows: rows}, pol, 123, ""); v != intercept.ScopeUnknown {
		t.Fatalf("空主机名应判 Unknown，got %v", v)
	}
}
