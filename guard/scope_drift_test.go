package guard

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/intercept"
)

// 本文件钉住 2026-11-29 安全复核（drift 修复）确认的四处范围闸门缺陷，全部走公开的
// PreToolUse 入口 + 内存假 ScopeSource（不连库）：
//
//  1. URL 路径段 / 本地文件名被当主机 → SRC 档拒绝范围内调用、通用档刷假记录。
//  2. 纯数据写回工具（report_finding / record_fact / add_intent）被证据里的引用链接
//     与邮箱形态判成范围外 → SRC 档拒绝任务自己的写回。
//  3. 只有主机行的任务里，网段候选曾落到 Unknown（放行）→ SRC 档能整段扫未登记网段。
//  4. 命令位单段主机名（ssh db01 / nmap -Pn web01）取不到候选 → 闸门无从判定而放行。

// srcGateCidr 造 SRC 档（out_of_scope_action: deny）+ 10.0.0.0/8 的夹具。
func srcGateCidr(t *testing.T) *Guard {
	t.Helper()
	src := &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}}
	return NewWithScope(nil, src, policyOf(mustPolicy(t, "src")), nil)
}

// TestScopeGatePathsAndFilenamesPass 钉住问题 1（闸门侧）：文件名与 URL 路径段不是目标。
// 目标本身在已登记范围内时，SRC 档必须放行；对照用例保证真正范围外的目标仍被拒。
func TestScopeGatePathsAndFilenamesPass(t *testing.T) {
	g := srcGateCidr(t)
	for _, input := range []string{
		`{"command":"curl -s http://10.0.0.5/index.php?id=1"}`,
		`{"command":"python3 poc.py"}`,
		`{"command":"nmap -oN scan.html 10.0.0.5"}`,
		`{"command":"gobuster dir -u http://10.0.0.5/ -w /usr/share/wordlists/common.txt"}`,
		`{"command":"curl -s http://10.0.0.5/"}`,
		`{"command":"sqlmap -u http://10.0.0.5/a?id=1"}`,
	} {
		block, msg := callGate(t, g, "Bash", input)
		if block {
			t.Fatalf("%s must pass under SRC (target is in scope), got block: %s", input, msg)
		}
	}
	// 对照：真正的范围外目标仍被拒（不因上面的放宽而失效）。
	block, msg := callGate(t, g, "Bash", `{"command":"nmap -oN scan.html 192.168.1.5"}`)
	if !block {
		t.Fatalf("real out-of-scope IP with a filename in the same command must still block, got pass: %s", msg)
	}
	if !strings.Contains(msg, "范围") {
		t.Fatalf("block message should mention 范围: %q", msg)
	}

	// 通用档（record）：同样的输入不得留下「范围外目标」假记录。
	gen := NewWithScope(nil, &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}},
		policyOf(mustPolicy(t, "general")), nil)
	recs := collectAudit(gen)
	for _, input := range []string{
		`{"command":"curl -s http://10.0.0.5/index.php?id=1"}`,
		`{"command":"python3 poc.py"}`,
		`{"command":"nmap -oN scan.html 10.0.0.5"}`,
		`{"command":"gobuster dir -u http://10.0.0.5/ -w /usr/share/wordlists/common.txt"}`,
	} {
		if block, msg := callGate(t, gen, "Bash", input); block {
			t.Fatalf("general %s must not block, got: %s", input, msg)
		}
	}
	if len(*recs) != 0 {
		t.Fatalf("general must not write false out-of-scope records for paths/filenames, got %d: %+v", len(*recs), *recs)
	}
	// 对照：真正越界的调用在通用档仍记一条。
	if block, msg := callGate(t, gen, "Bash", `{"command":"nmap 192.168.1.5"}`); block {
		t.Fatalf("general out-of-scope must record, not block, got: %s", msg)
	}
	if len(*recs) != 1 {
		t.Fatalf("general must record the real out-of-scope host once, got %d: %+v", len(*recs), *recs)
	}
}

// TestScopeGatePlannerWriteBackPasses 钉住问题 1 的 planner 侧：SRC 任务规划写回里带
// 自己的 in-scope URL 时，不能被自己的范围闸门拦掉。
func TestScopeGatePlannerWriteBackPasses(t *testing.T) {
	g := srcGateCidr(t)
	block, msg := callGate(t, g, "add_intent", `{"summary":"验证 http://10.0.0.5/index.php 的 SQL 注入"}`)
	if block {
		t.Fatalf("add_intent with an in-scope URL must pass under SRC, got block: %s", msg)
	}
	// 通用档（record）同一输入不得留下「范围外目标」假记录。
	gen := NewWithScope(nil, &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}},
		policyOf(mustPolicy(t, "general")), nil)
	recs := collectAudit(gen)
	if block, msg := callGate(t, gen, "add_intent", `{"summary":"验证 http://10.0.0.5/index.php 的 SQL 注入"}`); block {
		t.Fatalf("general add_intent must not block, got: %s", msg)
	}
	if len(*recs) != 0 {
		t.Fatalf("general add_intent must not write a false out-of-scope record, got %d: %+v", len(*recs), *recs)
	}
}

// TestScopeGateWriteBackToolsPass 钉住问题 2：写回类工具的证据/摘要不是目标。
// SRC 档能正常 report_finding / record_fact；通用档不刷假记录。
func TestScopeGateWriteBackToolsPass(t *testing.T) {
	cases := []struct{ tool, input string }{
		{"report_finding", `{"name":"SQLi","evidence":"ref https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}`},
		{"record_fact", `{"summary":"login as admin@corp.example works","evidence":"10.0.0.5"}`},
		// 漏洞复测的结论写回：evidence 是 Markdown 证据，同样不是「将要触达的目标」。
		{"record_finding_retest_result", `{"verdict":"fixed","summary":"修复生效","evidence":"对照 https://nvd.nist.gov/vuln/detail/CVE-2021-44228 复测"}`},
	}
	for _, c := range cases {
		t.Run(c.tool+"_src", func(t *testing.T) {
			g := srcGateCidr(t)
			if block, msg := callGate(t, g, c.tool, c.input); block {
				t.Fatalf("%s must pass under SRC (write-back is not a target), got block: %s", c.tool, msg)
			}
		})
		t.Run(c.tool+"_general_no_record", func(t *testing.T) {
			gen := NewWithScope(nil, &fakeScope{rows: []intercept.ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}},
				policyOf(mustPolicy(t, "general")), nil)
			recs := collectAudit(gen)
			if block, msg := callGate(t, gen, c.tool, c.input); block {
				t.Fatalf("%s must not block under general, got: %s", c.tool, msg)
			}
			if len(*recs) != 0 {
				t.Fatalf("%s must not write a false out-of-scope record, got %d: %+v", c.tool, len(*recs), *recs)
			}
		})
	}
	// 对照：真的会触达网络的调用仍按范围判——写回豁免不能把 Bash 一起豁免。
	g := srcGateCidr(t)
	if block, msg := callGate(t, g, "Bash", `{"command":"curl http://192.168.1.5/"}`); !block {
		t.Fatalf("Bash out-of-scope call must still block under SRC, got pass: %s", msg)
	}
}

// TestScopeGateNetworkWithHostOnlyRowsBlocks 钉住问题 3：任务只登记了域名/精确主机
// （没有 ip/cidr 行）时，未登记网段必须按 Out 处理（SRC 拒绝），不能落 Unknown 放行。
func TestScopeGateNetworkWithHostOnlyRowsBlocks(t *testing.T) {
	hostOnly := []intercept.ScopeRow{{Kind: "subdomain", Domain: "api.corp.example"}}
	g := NewWithScope(nil, &fakeScope{rows: hostOnly}, policyOf(mustPolicy(t, "src")), nil)
	block, msg := callGate(t, g, "Bash", `{"command":"nmap -sS 192.168.1.0/24"}`)
	if !block {
		t.Fatalf("unregistered network under SRC with host-only rows must block, got pass: %s", msg)
	}
	if !strings.Contains(msg, "范围") {
		t.Fatalf("block message should mention 范围: %q", msg)
	}
	// 同一任务里，已登记主机本身仍然放行。
	if block, msg := callGate(t, g, "Bash", `{"command":"curl https://api.corp.example/"}`); block {
		t.Fatalf("registered subdomain must pass, got block: %s", msg)
	}
	// 登记网段后同一命令仍被拒（差别只在是否有 ip/cidr 行，与问题 3 的描述对称）。
	withNet := []intercept.ScopeRow{
		{Kind: "subdomain", Domain: "api.corp.example"},
		{Kind: "ip", Net: "10.0.0.5/32"},
	}
	g2 := NewWithScope(nil, &fakeScope{rows: withNet}, policyOf(mustPolicy(t, "src")), nil)
	if block, msg := callGate(t, g2, "Bash", `{"command":"nmap -sS 192.168.1.0/24"}`); !block {
		t.Fatalf("unregistered network must block when an ip row exists too, got pass: %s", msg)
	}
	// 完全没有可判边界行（空范围）→ Unknown → 照常放行（设计 §10.8 第 4 条）。
	empty := NewWithScope(nil, &fakeScope{rows: nil}, policyOf(mustPolicy(t, "src")), nil)
	if block, msg := callGate(t, empty, "Bash", `{"command":"nmap -sS 192.168.1.0/24"}`); block {
		t.Fatalf("empty scope (Unknown) must pass, got block: %s", msg)
	}
}

// TestScopeGateCommandPositionalHosts 钉住问题 4：命令位单段主机名参与判定。
func TestScopeGateCommandPositionalHosts(t *testing.T) {
	rows := []intercept.ScopeRow{{Kind: "subdomain", Domain: "api.corp.example"}}
	g := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "src")), nil)
	for _, input := range []string{
		`{"command":"ssh db01"}`,
		`{"command":"nmap -Pn web01"}`,
		`{"command":"ssh -p 2222 db01 uptime"}`,
		// 评审点名的对照形态（修复前已被拦的写法，修复后不得回退）。
		`{"command":"curl http://intranet/"}`,
		`{"command":"ssh ops@db01"}`,
		`{"command":"nmap -p- --host=db01"}`,
	} {
		block, msg := callGate(t, g, "Bash", input)
		if !block {
			t.Fatalf("%s must block under SRC (single-segment host out of scope), got pass: %s", input, msg)
		}
		if !strings.Contains(msg, "范围") {
			t.Fatalf("block message should mention 范围: %q", msg)
		}
	}
	// 已登记的单段主机放行（不是一律拒）。
	in := []intercept.ScopeRow{{Kind: "subdomain", Domain: "db01"}}
	g2 := NewWithScope(nil, &fakeScope{rows: in}, policyOf(mustPolicy(t, "src")), nil)
	if block, msg := callGate(t, g2, "Bash", `{"command":"ssh db01"}`); block {
		t.Fatalf("registered single-segment host must pass, got block: %s", msg)
	}
	// 通用档：命令位主机越界只记录不拦。
	gen := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "general")), nil)
	recs := collectAudit(gen)
	if block, msg := callGate(t, gen, "Bash", `{"command":"nmap -Pn web01"}`); block {
		t.Fatalf("general must record, not block, got: %s", msg)
	}
	if len(*recs) != 1 {
		t.Fatalf("general must record the out-of-scope single-segment host once, got %d: %+v", len(*recs), *recs)
	}
	if !strings.Contains((*recs)[0].msg, "范围外") {
		t.Fatalf("record message should mention 范围外: %q", (*recs)[0].msg)
	}
	// 对照：普通命令的实参不是目标（不引入「任意单词都是主机」的噪声）。
	noisy := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "general")), nil)
	nrecs := collectAudit(noisy)
	if block, msg := callGate(t, noisy, "Bash", `{"command":"echo db01"}`); block {
		t.Fatalf("echo db01 must not block, got: %s", msg)
	}
	if len(*nrecs) != 0 {
		t.Fatalf("echo db01 must not produce an out-of-scope record, got %d: %+v", len(*nrecs), *nrecs)
	}
}

// TestScopeGateNamesWholeNetworkNotItsFirstAddress 钉住命令位取址的归类：`nmap 0.0.0.0/0`
// 只能作为网段候选。若同时产出 IP 0.0.0.0，闸门先判 Hosts/IPs，落在「已记录」/审批里的
// 点名目标会退化成 0.0.0.0（/32），而不是网段本身——「本任务一直放行」据这个点名目标落
// 一条 /32，与旁路 /0 拦截的目录相同（server 的 TestAlwaysAllowUnboundedCIDRNotWritten
// 在端到端面钉住后果，这里在闸门面钉住记录里的点名目标）。
func TestScopeGateNamesWholeNetworkNotItsFirstAddress(t *testing.T) {
	rows := []intercept.ScopeRow{{Kind: "subdomain", Domain: "only-scope.example"}}
	gen := NewWithScope(nil, &fakeScope{rows: rows}, policyOf(mustPolicy(t, "general")), nil)
	recs := collectAudit(gen)
	if block, msg := callGate(t, gen, "Bash", `{"command":"nmap -sS 0.0.0.0/0"}`); block {
		t.Fatalf("general must record, not block, got: %s", msg)
	}
	if len(*recs) != 1 {
		t.Fatalf("want 1 record, got %d: %+v", len(*recs), *recs)
	}
	if !strings.Contains((*recs)[0].msg, "0.0.0.0/0") {
		t.Fatalf("record must name the /0 network itself, got %q", (*recs)[0].msg)
	}
	cands := intercept.ExtractScopeCandidates(intercept.ScopeSubject("Bash", []byte(`{"command":"nmap -sS 0.0.0.0/0"}`)))
	if len(cands.Networks) != 1 || cands.Networks[0] != "0.0.0.0/0" {
		t.Fatalf("want exactly the /0 network candidate, got %+v", cands)
	}
	if len(cands.IPs) != 0 || len(cands.Hosts) != 0 {
		t.Fatalf("/0 must not also surface as IP/host candidate: %+v", cands)
	}
}
