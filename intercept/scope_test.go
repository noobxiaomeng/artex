package intercept

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// containsStr 复用 assetextract_test.go 里已有的同名辅助（同包测试共用）。

// TestExtractScopeCandidates 覆盖提取器的四种收：IPv4、CIDR（只进 Networks）、
// 两段域名、以及仅从结构化上下文取得的单段主机名；并锁住三类负例。
func TestExtractScopeCandidates(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`curl http://10.0.0.5/`))
		if !containsStr(c.IPs, "10.0.0.5") {
			t.Fatalf("IPs missing 10.0.0.5: %+v", c)
		}
	})
	t.Run("cidr_only_in_networks", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`nmap 192.168.1.0/24`))
		if !containsStr(c.Networks, "192.168.1.0/24") {
			t.Fatalf("Networks missing 192.168.1.0/24: %+v", c)
		}
		if containsStr(c.IPs, "192.168.1.0") {
			t.Fatalf("CIDR address must not appear in IPs: %+v", c)
		}
	})
	t.Run("url_host", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`curl https://api.corp.internal/x`))
		if !containsStr(c.Hosts, "api.corp.internal") {
			t.Fatalf("Hosts missing api.corp.internal: %+v", c)
		}
	})
	t.Run("json_host_key", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`{"host":"db01"}`))
		if !containsStr(c.Hosts, "db01") {
			t.Fatalf("Hosts missing db01 from structured host key: %+v", c)
		}
	})
	t.Run("ssh_user_at_host", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`ssh root@db01`))
		if !containsStr(c.Hosts, "db01") {
			t.Fatalf("Hosts missing db01 from user@host: %+v", c)
		}
	})
	t.Run("two_segment_domain", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`ping target.lab`))
		if !containsStr(c.Hosts, "target.lab") {
			t.Fatalf("Hosts missing target.lab: %+v", c)
		}
	})
	t.Run("dash_host_flag", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`nmap --host=web01`))
		if !containsStr(c.Hosts, "web01") {
			t.Fatalf("Hosts missing web01 from --host=: %+v", c)
		}
	})
	t.Run("negative_bare_words", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`{"command":"ls -la"}`))
		if len(c.Hosts) != 0 || len(c.IPs) != 0 || len(c.Networks) != 0 {
			t.Fatalf("ls -la must not yield candidates: %+v", c)
		}
		for _, bad := range []string{"ls", "-la", "bash"} {
			if containsStr(c.Hosts, bad) || containsStr(c.IPs, bad) || containsStr(c.Networks, bad) {
				t.Fatalf("bare word %q leaked into candidates: %+v", bad, c)
			}
		}
	})
	t.Run("local_filenames_are_not_hosts", func(t *testing.T) {
		// 安全复核问题 2：带扩展名的本地文件名（poc.py / run.sh / config.yaml /
		// tool.tar.gz）不是「将要触达的目标」。设计 §10.8（可行性分析第 88 行）点名
		// 要避免的正是「把文件名误判成范围外目标」（artex-ymh R8：告警全是文件名误判）。
		cases := []struct {
			name string
			in   string
			bad  []string
		}{
			{"python_script", `{"command":"python poc.py"}`, []string{"poc.py", "poc"}},
			{"shell_script", `{"command":"bash run.sh"}`, []string{"run.sh", "run"}},
			{"yaml_config", `{"command":"cat config.yaml"}`, []string{"config.yaml", "config"}},
			{"nested_archive", `{"command":"tar xf tool.tar.gz"}`, []string{"tool.tar.gz", "tool.tar", "tool"}},
			{"wget_archive_url", `{"command":"wget http://10.0.0.5/tool.tar.gz"}`, []string{"tool.tar.gz", "tool.tar", "tool"}},
			{"bare_word_command", `python poc.py`, []string{"poc.py", "poc"}},
			{"git_clone_trailing_git", `{"command":"git clone https://github.com/foo/bar.git"}`, []string{"bar.git", "bar"}},
			{"relative_script_path", `{"command":"python3 ./tools/scan.go"}`, []string{"scan.go", "scan"}},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				got := ExtractScopeCandidates(ScopeSubject("Bash", []byte(c.in)))
				for _, bad := range c.bad {
					if containsStr(got.Hosts, bad) {
						t.Fatalf("%q leaked into Hosts as %q: %+v", c.in, bad, got)
					}
				}
			})
		}
		// 文件名不误收的同时，真正的两段域名/URL 主机仍要提取（不能靠「一律不收
		// 两段串」这种收死法过关）。
		c := ExtractScopeCandidates(ScopeSubject("Bash", []byte(`{"command":"curl https://api.corp.internal/x"}`)))
		if !containsStr(c.Hosts, "api.corp.internal") {
			t.Fatalf("real domain must still be extracted: %+v", c)
		}
		c = ExtractScopeCandidates(ScopeSubject("Bash", []byte(`{"command":"wget http://10.0.0.5/tool.tar.gz"}`)))
		if !containsStr(c.IPs, "10.0.0.5") {
			t.Fatalf("IP inside a filename-bearing URL must still be extracted: %+v", c)
		}
	})
	t.Run("loopback_and_localhost_excluded", func(t *testing.T) {
		c := ExtractScopeCandidates([]byte(`curl http://127.0.0.1:8080/ ::1 localhost`))
		if containsStr(c.Hosts, "localhost") || containsStr(c.Hosts, "127.0.0.1") {
			t.Fatalf("loopback/localhost must not be Hosts: %+v", c)
		}
		if containsStr(c.IPs, "127.0.0.1") || containsStr(c.IPs, "::1") {
			t.Fatalf("loopback must not be IPs: %+v", c)
		}
	})
}

// TestExtractScopeSkipsWriteContent 证明写盘工具的正文被剥离，且剥离是按工具名
// 生效（同一 input 换 Bash 仍能提取）。
func TestExtractScopeSkipsWriteContent(t *testing.T) {
	writeInput := []byte(`{"file_path":"poc.txt","content":"curl http://10.1.2.3/"}`)
	writeCands := ExtractScopeCandidates(ScopeSubject("Write", writeInput))
	if len(writeCands.Hosts) != 0 || len(writeCands.IPs) != 0 || len(writeCands.Networks) != 0 {
		t.Fatalf("Write content must be stripped; got %+v", writeCands)
	}
	bashCands := ExtractScopeCandidates(ScopeSubject("Bash", writeInput))
	if !containsStr(bashCands.IPs, "10.1.2.3") {
		t.Fatalf("Bash must still surface 10.1.2.3; got %+v", bashCands)
	}
}

// TestScopeSubjectSkipsPureDataAndDeclarationTools 锁住 R4：四个纯数据/声明类工具
// 在 ScopeSubject 返回 nil（=不提候选），而 WebFetch 仍按主机判。
func TestScopeSubjectSkipsPureDataAndDeclarationTools(t *testing.T) {
	for _, tool := range []string{"web_search", "add_task_scope", "insert_assets", "add_company_scope"} {
		if sub := ScopeSubject(tool, []byte(`{"host":"10.9.9.9","url":"http://evil.example.com/"}`)); sub != nil {
			t.Fatalf("ScopeSubject(%q) = %q, want nil", tool, sub)
		}
		c := ExtractScopeCandidates(ScopeSubject(tool, []byte(`{"host":"10.9.9.9"}`)))
		if len(c.Hosts) != 0 || len(c.IPs) != 0 || len(c.Networks) != 0 {
			t.Fatalf("exempt tool %q must yield no candidates: %+v", tool, c)
		}
	}
	c := ExtractScopeCandidates(ScopeSubject("WebFetch", []byte(`{"url":"https://api.corp.internal/x"}`)))
	if !containsStr(c.Hosts, "api.corp.internal") {
		t.Fatalf("WebFetch host must still be extracted: %+v", c)
	}
}

// TestScopeRowsFromTaskScope 锁住过滤规则：pending 丢弃、company（三者皆空）丢弃、
// keyword 的 Value 保留、ip/cidr 的 Net 保留。
func TestScopeRowsFromTaskScope(t *testing.T) {
	cid := int64(7)
	rows := []db.TaskScope{
		{Kind: "root_domain", Domain: "corp.internal", Source: "agent"},
		{Kind: "keyword", Value: "acme", Source: "agent"},
		{Kind: "company", CompanyID: &cid, CompanyName: "Acme", Source: "agent"},
		{Kind: "cidr", Net: "10.0.0.0/8", Source: "auto"},
		{Kind: "root_domain", Domain: "pending.internal", Source: "pending"},
		{Kind: "icp", Value: "京ICP备12345号", Source: "agent"},
	}
	out := ScopeRowsFromTaskScope(rows)
	if len(out) != 4 {
		t.Fatalf("want 4 kept rows, got %d: %+v", len(out), out)
	}
	var gotKeyword, gotCidr bool
	for _, r := range out {
		if r.Kind == "keyword" && r.Value == "acme" {
			gotKeyword = true
		}
		if r.Kind == "cidr" && r.Net == "10.0.0.0/8" {
			gotCidr = true
		}
		if r.Kind == "company" {
			t.Fatalf("company row (all-empty) must be dropped: %+v", r)
		}
		if r.Kind == "root_domain" && r.Domain == "pending.internal" {
			t.Fatalf("pending row must be dropped: %+v", r)
		}
	}
	if !gotKeyword {
		t.Fatal("keyword row Value must be preserved")
	}
	if !gotCidr {
		t.Fatal("cidr row Net must be preserved")
	}
}

// TestScopeMatcherDomain 覆盖 root_domain 的后缀匹配与「有可判行不命中→Out」。
func TestScopeMatcherDomain(t *testing.T) {
	m := NewScopeMatcher([]ScopeRow{{Kind: "root_domain", Domain: "corp.internal"}}, nil)
	if v := m.Check("a.corp.internal"); v != ScopeIn {
		t.Fatalf("a.corp.internal = %v, want In", v)
	}
	if v := m.Check("corp.internal"); v != ScopeIn {
		t.Fatalf("corp.internal = %v, want In", v)
	}
	if v := m.Check("x.other.com"); v != ScopeOut {
		t.Fatalf("x.other.com = %v, want Out", v)
	}
	empty := NewScopeMatcher(nil, nil)
	if v := empty.Check("anything.example.com"); v != ScopeUnknown {
		t.Fatalf("empty rows = %v, want Unknown", v)
	}
}

// TestScopeMatcherSubdomainExact 锁住 subdomain 精确相等。
func TestScopeMatcherSubdomainExact(t *testing.T) {
	m := NewScopeMatcher([]ScopeRow{{Kind: "subdomain", Domain: "api.corp.internal"}}, nil)
	if v := m.Check("api.corp.internal"); v != ScopeIn {
		t.Fatalf("api.corp.internal = %v, want In", v)
	}
	if v := m.Check("api2.corp.internal"); v != ScopeOut {
		t.Fatalf("api2.corp.internal = %v, want Out", v)
	}
}

// TestScopeMatcherNetwork 覆盖 cidr 行与 ip 行的包含判定。
func TestScopeMatcherNetwork(t *testing.T) {
	cidrM := NewScopeMatcher([]ScopeRow{{Kind: "cidr", Net: "192.168.1.0/24"}}, nil)
	if v := cidrM.Check("192.168.1.5"); v != ScopeIn {
		t.Fatalf("192.168.1.5 in 192.168.1.0/24 = %v, want In", v)
	}
	if v := cidrM.Check("10.0.0.5"); v != ScopeOut {
		t.Fatalf("10.0.0.5 in 192.168.1.0/24 = %v, want Out", v)
	}
	// ip 行存的是单主机 CIDR（AddAgentScope: 裸 IP → /32），用 /32 命中该 IP。
	ipM := NewScopeMatcher([]ScopeRow{{Kind: "ip", Net: "10.0.0.5/32"}}, nil)
	if v := ipM.Check("10.0.0.5"); v != ScopeIn {
		t.Fatalf("10.0.0.5 in ip 10.0.0.5/32 = %v, want In", v)
	}
	if v := ipM.Check("10.0.0.6"); v != ScopeOut {
		t.Fatalf("10.0.0.6 in ip 10.0.0.5/32 = %v, want Out", v)
	}
}

// TestScopeMatcherCIDRCandidate 锁住遗留 38 + R5：网段候选按「被已登记网包含」判，
// 解析失败按 Out，IP 落在网段行内算 In，候选更宽算 Out。
func TestScopeMatcherCIDRCandidate(t *testing.T) {
	t.Run("candidate_within_registered", func(t *testing.T) {
		m := NewScopeMatcher([]ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}, nil)
		if v := m.CheckNetwork("10.0.0.0/24"); v != ScopeIn {
			t.Fatalf("10.0.0.0/24 within 10.0.0.0/8 = %v, want In", v)
		}
	})
	t.Run("candidate_wider_is_out", func(t *testing.T) {
		m := NewScopeMatcher([]ScopeRow{{Kind: "cidr", Net: "10.0.0.0/24"}}, nil)
		if v := m.CheckNetwork("10.0.0.0/16"); v != ScopeOut {
			t.Fatalf("10.0.0.0/16 wider than 10.0.0.0/24 = %v, want Out", v)
		}
	})
	t.Run("candidate_disjoint_is_out", func(t *testing.T) {
		m := NewScopeMatcher([]ScopeRow{{Kind: "cidr", Net: "192.168.1.0/24"}}, nil)
		if v := m.CheckNetwork("10.0.0.0/8"); v != ScopeOut {
			t.Fatalf("10.0.0.0/8 vs 192.168.1.0/24 = %v, want Out", v)
		}
	})
	t.Run("ip_host_cidr_candidate", func(t *testing.T) {
		m := NewScopeMatcher([]ScopeRow{{Kind: "ip", Net: "10.0.0.1/32"}}, nil)
		if v := m.CheckNetwork("10.0.0.1/32"); v != ScopeIn {
			t.Fatalf("10.0.0.1/32 vs ip 10.0.0.1/32 = %v, want In", v)
		}
	})
	t.Run("single_ip_in_network_row_via_check", func(t *testing.T) {
		// R5 第 2 条：单个 IP 候选落在网段行内，走 Check 判 In。
		m := NewScopeMatcher([]ScopeRow{{Kind: "cidr", Net: "10.0.0.0/24"}}, nil)
		if v := m.Check("10.0.0.5"); v != ScopeIn {
			t.Fatalf("10.0.0.5 in cidr 10.0.0.0/24 = %v, want In", v)
		}
	})
	t.Run("no_network_rows_unknown", func(t *testing.T) {
		// 边界完全未定义（没有任何可判行，或只有判不了网络的 keyword 行）→ Unknown。
		// Unknown 只留给「这个任务没有可判边界」，不是「有主机边界但没有网络行」。
		if v := NewScopeMatcher(nil, nil).CheckNetwork("10.0.0.0/24"); v != ScopeUnknown {
			t.Fatalf("empty rows network candidate = %v, want Unknown", v)
		}
		kw := NewScopeMatcher([]ScopeRow{{Kind: "keyword", Value: "acme"}}, nil)
		if v := kw.CheckNetwork("10.0.0.0/24"); v != ScopeUnknown {
			t.Fatalf("keyword-only rows network candidate = %v, want Unknown", v)
		}
	})
	t.Run("host_rows_without_network_rows_is_out", func(t *testing.T) {
		// 安全复核问题 1：任务已声明主机边界（root_domain），却没有 cidr/ip 行时，
		// 网段候选必须与裸 IP 同等判 Out——否则 nmap 10.9.9.0/24 能从 SRC 档的
		// 「范围外拒绝」下溜过去（Unknown→放行）。
		m := NewScopeMatcher([]ScopeRow{{Kind: "root_domain", Domain: "corp.internal"}}, nil)
		if v := m.CheckNetwork("10.9.9.0/24"); v != ScopeOut {
			t.Fatalf("network candidate with host-only rows = %v, want Out", v)
		}
		// 对称性对照：同一条目下裸 IP 走 Check 本来就是 Out。
		if v := m.Check("10.9.9.9"); v != ScopeOut {
			t.Fatalf("bare IP with host-only rows = %v, want Out", v)
		}
		// subdomain 行同理。
		sub := NewScopeMatcher([]ScopeRow{{Kind: "subdomain", Domain: "api.corp.internal"}}, nil)
		if v := sub.CheckNetwork("10.9.9.0/24"); v != ScopeOut {
			t.Fatalf("network candidate with subdomain-only rows = %v, want Out", v)
		}
		// 已登记网段行的 Net 解析失败也不能把任务降级成「没有网络行」而放行。
		broken := NewScopeMatcher([]ScopeRow{{Kind: "cidr", Net: "10.0.0.0/999"}}, nil)
		if v := broken.CheckNetwork("10.0.0.0/24"); v != ScopeOut {
			t.Fatalf("network candidate against malformed cidr row = %v, want Out", v)
		}
	})
	t.Run("invalid_cidr_out", func(t *testing.T) {
		// R5 第 1 条：候选网段解析失败 → Out（不是 Unknown）。
		m := NewScopeMatcher([]ScopeRow{{Kind: "cidr", Net: "10.0.0.0/8"}}, nil)
		if v := m.CheckNetwork("10.0.0.0/33"); v != ScopeOut {
			t.Fatalf("invalid CIDR candidate = %v, want Out", v)
		}
	})
}

// TestScopeMatcherSelfAndLoopback 覆盖本机地址与回环豁免。
func TestScopeMatcherSelfAndLoopback(t *testing.T) {
	m := NewScopeMatcher(nil, []string{"192.168.0.3"})
	for _, host := range []string{"192.168.0.3", "192.168.0.3:8080", "127.0.0.1", "::1", "[::1]:8080"} {
		if v := m.Check(host); v != ScopeIn {
			t.Fatalf("%q = %v, want In", host, v)
		}
	}
	// selfAddrs=nil 时只豁免回环；普通主机在没有范围行时是 Unknown。
	noSelf := NewScopeMatcher(nil, nil)
	if v := noSelf.Check("192.168.0.3"); v != ScopeUnknown {
		t.Fatalf("192.168.0.3 without selfAddrs = %v, want Unknown", v)
	}
	if v := noSelf.Check("127.0.0.1"); v != ScopeIn {
		t.Fatalf("127.0.0.1 must always be In = %v", v)
	}
}

// TestScopeMatcherLocalhostName 锁住遗留 40：localhost 与 *.localhost 恒 In。
func TestScopeMatcherLocalhostName(t *testing.T) {
	m := NewScopeMatcher(nil, nil)
	for _, host := range []string{"localhost", "LOCALHOST.", "a.localhost"} {
		if v := m.Check(host); v != ScopeIn {
			t.Fatalf("%q = %v, want In", host, v)
		}
	}
}

// TestScopeMatcherKeywordAndUnjudgeable 覆盖 keyword 只放宽、company/icp 永远判不了。
func TestScopeMatcherKeywordAndUnjudgeable(t *testing.T) {
	kw := NewScopeMatcher([]ScopeRow{{Kind: "keyword", Value: "acme"}}, nil)
	if v := kw.Check("acme.com"); v != ScopeIn {
		t.Fatalf("acme.com with keyword acme = %v, want In", v)
	}
	if v := kw.Check("other.net"); v != ScopeUnknown {
		t.Fatalf("other.net with only keyword row = %v, want Unknown (not Out)", v)
	}
	unjudgeable := NewScopeMatcher([]ScopeRow{
		{Kind: "company"},
		{Kind: "icp", Value: "京ICP备12345号"},
	}, nil)
	if v := unjudgeable.Check("acme.com"); v != ScopeUnknown {
		t.Fatalf("company/icp-only rows = %v, want Unknown", v)
	}
	// keyword 不改变边界，也不把范围外地址变成 In。
	mixed := NewScopeMatcher([]ScopeRow{
		{Kind: "keyword", Value: "Bash"},
		{Kind: "root_domain", Domain: "corp.internal"},
	}, nil)
	if v := mixed.Check("10.9.9.9"); v != ScopeOut {
		t.Fatalf("10.9.9.9 with keyword Bash + root_domain = %v, want Out", v)
	}
}

// TestTaskIDFromContext 覆盖 ctx 取 task id。
func TestTaskIDFromContext(t *testing.T) {
	ctx := WithTaskContext(context.Background(), "123", "", nil)
	if got := TaskIDFromContext(ctx); got != 123 {
		t.Fatalf("TaskIDFromContext = %d, want 123", got)
	}
	if got := TaskIDFromContext(context.Background()); got != 0 {
		t.Fatalf("empty ctx TaskIDFromContext = %d, want 0", got)
	}
	bad := WithTaskContext(context.Background(), "abc", "", nil)
	if got := TaskIDFromContext(bad); got != 0 {
		t.Fatalf("non-numeric TaskIDFromContext = %d, want 0", got)
	}
}
