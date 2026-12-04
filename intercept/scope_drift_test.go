package intercept

import (
	"strings"
	"testing"
)

// 本文件钉住 2026-11-29 安全复核（drift 修复）确认的提取器缺陷：
//
//   - 问题 1：URL 路径段 / 本地文件路径里的点段被当成主机（`/v1/app.min/probe`、
//     `/tmp/notes.alpha`、`/usr/share/wordlists/common.txt`）。
//   - 问题 2：写回类工具（report_finding / record_fact / add_intent …）的证据自由文本里
//     的引用链接与邮箱形态被当成「将要触达的目标」。
//   - 问题 4：命令位置上的单段主机实参（`ssh db01`、`nmap -Pn web01`）提取不到。
//
// 设计口径（§10.8）：提取的是「这次调用将要触达的目标」，文件名、路径、引用来源、
// 邮箱字面量都不是目标。

// TestScopeExtractPathSegmentsAreNotHosts 钉住问题 1：路径段与文件名不产生主机候选，
// 同一串里真正的目标（IP / URL 主机）仍要提取。
func TestScopeExtractPathSegmentsAreNotHosts(t *testing.T) {
	cases := []struct {
		name   string
		tool   string
		in     string
		bad    []string
		goodIP []string
		goodH  []string
	}{
		{
			name: "url_path_dotted_segment",
			tool: "Bash", in: `{"command":"curl 'http://10.0.0.5/v1/app.min/probe'"}`,
			bad: []string{"app.min", "probe"}, goodIP: []string{"10.0.0.5"},
		},
		{
			name: "url_path_dotted_segment_2",
			tool: "Bash", in: `{"command":"curl http://10.0.0.5/assets/foo.dev"}`,
			bad: []string{"foo.dev"}, goodIP: []string{"10.0.0.5"},
		},
		{
			name: "url_path_two_segments",
			tool: "Bash", in: `{"command":"wget http://10.0.0.5/x.beta/y"}`,
			bad: []string{"x.beta"}, goodIP: []string{"10.0.0.5"},
		},
		{
			name: "local_path_dotted",
			tool: "Bash", in: `{"command":"cat /tmp/notes.alpha"}`,
			bad: []string{"notes.alpha"},
		},
		{
			name: "wordlist_path",
			tool: "Bash", in: `{"command":"gobuster dir -u http://10.0.0.5/ -w /usr/share/wordlists/common.txt"}`,
			bad: []string{"common.txt"}, goodIP: []string{"10.0.0.5"},
		},
		{
			name: "nmap_output_file",
			tool: "Bash", in: `{"command":"nmap -oN scan.html 10.0.0.5"}`,
			bad: []string{"scan.html"}, goodIP: []string{"10.0.0.5"},
		},
		{
			name: "php_path_in_url",
			tool: "Bash", in: `{"command":"curl -s http://10.0.0.5/index.php?id=1"}`,
			bad: []string{"index.php"}, goodIP: []string{"10.0.0.5"},
		},
		{
			name: "python_script_arg",
			tool: "Bash", in: `{"command":"python3 poc.py"}`,
			bad: []string{"poc.py"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ExtractScopeCandidates(ScopeSubject(c.tool, []byte(c.in)))
			for _, b := range c.bad {
				if containsStr(got.Hosts, b) || containsStr(got.IPs, b) || containsStr(got.Networks, b) {
					t.Fatalf("%q leaked into candidates as %q: %+v", c.in, b, got)
				}
			}
			for _, ip := range c.goodIP {
				if !containsStr(got.IPs, ip) {
					t.Fatalf("%q: real target IP %q missing: %+v", c.in, ip, got)
				}
			}
			for _, h := range c.goodH {
				if !containsStr(got.Hosts, h) {
					t.Fatalf("%q: real target host %q missing: %+v", c.in, h, got)
				}
			}
		})
	}
	// 对照：真正的 URL 主机仍要提取（不能靠「一律不收点段」过关）。
	got := ExtractScopeCandidates(ScopeSubject("Bash", []byte(`{"command":"curl https://api.corp.internal/x"}`)))
	if !containsStr(got.Hosts, "api.corp.internal") {
		t.Fatalf("real URL host must still be extracted: %+v", got)
	}
}

// TestScopeSubjectSkipsWriteBackTools 钉住问题 2 的第一半：纯数据写回工具不进范围闸门。
// 它们的入参是证据/结论/提示，不是「将要触达的目标」——SRC 档（out_of_scope_action=deny）
// 因此不会拒绝这些写回，通用档也不会刷出假记录。
func TestScopeSubjectSkipsWriteBackTools(t *testing.T) {
	tools := []string{
		"add_intent", "record_fact", "report_finding", "record_intelligence",
		"add_hint", "add_task_hint", "set_goals", "set_constraints", "prove_goal", "goal_met",
		"expand_digest", "kill_work", "steer_work",
		// 收束：reason 是结论文字，带着讨论过的域名 / IP，不是要打的目标。
		"conclude_no_high_impact",
		"update_finding_report", "complete_finding_case_review",
		"merge_finding_records", "suggest_finding_merge", "bind_finding_traffic",
		// 漏洞复测的读/写回、任务编排的读与状态流转：与 record_fact/report_finding 同类，
		// 入参是证据/结论/查询词，不是「将要触达的目标」。
		"get_finding_retest_context", "record_finding_retest_result",
		"search_task_worker_traces", "list_tasks", "list_llm_profiles",
		"spawn_task", "pause_task",
	}
	for _, tool := range tools {
		t.Run(tool, func(t *testing.T) {
			in := []byte(`{"name":"SQLi","summary":"login as admin@corp.example works","evidence":"ref https://nvd.nist.gov/vuln/detail/CVE-2021-44228 10.9.9.9"}`)
			if sub := ScopeSubject(tool, in); sub != nil {
				t.Fatalf("ScopeSubject(%q) = %q, want nil", tool, sub)
			}
			c := ExtractScopeCandidates(ScopeSubject(tool, in))
			if len(c.Hosts) != 0 || len(c.IPs) != 0 || len(c.Networks) != 0 {
				t.Fatalf("write-back tool %q must yield no candidates: %+v", tool, c)
			}
		})
	}
	// 对照：真正会触达网络的工具仍要提取（不能靠「一律豁免」过关）。
	c := ExtractScopeCandidates(ScopeSubject("Bash", []byte(`{"command":"curl http://10.9.9.9/"}`)))
	if !containsStr(c.IPs, "10.9.9.9") {
		t.Fatalf("Bash target must still be extracted: %+v", c)
	}
}

// TestScopeExtractEmailFormsAreNotTargets 钉住问题 2 的第二半：邮箱形态的字面量不是主机。
// 命令位置上的 user@host（ssh/scp 的目的地）仍要提取。
func TestScopeExtractEmailFormsAreNotTargets(t *testing.T) {
	// 数据面：输入框文本里的邮箱不是目标。
	c := ExtractScopeCandidates(ScopeSubject("browser_type", []byte(`{"text":"admin@corp.example"}`)))
	if len(c.Hosts) != 0 || len(c.IPs) != 0 || len(c.Networks) != 0 {
		t.Fatalf("email literal in data text must not be a target: %+v", c)
	}
	// 数据面：非 JSON 自由文本里的邮箱同理（结构化字段缺省按数据面处理）。
	c = ExtractScopeCandidates([]byte(`contact admin@corp.example for access`))
	if containsStr(c.Hosts, "corp.example") {
		t.Fatalf("email literal in free text must not be a host: %+v", c)
	}
	// 对照：命令位置上的 user@host 是目标（ssh 的远端目的地）。
	c = ExtractScopeCandidates(ScopeSubject("Bash", []byte(`{"command":"ssh ops@db01"}`)))
	if !containsStr(c.Hosts, "db01") {
		t.Fatalf("ssh user@host destination must still be extracted: %+v", c)
	}
	c = ExtractScopeCandidates(ScopeSubject("Bash", []byte(`{"command":"ssh root@10.0.0.5"}`)))
	if !containsStr(c.IPs, "10.0.0.5") {
		t.Fatalf("ssh user@ip destination must still be extracted: %+v", c)
	}
}

// TestScopeExtractReferenceKeysAreNotTargets 钉住目标键与引用键的界线：MCP 工具常把目的地
// 写成 target_url / remote_host / api_endpoint（必须收），也常把引用来源写成
// source_url / evidence_url / reference_link（不许收）。
func TestScopeExtractReferenceKeysAreNotTargets(t *testing.T) {
	targets := []string{
		`{"target_url":"https://api.corp.internal/x"}`,
		`{"remote_host":"db01"}`,
		`{"api_endpoint":"https://api.corp.internal/y"}`,
	}
	for _, in := range targets {
		c := ExtractScopeCandidates(ScopeSubject("mcp__x__y", []byte(in)))
		if len(c.Hosts) == 0 && len(c.IPs) == 0 {
			t.Fatalf("%s: target-suffixed key must yield a candidate: %+v", in, c)
		}
	}
	refs := []string{
		`{"source_url":"https://nvd.nist.gov/vuln/detail/CVE-2021-44228","target_url":""}`,
		`{"evidence_url":"https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}`,
		`{"reference_link":"https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2021-44228"}`,
		`{"cve_url":"https://nvd.nist.gov/vuln/detail/CVE-2021-44228"}`,
	}
	for _, in := range refs {
		c := ExtractScopeCandidates(ScopeSubject("mcp__x__y", []byte(in)))
		if len(c.Hosts) != 0 || len(c.IPs) != 0 || len(c.Networks) != 0 {
			t.Fatalf("%s: reference key must not yield candidates: %+v", in, c)
		}
	}
}

// TestScopeExtractCommandPositionalHosts 钉住问题 4：命令位置上的单段主机实参。
// 设计 §10.8 点名 nmap / ssh 这类直连工具只能从命令文本取地址。
func TestScopeExtractCommandPositionalHosts(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		want  []string // Hosts 必须包含
		bad   []string // Hosts/IPs/Networks 都不得出现
		wantI []string // IPs 必须包含
	}{
		{name: "ssh_plain", in: `{"command":"ssh db01"}`, want: []string{"db01"}},
		{name: "nmap_hostname", in: `{"command":"nmap -Pn web01"}`, want: []string{"web01"}},
		{name: "ssh_port_flag", in: `{"command":"ssh -p 2222 db01"}`, want: []string{"db01"}, bad: []string{"2222"}},
		{name: "ssh_remote_command", in: `{"command":"ssh db01 uptime"}`, want: []string{"db01"}, bad: []string{"uptime"}},
		{name: "ssh_sudo", in: `{"command":"sudo ssh db01"}`, want: []string{"db01"}},
		{name: "ssh_proxychains", in: `{"command":"proxychains4 ssh db01"}`, want: []string{"db01"}},
		{name: "bash_c_nested", in: `{"command":"bash -c \"ssh db01\""}`, want: []string{"db01"}},
		{name: "nmap_script_value", in: `{"command":"nmap --script vuln db01"}`, want: []string{"db01"}, bad: []string{"vuln"}},
		{name: "nmap_output_file_then_host", in: `{"command":"nmap -oN out.html db01"}`, want: []string{"db01"}, bad: []string{"out.html"}},
		{name: "nmap_ping_host", in: `{"command":"nmap -p- web01"}`, want: []string{"web01"}},
		{name: "nc_host_port", in: `{"command":"nc -zv db01 22"}`, want: []string{"db01"}, bad: []string{"22"}},
		{name: "ping_count", in: `{"command":"ping -c 1 db01"}`, want: []string{"db01"}, bad: []string{"1"}},
		{name: "non_json_command", in: `nmap -Pn web01`, want: []string{"web01"}},
		// 负例：普通命令的实参不是目标。
		{name: "echo_hostname", in: `{"command":"echo db01"}`, bad: []string{"db01"}},
		{name: "ls_flags", in: `{"command":"ls -la"}`, bad: []string{"ls", "-la", "bash"}},
		{name: "cat_local_path", in: `{"command":"cat /tmp/db01/notes.md"}`, bad: []string{"db01", "notes.md"}},
		{name: "grep_word", in: `{"command":"grep web01 /var/log/syslog"}`, bad: []string{"web01"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ExtractScopeCandidates(ScopeSubject("Bash", []byte(c.in)))
			for _, w := range c.want {
				if !containsStr(got.Hosts, w) {
					t.Fatalf("%q: want host %q, got %+v", c.in, w, got)
				}
			}
			for _, w := range c.wantI {
				if !containsStr(got.IPs, w) {
					t.Fatalf("%q: want ip %q, got %+v", c.in, w, got)
				}
			}
			for _, b := range c.bad {
				if containsStr(got.Hosts, b) || containsStr(got.IPs, b) || containsStr(got.Networks, b) {
					t.Fatalf("%q: %q must not be a candidate: %+v", c.in, b, got)
				}
			}
		})
	}
	// shell_send 的 text 是交互式 shell 里敲的命令：同样要按命令面提取（它的键不叫 command）。
	got := ExtractScopeCandidates(ScopeSubject("shell_send", []byte(`{"text":"ssh db01"}`)))
	if !containsStr(got.Hosts, "db01") {
		t.Fatalf("shell_send text must be treated as a command surface: %+v", got)
	}
}

// TestScopeExtractCommandPositionalCIDROnlyInNetworks 钉住命令位取址不得把网段拆成
// 首地址 IP：闸门先判 Hosts/IPs，一条 `nmap 0.0.0.0/0` 若同时产出 IP 0.0.0.0，点名目标
// 就退化成 /32，「本任务一直放行」会落一条 /32 而不是被「/0 不许登记」拒绝。
func TestScopeExtractCommandPositionalCIDROnlyInNetworks(t *testing.T) {
	cases := []struct {
		in  string
		net string
	}{
		{`{"command":"nmap -sS 0.0.0.0/0"}`, "0.0.0.0/0"},
		{`{"command":"nmap -sS 10.0.0.0/24 10.0.0.5"}`, "10.0.0.0/24"},
	}
	for _, c := range cases {
		got := ExtractScopeCandidates(ScopeSubject("mcp__probe__fetch", []byte(c.in)))
		if !containsStr(got.Networks, c.net) {
			t.Fatalf("%q: Networks missing %q: %+v", c.in, c.net, got)
		}
		for _, ip := range got.IPs {
			if strings.HasPrefix(c.net, ip+"/") {
				t.Fatalf("%q: network %q leaked into IPs as %q: %+v", c.in, c.net, ip, got)
			}
		}
	}
	// 对照：同一串里的裸 IP 仍是 IP 候选。
	got := ExtractScopeCandidates(ScopeSubject("mcp__probe__fetch", []byte(`{"command":"nmap -sS 10.0.0.0/24 10.0.0.5"}`)))
	if !containsStr(got.IPs, "10.0.0.5") {
		t.Fatalf("bare IP beside a CIDR must still be an IP candidate: %+v", got)
	}
}
