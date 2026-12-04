package intercept

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
)

// TestScopeExtractReconToolTargets 钉住 2026-11-29 验收时用探针实测到的覆盖面缺口：
// 不带协议头的裸域名，只有 scopeNetTools 清单里的命令才认。常见的信息收集与 Web 工具
// （subfinder、amass、whatweb、httpx、naabu、gobuster、ffuf、nuclei、wfuzz、wpscan、
// sqlmap、hydra、xfreerdp）把目标放在各自的目标参数里，范围闸门此前完全不判。
//
// 每条用例断言整份候选（主机、IP、网段），多一个少一个都算不过；同一类里不比顺序。
// 「_not_host」结尾的用例钉住反面：这些命令的输入文件、字典、输出文件不能变成主机。
func TestScopeExtractReconToolTargets(t *testing.T) {
	only := func(hosts ...string) ScopeCandidates {
		return ScopeCandidates{Hosts: hosts}
	}
	cases := []struct {
		name string
		cmd  string
		want ScopeCandidates
	}{
		{name: "subfinder_d", cmd: "subfinder -d example.com -all -silent",
			want: only("example.com")},
		{name: "subfinder_d_equals", cmd: "subfinder -d=example.com",
			want: only("example.com")},
		{name: "subfinder_domain_file_not_host", cmd: "subfinder -dL domains.txt -o out.json",
			want: ScopeCandidates{}},
		{name: "amass_enum_d", cmd: "amass enum -d example.com -all",
			want: only("example.com")},
		{name: "whatweb_positional", cmd: "whatweb -a 1 --no-errors example.com",
			want: only("example.com")},
		{name: "whatweb_input_list_not_host", cmd: "whatweb -i targets.txt",
			want: ScopeCandidates{}},
		{name: "httpx_target", cmd: "httpx -target example.com -status-code -title",
			want: only("example.com")},
		{name: "httpx_toolkit_u", cmd: "httpx-toolkit -u example.com -silent",
			want: only("example.com")},
		{name: "httpx_list_not_host", cmd: "httpx -l hosts.txt -silent",
			want: ScopeCandidates{}},
		{name: "naabu_host", cmd: "naabu -host example.com -top-ports 100",
			want: only("example.com")},
		{name: "naabu_host_comma_list", cmd: "naabu -host a.example.com,b.example.com -p 1-1000",
			want: only("a.example.com", "b.example.com")},
		{name: "gobuster_dns_d", cmd: "gobuster dns -d example.com -w words.txt",
			want: only("example.com")},
		{name: "gobuster_dir_u_url", cmd: "gobuster dir -u http://example.com/ -w words.txt",
			want: only("example.com")},
		{name: "ffuf_u_bare", cmd: "ffuf -u example.com/FUZZ -w wordlist.txt -mc 200",
			want: only("example.com")},
		{name: "nuclei_u", cmd: "nuclei -u example.com -severity critical,high",
			want: only("example.com")},
		{name: "wfuzz_u_bare", cmd: "wfuzz -w list.txt -u example.com/FUZZ",
			want: only("example.com")},
		{name: "wpscan_url", cmd: "wpscan --url example.com --enumerate u",
			want: only("example.com")},
		{name: "sqlmap_u_bare_with_path", cmd: `sqlmap -u "example.com/page?id=1" --batch`,
			want: only("example.com")},
		{name: "hydra_target", cmd: `hydra -l admin -P pass.txt example.com http-post-form "/login"`,
			want: only("example.com")},
		{name: "xfreerdp_v", cmd: "xfreerdp /v:dc01.internal /u:admin /cert:ignore",
			want: only("dc01.internal")},
		{name: "dnsx_d", cmd: "dnsx -d example.com -resp",
			want: only("example.com")},
		{name: "theharvester_d", cmd: "theHarvester -d example.com -b all -f report.html",
			want: only("example.com")},
	}
	sorted := func(s []string) []string {
		if len(s) == 0 {
			return nil
		}
		out := append([]string(nil), s...)
		sort.Strings(out)
		return out
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in, err := json.Marshal(map[string]string{"command": tc.cmd})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			got := ExtractScopeCandidates(ScopeSubject("Bash", in))
			got = ScopeCandidates{Hosts: sorted(got.Hosts), IPs: sorted(got.IPs), Networks: sorted(got.Networks)}
			want := ScopeCandidates{
				Hosts:    sorted(tc.want.Hosts),
				IPs:      sorted(tc.want.IPs),
				Networks: sorted(tc.want.Networks),
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("提取结果不对\n got: %+v\nwant: %+v", got, want)
			}
		})
	}
}
