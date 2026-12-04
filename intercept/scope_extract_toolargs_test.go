package intercept

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
)

// TestScopeExtractToolPositionalArgs 钉住 2026-11-29 主 agent 验收时用探针实测到的误判：
// scopeNetTools 里几个命令的位置参数语义不对——查询类型、子命令、OID、库名、本地文件名
// 被当成主机，SRC 档会把 `dig … TXT`、`redis-cli … get` 这类常见命令直接拒掉。
//
// 每条用例断言整份候选（主机、IP、网段），多一个少一个都算不过；同一类里不比顺序。
func TestScopeExtractToolPositionalArgs(t *testing.T) {
	cases := []struct {
		name string
		cmd  string
		want ScopeCandidates
	}{
		{name: "dig_qtype_txt", cmd: "dig +short example.com TXT",
			want: ScopeCandidates{Hosts: []string{"example.com"}}},
		{name: "dig_qtype_any", cmd: "dig example.com ANY",
			want: ScopeCandidates{Hosts: []string{"example.com"}}},
		{name: "dig_server_and_qtype", cmd: "dig @8.8.8.8 example.com MX",
			want: ScopeCandidates{IPs: []string{"8.8.8.8"}, Hosts: []string{"example.com"}}},
		{name: "dig_class_and_qtype", cmd: "dig example.com IN A",
			want: ScopeCandidates{Hosts: []string{"example.com"}}},
		{name: "dig_reverse", cmd: "dig -x 1.2.3.4",
			want: ScopeCandidates{IPs: []string{"1.2.3.4"}}},
		{name: "redis_cli_subcommand", cmd: "redis-cli -h 10.0.0.5 get foo",
			want: ScopeCandidates{IPs: []string{"10.0.0.5"}}},
		{name: "redis_cli_keys", cmd: "redis-cli -h 10.0.0.5 keys *",
			want: ScopeCandidates{IPs: []string{"10.0.0.5"}}},
		{name: "redis_cli_h_hostname", cmd: "redis-cli -h cache.internal get foo",
			want: ScopeCandidates{Hosts: []string{"cache.internal"}}},
		{name: "mysql_database_positional", cmd: "mysql -uroot -ppw wordpress"},
		{name: "psql_database_positional", cmd: "psql -U postgres artex"},
		{name: "snmpwalk_oid_not_host", cmd: "snmpwalk -v 2c -c public 10.0.0.5 1.3.6.1.2.1",
			want: ScopeCandidates{IPs: []string{"10.0.0.5"}}},
		{name: "scp_local_dir", cmd: "scp -r output/ user@10.0.0.5:/tmp/",
			want: ScopeCandidates{IPs: []string{"10.0.0.5"}}},
		{name: "scp_local_file", cmd: "scp report user@10.0.0.5:/tmp/",
			want: ScopeCandidates{IPs: []string{"10.0.0.5"}}},
		{name: "smbclient_L_hostname", cmd: "smbclient -L dc01 -U user",
			want: ScopeCandidates{Hosts: []string{"dc01"}}},
		{name: "ldapsearch_H_url", cmd: "ldapsearch -H ldap://corp.example -x",
			want: ScopeCandidates{Hosts: []string{"corp.example"}}},
		{name: "sqlcmd_S_hostname", cmd: `sqlcmd -S db.mssql.internal -U sa -Q "select 1"`,
			want: ScopeCandidates{Hosts: []string{"db.mssql.internal"}}},
		{name: "ssh_first_host_only", cmd: "ssh db01 uptime",
			want: ScopeCandidates{Hosts: []string{"db01"}}},
		{name: "curl_size_suffix_not_host", cmd: "curl --limit-rate 100K https://example.com/",
			want: ScopeCandidates{Hosts: []string{"example.com"}}},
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
