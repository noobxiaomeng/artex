package intercept

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
)

// shellSendHex 把一段文本编成 shell_send 的 hex 数组（逐字节 0x 前缀）。
func shellSendHex(s string) string {
	parts := make([]string, 0, len(s))
	for i := 0; i < len(s); i++ {
		parts = append(parts, strconv.Quote(fmt.Sprintf("0x%02x", s[i])))
	}
	return strings.Join(parts, ",")
}

// TestScopeSubjectShellSendPasteAndHex 钉住范围匹配面的 shell_send 载荷口径：
// SDK 把 text、回车、hex 解码、paste 拼成一股字节流写进同一个终端（见 exec_surface.go
// 的 shellSendStream），范围闸门必须按同一股流提取目标。只读 text 等于给 paste 与 hex
// 留两条等价写法，SRC 档（out_of_scope_action=deny）能被绕过。
func TestScopeSubjectShellSendPasteAndHex(t *testing.T) {
	cases := []struct {
		name string
		in   string
		host string
		ip   string
	}{
		{
			name: "动词在 text、目标在 paste",
			in:   `{"session_id":"s1","text":"nmap -sV","paste":" 10.9.9.5"}`,
			ip:   "10.9.9.5",
		},
		{
			name: "只有 paste",
			in:   `{"session_id":"s1","paste":"curl http://out.example.com/"}`,
			host: "out.example.com",
		},
		{
			name: "只有 hex（逐字节解码后才现形）",
			in:   `{"session_id":"s1","hex":[` + shellSendHex("curl http://10.9.9.6/") + `]}`,
			ip:   "10.9.9.6",
		},
		{
			name: "hex 里的单段主机名",
			in:   `{"session_id":"s1","hex":[` + shellSendHex("ssh db09") + `]}`,
			host: "db09",
		},
		{
			// SDK 的写入顺序是 text → submit → keys → hex → paste。keys 里的 space / tab /
			// enter 正是构造主机实参所需的分隔符：只拼 text+hex 会得到 "sshdb09"，提取不到。
			name: "keys 提供分隔符、hex 提供目标与回车",
			in:   `{"session_id":"s1","text":"ssh","keys":["space"],"hex":[` + shellSendHex("db09\r") + `]}`,
			host: "db09",
		},
		{
			name: "keys 提供分隔符、paste 提供目标",
			in:   `{"session_id":"s1","text":"nmap","keys":["tab"],"paste":"10.9.9.9"}`,
			ip:   "10.9.9.9",
		},
		{
			// 用 keys 的 enter 结束命令：目标在 hex 里，回车由 keys 给。
			name: "keys 的 enter 收尾",
			in:   `{"session_id":"s1","hex":[` + shellSendHex("curl http://out.example.com/") + `],"keys":["enter"]}`,
			host: "out.example.com",
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ExtractScopeCandidates(ScopeSubject("shell_send", []byte(c.in)))
			if c.host != "" && !containsStr(got.Hosts, c.host) {
				t.Fatalf("%q: want host %q, got %+v", c.in, c.host, got)
			}
			if c.ip != "" && !containsStr(got.IPs, c.ip) {
				t.Fatalf("%q: want ip %q, got %+v", c.in, c.ip, got)
			}
		})
	}

	// 防修反：paste 里直接写裸 IP 的老路径仍要拦（这条在改前就成立，钉住别被改坏）。
	got := ExtractScopeCandidates(ScopeSubject("shell_send", []byte(`{"session_id":"s1","paste":"10.9.9.7"}`)))
	if !containsStr(got.IPs, "10.9.9.7") {
		t.Fatalf("paste 里的裸 IP 必须仍是候选: %+v", got)
	}

	// 对照：非 shell_send 工具不受影响（Bash 照旧走 command）。
	got = ExtractScopeCandidates(ScopeSubject("Bash", []byte(`{"command":"nmap 10.9.9.8"}`)))
	if !containsStr(got.IPs, "10.9.9.8") {
		t.Fatalf("Bash 的 command 提取不该被这次改动影响: %+v", got)
	}
}
