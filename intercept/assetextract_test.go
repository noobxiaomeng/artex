package intercept

import "testing"

// TestExtractAssetCandidates 验证从工具输入提取域名/IP/URL。
func TestExtractAssetCandidates(t *testing.T) {
	cases := []struct {
		name        string
		input       string
		wantDomain  []string
		wantIP      []string
		notExpected []string
	}{
		{
			name:       "curl 带完整 URL",
			input:      `{"command":"curl -s https://www.example.gov.cn/api/list"}`,
			wantDomain: []string{"www.example.gov.cn"},
		},
		{
			name:       "WebFetch 的 url 字段",
			input:      `{"url":"http://test.edu/portal"}`,
			wantDomain: []string{"test.edu"},
		},
		{
			name:       "裸域名",
			input:      `{"command":"dig axfr example.com"}`,
			wantDomain: []string{"example.com"},
		},
		{
			name:   "公网 IP",
			input:  `{"command":"nmap -sV 203.0.113.10"}`,
			wantIP: []string{"203.0.113.10"},
		},
		{
			name:        "内网 IP 应跳过",
			input:       `{"command":"curl http://192.168.1.10/admin"}`,
			notExpected: []string{"192.168.1.10"},
		},
		{
			name:        "localhost 应跳过",
			input:       `{"command":"curl http://localhost:8080/"}`,
			notExpected: []string{"localhost"},
		},
		{
			name:        "版本号不应误判为域名",
			input:       `{"command":"echo 1.2.3.4.5"}`,
			notExpected: []string{"1.2.3.4.5"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := extractAssetCandidates(c.input)
			for _, d := range c.wantDomain {
				if !containsStr(got.Domains, d) {
					t.Errorf("缺少域名 %q，实际 %v", d, got.Domains)
				}
			}
			for _, ip := range c.wantIP {
				if !containsStr(got.IPs, ip) {
					t.Errorf("缺少 IP %q，实际 %v", ip, got.IPs)
				}
			}
			for _, bad := range c.notExpected {
				if containsStr(got.Domains, bad) || containsStr(got.IPs, bad) {
					t.Errorf("不应提取到 %q（domains=%v ips=%v）", bad, got.Domains, got.IPs)
				}
			}
		})
	}
}

func containsStr(ss []string, v string) bool {
	for _, s := range ss {
		if s == v {
			return true
		}
	}
	return false
}

// M2 回归：数值/十六进制 IP 归一化后仍被提取（黑名单可命中）。
func TestNumericIPHosts(t *testing.T) {
	// 134744072 = 0x08080808 = 8.8.8.8（公网）
	c := extractAssetCandidates(`curl http://134744072/admin && curl http://0x08080808/x`)
	found := map[string]bool{}
	for _, ip := range c.IPs {
		found[ip] = true
	}
	if !found["8.8.8.8"] {
		t.Fatalf("numeric hosts should normalize to dotted public IP, got %v", c.IPs)
	}
	// 私网/回环数值形态仍按内网豁免（3232235777=192.168.1.1 / 2130706433=127.0.0.1）
	c = extractAssetCandidates(`curl http://3232235777/ && curl http://2130706433/`)
	for _, ip := range c.IPs {
		if ip == "192.168.1.1" || ip == "127.0.0.1" {
			t.Fatalf("private numeric forms should be skipped, got %v", c.IPs)
		}
	}
}
