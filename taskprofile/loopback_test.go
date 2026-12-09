package taskprofile

import "testing"

// TestIsLoopbackHostVariants 钉住「判本机地址不漏掉常见写法」。
func TestIsLoopbackHostVariants(t *testing.T) {
	yes := []string{"localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]", "0.0.0.0", "::", "[::]", "127.1", "localhost.", "2130706433", "0x7f000001", "0177.0.0.1"}
	for _, h := range yes {
		if !isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q) = false，期望 true", h)
		}
	}
	no := []string{"example.com", "192.168.1.1", "10.0.0.1", "::2", "localhost.evil.com", "localhost..", "0xzz"}
	for _, h := range no {
		if isLoopbackHost(h) {
			t.Errorf("isLoopbackHost(%q) = true，期望 false", h)
		}
	}
}
