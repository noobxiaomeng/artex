package intercept

import (
	"net"
	"strings"
	"testing"
)

// TestLocalAddressesNonEmpty 钉住本机地址提供者：至少给出一个非回环地址，结果里
// 不含 127./::1，且无重复项。任务 12 的范围闸门需要它来豁免本机与 localhost。
func TestLocalAddressesNonEmpty(t *testing.T) {
	addrs := LocalAddresses()
	if len(addrs) == 0 {
		t.Fatal("LocalAddresses() 返回空，期望至少一个非回环地址")
	}
	seen := map[string]bool{}
	for _, a := range addrs {
		if strings.TrimSpace(a) == "" {
			t.Fatalf("LocalAddresses() 含空串: %v", addrs)
		}
		if strings.HasPrefix(a, "127.") || a == "::1" {
			t.Fatalf("LocalAddresses() 含回环地址 %q: %v", a, addrs)
		}
		if ip := net.ParseIP(a); ip != nil && ip.IsLoopback() {
			t.Fatalf("LocalAddresses() 含回环地址 %q: %v", a, addrs)
		}
		if seen[a] {
			t.Fatalf("LocalAddresses() 含重复项 %q: %v", a, addrs)
		}
		seen[a] = true
	}
}
