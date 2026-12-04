package intercept

import (
	"net"
	"sort"
	"strings"
)

// LocalAddresses 返回本机的非回环地址，供范围闸门豁免「本机」用（任务 12 的
// guard.NewWithScope 第 4 参 selfAddrs 的唯一提供者）。
//
// 逐网卡取 Addrs()，只收 *net.IPNet 的非回环地址：优先 To4() 归一为点分 IPv4，
// 否则保留 IPv6 字符串。结果排序去重；取失败返回空切片（不返回 nil）。
func LocalAddresses() []string {
	seen := map[string]bool{}
	out := []string{}
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet == nil || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() {
				continue
			}
			var s string
			if v4 := ip.To4(); v4 != nil {
				s = v4.String()
			} else {
				s = ip.String()
			}
			s = strings.TrimSpace(s)
			if s == "" || seen[s] {
				continue
			}
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}
