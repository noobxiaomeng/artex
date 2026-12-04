package intercept

import (
	"net"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// ScopeRow 是范围匹配器的一条规则行，形状对齐 db.TaskScope 的可判定字段。
// 必须带 Value：task_scope.value 是既有列（keyword / icp 行用它）。
type ScopeRow struct {
	Kind   string // company|root_domain|subdomain|ip|cidr|icp|keyword
	Domain string
	Net    string
	Value  string
}

// ScopeRowFromTaskScope 逐字段拷贝一条 db.TaskScope 为 ScopeRow（导出给任务 14 复用同形状）。
func ScopeRowFromTaskScope(row db.TaskScope) ScopeRow {
	return ScopeRow{Kind: row.Kind, Domain: row.Domain, Net: row.Net, Value: row.Value}
}

// ScopeRowsFromTaskScope 把 db.TaskScope 切片转成 ScopeRow 切片并过滤：
//   - source=="pending" 丢弃（任务 13 的待授权条目；防御性——库里还插不进这种行）。
//   - Domain/Net/Value 三者皆空的行丢弃（company 行落这类；它本来就判不了主机）。
//
// keyword 行 Value 非空会保留（只放宽不收紧）；icp 行 Value 非空保留但永不命中。
func ScopeRowsFromTaskScope(rows []db.TaskScope) []ScopeRow {
	out := make([]ScopeRow, 0, len(rows))
	for _, row := range rows {
		if row.Source == "pending" {
			continue
		}
		if row.Domain == "" && row.Net == "" && row.Value == "" {
			continue
		}
		out = append(out, ScopeRowFromTaskScope(row))
	}
	return out
}

// ScopeVerdict 是一次范围判定的三态结果。
type ScopeVerdict int

const (
	// ScopeUnknown：没有任何可判边界行（root_domain/subdomain/ip/cidr 一条都没有，
	// 含 rows 为空；keyword/company/icp 不算），= 该任务没定义主机/网络边界，闸门放行。
	// 一旦声明过边界，主机与网段候选的落空都必须判 ScopeOut（见 hasJudgeableRows）。
	ScopeUnknown ScopeVerdict = iota
	// ScopeIn：候选在已登记范围内。
	ScopeIn
	// ScopeOut：候选不在已登记范围内。
	ScopeOut
)

// ScopeMatcher 用一组 ScopeRow 判候选主机/网段是否在范围内。
type ScopeMatcher struct {
	rows      []ScopeRow
	selfAddrs []string
}

// NewScopeMatcher 构造匹配器。selfAddrs 是本机地址（任务 13 由 intercept.LocalAddresses
// 注入），nil 时只豁免回环与 localhost。
func NewScopeMatcher(rows []ScopeRow, selfAddrs []string) *ScopeMatcher {
	return &ScopeMatcher{rows: rows, selfAddrs: selfAddrs}
}

// hasJudgeableRows 报告这组范围行里是否存在**任何可判边界**的行：
// root_domain/subdomain 带 Domain，ip/cidr 带 Net。keyword/company/icp 对「一个
// 主机/网段字符串」没有判定能力，不算。
//
// 这个判据统一了 Check 与 CheckNetwork 的「Unknown 还是 Out」：
// ScopeUnknown 只表示「这个任务没有定义任何主机/网络边界」；一旦任务声明过边界
// （哪怕只声明了 root_domain、没有任何 ip/cidr 行），一个网段候选也不可能落在任何
// 已登记网内，必须与裸 IP 同等判 ScopeOut。否则 `nmap 10.9.9.0/24` 会在「有主机
// 边界但没有网络行」的任务里被判 Unknown→放行，绕过 SRC 档的「范围外拒绝」
// （安全复核问题 1）。
func (m *ScopeMatcher) hasJudgeableRows() bool {
	for _, r := range m.rows {
		switch r.Kind {
		case "root_domain", "subdomain":
			if r.Domain != "" {
				return true
			}
		case "ip", "cidr":
			if r.Net != "" {
				return true
			}
		}
	}
	return false
}

// HasJudgeableRows 是 hasJudgeableRows 的导出形态：guard 的范围闸门用同一个判据决定
// 「落空的候选算不算越界」（档位要求初始范围时算）。
func (m *ScopeMatcher) HasJudgeableRows() bool { return m.hasJudgeableRows() }

// Check 判一个**主机**是否在范围内。次序钉死：
//
//  1. 归一：去端口、小写、去尾点、IPv6 去方括号。
//  2. 回环（127.0.0.0/8、::1）、localhost/*.localhost、命中 selfAddrs → In。
//  3. 可判主机行命中 → In：root_domain / subdomain / ip / cidr。
//  4. 文本行只放宽：keyword 的 Value 小写后是 host 的子串 → In（company/icp 永不命中）。
//  5. 一条可判行都没有（含 rows 为空）→ Unknown。
//  6. 有可判行但都不命中 → Out。
func (m *ScopeMatcher) Check(host string) ScopeVerdict {
	h := normalizeHost(host)
	if h == "" {
		return ScopeUnknown
	}
	// 2) 回环 / localhost / 本机地址。
	if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
		return ScopeIn
	}
	if isLocalhostName(h) {
		return ScopeIn
	}
	for _, a := range m.selfAddrs {
		if normalizeHost(a) == h {
			return ScopeIn
		}
	}

	for _, r := range m.rows {
		switch r.Kind {
		case "root_domain":
			if r.Domain == "" {
				continue
			}
			if h == r.Domain || strings.HasSuffix(h, "."+r.Domain) {
				return ScopeIn
			}
			if root, _ := db.RootDomain(h); root == r.Domain {
				return ScopeIn
			}
		case "subdomain":
			if r.Domain == "" {
				continue
			}
			if h == r.Domain {
				return ScopeIn
			}
		case "ip", "cidr":
			if r.Net == "" {
				continue
			}
			if ip := net.ParseIP(h); ip != nil {
				if _, n, err := net.ParseCIDR(r.Net); err == nil && n.Contains(ip) {
					return ScopeIn
				}
			}
		case "keyword":
			// 4) 文本行只放宽：keyword 是 host 的子串 → In（只增不减）。
			if r.Value != "" && strings.Contains(h, strings.ToLower(r.Value)) {
				return ScopeIn
			}
		case "company", "icp":
			// 永远不命中：它们对「一个主机字符串」没有判定能力。
		}
	}
	if !m.hasJudgeableRows() {
		return ScopeUnknown
	}
	return ScopeOut
}

// CheckNetwork 判一个**网段候选**（ScopeCandidates.Networks）。
//
// 归一：net.ParseCIDR；**解析失败 → ScopeOut**（R5：候选网段解析失败按范围外处理，
// 不放行）。否则存在某条 cidr/ip 行满足「同族 && 注册前缀长度 ≤ 候选前缀长度 &&
// 候选首地址与末地址都落在该行网段内」→ In。没有任何可判边界行 → Unknown；
// 有可判边界行（**含只声明了 root_domain/subdomain、没有 ip/cidr 行的情形**）但
// 没有任何网络行能包含候选 → Out。
//
// 为什么解析失败不能判 Unknown：Unknown 在闸门里是放行，把「解析不出来的网段」落到
// Unknown 等于给 nmap 10.0.0.0/33 这类前缀越界的写法开后门。Unknown 只保留给「这个
// 任务没有任何可判边界」。
//
// 为什么"有主机边界、没有网络行"必须判 Out（安全复核问题 1）：闸门对裸 IP 走 Check，
// 在有 root_domain 行时不命中就是 Out；若网段候选在这里因「没有 cidr/ip 行」判
// Unknown→放行，就等于让 nmap 10.9.9.0/24 绕过 SRC 档的「范围外拒绝」。两处必须
// 对称，判据统一用 hasJudgeableRows。
//
// 为什么不能用 Check 判 CIDR：net.ParseIP("10.0.0.0/24") 是 nil（db/task_scope.go:46
// 就是这么判 IP 的），Check 会把它当无法解析的主机名一路 Out，SRC 档于是把整段拒掉。
func (m *ScopeMatcher) CheckNetwork(cidr string) ScopeVerdict {
	_, candNet, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return ScopeOut
	}
	candOnes, candBits := candNet.Mask.Size()
	candIs4 := candNet.IP.To4() != nil
	candLast := lastAddr(candNet)

	for _, r := range m.rows {
		if r.Kind != "cidr" && r.Kind != "ip" {
			continue
		}
		if r.Net == "" {
			continue
		}
		rIP, rNet, err := net.ParseCIDR(r.Net)
		if err != nil {
			// 已声明的网络行解析不出：不能当成「没有网络行」而放行，按 Out。
			continue
		}
		if (rIP.To4() != nil) != candIs4 {
			continue
		}
		rOnes, rBits := rNet.Mask.Size()
		if rBits != candBits {
			continue
		}
		// 注册前缀比候选更长（更窄）则不可能覆盖候选。
		if rOnes > candOnes {
			continue
		}
		if rNet.Contains(candNet.IP) && rNet.Contains(candLast) {
			return ScopeIn
		}
	}
	if !m.hasJudgeableRows() {
		return ScopeUnknown
	}
	return ScopeOut
}

// lastAddr 返回网段的末地址（广播地址）。
func lastAddr(n *net.IPNet) net.IP {
	ip := n.IP
	mask := n.Mask
	last := make(net.IP, len(ip))
	for i := range ip {
		last[i] = ip[i] | ^mask[i]
	}
	return last
}

// normalizeHost 归一一个主机串：去端口、小写、去尾点、IPv6 去方括号。
func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	}
	h = stripHostPortLocal(h)
	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	return h
}

// stripHostPortLocal 去掉 host:port / ip:port / [ipv6]:port 的尾部端口。与
// db.stripHostPort（db/task_scope.go:35-41）同口径，自己实现（db 的同名函数未导出）。
func stripHostPortLocal(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

// isLocalhostName 判断 localhost 与 *.localhost（RFC 6761 保留名，恒指回环）。
func isLocalhostName(h string) bool {
	h = strings.ToLower(h)
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}
