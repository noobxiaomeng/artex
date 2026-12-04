package intercept

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// 资产闸门：从工具输入里提取目标 (域名 / IP / URL)，与 asset_intercept_rules 比对。
//
// 为什么需要它：资产规则原本只在 add_intent / insert_assets 时校验，属于「计划期
// 约束」。agent 完全可以跳过建资产、直接 `curl https://xxx.gov.cn/...`，
// 这时黑名单形同虚设。这一层把资产规则下沉到每次工具调用前。
//
// 提取策略（保守，宁可少提取也不误拦）：
//   - 结构化字段（url / uri / endpoint / host / target / ip / domain）直接取
//   - 自由文本（Bash 命令）里用词法匹配 URL 与裸域名/IP
//   - 跳过 RFC1918 私网与回环地址（内网目标交给任务级 allow 规则处理）

var (
	// scheme://host[:port][/path]（允许无 scheme 的裸域名由下一个正则兜）
	reURL = regexp.MustCompile(`(?i)\bhttps?://[^\s'"<>|;)\]]+`)
	// 裸域名：至少两段，顶级域 2-24 个字母；允许 IP 形态
	reHost = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b`)
	reIPv4 = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
)

// assetCandidates 是待匹配的资产候选集。
type assetCandidates struct {
	Domains []string
	IPs     []string
	URLs    []string
}

func (c *assetCandidates) empty() bool {
	return len(c.Domains) == 0 && len(c.IPs) == 0 && len(c.URLs) == 0
}

// merge 把另一份候选并入本集合并去重（保持先出现的顺序）。
// 用于把「原始文本」与「JSON 解码后的字符串值」两个面提取到的候选合并：
// 只增不减，任一面命中都算命中。
func (c *assetCandidates) merge(o assetCandidates) {
	seen := map[string]bool{}
	markSeen := func(ss []string) {
		for _, s := range ss {
			seen[s] = true
		}
	}
	markSeen(c.Domains)
	markSeen(c.IPs)
	markSeen(c.URLs)

	add := func(dst *[]string, v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		*dst = append(*dst, v)
	}
	for _, v := range o.Domains {
		add(&c.Domains, v)
	}
	for _, v := range o.IPs {
		add(&c.IPs, v)
	}
	for _, v := range o.URLs {
		add(&c.URLs, v)
	}
}

// extractAssetCandidates 从一段工具输入 JSON 文本里提取资产候选。
// 直接对原始 JSON 文本做词法扫描，不解析结构 —— 这样各种字段名（url/target/
// command/params…）都能覆盖到，也不会因为 schema 差异漏掉。
func extractAssetCandidates(input string) assetCandidates {
	var c assetCandidates
	seen := map[string]bool{}

	add := func(dst *[]string, v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		*dst = append(*dst, v)
	}

	// 1) 完整 URL
	for _, m := range reURL.FindAllString(input, -1) {
		u := strings.TrimRight(m, `.,;:!?)]}"'`)
		add(&c.URLs, u)
		if pu, err := url.Parse(u); err == nil {
			host := pu.Hostname()
			if host != "" {
				if ip := net.ParseIP(host); ip != nil {
					if !isPrivateIP(ip) {
						add(&c.IPs, host)
					}
				} else if dotted, ok := numericHostToDotted(host); ok {
					// 数值/十六进制形式 IP（http://3232235777/ = 192.168.1.1、
					// http://0x7f000001/ = 127.0.0.1）：curl 与浏览器都接受，但
					// 黑名单按点分形态匹配——归一化后再判定，防绕过。
					if nip := net.ParseIP(dotted); nip != nil && !isPrivateIP(nip) {
						add(&c.IPs, dotted)
					}
				} else if !isPrivateHost(host) {
					add(&c.Domains, host)
				}
			}
		}
	}

	// 2) 裸 IP
	for _, m := range reIPv4.FindAllString(input, -1) {
		if ip := net.ParseIP(m); ip != nil && !isPrivateIP(ip) {
			add(&c.IPs, m)
		}
	}

	// 3) 裸域名（排除已被 URL 覆盖的）
	for _, m := range reHost.FindAllString(input, -1) {
		h := strings.ToLower(strings.TrimRight(m, "."))
		if isPrivateHost(h) || !looksLikeDomain(h) {
			continue
		}
		add(&c.Domains, h)
	}

	return c
}

// isPrivateIP 判断是否内网/回环/链路本地 —— 这些不参与全局黑名单，
// 因为内网目标属于任务级授权范围的事。
func isPrivateIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified()
}

// numericHostToDotted 把纯数值（3232235777）或 0x 十六进制（0x7f000001）主机名
// 归一化为点分 IPv4。base 0 让 strconv 同时接受两种前缀；越界值不视为 IP。
func numericHostToDotted(host string) (string, bool) {
	if len(host) < 2 || (host[0] < '0' || host[0] > '9') && !strings.HasPrefix(host, "0x") {
		return "", false
	}
	v, err := strconv.ParseUint(host, 0, 32)
	if err != nil {
		return "", false
	}
	return fmt.Sprintf("%d.%d.%d.%d", byte(v>>24), byte(v>>16), byte(v>>8), byte(v)), true
}

// isPrivateHost 过滤 localhost / 单段主机名 / .local 等。
func isPrivateHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || h == "localhost" {
		return true
	}
	if strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return true
	}
	return !strings.Contains(h, ".")
}

// looksLikeDomain 粗筛：顶级域必须全是字母（排除 1.2.3.4 这类、版本号、文件名）。
func looksLikeDomain(h string) bool {
	i := strings.LastIndexByte(h, '.')
	if i < 0 || i == len(h)-1 {
		return false
	}
	tld := h[i+1:]
	if len(tld) < 2 || len(tld) > 24 {
		return false
	}
	for _, r := range tld {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return true
}
