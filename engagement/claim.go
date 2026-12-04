package engagement

import (
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// SRC 模式领取意图时用到的两个纯函数。「怎么领」在 server 层，这里只管认「一条意图说的是哪个 URL」
// 和「它是不是分诊意图」。

var urlPattern = regexp.MustCompile(`https?://[^\s"'<>）)，。；;]+`)

// TriageIntent 报告一条意图的 summary 是不是分诊意图。
func TriageIntent(summary string) bool {
	return strings.Contains(summary, TriageMarker)
}

// URLKey 是「同一个 URL」的归一化键：协议保留（http 与 https 是两个目标）、主机小写、默认端口去掉、
// 末尾斜杠去掉、路径与查询保留、片段丢掉。不是 http(s) 地址时返回空串。
func URLKey(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	// IPv6 字面量取规范写法（Hostname() 已经去掉方括号），拼回去时再括上。
	v6 := false
	if ip := net.ParseIP(host); ip != nil && strings.Contains(host, ":") {
		host, v6 = ip.String(), true
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	switch {
	case port != "":
		host = net.JoinHostPort(host, port)
	case v6:
		host = "[" + host + "]"
	}
	path := strings.TrimRight(u.EscapedPath(), "/")
	if path == "" {
		path = "/"
	}
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	return scheme + "://" + host + path
}

// SummaryURLKeys 取一段文字里全部地址的键：按出现顺序，去重。句末的标点不算地址的一部分。
// 认不出地址时返回空切片。
func SummaryURLKeys(summary string) []string {
	out := []string{}
	for _, raw := range urlPattern.FindAllString(summary, -1) {
		key := URLKey(strings.TrimRight(raw, ".,;:!?)]}'\""))
		if key != "" && !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	return out
}
