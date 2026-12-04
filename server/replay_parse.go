package server

// 粘贴解析器：把 Burp「Copy as raw」原始报文或 curl 命令解析成结构化请求。
//
// 按 zym200422/ARTEX 的 server/replay.go 里的解析器移植（用例照搬，见 replay_parse_test.go）。
// 只解析、不发包：解析结果交给请求重发的编辑器，发送仍然只走 POST /api/repeater/send 那一条路
// （拨号期防护、拒绝跨主机重定向都在那里）。与同事的实现相比改了两处：
//   - 头部保留出现顺序（他的是 map，顺序随机会丢），还原成原始报文时 Host 仍在第一行；
//   - 报文里的请求目标是完整地址时，Host 取地址里的主机（真正要连的那台），而不是 Host 头。

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	replayMaxInputSize = 2 << 20 // 粘贴的报文上限 2 MiB，与请求重发的请求体上限一致
	replayListLimit    = 50      // 留档列表默认条数
	replayListMax      = 200
)

// ReplayParsed 是解析后的结构化请求。
type ReplayParsed struct {
	Format      string            `json:"format"` // burp|curl
	Scheme      string            `json:"scheme"` // http|https
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Host        string            `json:"host"` // 要连的主机名（不带端口）
	Headers     map[string]string `json:"headers"`
	HeaderNames []string          `json:"header_names"` // 头部出现顺序
	Body        string            `json:"body"`
	ContentType string            `json:"content_type,omitempty"`
}

type replayParseReq struct {
	Format string `json:"format"` // ""/"auto" = 自动识别
	Input  string `json:"input"`
	Scheme string `json:"scheme"` // ""/"auto" = 按报文推断
}

// Go 的 regexp 不支持反向引用，引号参数用「双引号段 | 单引号段」两个分支匹配。
// 引号前允许一个 `$`：bash 的「Copy as cURL」会给正文加 ANSI-C 引号（$'...'）。
// 正文还接受不带引号的写法（-d a=1）；头部值通常带空格，只认带引号的。
var (
	curlHeaderRe  = regexp.MustCompile(`(?:^|\s)-{1,2}(?:header|H)\s+\$?(?:"([^"]*)"|'([^']*)')`)
	curlAllDataRe = regexp.MustCompile(`(?:^|\s)-{1,2}(?:data(?:-raw|-binary|-urlencode)?|d)\s+(?:\$?(?:"([\s\S]*?)"|'([\s\S]*?)')|([^\s'"$]+))`)
	curlMethodRe  = regexp.MustCompile(`(?:^|\s)(?:-X|--request)\s+([A-Za-z]+)`)
	curlURLRe     = regexp.MustCompile(`(?:^|\s)(?:"(https?://[^"]+)"|'(https?://[^']+)'|(https?://[^\s'"]+))`)
	requestLineRe = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+(\s+HTTP/[\d.]+)?\s*$`)
	curlWordRe    = regexp.MustCompile(`(^|[\s$])(sudo\s+)?curl(\.exe)?\s`)
	curlFlagsRe   = regexp.MustCompile(`(?m)(^|\s)(-X|--request|-H|--header|-d|--data[a-z-]*)\s`)
	headerNameRe  = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`)
)

// detectReplayFormat 自动识别输入格式。
//
// 判据（按可靠性排序）：
//  1. 首行是 `METHOD /path HTTP/1.x` → Burp 原始报文
//  2. 首行/首个非空 token 是 curl 且不含请求行 → curl 命令
//  3. 出现 `-X` / `--data` / `-H` 等 curl 参数 → curl
//
// 默认按 Burp 处理（用户粘贴最多的就是报文）。
func detectReplayFormat(text string) string {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return "burp"
	}
	firstLine := trimmed
	if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
		firstLine = firstLine[:idx]
	}
	if requestLineRe.MatchString(strings.TrimSpace(firstLine)) {
		return "burp"
	}
	lowered := strings.ToLower(trimmed)
	head := lowered
	if len(head) > 200 {
		head = head[:200]
	}
	if curlWordRe.MatchString(head) {
		return "curl"
	}
	if !strings.Contains(lowered, "http/") && curlFlagsRe.MatchString(trimmed) {
		return "curl"
	}
	return "burp"
}

// parseReplayInput 自动识别 Burp 原始报文 / curl 命令并解析为结构化请求。
func parseReplayInput(format, input, scheme string) (ReplayParsed, error) {
	text := strings.ReplaceAll(input, "\r\n", "\n")
	if strings.TrimSpace(text) == "" {
		return ReplayParsed{}, fmt.Errorf("输入为空")
	}
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" || f == "auto" {
		f = detectReplayFormat(text)
	}
	switch f {
	case "curl":
		return parseCurl(text, scheme)
	case "burp":
		return parseBurp(text, scheme)
	default:
		return ReplayParsed{}, fmt.Errorf("不支持的格式：%s（可选 burp / curl / auto）", format)
	}
}

// parseBurp 解析 Burp「Copy as raw」报文：
//
//	POST /path HTTP/1.1
//	Host: example.com
//	Header: value
//
//	body
//
// 头部与正文以第一个空行分隔；漏了空行时，第一条不像头部的行起算正文。
func parseBurp(text, scheme string) (ReplayParsed, error) {
	lines := strings.Split(text, "\n")
	requestLine := strings.TrimSpace(lines[0])
	parts := strings.Fields(requestLine)
	if len(parts) < 2 {
		return ReplayParsed{}, fmt.Errorf("请求行无法解析（应为 METHOD /path HTTP/1.1）：%s", requestLine)
	}
	method := strings.ToUpper(parts[0])
	target := parts[1]

	headers := map[string]string{}
	names := make([]string, 0, 8)
	bodyStart := len(lines)
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			bodyStart = i + 1
			break
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // 折行头部忽略（obs-fold 已废弃）
		}
		idx := strings.Index(line, ":")
		if idx <= 0 || !headerNameRe.MatchString(line[:idx]) {
			bodyStart = i // 头部后面漏了空行：从这里起是正文
			break
		}
		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:])
		addReplayHeader(headers, &names, key, value)
	}
	body := ""
	if bodyStart < len(lines) {
		body = strings.Join(lines[bodyStart:], "\n")
	}

	sch := normalizeReplayScheme(scheme)
	if strings.HasPrefix(strings.ToLower(target), "http://") || strings.HasPrefix(strings.ToLower(target), "https://") {
		// 请求行里就是完整地址（代理抓到的 absolute-form）：要连的主机以它为准。
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return ReplayParsed{}, fmt.Errorf("请求行里的地址无法解析：%s", target)
		}
		if sch == "" {
			sch = strings.ToLower(u.Scheme)
		}
		return ReplayParsed{
			Format: "burp", Scheme: sch, Method: method, URL: target, Host: hostOnly(u.Host),
			Headers: headers, HeaderNames: names, Body: body,
			ContentType: replayHeaderValue(headers, "content-type"),
		}, nil
	}

	host := replayHeaderValue(headers, "host")
	if host == "" {
		return ReplayParsed{}, fmt.Errorf("缺少 Host 头，无法确定目标")
	}
	if sch == "" {
		sch = "http" // 原始报文不带协议，没指定就按明文 HTTP
	}
	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}
	return ReplayParsed{
		Format: "burp", Scheme: sch, Method: method, URL: sch + "://" + host + target, Host: hostOnly(host),
		Headers: headers, HeaderNames: names, Body: body,
		ContentType: replayHeaderValue(headers, "content-type"),
	}, nil
}

// parseCurl 解析 curl 命令（支持 -X/-H/-d/--data-raw/--data-binary/--data-urlencode）。
//
// --data-urlencode 的语义是「这条 data 做 URL 编码后作为表单字段」，多个 data 段
// 用 & 连接（curl 就是这么拼的）。
func parseCurl(text, scheme string) (ReplayParsed, error) {
	dataParts := curlAllDataRe.FindAllStringSubmatch(text, -1)
	bodies := make([]string, 0, len(dataParts))
	for _, m := range dataParts {
		raw := replayUnescapeShell(firstReplayGroup(m[1:]))
		if raw != "" {
			bodies = append(bodies, raw)
		}
	}
	body := strings.Join(bodies, "&")

	headers := map[string]string{}
	names := make([]string, 0, 8)
	for _, m := range curlHeaderRe.FindAllStringSubmatch(text, -1) {
		raw := replayUnescapeShell(firstReplayGroup(m[1:]))
		if idx := strings.Index(raw, ":"); idx > 0 {
			addReplayHeader(headers, &names, strings.TrimSpace(raw[:idx]), strings.TrimSpace(raw[idx+1:]))
		}
	}

	method := ""
	if m := curlMethodRe.FindStringSubmatch(text); len(m) > 1 {
		method = strings.ToUpper(m[1])
	}

	rawURL := ""
	if m := curlURLRe.FindStringSubmatch(text); len(m) > 1 {
		rawURL = firstReplayGroup(m[1:])
	}
	if rawURL == "" {
		return ReplayParsed{}, fmt.Errorf("未找到 URL（curl 命令需包含完整 http(s):// 地址）")
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil || parsedURL.Host == "" {
		return ReplayParsed{}, fmt.Errorf("URL 无法解析：%s", rawURL)
	}
	sch := normalizeReplayScheme(scheme)
	if sch == "" {
		sch = parsedURL.Scheme
	}
	if sch != "http" && sch != "https" {
		return ReplayParsed{}, fmt.Errorf("不支持的协议：%s", parsedURL.Scheme)
	}
	if method == "" {
		if body != "" {
			method = "POST"
		} else {
			method = "GET"
		}
	}
	if body != "" && replayHeaderValue(headers, "content-type") == "" && !strings.Contains(text, "--data-urlencode") {
		addReplayHeader(headers, &names, "Content-Type", "application/x-www-form-urlencoded")
	}
	if replayHeaderValue(headers, "host") == "" {
		addReplayHeader(headers, &names, "Host", parsedURL.Host)
	}
	return ReplayParsed{
		Format: "curl", Scheme: sch, Method: method, URL: rawURL, Host: parsedURL.Hostname(),
		Headers: headers, HeaderNames: names, Body: body,
		ContentType: replayHeaderValue(headers, "content-type"),
	}, nil
}

// addReplayHeader 记一个头：同名只留一条，Cookie 用「; 」连、其余用「, 」连（与前端
// parseHeadersText 同口径）；出现顺序以第一次为准。
func addReplayHeader(headers map[string]string, names *[]string, key, value string) {
	for _, existing := range *names {
		if strings.EqualFold(existing, key) {
			sep := ", "
			if strings.EqualFold(key, "cookie") {
				sep = "; "
			}
			headers[existing] = headers[existing] + sep + value
			return
		}
	}
	headers[key] = value
	*names = append(*names, key)
}

// replayParsedToRawRequest 把解析结果还原成 Burp 原始报文（请求行用 origin-form），
// 写进请求重发的编辑器；头部按出现顺序输出。
func replayParsedToRawRequest(p ReplayParsed) string {
	var b strings.Builder
	b.WriteString(p.Method)
	b.WriteByte(' ')
	b.WriteString(replayOriginForm(p.URL))
	b.WriteString(" HTTP/1.1\n")
	names := p.HeaderNames
	if len(names) == 0 {
		names = make([]string, 0, len(p.Headers))
		for name := range p.Headers {
			names = append(names, name)
		}
	}
	for _, name := range names {
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(p.Headers[name])
		b.WriteByte('\n')
	}
	if p.Body != "" {
		b.WriteByte('\n')
		b.WriteString(p.Body)
	}
	return b.String()
}

// replayOriginForm 取地址里的请求目标（路径与查询，原样不规范化）；没有就给 "/"。
func replayOriginForm(rawURL string) string {
	sep := strings.Index(rawURL, "://")
	if sep < 0 {
		return "/"
	}
	rest := rawURL[sep+3:]
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		rest = rest[idx:]
	} else {
		rest = "/"
	}
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		rest = rest[:idx]
	}
	if rest == "" || rest == "?" {
		return "/"
	}
	return rest
}

// firstReplayGroup 取第一个非空捕获组（多引号分支匹配后只有一个分支命中）。
func firstReplayGroup(groups []string) string {
	for _, g := range groups {
		if g != "" {
			return g
		}
	}
	return ""
}

func replayUnescapeShell(s string) string {
	return strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`, `\'`, `'`, `\\`, `\`).Replace(s)
}

func normalizeReplayScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http":
		return "http"
	case "https":
		return "https"
	}
	return ""
}

func hostOnly(host string) string {
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
		return strings.Trim(host[:i], "[]")
	}
	return strings.Trim(host, "[]")
}

func replayHeaderValue(headers map[string]string, key string) string {
	for k, v := range headers {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}
