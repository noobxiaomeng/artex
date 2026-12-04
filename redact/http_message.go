package redact

import (
	"regexp"
	"strings"
)

// HTTPMessage 脱敏一段 HTTP 报文或 curl 命令的原文，返回新文本与是否改过。
//
//	带请求行的请求  → 请求行里的查询串、凭据类头、正文（按 Content-Type 走 Body）
//	带状态行的响应  → 只脱凭据类头；正文不动（见包注释：响应正文常是泄露类漏洞的证据本身）
//	curl 命令      → 地址里的查询串、-H/--header 里的凭据头、-b/--cookie、-u/--user 的密码、--data 系列里的凭据字段
//	没有起始行     → 头部里有只有请求才会有的头（Host、Cookie……）才按请求处理，否则只脱头、正文不动
//
// 认不出任何形态（普通文字）就原样返回。

var (
	requestLineRe = regexp.MustCompile(`^[A-Z]+ \S+ HTTP/\d(?:\.\d)?$`)
	statusLineRe  = regexp.MustCompile(`^HTTP/\d(?:\.\d)? \d{3}(?: |$)`)
	headerNameRe  = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`)
	// 地址字符按 RFC 3986 取：遇到中文、全角标点、引号、括号就停，不会被「（管理员）」这类后缀粘住。
	urlTokenRe     = regexp.MustCompile(`https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'*+,;=%]+`)
	curlJSONFlagRe = regexp.MustCompile(`\s--json(?:\s|$)`)
	curlJSONHeader = regexp.MustCompile(`(?i)content-type:[ \t]*application/[\w.+-]*json`)
	curlQuotedURL  = regexp.MustCompile(`(['"])(https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'*+,;=%]+)`)
	curlBareURL    = regexp.MustCompile(`(^|\s)(https?://[A-Za-z0-9\-._~:/?#\[\]@!$&'*+,;=%]+)`)
)

// 只有请求才会有的头：没有起始行的报文靠它们区分请求与响应。
var requestOnlyHeaders = map[string]struct{}{
	"host": {}, "cookie": {}, "authorization": {}, "proxy-authorization": {},
	"referer": {}, "origin": {}, "user-agent": {}, "accept": {},
}

// URLTokens 把一段说明文字里每个 http(s) 地址的查询串脱敏（入口点一类的自由文本用）。
func URLTokens(text string) (string, bool) {
	if text == "" {
		return text, false
	}
	changed := false
	out := urlTokenRe.ReplaceAllStringFunc(text, func(token string) string {
		next := URL(token)
		if next != token {
			changed = true
		}
		return next
	})
	return out, changed
}

func HTTPMessage(raw string) (string, bool) {
	if raw == "" {
		return raw, false
	}
	if isCurlCommand(raw) {
		return redactCurl(raw)
	}
	out, changed := redactMessage(raw)
	// 命令输出里夹着 curl 命令（提示符开头、多行脚本）：再按 curl 过一遍。
	if hasCurlLine(raw) {
		next, _ := redactCurl(out)
		return next, changed || next != out
	}
	return out, changed
}

func isCurlCommand(raw string) bool {
	rest := strings.TrimLeft(raw, " \t")
	return strings.HasPrefix(rest, "curl ") || strings.HasPrefix(rest, "curl.exe ")
}

// hasCurlLine 判文本里有没有一行以 curl 起头（前面可以带 `$ ` / `# ` 提示符）。
func hasCurlLine(raw string) bool {
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "$#> "))
		if strings.HasPrefix(trimmed, "curl ") || strings.HasPrefix(trimmed, "curl.exe ") {
			return true
		}
	}
	return false
}

// cutHeader 把「名字: 值」拆开；不是这个形态时 ok 为 false。lead 是冒号后的空白，原样保留。
func cutHeader(line string) (name, lead, value string, ok bool) {
	name, value, ok = strings.Cut(line, ":")
	if !ok || !headerNameRe.MatchString(name) {
		return "", "", "", false
	}
	trimmed := strings.TrimLeft(value, " \t")
	return name, value[:len(value)-len(trimmed)], trimmed, true
}

func looksLikeRequestHead(head []string) bool {
	for _, line := range head {
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		if name, _, _, ok := cutHeader(strings.TrimRight(line, "\r\n")); ok {
			if _, hit := requestOnlyHeaders[strings.ToLower(name)]; hit {
				return true
			}
		}
	}
	return false
}

func redactMessage(raw string) (string, bool) {
	lines := strings.SplitAfter(raw, "\n")
	blank := len(lines)
	for i, line := range lines {
		if strings.Trim(line, "\r\n") == "" {
			blank = i
			break
		}
	}
	head, body := lines[:blank], ""
	if blank < len(lines) {
		body = strings.Join(lines[blank+1:], "")
	}

	first := ""
	if len(head) > 0 {
		first = strings.TrimRight(head[0], "\r\n")
	}
	changed := false
	request, start := false, 0
	switch {
	case requestLineRe.MatchString(first):
		request, start = true, 1
		if parts := strings.SplitN(first, " ", 3); len(parts) == 3 {
			if next := URL(parts[1]); next != parts[1] {
				lines[0] = parts[0] + " " + next + " " + parts[2] + head[0][len(first):]
				changed = true
			}
		}
	case statusLineRe.MatchString(first):
		start = 1
	default:
		request = looksLikeRequestHead(head)
	}

	secret, contentType := false, ""
	for i := start; i < len(head); i++ {
		line := strings.TrimRight(head[i], "\r\n")
		ending := head[i][len(line):]
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			// 折行的续行跟着上一行走：上一行是凭据头，续行也整行换掉。
			if secret && strings.TrimSpace(line) != "" {
				lines[i] = line[:len(line)-len(strings.TrimLeft(line, " \t"))] + Placeholder + ending
				changed = true
			}
			continue
		}
		secret = false
		name, lead, value, ok := cutHeader(line)
		if !ok {
			continue
		}
		if strings.EqualFold(name, "content-type") {
			contentType = value
		}
		if HeaderIsSecret(name) {
			secret = true
			if value != "" && value != Placeholder {
				lines[i] = name + ":" + lead + Placeholder + ending
				changed = true
			}
		}
	}
	if request && body != "" {
		if next, _ := Body(contentType, body); next != body {
			body, changed = next, true
		}
	}
	if !changed {
		return raw, false
	}
	return strings.Join(lines[:min(blank+1, len(lines))], "") + body, true
}

// curlArgRe 匹配「选项 + 一个参数」。参数可以是用单引号或双引号包起来的，也可以是不带空白的裸串；
// 选项与参数之间允许换行续写（反斜杠加换行）。
func curlArgRe(names string) *regexp.Regexp {
	return regexp.MustCompile(`(\s(?:` + names + `)(?:=|(?:\s|\\\r?\n)+))('(?:[^']|'\\'')*'|"(?:[^"\\]|\\.)*"|[^\s'"][^\s]*)`)
}

// replaceCurlArg 对命令里每一处「names 选项 + 参数」调用 fn 改写参数内容，引号原样保留。
func replaceCurlArg(raw, names string, fn func(value string) (string, bool)) (string, bool) {
	re := curlArgRe(names)
	changed := false
	out := re.ReplaceAllStringFunc(raw, func(match string) string {
		g := re.FindStringSubmatch(match)
		if len(g) < 3 || len(g[2]) < 2 {
			return match
		}
		quote := g[2][:1]
		if (quote == "'" || quote == `"`) && strings.HasSuffix(g[2], quote) {
			inner := g[2][1 : len(g[2])-1]
			if next, _ := fn(inner); next != inner {
				changed = true
				return g[1] + quote + next + quote
			}
			return match
		}
		if next, _ := fn(g[2]); next != g[2] {
			changed = true
			return g[1] + next
		}
		return match
	})
	return out, changed
}

func redactCurl(raw string) (string, bool) {
	changed := false
	take := func(next bool) { changed = changed || next }

	raw, next := replaceCurlArg(raw, `-H|--header`, func(value string) (string, bool) {
		name, lead, inner, ok := cutHeader(value)
		if !ok || !HeaderIsSecret(name) || inner == "" || inner == Placeholder {
			return value, false
		}
		return name + ":" + lead + Placeholder, true
	})
	take(next)
	raw, next = replaceCurlArg(raw, `-b|--cookie`, func(value string) (string, bool) {
		if value == "" || value == Placeholder {
			return value, false
		}
		return Placeholder, true
	})
	take(next)
	raw, next = replaceCurlArg(raw, `-u|--user`, func(value string) (string, bool) {
		user, password, has := strings.Cut(value, ":")
		// 没有冒号就是只有用户名，不算凭据，不动。
		if !has || password == "" || password == Placeholder {
			return value, false
		}
		return user + ":" + Placeholder, true
	})
	take(next)
	contentType := ""
	if curlJSONFlagRe.MatchString(raw) || curlJSONHeader.MatchString(raw) {
		contentType = "application/json"
	}
	raw, next = replaceCurlArg(raw, `--data-raw|--data-binary|--data-urlencode|--data|-d`, func(value string) (string, bool) {
		return Body(contentType, value)
	})
	take(next)
	// 地址操作数：引号包着的一个地址，或前面是空白的一个裸地址。
	out := curlQuotedURL.ReplaceAllStringFunc(raw, func(match string) string {
		g := curlQuotedURL.FindStringSubmatch(match)
		if len(g) < 3 {
			return match
		}
		if next := URL(g[2]); next != g[2] {
			changed = true
			return g[1] + next
		}
		return match
	})
	out = curlBareURL.ReplaceAllStringFunc(out, func(match string) string {
		g := curlBareURL.FindStringSubmatch(match)
		if len(g) < 3 {
			return match
		}
		if next := URL(g[2]); next != g[2] {
			changed = true
			return g[1] + next
		}
		return match
	})
	if !changed {
		return raw, false
	}
	return out, true
}
