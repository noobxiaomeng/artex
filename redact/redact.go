package redact

// Package redact 在入库前把凭据换掉。请求重发的留档与漏洞的结构化复现共用这一套规则；
// 只动入库的那一份，发到线上的请求不受影响。
//
// 规则故意保守——只认「名字像凭据」的头和参数，不做内容识别：
//   - 请求头 / 响应头：Authorization、Cookie、Set-Cookie、X-Api-Key 一类整值换掉；
//   - 地址的查询参数、表单体、JSON 体、multipart 体里的同名参数换值；
//   - 其它正文（XML、纯文本、GraphQL……）与**响应体不动**：响应正文里的 password、token 字段
//     经常正是「敏感信息泄露」类漏洞的证据本身。
// 占位符固定是 [REDACTED]，一眼能看出这里原来有东西；要原样重发，用同一浏览器里的历史。

import (
	"encoding/json"
	"mime"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

const Placeholder = "[REDACTED]"

// secretHeaders 整值脱敏的头（小写比较）。请求头与响应头共用一张表。
var secretHeaders = map[string]struct{}{
	"authorization": {}, "proxy-authorization": {},
	"cookie": {}, "set-cookie": {}, "set-cookie2": {},
	"x-api-key": {}, "api-key": {}, "x-auth-token": {}, "x-access-token": {},
	"x-csrf-token": {}, "x-xsrf-token": {}, "csrf-token": {}, "xsrf-token": {},
	"authentication": {},
}

// 头名去掉连字符并转小写之后，以这些结尾的也整值脱敏（X-Token、Private-Token、X-Secret、
// X-Session-Key、X-Goog-Api-Key……）。key 不在列：Sec-WebSocket-Key、X-Key-Id 这类不是凭据。
var secretHeaderSuffixes = []string{
	"token", "secret", "password", "passwd", "apikey", "privatekey",
	"credential", "credentials", "sessionkey", "authorization", "proxyauthorization",
}

func HeaderIsSecret(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if _, ok := secretHeaders[lower]; ok {
		return true
	}
	normalized := strings.ReplaceAll(lower, "-", "")
	for _, suffix := range secretHeaderSuffixes {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

// 参数名去掉 _ - . 并转小写之后，等于 secretNames 之一、或以 secretSuffixes 之一
// 结尾，就算凭据参数（password、user_password、access_token、PHPSESSID、api_key……）。
// 「password_hint」「TOKEN_NAME」这类不像凭据的不动。
var (
	secretNames    = map[string]struct{}{"pass": {}, "pwd": {}, "auth": {}}
	secretSuffixes = []string{
		"token", "password", "passwd", "pwd", "secret", "apikey", "sessionid", "sessid",
		"credential", "credentials", "privatekey", "authorization",
	}
	formNameRe  = regexp.MustCompile(`^[A-Za-z0-9_.%\[\]-]+$`)
	jsonPairRe  = regexp.MustCompile(`("(?:[^"\\]|\\.)*")(\s*:\s*)("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?|true|false|null)`)
	multipartRe = regexp.MustCompile(`;[ \t]*name="((?:[^"\\]|\\.)*)"`)
)

func NameIsSecret(name string) bool {
	normalized := strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' {
			return -1
		}
		return unicode.ToLower(r)
	}, name)
	if _, ok := secretNames[normalized]; ok {
		return true
	}
	for _, suffix := range secretSuffixes {
		if strings.HasSuffix(normalized, suffix) {
			return true
		}
	}
	return false
}

// Headers 把凭据类头整值换掉，返回是否改过。
func Headers(headers map[string]string) bool {
	changed := false
	for name, value := range headers {
		if HeaderIsSecret(name) && value != Placeholder {
			headers[name] = Placeholder
			changed = true
		}
	}
	return changed
}

// URL 把查询串里名字像凭据的参数值换掉；路径、参数名、顺序与其余参数原样。
func URL(rawURL string) string {
	question := strings.IndexByte(rawURL, '?')
	if question < 0 {
		return rawURL
	}
	prefix, rest := rawURL[:question+1], rawURL[question+1:]
	fragment := ""
	if hash := strings.IndexByte(rest, '#'); hash >= 0 {
		rest, fragment = rest[:hash], rest[hash:]
	}
	parts := strings.Split(rest, "&")
	changed := false
	for i, part := range parts {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		if paramIsSecret(part[:eq]) {
			parts[i] = part[:eq] + "=" + url.QueryEscape(Placeholder)
			changed = true
		}
	}
	if !changed {
		return rawURL
	}
	return prefix + strings.Join(parts, "&") + fragment
}

// paramIsSecret 判一个原始参数名（可能是百分号编码的）。
func paramIsSecret(rawName string) bool {
	name, err := url.QueryUnescape(rawName)
	if err != nil {
		name = rawName
	}
	return NameIsSecret(name)
}

// Body 按内容类型脱敏正文，返回新正文与是否改过。
//
//	application/x-www-form-urlencoded  → 参数值
//	…/json                             → 键名像凭据的值（字符串、数字、true/false/null）
//	multipart/*                        → 字段名像凭据的那一段的内容
//	没有内容类型                        → 整段都是 name=value 形态才按表单处理
//
// 其它一律不动。JSON 只在结构合法时处理：宁可留原文，也不乱改。
func Body(contentType, body string) (string, bool) {
	if body == "" {
		return body, false
	}
	media := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	switch {
	case media == "application/x-www-form-urlencoded":
		return redactForm(body)
	case strings.HasSuffix(media, "json"):
		return redactJSON(body)
	case strings.HasPrefix(media, "multipart/"):
		return redactMultipart(contentType, body)
	case media == "" && looksLikeForm(body):
		return redactForm(body)
	}
	return body, false
}

// redactForm 把 name=value&… 里凭据参数的值换掉；没有等号的片段原样。
func redactForm(body string) (string, bool) {
	parts := strings.Split(body, "&")
	changed := false
	for i, part := range parts {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 {
			continue
		}
		if paramIsSecret(part[:eq]) {
			parts[i] = part[:eq] + "=" + url.QueryEscape(Placeholder)
			changed = true
		}
	}
	if !changed {
		return body, false
	}
	return strings.Join(parts, "&"), true
}

// looksLikeForm 判一段正文是不是纯 name=value 形态（每个片段都有等号、名字像参数名）。
func looksLikeForm(body string) bool {
	for _, part := range strings.Split(body, "&") {
		eq := strings.IndexByte(part, '=')
		if eq <= 0 || !formNameRe.MatchString(part[:eq]) {
			return false
		}
	}
	return true
}

// redactJSON 只替换键值对里的值，键名、空白与其它内容逐字节保留（不经反序列化再序列化）。
func redactJSON(body string) (string, bool) {
	if !json.Valid([]byte(body)) {
		return body, false
	}
	changed := false
	out := jsonPairRe.ReplaceAllStringFunc(body, func(pair string) string {
		m := jsonPairRe.FindStringSubmatch(pair)
		name, err := strconv.Unquote(m[1])
		if err != nil {
			name = strings.Trim(m[1], `"`)
		}
		if !NameIsSecret(name) {
			return pair
		}
		changed = true
		return m[1] + m[2] + strconv.Quote(Placeholder)
	})
	if !changed {
		return body, false
	}
	return out, true
}

// redactMultipart 把字段名像凭据的那一段的内容换掉；段头、其余段、分隔线原样。
func redactMultipart(contentType, body string) (string, bool) {
	_, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		return body, false
	}
	boundary := params["boundary"]
	if boundary == "" {
		return body, false
	}
	parts := strings.Split(body, "--"+boundary)
	changed := false
	for i, part := range parts {
		// 第一个片段是分隔线之前的部分，最后一个以 -- 开头；段与段之间都以换行开头。
		if i == 0 || !(strings.HasPrefix(part, "\r\n") || strings.HasPrefix(part, "\n")) {
			continue
		}
		separator := "\r\n\r\n"
		sep := strings.Index(part, separator)
		if sep < 0 {
			separator = "\n\n"
			sep = strings.Index(part, separator)
		}
		if sep < 0 {
			continue
		}
		head, content := part[:sep], part[sep+len(separator):]
		if !multipartFieldIsSecret(head) {
			continue
		}
		lineEnd := ""
		if strings.HasSuffix(content, "\r\n") {
			lineEnd = "\r\n"
		} else if strings.HasSuffix(content, "\n") {
			lineEnd = "\n"
		}
		value := strings.TrimSuffix(content, lineEnd)
		if value == "" || value == Placeholder {
			continue
		}
		parts[i] = head + separator + Placeholder + lineEnd
		changed = true
	}
	if !changed {
		return body, false
	}
	return strings.Join(parts, "--"+boundary), true
}

// multipartFieldIsSecret 取段头里 Content-Disposition 的 name 并判是不是凭据参数。
func multipartFieldIsSecret(head string) bool {
	m := multipartRe.FindStringSubmatch(head)
	if m == nil {
		return false
	}
	name, err := strconv.Unquote(`"` + m[1] + `"`)
	if err != nil {
		name = m[1]
	}
	return NameIsSecret(name)
}
