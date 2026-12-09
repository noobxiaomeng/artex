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
//
// 表单数组 / 嵌套写法（password[]、password[0]、user[password]、items[0][token]）逐个
// 候选再判一次：剥掉尾部下标后的主名、以及每个方括号里的词。PHP / Rails 的数组参数里
// 凭据同样在值里。
//
// *_pass 一类（db_pass、admin_pass、smtp_pass、mysql_pass）用 "pass" 后缀覆盖，但
// bypass / compass 这类不是凭据的词要原样（bypass=1 必须原样，redact_test.go 钉着），
// 故维护一张排除表。
var (
	secretNames = map[string]struct{}{
		"pass": {}, "pwd": {}, "auth": {}, "passphrase": {},
		"userpass": {}, "loginpass": {}, "newpass": {}, "oldpass": {},
	}
	secretSuffixes = []string{
		"token", "password", "passwd", "pwd", "secret", "apikey", "sessionid", "sessid",
		"credential", "credentials", "privatekey", "authorization", "pass",
	}
	// passNotSecret 是「以 pass 结尾但不是凭据」的常见词：加 pass 后缀后靠它保住原样。
	passNotSecret = map[string]struct{}{
		"bypass": {}, "compass": {}, "surpass": {}, "trespass": {},
		"underpass": {}, "overpass": {},
	}
	formNameRe  = regexp.MustCompile(`^[A-Za-z0-9_.%\[\]-]+$`)
	multipartRe = regexp.MustCompile(`;[ \t]*name="((?:[^"\\]|\\.)*)"`)
)

func NameIsSecret(name string) bool {
	normalized := strings.Map(func(r rune) rune {
		if r == '_' || r == '-' || r == '.' {
			return -1
		}
		return unicode.ToLower(r)
	}, name)
	for _, cand := range nameCandidates(normalized) {
		if nameCandidateIsSecret(cand) {
			return true
		}
	}
	return false
}

// nameCandidates 给出一个参数名里值得逐个判的候选：整体、第一个 '[' 之前的主名、
// 每个方括号里的词。`user[password]` 的主名是 user、方括号里是 password；
// `items[0][token]` 方括号里是 0 与 token（下标 0 判不过，token 判得过）。
func nameCandidates(normalized string) []string {
	cands := []string{normalized}
	for i := strings.IndexByte(normalized, '['); i >= 0; {
		rest := normalized[i+1:]
		end := strings.IndexByte(rest, ']')
		if end < 0 {
			break
		}
		cands = append(cands, rest[:end])
		next := strings.IndexByte(rest, '[')
		if next < 0 {
			break
		}
		i += 1 + next
	}
	// 剥掉尾部下标后的主名（password[] → password）。
	if i := strings.IndexByte(normalized, '['); i > 0 && strings.HasSuffix(normalized, "]") {
		cands = append(cands, normalized[:i])
	}
	return cands
}

func nameCandidateIsSecret(normalized string) bool {
	if normalized == "" {
		return false
	}
	if _, ok := secretNames[normalized]; ok {
		return true
	}
	if _, ok := passNotSecret[normalized]; ok {
		return false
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
// URL 的 userinfo（user:pass@host）也是凭据：整段换成占位符，host:port 保留。
func URL(rawURL string) string {
	out := redactURLUserinfo(rawURL)
	question := strings.IndexByte(out, '?')
	if question < 0 {
		return out
	}
	prefix, rest := out[:question+1], out[question+1:]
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
		return out
	}
	return prefix + strings.Join(parts, "&") + fragment
}

// redactURLUserinfo 把 authority 里的 userinfo 换成占位符。
//
// 带基本认证凭据的地址（https://user:pass@host/…）里，凭据在 '?' 之前，旧的 URL 只按
// 查询串拆，userinfo 原样进了请求重发留档 URL / FinalURL、证据快照 URL、导出 manifest、
// 入口点与报告正文——而导出被标为「已脱敏」。
//
// 判法：取 '://' 之后到第一个 / ? # 的那一段（authority），里面若含 '@'，把最后一个 '@'
// 之前的 userinfo 整体换掉，host:port 保留。没有 scheme 的串不处理（不是绝对地址，
// 里面的 '@' 更可能是别的意思）。
//
// 占位符按 userinfo 编码写成 %5BREDACTED%5D：裸的 [REDACTED] 不是合法 userinfo（'[' 在
// userinfo 里非法），导出的地址交给 Go 的 net/url 会报 invalid userinfo，用户在重放器里
// 看到的是「仅支持绝对 http/https URL」而不是「请补回凭据」。
func redactURLUserinfo(raw string) string {
	sep := strings.Index(raw, "://")
	if sep < 0 {
		return raw
	}
	authStart := sep + 3
	authEnd := len(raw)
	if i := strings.IndexAny(raw[authStart:], "/?#"); i >= 0 {
		authEnd = authStart + i
	}
	at := strings.LastIndexByte(raw[authStart:authEnd], '@')
	if at <= 0 { // 没有 '@'，或者 '@' 就在 authority 开头（没有 userinfo）
		return raw
	}
	return raw[:authStart] + userinfoPlaceholder + raw[authStart+at:]
}

// userinfoPlaceholder 是 userinfo 位置上的占位符（百分号编码后的 [REDACTED]）。
const userinfoPlaceholder = "%5BREDACTED%5D"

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
//
// 值按区间整体换：旧实现用正则只认标量值，对象/数组形态的凭据（"password":{"old":…}、
// "credentials":["u","p"]）原样漏出。这里按 JSON 语法走一遍，键名像凭据就把它的**整个值**
// （对象、数组、标量都一样）换成占位符。
func redactJSON(body string) (string, bool) {
	if !json.Valid([]byte(body)) {
		return body, false
	}
	var spans [][2]int
	if _, ok := jsonValueSpans(body, 0, func(start, end int) { spans = append(spans, [2]int{start, end}) }); !ok {
		return body, false
	}
	if len(spans) == 0 {
		return body, false
	}
	var b strings.Builder
	prev := 0
	for _, sp := range spans {
		b.WriteString(body[prev:sp[0]])
		b.WriteString(strconv.Quote(Placeholder))
		prev = sp[1]
	}
	b.WriteString(body[prev:])
	return b.String(), true
}

// jsonSkipSpace 跳过 JSON 里的空白，返回下一个非空白字符的位置。
func jsonSkipSpace(s string, i int) int {
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			i++
		default:
			return i
		}
	}
	return i
}

// jsonStringEnd 返回从 i（s[i]=='"'）开始的字符串字面量的结束位置（不含）。
func jsonStringEnd(s string, i int) (int, bool) {
	j := i + 1
	for j < len(s) {
		switch s[j] {
		case '\\':
			j += 2
		case '"':
			return j + 1, true
		default:
			j++
		}
	}
	return 0, false
}

// jsonScalarEnd 返回标量（数字 / true / false / null）的结束位置。
func jsonScalarEnd(s string, i int) (int, bool) {
	j := i
	for j < len(s) && !strings.ContainsRune(" \t\r\n,}]", rune(s[j])) {
		j++
	}
	if j == i {
		return 0, false
	}
	return j, true
}

// jsonValueSpans 从 i 开始解析一个 JSON 值，把其中「键名像凭据」的成员的值区间报给 add，
// 返回该值的结束位置。调用前已 json.Valid 过，语法错误仍按 false 兜底。
func jsonValueSpans(s string, i int, add func(start, end int)) (int, bool) {
	i = jsonSkipSpace(s, i)
	if i >= len(s) {
		return 0, false
	}
	switch s[i] {
	case '{':
		return jsonObjectSpans(s, i, add)
	case '[':
		j := i + 1
		for {
			j = jsonSkipSpace(s, j)
			if j >= len(s) {
				return 0, false
			}
			if s[j] == ']' {
				return j + 1, true
			}
			var ok bool
			if j, ok = jsonValueSpans(s, j, add); !ok {
				return 0, false
			}
			j = jsonSkipSpace(s, j)
			if j >= len(s) {
				return 0, false
			}
			switch s[j] {
			case ',':
				j++
			case ']':
				return j + 1, true
			default:
				return 0, false
			}
		}
	case '"':
		return jsonStringEnd(s, i)
	default:
		return jsonScalarEnd(s, i)
	}
}

// jsonObjectSpans 遍历一个对象，收集凭据键的值区间，返回对象的结束位置。
func jsonObjectSpans(s string, i int, add func(start, end int)) (int, bool) {
	j := i + 1
	for {
		j = jsonSkipSpace(s, j)
		if j >= len(s) {
			return 0, false
		}
		if s[j] == '}' {
			return j + 1, true
		}
		if s[j] != '"' {
			return 0, false
		}
		keyEnd, ok := jsonStringEnd(s, j)
		if !ok {
			return 0, false
		}
		key := s[j:keyEnd]
		name, err := strconv.Unquote(key)
		if err != nil {
			name = strings.Trim(key, `"`)
		}
		j = jsonSkipSpace(s, keyEnd)
		if j >= len(s) || s[j] != ':' {
			return 0, false
		}
		j = jsonSkipSpace(s, j+1)
		valStart := j
		var valEnd int
		if NameIsSecret(name) {
			// 整个值换掉：不再往里递归（否则区间会重叠）。
			if valEnd, ok = jsonValueSpans(s, valStart, func(int, int) {}); !ok {
				return 0, false
			}
			add(valStart, valEnd)
		} else if valEnd, ok = jsonValueSpans(s, valStart, add); !ok {
			return 0, false
		}
		j = jsonSkipSpace(s, valEnd)
		if j >= len(s) {
			return 0, false
		}
		switch s[j] {
		case ',':
			j++
		case '}':
			return j + 1, true
		default:
			return 0, false
		}
	}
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
