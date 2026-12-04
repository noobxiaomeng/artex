package poc

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// 从素材里抽元数据用到的小工具：CVE 编号、按关键词猜漏洞类型、YAML / JSON 值的各种写法、文本编码。

var cveRE = regexp.MustCompile(`(?i)CVE-[0-9]{4}-[0-9]{4,}`)

// vulnTypeRule 是一类漏洞的叫法。英文关键词整词匹配（"rce" 不能命中 "resource"），匹配面先把连字符与
// 下划线当空格（Cross-Site、Default-Login、auth-bypass 都算得上）；中文关键词按子串匹配。
//
// strong 在哪一层都算；weak 是单个的常用词（redirect、bypass、exposure），只在名字里算——描述与正文里的
// 「redirects to」「bypass the cache」说的不是漏洞类型。
type vulnTypeRule struct {
	typ          string
	strong, weak []string
	zh           []string
}

// vulnTypeRules 按优先级排，先命中先得：具体的类型在前，认证绕过与信息泄露这两个兜底的在后。
// （2026-12-02 入库 nuclei 官方模板后验证类里 2,186 条没有类型；关键词取自那批模板名字与 tags 的词频。）
var vulnTypeRules = []vulnTypeRule{
	{typ: "rce", strong: []string{"rce", "code execution", "command execution", "command injection", "cmdi", "code injection",
		"shell injection", "ssti", "template injection", "ognl", "spel injection", "el injection", "expression injection"},
		zh: []string{"命令执行", "代码执行", "远程执行", "模板注入"}},
	{typ: "sqli", strong: []string{"sqli", "sql injection", "nosql injection"}, zh: []string{"sql注"}},
	{typ: "deserialization", strong: []string{"deserialization", "deserialize"}, zh: []string{"反序列化"}},
	{typ: "ssrf", strong: []string{"ssrf", "server side request forgery"}, zh: []string{"服务端请求伪造"}},
	{typ: "xxe", strong: []string{"xxe", "xml external entity"}},
	{typ: "lfi", strong: []string{"lfi", "rfi", "path traversal", "directory traversal", "file inclusion", "arbitrary file read",
		"arbitrary file download"}, weak: []string{"file read", "file download"},
		zh: []string{"任意文件读", "目录穿越", "路径穿越", "文件包含", "任意文件下载", "文件读取", "远程文件包含"}},
	{typ: "upload", strong: []string{"file upload"}, weak: []string{"upload"}, zh: []string{"文件上传", "上传漏洞"}},
	{typ: "xss", strong: []string{"xss", "cross site scripting", "html injection"}, zh: []string{"跨站脚本"}},
	{typ: "csrf", strong: []string{"csrf", "cross site request forgery"}, zh: []string{"跨站请求伪造"}},
	{typ: "open-redirect", strong: []string{"open redirect", "open redirection", "url redirect"}, weak: []string{"redirect"},
		zh: []string{"开放重定向", "url跳转", "跳转漏洞"}},
	{typ: "privilege-escalation", strong: []string{"privilege escalation", "elevation of privilege", "privesc"},
		zh: []string{"权限提升", "提权"}},
	{typ: "dos", strong: []string{"denial of service"}, weak: []string{"dos"}, zh: []string{"拒绝服务"}},
	{typ: "takeover", weak: []string{"takeover"}, zh: []string{"子域接管", "子域名接管"}},
	{typ: "crlf-injection", strong: []string{"crlf", "response splitting"}, zh: []string{"响应拆分"}},
	{typ: "request-smuggling", strong: []string{"request smuggling"}, zh: []string{"请求走私"}},
	{typ: "backdoor", strong: []string{"backdoor", "webshell", "web shell"}, zh: []string{"后门"}},
	{typ: "bruteforce", strong: []string{"brute force", "bruteforce", "bruteforcer", "password spraying", "credential stuffing"},
		zh: []string{"暴力破解", "爆破", "撞库"}},
	{typ: "clickjacking", strong: []string{"clickjacking", "ui redress"}, zh: []string{"点击劫持"}},
	{typ: "cache-poisoning", strong: []string{"cache poisoning", "cache deception"}, zh: []string{"缓存投毒"}},
	{typ: "enumeration", weak: []string{"enumeration"}, zh: []string{"用户枚举"}},
	{typ: "directory-listing", strong: []string{"directory listing", "dir listing"}, weak: []string{"listing"},
		zh: []string{"目录列举", "目录列表"}},
	{typ: "path-disclosure", strong: []string{"full path disclosure", "path disclosure", "path exposure"}, weak: []string{"fpd"},
		zh: []string{"路径泄露", "绝对路径泄露"}},
	{typ: "default-login", strong: []string{"default login", "default password", "weak password", "default credentials",
		"default credential", "default account", "default username", "hardcoded credentials", "hardcoded credential",
		"hardcoded password"}, weak: []string{"default admin", "login check"},
		zh: []string{"默认口令", "弱口令", "默认密码", "默认账户", "默认用户名", "硬编码"}},
	{typ: "misconfig", strong: []string{"misconfiguration", "misconfigured", "installer exposure", "installation exposure",
		"exposed installation", "installation page", "setup page", "installation wizard", "installer", "debug mode",
		"debug page", "debug toolbar", "debug bar", "debug console", "debugger", "phpinfo"},
		weak: []string{"install", "setup"}, zh: []string{"配置错误", "错误配置", "安装页面", "调试模式"}},
	{typ: "auth-bypass", strong: []string{"auth bypass", "authentication bypass", "authorization bypass", "access control",
		"missing authorization", "missing authentication", "improper authentication", "improper authorization",
		"insecure direct object reference", "login bypass", "password reset"},
		weak: []string{"bypass", "unauthenticated", "unauthorized", "unauth"},
		zh:   []string{"认证绕过", "越权", "权限绕过", "未授权访问", "身份验证绕过", "认证缺失", "访问控制", "登录绕过", "未授权"}},
	{typ: "info-disclosure", strong: []string{"info disclosure", "information disclosure", "information exposure", "info leak",
		"information leak", "sensitive information", "sensitive data", "data exposure", "credentials exposure",
		"credential exposure", "credentials disclosure", "credential disclosure"},
		weak: []string{"exposure", "exposed", "disclosure", "leak"}, zh: []string{"信息泄露", "敏感信息", "信息泄漏"}},
}

// vulnTypeTags 是 nuclei 模板 tags 里的分类叫法，整项相等才算：同一个词在标签里是分类（debug = 调试页暴露），
// 在名字里只是个词（Debug Log Disclosure 是日志泄露）。
var vulnTypeTags = map[string]string{
	"rce": "rce", "cmdi": "rce", "ssti": "rce",
	"sqli": "sqli", "nosqli": "sqli",
	"deserialization": "deserialization",
	"ssrf":            "ssrf", "xxe": "xxe",
	"lfi": "lfi", "rfi": "lfi", "traversal": "lfi",
	"upload": "upload", "fileupload": "upload",
	"xss": "xss", "csrf": "csrf",
	"redirect": "open-redirect",
	"privesc":  "privilege-escalation", "escalation": "privilege-escalation",
	"dos": "dos", "takeover": "takeover",
	"crlf": "crlf-injection", "smuggling": "request-smuggling",
	"backdoor": "backdoor", "creds-stuffing": "bruteforce",
	"enum": "enumeration", "listing": "directory-listing", "fpd": "path-disclosure",
	"default-login": "default-login", "login-check": "default-login",
	"misconfig": "misconfig", "install": "misconfig", "installer": "misconfig", "setup": "misconfig", "debug": "misconfig",
	"auth-bypass": "auth-bypass", "unauth": "auth-bypass", "idor": "auth-bypass", "bypass": "auth-bypass",
	"exposure": "info-disclosure", "disclosure": "info-disclosure", "info-leak": "info-disclosure",
}

// cweTypes 把 classification.cwe-id 对到漏洞类型：只收能一对一对应的编号，认不出的不猜——CWE-20 输入
// 校验不当、CWE-74 注入这类笼统的，还有 CWE-200（敏感信息暴露：nuclei 里检测类模板人手一个的通用编号，
// 连登录页探测都挂着它）。
var cweTypes = map[string]string{
	"78": "rce", "77": "rce", "94": "rce", "95": "rce", "96": "rce", "1336": "rce",
	"89":  "sqli",
	"502": "deserialization",
	"918": "ssrf", "611": "xxe",
	"22": "lfi", "23": "lfi", "36": "lfi", "73": "lfi", "98": "lfi",
	"434": "upload",
	"79":  "xss", "80": "xss", "81": "xss", "83": "xss", "86": "xss", "87": "xss",
	"352": "csrf",
	"601": "open-redirect",
	"269": "privilege-escalation", "266": "privilege-escalation",
	"400": "dos", "770": "dos", "674": "dos", "835": "dos", "185": "dos",
	"548": "directory-listing",
	"203": "enumeration", "204": "enumeration",
	"307": "bruteforce", "1021": "clickjacking",
	"93": "crlf-injection", "113": "crlf-injection", "444": "request-smuggling",
	"798": "default-login", "259": "default-login", "260": "default-login", "261": "default-login", "262": "default-login",
	"521": "default-login", "668": "default-login", "1391": "default-login",
	"862": "auth-bypass", "306": "auth-bypass", "284": "auth-bypass", "863": "auth-bypass", "285": "auth-bypass",
	"287": "auth-bypass", "288": "auth-bypass", "639": "auth-bypass", "620": "auth-bypass", "640": "auth-bypass",
	"264": "auth-bypass", "384": "auth-bypass", "347": "auth-bypass", "425": "auth-bypass",
	"532": "info-disclosure", "209": "info-disclosure", "538": "info-disclosure", "540": "info-disclosure",
	"552": "info-disclosure", "522": "info-disclosure", "256": "info-disclosure", "312": "info-disclosure",
	"319": "info-disclosure", "359": "info-disclosure",
}

// vulnTypeRank 是每类在 vulnTypeRules 里的位次（tags 里认出好几类时取靠前的）。
var vulnTypeRank = func() map[string]int {
	out := make(map[string]int, len(vulnTypeRules))
	for i, r := range vulnTypeRules {
		out[r.typ] = i
	}
	return out
}()

type vulnTypeRes struct{ strong, weak *regexp.Regexp }

var vulnTypeCompiled = func() []vulnTypeRes {
	compile := func(words []string) *regexp.Regexp {
		if len(words) == 0 {
			return nil
		}
		patterns := make([]string, 0, len(words))
		for _, k := range words {
			patterns = append(patterns, `\b`+regexp.QuoteMeta(k)+`\b`)
		}
		return regexp.MustCompile(`(?i)` + strings.Join(patterns, "|"))
	}
	out := make([]vulnTypeRes, len(vulnTypeRules))
	for i, r := range vulnTypeRules {
		out[i] = vulnTypeRes{strong: compile(r.strong), weak: compile(r.weak)}
	}
	return out
}()

// vulnTypeIn 在一段文字里按关键词表找类型；withWeak=false 时单个的常用词不算。
func vulnTypeIn(text string, withWeak bool) string {
	hay := strings.NewReplacer("-", " ", "_", " ").Replace(strings.ToLower(text))
	for i, r := range vulnTypeRules {
		c := vulnTypeCompiled[i]
		if (c.strong != nil && c.strong.MatchString(hay)) || (withWeak && c.weak != nil && c.weak.MatchString(hay)) {
			return r.typ
		}
		for _, k := range r.zh {
			if strings.Contains(hay, k) {
				return r.typ
			}
		}
	}
	return ""
}

// inferVulnType 从几段文字里猜漏洞类型：第一段是名字（单个的常用词也算），其余是描述、标签、正文。
func inferVulnType(parts ...string) string {
	if len(parts) == 0 {
		return ""
	}
	return inferVulnTypeTiers(parts[0], nil, nil, strings.Join(parts[1:], " "))
}

// inferVulnTypeTiers 按可靠程度逐层猜，前一层猜出来就定：名字 → tags（vulnTypeTags）→ CWE 编号（cweTypes）
// → 其余文字。
func inferVulnTypeTiers(name string, tags, cwes []string, rest string) string {
	if typ := vulnTypeIn(name, true); typ != "" {
		return typ
	}
	if typ := vulnTypeFromTags(tags); typ != "" {
		return typ
	}
	if typ := vulnTypeFromCWEs(cwes); typ != "" {
		return typ
	}
	return vulnTypeIn(rest, false)
}

// vulnTypeFromTags 在 tags 里找认得的分类叫法；认出好几类时取规则表里靠前的那类。
func vulnTypeFromTags(tags []string) string {
	best, bestRank := "", len(vulnTypeRules)
	for _, tag := range tags {
		typ, ok := vulnTypeTags[strings.ToLower(strings.TrimSpace(tag))]
		if !ok || vulnTypeRank[typ] >= bestRank {
			continue
		}
		best, bestRank = typ, vulnTypeRank[typ]
	}
	return best
}

// vulnTypeFromCWEs 按给出的顺序找第一个认得的编号。
func vulnTypeFromCWEs(cwes []string) string {
	for _, cwe := range cwes {
		if typ, ok := cweTypes[strings.TrimPrefix(strings.ToLower(strings.TrimSpace(cwe)), "cwe-")]; ok {
			return typ
		}
	}
	return ""
}

// ExtractCVEs 从几段文字里抽 CVE 编号，统一大写、去重、保持出现顺序。入库解析与复测 / 沉淀前的
// 预查共用这一份（server 经它取 CVE，不另留一套正则）。
func ExtractCVEs(parts ...string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, p := range parts {
		for _, m := range cveRE.FindAllString(p, -1) {
			u := strings.ToUpper(m)
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
	}
	return out
}

// titleFromFilename：文件名去掉扩展名，下划线与连字符当空格。素材没有自带标题时用它。
func titleFromFilename(filename string) string {
	base := filepath.Base(strings.TrimSpace(filename))
	base = strings.TrimSuffix(base, filepath.Ext(base))
	base = strings.Join(strings.Fields(strings.NewReplacer("_", " ", "-", " ").Replace(base)), " ")
	if base == "" {
		return "untitled"
	}
	return base
}

// normalizeTree 把 YAML / JSON 解出来的值整理一遍：映射统一成 map[string]any，键归一化
// （cve-id / cve_id / CVEID 都是 cveid），列表里的每一项也照样整理。之后按别名取字段直接查表。
func normalizeTree(v any) any {
	switch t := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[normalizeKey(k)] = normalizeTree(val)
		}
		return out
	case map[any]any:
		out := make(map[string]any, len(t))
		for k, val := range t {
			out[normalizeKey(stringify(k))] = normalizeTree(val)
		}
		return out
	case []any:
		out := make([]any, len(t))
		for i, e := range t {
			out[i] = normalizeTree(e)
		}
		return out
	default:
		return v
	}
}

func normalizeKey(k string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.ToLower(k), "-", ""), "_", "")
}

// asMap 取 v 里的映射；不是映射就回 nil。
func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

// toStrings 接受列表字段的各种写法：单个标量（逗号 / 分号 / 换行分隔）或序列。
func toStrings(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case string:
		return splitList(t)
	case []string:
		out := []string{}
		for _, s := range t {
			out = append(out, splitList(s)...)
		}
		return out
	case []any:
		out := []string{}
		for _, e := range t {
			out = append(out, toStrings(e)...)
		}
		return out
	default:
		if s := stringify(v); s != "" {
			return []string{s}
		}
		return nil
	}
}

func splitList(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' })
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case fmt.Stringer:
		return t.String()
	default:
		return fmt.Sprintf("%v", t)
	}
}

// pickString 依次按别名取第一个非空标量（列表与映射不算）；m 要是 normalizeTree 之后的映射。
func pickString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		v, ok := m[normalizeKey(k)]
		if !ok {
			continue
		}
		switch v.(type) {
		case []any, []string, map[string]any:
			continue
		}
		if s := strings.TrimSpace(stringify(v)); s != "" {
			return s
		}
	}
	return ""
}

// pickRaw 依次按别名取第一个非空字符串，原样返回不去空白——正文的块标量里，首尾空行是有意义的。
func pickRaw(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s, ok := m[normalizeKey(k)].(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}

// pickStrings 依次按别名取第一个非空列表；m 要是 normalizeTree 之后的映射。
func pickStrings(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		if v, ok := m[normalizeKey(k)]; ok {
			if out := toStrings(v); len(out) > 0 {
				return out
			}
		}
	}
	return nil
}

// decodeText 把素材字节收成 UTF-8 文本，顺手去掉开头的 BOM。国内收藏的 PoC 很多是 GBK / GB18030 存的，
// 解出来而不是跳过；既不是 UTF-8 也不是 GB18030 的，或者夹着控制字节的，按二进制拒收。
func decodeText(raw []byte) (string, error) {
	text := string(raw)
	if !utf8.Valid(raw) {
		out, err := simplifiedchinese.GB18030.NewDecoder().Bytes(raw)
		// x/text 的解码器把坏字节换成 U+FFFD 而不报错：出现替换符说明这本来就是二进制。
		if err != nil || !utf8.Valid(out) || strings.ContainsRune(string(out), '\uFFFD') {
			return "", fmt.Errorf("不是 UTF-8 / GB18030 文本")
		}
		text = string(out)
	}
	if looksBinary(text) {
		return "", fmt.Errorf("不是文本文件")
	}
	return strings.TrimPrefix(text, "\ufeff"), nil
}

// looksBinary：前 512 字节里出现 NUL 或其他控制字符（制表、换行、回车除外），或者全文里这类字符
// 超过千分之一，就当二进制——只看编码认不出「全是 ASCII 字节」的可执行文件。
func looksBinary(text string) bool {
	control := 0
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 0x20 || c == '\t' || c == '\n' || c == '\r' {
			continue
		}
		control++
		if i < 512 {
			return true
		}
	}
	return control > len(text)/1000
}
