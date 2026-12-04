package poc

import (
	"errors"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/text/encoding/simplifiedchinese"
)

// 素材样本都取自各格式的真实写法：nuclei 模板、afrog 规则、xray 规则、带 frontmatter 的笔记。
const nucleiTemplate = `id: CVE-2021-44228

info:
  name: Apache Log4j2 JNDI RCE
  author: pdteam
  severity: critical
  description: Apache Log4j2 <=2.14.1 JNDI features do not protect against attacker controlled LDAP.
  classification:
    cve-id: CVE-2021-44228
    cwe-id: CWE-502
  tags: cve,cve2021,log4j,rce,dos,java,oast
  reference:
    - https://nvd.nist.gov/vuln/detail/CVE-2021-44228

http:
  - raw:
      - |
        GET / HTTP/1.1
        Host: {{Hostname}}
        X-Api-Version: ${{md5('abc')}}
    matchers-condition: and
    matchers:
      - type: word
        part: interactsh_protocol
        words:
          - "dns"
# digest: 4b0c00
`

const afrogTemplate = `id: CNVD-2017-03561

info:
  name: 泛微 E-Mobile 表达式注入
  author: tester
  severity: high
  description: login.do 页面存在表达式注入漏洞
  reference:
    - https://www.cnvd.org.cn/flaw/show/CNVD-2017-03561
  tags: emobile,ssti,cnvd
rules:
  r0:
    request:
      method: GET
      path: "/login.do?message=1"
    expression: response.status == 200
expression: r0()
`

const xrayTemplate = `name: poc-yaml-hadoop-yarn-rpc-rce
detail:
    author: tester
    links:
        - https://example.com/yarn
    vulnerability:
        id: CT-416480
        level: critical
        description: hadoop-yarn-rpc-rce
transport: http
rules:
    r0:
        request:
            method: POST
            path: /ws/v1/cluster/apps/new-application
        expression: response.status == 200
expression: r0()
`

const xraySecond = `name: poc-yaml-second-rce
detail:
    author: tester
    vulnerability:
        level: high
        description: 远程命令执行
transport: http
rules:
    r0:
        request:
            method: GET
            path: /second
        expression: response.status == 200
expression: r0()
`

func oneInput(t *testing.T, res ParseResult, format string) Input {
	t.Helper()
	if res.Format != format {
		t.Fatalf("format=%q want %q", res.Format, format)
	}
	if len(res.Inputs) != 1 {
		t.Fatalf("inputs=%d want 1", len(res.Inputs))
	}
	return res.Inputs[0]
}

func TestParseNucleiTemplate(t *testing.T) {
	in := oneInput(t, upload(t, "CVE-2021-44228.yaml", []byte(nucleiTemplate)), "nuclei")
	if in.Name != "Apache Log4j2 JNDI RCE" {
		t.Errorf("name=%q", in.Name)
	}
	if in.Severity != "critical" || in.VulnType != "rce" || in.Source != "nuclei" {
		t.Errorf("severity=%q vuln_type=%q source=%q", in.Severity, in.VulnType, in.Source)
	}
	if len(in.CVE) != 1 || in.CVE[0] != "CVE-2021-44228" {
		t.Errorf("cve=%v", in.CVE)
	}
	if in.Category != CategoryVerify || in.Verified != nil {
		t.Errorf("category=%q verified=%v（模板默认算验证类、没提验证：未验证）", in.Category, in.Verified)
	}
	// 正文必须是模板原文：Agent 要照着改请求。
	if in.Content != nucleiTemplate {
		t.Errorf("content 不是模板原文：%q", in.Content)
	}
	if in.Key != "nuclei:cve-2021-44228" {
		t.Errorf("key=%q", in.Key)
	}
	if strings.Join(in.Tags, ",") != "cve,cve2021,log4j,rce,dos,java,oast" {
		t.Errorf("tags=%v", in.Tags)
	}
	if len(in.Refs) != 1 || in.Refs[0] != "https://nvd.nist.gov/vuln/detail/CVE-2021-44228" {
		t.Errorf("refs=%v", in.Refs)
	}
	// 目录导入时模板仍按模板 id 认身份，不按路径。
	dir := oneInput(t, dirFile(t, `E:\ARTEX\pocs`, "http/cves/2021/CVE-2021-44228.yaml", []byte(nucleiTemplate)), "nuclei")
	if dir.Key != in.Key {
		t.Errorf("目录导入改了模板身份：%q", dir.Key)
	}
}

func TestTemplateProductComesFromCpeProductSegment(t *testing.T) {
	// nuclei 的 classification.cpe 常写完整的 cpe:2.3:<类>:<厂商>:<产品>:<版本>:…，产品取「产品」那一段，不是厂商。
	cases := []struct{ name, cpe, want string }{
		{"应用类：取产品那一段", "cpe:2.3:a:apache:tomcat:10.0.0:*:*:*:*:*:*:*", "tomcat"},
		{"操作系统类也一样", "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*", "windows"},
		{"产品名是通配符也照样取", "cpe:2.3:a:foo:bar:*:*:*:*:*:*:*", "bar"},
		{"产品段自己是通配符：当作没写", "cpe:2.3:a:foo:*:*:*:*:*:*:*", ""},
		{"不是 cpe 的写法原样留着", "Spring Boot", "Spring Boot"},
		{"不到五段的残缺 cpe 原样留着", "cpe:2.3:a:only-vendor", "cpe:2.3:a:only-vendor"},
	}
	for _, tc := range cases {
		raw := "id: e2e-cpe\ninfo:\n  name: 示例模板\n  severity: high\n  classification:\n    cpe: " + tc.cpe +
			"\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n"
		in := oneInput(t, upload(t, "cpe.yaml", []byte(raw)), "nuclei")
		if in.Product != tc.want {
			t.Errorf("%s：cpe %q → product=%q，期望 %q", tc.name, tc.cpe, in.Product, tc.want)
		}
	}
}

func upload(t *testing.T, name string, raw []byte) ParseResult {
	t.Helper()
	res, err := ParseUpload(name, raw)
	if err != nil {
		t.Fatalf("ParseUpload(%s): %v", name, err)
	}
	return res
}

func dirFile(t *testing.T, root, rel string, raw []byte) ParseResult {
	t.Helper()
	res, err := ParseDirFile(root, rel, raw)
	if err != nil {
		t.Fatalf("ParseDirFile(%s): %v", rel, err)
	}
	return res
}

func TestParseNucleiInfoTemplateIsRecon(t *testing.T) {
	raw := `id: tech-detect

info:
  name: Example Tech Detect
  severity: info
  tags: tech
http:
  - method: GET
    path:
      - "{{BaseURL}}"
    matchers:
      - type: word
        words:
          - "example"
`
	in := oneInput(t, upload(t, "tech-detect.yaml", []byte(raw)), "nuclei")
	if in.Category != CategoryRecon {
		t.Errorf("severity 是 info 的模板应算信息收集：%q", in.Category)
	}
	if in.VulnType != "" {
		t.Errorf("指纹模板不该猜出漏洞类型：%q", in.VulnType)
	}
}

func TestParseAfrogTemplate(t *testing.T) {
	in := oneInput(t, upload(t, "CNVD-2017-03561.yaml", []byte(afrogTemplate)), "afrog")
	if in.Name != "泛微 E-Mobile 表达式注入" || in.Severity != "high" || in.Source != "afrog" {
		t.Errorf("name=%q severity=%q source=%q", in.Name, in.Severity, in.Source)
	}
	if in.Key != "afrog:cnvd-2017-03561" {
		t.Errorf("key=%q", in.Key)
	}
	if !strings.Contains(in.Content, "rules:") || len(in.Refs) != 1 {
		t.Errorf("规则原文或参考链接丢了：%q %v", in.Content, in.Refs)
	}
	if len(in.Tags) != 3 || in.Tags[2] != "cnvd" {
		t.Errorf("tags=%v", in.Tags)
	}
}

func TestParseXrayTemplate(t *testing.T) {
	in := oneInput(t, upload(t, "apache-hadoop-yarn-unauth-rce.yml", []byte(xrayTemplate)), "xray")
	if in.Name != "poc-yaml-hadoop-yarn-rpc-rce" || in.Severity != "critical" || in.Source != "xray" {
		t.Errorf("name=%q severity=%q source=%q", in.Name, in.Severity, in.Source)
	}
	if in.VulnType != "rce" {
		t.Errorf("vuln_type=%q（名字里带 rce）", in.VulnType)
	}
	if len(in.Refs) != 1 || in.Refs[0] != "https://example.com/yarn" {
		t.Errorf("refs=%v", in.Refs)
	}
	if !strings.HasPrefix(in.Key, "xray:") || in.Content != xrayTemplate {
		t.Errorf("key=%q content 不是原文", in.Key)
	}
}

func TestParseXrayMultiDocumentFile(t *testing.T) {
	raw := xrayTemplate + "---\n" + xraySecond
	res := upload(t, "two.yml", []byte(raw))
	if res.Format != "xray" || len(res.Inputs) != 2 {
		t.Fatalf("format=%q inputs=%d want xray / 2", res.Format, len(res.Inputs))
	}
	first, second := res.Inputs[0], res.Inputs[1]
	if first.Name != "poc-yaml-hadoop-yarn-rpc-rce" || second.Name != "poc-yaml-second-rce" {
		t.Errorf("names=%q %q", first.Name, second.Name)
	}
	if first.Key == second.Key {
		t.Error("同一文件里的两份模板身份不能相同，否则后一份会覆盖前一份")
	}
	if strings.Contains(first.Content, "poc-yaml-second-rce") || !strings.Contains(second.Content, "poc-yaml-second-rce") {
		t.Errorf("每份的正文应只含自己那段：\n%q\n%q", first.Content, second.Content)
	}
	if second.Severity != "high" || second.VulnType != "rce" {
		t.Errorf("second severity=%q vuln_type=%q", second.Severity, second.VulnType)
	}
}

func TestParseMarkdownWithFrontmatter(t *testing.T) {
	raw := "---\nname: ThinkPHP 5.x RCE\ncve: CVE-2018-20062\nseverity: critical\ntags: [thinkphp, rce]\n---\n# ThinkPHP 5.x 远程命令执行\n\nPOST /index.php?s=index/\\think\\app/invokefunction\n"
	in := oneInput(t, upload(t, "thinkphp.md", []byte(raw)), "markdown")
	if in.Name != "ThinkPHP 5.x RCE" || in.Severity != "critical" {
		t.Errorf("name=%q severity=%q", in.Name, in.Severity)
	}
	if len(in.CVE) != 1 || in.CVE[0] != "CVE-2018-20062" {
		t.Errorf("cve=%v", in.CVE)
	}
	if !strings.Contains(in.Content, "invokefunction") || strings.Contains(in.Content, "severity:") {
		t.Errorf("正文应是 frontmatter 之后的笔记：%q", in.Content)
	}
	if !strings.HasPrefix(in.Key, "file:") || in.Source != "markdown" {
		t.Errorf("key=%q source=%q", in.Key, in.Source)
	}
	if in.VulnType != "rce" {
		t.Errorf("vuln_type=%q", in.VulnType)
	}
}

func TestParseMarkdownNameFromHeading(t *testing.T) {
	raw := "# 某网关弱口令\n\nadmin / admin123 可登录后台\n"
	in := oneInput(t, upload(t, "gateway-note.md", []byte(raw)), "markdown")
	if in.Name != "某网关弱口令" || in.VulnType != "default-login" {
		t.Errorf("name=%q vuln_type=%q", in.Name, in.VulnType)
	}
	if !strings.HasPrefix(in.Content, "# 某网关弱口令") {
		t.Errorf("没有 frontmatter 时正文应保留标题：%q", in.Content)
	}
}

func TestDirImportKeysPathlessMaterialByPath(t *testing.T) {
	edited := "# 某网关弱口令\n\nadmin / Admin@123 可登录后台\n"
	raw := []byte("# 某网关弱口令\n\nadmin / admin123 可登录后台\n")
	first := oneInput(t, dirFile(t, `E:\ARTEX\pocs`, "notes/gateway.md", raw), "markdown")
	second := oneInput(t, dirFile(t, `E:\ARTEX\pocs`, "notes/gateway.md", []byte(edited)), "markdown")
	if !strings.HasPrefix(first.Key, "path:") {
		t.Fatalf("key=%q", first.Key)
	}
	if first.Key != second.Key {
		t.Error("同一路径的笔记改了内容再导入，应是同一条（更新而不是多一条）")
	}
	otherRoot := oneInput(t, dirFile(t, `F:\notes`, "notes/gateway.md", raw), "markdown")
	if otherRoot.Key == first.Key {
		t.Error("不同根目录下的同名文件不能撞成同一条")
	}
	otherPath := oneInput(t, dirFile(t, `E:\ARTEX\pocs`, "other/gateway.md", raw), "markdown")
	if otherPath.Key == first.Key {
		t.Error("不同路径的文件不能撞成同一条")
	}
	// 上传没有稳定路径，按内容指纹：改了内容就是另一条。
	up1 := oneInput(t, upload(t, "gateway.md", raw), "markdown")
	up2 := oneInput(t, upload(t, "gateway.md", []byte(edited)), "markdown")
	if !strings.HasPrefix(up1.Key, "file:") || up1.Key == up2.Key {
		t.Errorf("upload keys=%q %q", up1.Key, up2.Key)
	}
	// 路径分隔符与大小写的写法差异不应造成重复：Windows 下目录扫描给的是反斜杠。
	slashed := oneInput(t, dirFile(t, `E:\ARTEX\pocs`, "notes\\gateway.md", raw), "markdown")
	if slashed.Key != first.Key {
		t.Errorf("notes/gateway.md 与 notes\\gateway.md 应是同一条：%q vs %q", slashed.Key, first.Key)
	}
}

// Windows 的路径不分大小写：同一个目录换个大小写写出来（手输路径时很常见），按路径认的条目必须是同一条。
// 别的平台上大小写不同的路径就是不同的文件，不能合并。
func TestDirImportPathKeyFollowsPlatformCaseRules(t *testing.T) {
	raw := []byte("# 某网关弱口令\n\nadmin / admin123 可登录后台\n")
	upper := oneInput(t, dirFile(t, `E:\ARTEX\pocs`, "Notes/Gateway.md", raw), "markdown")
	lower := oneInput(t, dirFile(t, `e:\artex\pocs`, "notes/gateway.md", raw), "markdown")
	if same := upper.Key == lower.Key; same != (runtime.GOOS == "windows") {
		t.Errorf("GOOS=%s：两种大小写是否算同一条=%v，键 %q / %q", runtime.GOOS, same, upper.Key, lower.Key)
	}
}

func TestDirImportKeysSingleGenericEntryByPath(t *testing.T) {
	raw := []byte("name: 自写 SQL 注入\ncategory: sqli\ncontent: |\n  id=1' OR '1'='1\n")
	dir := oneInput(t, dirFile(t, `E:\ARTEX\pocs`, "mine/sqli.yaml", raw), "yaml")
	if !strings.HasPrefix(dir.Key, "path:") {
		t.Errorf("目录里单条目的通用 YAML 按路径认身份：%q", dir.Key)
	}
	up := oneInput(t, upload(t, "sqli.yaml", raw), "yaml")
	if !strings.HasPrefix(up.Key, "manual:") {
		t.Errorf("上传的通用 YAML 按名称 + 正文认身份：%q", up.Key)
	}
}

func TestParseJSONArray(t *testing.T) {
	raw := `[{"name":"Demo SQLi","cve":"CVE-2022-0001, CVE-2022-0002","product":"demo","vuln_type":"sqli","content":"' OR 1=1--","tags":["sqli","web"]},
{"name":"Second","content":"x","severity":"High","refs":"https://a.example;https://b.example"}]`
	res := upload(t, "pocs.json", []byte(raw))
	if res.Format != "json" || len(res.Inputs) != 2 {
		t.Fatalf("format=%q inputs=%d", res.Format, len(res.Inputs))
	}
	in := res.Inputs[0]
	if in.Name != "Demo SQLi" || in.VulnType != "sqli" || in.Product != "demo" || in.Content != "' OR 1=1--" {
		t.Errorf("unexpected input: %+v", in)
	}
	if strings.Join(in.CVE, ",") != "CVE-2022-0001,CVE-2022-0002" {
		t.Errorf("cve=%v（逗号分隔的字符串应拆开）", in.CVE)
	}
	if strings.Join(in.Tags, ",") != "sqli,web" || !strings.HasPrefix(in.Key, "manual:") {
		t.Errorf("tags=%v key=%q", in.Tags, in.Key)
	}
	// 解析只负责取值，大小写归一在 Normalize 里做。
	if second := res.Inputs[1]; second.Severity != "High" || len(second.Refs) != 2 {
		t.Errorf("second=%+v", second)
	}
}

func TestParseJSONArrayInsideYamlNamedFile(t *testing.T) {
	// 按内容识别格式：扩展名叫 .yaml、内容其实是 JSON 的照样按 JSON 导。
	res := upload(t, "list.yaml", []byte(`[{"name":"A","content":"x"}]`))
	if res.Format != "json" || len(res.Inputs) != 1 {
		t.Fatalf("format=%q inputs=%d", res.Format, len(res.Inputs))
	}
}

func TestParseGenericYAMLKeepsOriginalText(t *testing.T) {
	raw := "name: 自写 SQL 注入\nproduct: 示例网关\nvuln_type: sqli\ncontent: |\n  id=1' OR '1'='1\n  AND extractvalue(1, concat(0x7e, version()))\nrefs:\n  - https://a.example/poc\n"
	in := oneInput(t, upload(t, "sqli.yaml", []byte(raw)), "yaml")
	if in.Content != "id=1' OR '1'='1\nAND extractvalue(1, concat(0x7e, version()))\n" {
		t.Errorf("content 应是 content 字段的值：%q", in.Content)
	}
	if in.Product != "示例网关" || len(in.Refs) != 1 {
		t.Errorf("product=%q refs=%v", in.Product, in.Refs)
	}
	// 没写 content 字段的对象：原文当正文，不重新序列化成 JSON。
	bare := "title: 网关越权\ncve: CVE-2023-0001\nrequest: |\n  GET /api/admin HTTP/1.1\n"
	in = oneInput(t, upload(t, "bare.yaml", []byte(bare)), "yaml")
	if in.Name != "网关越权" || in.Content != bare {
		t.Errorf("name=%q content=%q", in.Name, in.Content)
	}
	if len(in.CVE) != 1 || in.CVE[0] != "CVE-2023-0001" {
		t.Errorf("cve=%v", in.CVE)
	}
}

func TestParseGenericYAMLListIsManyEntries(t *testing.T) {
	raw := "- name: A\n  content: x\n- name: B\n  content: y\n"
	res := upload(t, "many.yaml", []byte(raw))
	if res.Format != "yaml" || len(res.Inputs) != 2 || res.Inputs[1].Name != "B" {
		t.Fatalf("format=%q inputs=%+v", res.Format, res.Inputs)
	}
	if strings.Contains(res.Inputs[1].Content, "name: A") {
		t.Errorf("多条目时每条的正文只该有自己那段：%q", res.Inputs[1].Content)
	}
}

func TestParseTextInfersCVEAndType(t *testing.T) {
	raw := "command injection PoC for CVE-2024-1234\ncurl http://target/exec?cmd=id\nsee also cve-2024-1234 and CVE-2024-56789\n"
	in := oneInput(t, upload(t, "cve_2024_1234.txt", []byte(raw)), "text")
	if in.Source != "text" || in.Name != "cve 2024 1234" {
		t.Errorf("source=%q name=%q", in.Source, in.Name)
	}
	if len(in.CVE) != 2 || in.CVE[0] != "CVE-2024-1234" || in.CVE[1] != "CVE-2024-56789" {
		t.Errorf("cve=%v（大小写不同的同号去重、统一大写）", in.CVE)
	}
	if in.VulnType != "rce" || in.Content != raw {
		t.Errorf("vuln_type=%q content=%q", in.VulnType, in.Content)
	}
	if !strings.HasPrefix(in.Key, "file:") {
		t.Errorf("key=%q", in.Key)
	}
}

func TestVulnTypeKeywordsMatchWholeWords(t *testing.T) {
	// "resource" 里有 rce、"selfie" 里有 lfi：按子串猜会把一堆无关 PoC 归成远程命令执行。
	raw := "GET /actuator/env returns sensitive information disclosure\nsource: internal resource\n"
	in := oneInput(t, upload(t, "spring-resource-leak.txt", []byte(raw)), "text")
	if in.VulnType != "info-disclosure" {
		t.Errorf("vuln_type=%q want info-disclosure", in.VulnType)
	}
	if got := inferVulnType("commerce plugin self service portal"); got != "" {
		t.Errorf("不该猜出类型：%q", got)
	}
	if got := inferVulnType("Resource exhaustion"); got != "" {
		t.Errorf("Resource exhaustion 不该算 rce：%q", got)
	}
	if got := inferVulnType("ThinkPHP 远程命令执行"); got != "rce" {
		t.Errorf("中文关键词仍按子串：%q", got)
	}
	if got := inferVulnType("SQL注入", "后台"); got != "sqli" {
		t.Errorf("SQL注入=%q", got)
	}
}

// TestVulnTypeKeywordsFromNucleiNames 用 nuclei 官方模板里的真实叫法钉关键词表（2026-12-02 入库后验证类里
// 2,186 条没有漏洞类型，需求轴审查 I-4）：连字符写法（Cross-Site、Default-Login、Denial-of-Service）原先
// 整词匹配不上，Open Redirect / Full Path Disclosure / Takeover / 枚举 / 拒绝服务 这些类型原先没有，
// 「未认证访问 / 访问控制 / 各种 Bypass」原先不归认证绕过。名字里更具体的类型优先于这些笼统的词。
func TestVulnTypeKeywordsFromNucleiNames(t *testing.T) {
	cases := []struct{ want, name string }{
		{"xss", "WordPress Contact Form 7 - Cross-Site Scripting"},
		{"xss", "Froxlor < 0.10.38.2. - HTML Injection"},
		{"rce", "Citrix NetScaler Gateway - Remote Code Injection"},
		{"rce", "ServiceNow UI Macros - Template Injection"},
		{"rce", "Fanwei eMobile - OGNL Injection"},
		{"sqli", "cve-search 4.0-6.0.0 - Unauthenticated NoSQL Injection"},
		{"lfi", "WordPress Plugin File Manager - Arbitrary File Read"},
		{"upload", "WordPress Plugin Upload Anything - Unauthenticated Arbitrary File Upload"},
		{"open-redirect", "WordPress Plugin WP GDPR < 2.3.3 - Open Redirect"},
		{"privilege-escalation", "WordPress Ultimate Member - Unauthenticated Privilege Escalation"},
		{"dos", "Cisco ASA & FTD - Denial of Service"},
		{"dos", "Pure-FTPd 1.0.48 - Denial-of-Service"},
		{"takeover", "ElasticBeanstalk Subdomain Takeover Detection"},
		{"takeover", "Keycloak < 26.7.2 - Unauthenticated Account Takeover via Reset-Credentials Bypass"},
		{"crlf-injection", "Proxmox - CRLF Injection"},
		{"request-smuggling", "Apache HTTP Server - HTTP Request Smuggling"},
		{"enumeration", "WordPress REST API - User Enumeration"},
		{"directory-listing", "Apache Tomcat - Directory Listing"},
		{"path-disclosure", "WordPress Plugin All in One SEO - Full Path Disclosure"},
		{"default-login", "TP-Link Wireless N Router WR940N - Default-Login"},
		{"default-login", "Vue Vben Admin - Default Credentials"},
		{"default-login", "ZyXel USG - Hardcoded Credentials"},
		{"misconfig", "mosparo Exposed Installation"},
		{"misconfig", "TYPO3 Debug Mode Enabled"},
		{"misconfig", "WordPress Setup Configuration"},
		{"auth-bypass", "Wavlink Panel - Unauthenticated Access"},
		{"auth-bypass", "Adobe Experience Manager - Dispatcher Bypass"},
		{"auth-bypass", "Symfony HttpFoundation - Access Control Bypass via PATH_INFO"},
		{"auth-bypass", "Acme Notes - Insecure Direct Object Reference"},
		{"info-disclosure", "qdPM 9.2 - DB Credentials Exposure"},
		{"info-disclosure", "WordPress MC4WP - Debug Log Exposure"},
		{"info-disclosure", "WordPress WPS Hide Login - Error Log Disclosure"},
		{"rce", "Webmin <= 1.920 - Unauthenticated Remote Command Execution"},
		{"default-login", "Grafana Login Check"},
		{"auth-bypass", "SSRPM - Arbitrary Password Reset on Default Client Interface Installation"},
		{"backdoor", "FreePBX - CVE-2025-57819 Backdoor"},
		{"bruteforce", "Wordpress XMLRPC.php username and password Bruteforcer"},
		{"clickjacking", "unilogies/bumsys < v2.0.2 - Clickjacking"},
		{"cache-poisoning", "Next.js - Cache Poisoning"},
		{"", "Oracle iPlanet Web Server 7.0.x - Image Injection"},
		{"", "Acme Gateway Admin Panel - Detect"},
	}
	for _, c := range cases {
		if got := inferVulnType(c.name); got != c.want {
			t.Errorf("inferVulnType(%q) = %q, want %q", c.name, got, c.want)
		}
	}
}

// TestVulnTypeWeakWordsOnlyCountInName：redirect / bypass / exposure / leak 这些单个的常用词只在名字里算，
// 描述与正文里的「redirects to」「bypass the cache」说的不是漏洞类型。
func TestVulnTypeWeakWordsOnlyCountInName(t *testing.T) {
	prose := "The panel will redirect to the login page; this can bypass the cache; the response may leak a token."
	if got := inferVulnTypeTiers("Acme Gateway Misc", nil, nil, prose); got != "" {
		t.Errorf("描述与正文里的常用词不该定类型，得到 %q", got)
	}
	if got := inferVulnTypeTiers("Acme Gateway - Open Redirect", nil, nil, prose); got != "open-redirect" {
		t.Errorf("名字里的词要算：%q", got)
	}
	if got := inferVulnTypeTiers("Acme Gateway Misc", nil, nil, "SQL injection in the id parameter."); got != "sqli" {
		t.Errorf("描述里明确的类型要算：%q", got)
	}
}

// typeTemplate 拼一份最小可解析的 nuclei 模板：名字、tags、CWE 编号、描述各按需给。
func typeTemplate(id, name, tags, cwe, desc string) string {
	tpl := "id: " + id + "\ninfo:\n  name: " + name + "\n  author: tester\n  severity: high\n"
	if desc != "" {
		tpl += "  description: " + desc + "\n"
	}
	if cwe != "" {
		tpl += "  classification:\n    cwe-id: " + cwe + "\n"
	}
	if tags != "" {
		tpl += "  tags: " + tags + "\n"
	}
	return tpl + "http:\n  - method: GET\n    path: /\n    matchers:\n      - type: word\n        words:\n          - acme\n"
}

// TestTemplateVulnTypeTiers：模板按可靠程度逐层定类型——名字 → tags → CWE 编号 → 描述与正文，前一层定
// 了就不看后面的。nuclei 的 classification.cwe-id 约四成的模板带，认得的编号直接对应类型。
func TestTemplateVulnTypeTiers(t *testing.T) {
	cases := []struct {
		want       string
		name, tags string
		cwe, desc  string
	}{
		{"sqli", "Acme CMS - SQL Injection", "acme,cms", "CWE-200", ""},
		{"auth-bypass", "Acme Gateway Admin Panel - Detect", "panel,acme", "CWE-306", ""},
		{"misconfig", "Acme Gateway Panel - Detect", "exposure,misconfig,panel", "", ""},
		{"sqli", "Acme Gateway Misc", "acme", "", "The endpoint lets a remote attacker run SQL injection."},
		{"info-disclosure", "Acme Widget - Detect", "acme", "CWE-532", ""},
		{"lfi", "Acme Viewer - Detect", "acme", "CWE-22", ""},
		// CWE-200（敏感信息暴露）在 nuclei 里是「检测类模板人手一个」的通用编号，拿它定类型会把登录页探测
		// 都归成信息泄露：不认。
		{"", "Acme Gateway Login Panel - Detect", "panel,acme,discovery", "CWE-200", ""},
		{"", "Acme Widget - Detect", "acme", "CWE-20", ""},
	}
	for _, c := range cases {
		in := oneInput(t, upload(t, "acme.yaml", []byte(typeTemplate("acme", c.name, c.tags, c.cwe, c.desc))), "nuclei")
		if in.VulnType != c.want {
			t.Errorf("name=%q tags=%q cwe=%q desc=%q：vuln_type=%q, want %q", c.name, c.tags, c.cwe, c.desc, in.VulnType, c.want)
		}
	}
}

func TestParseRejectsEmptyBinaryAndOversize(t *testing.T) {
	if _, err := ParseUpload("empty.txt", nil); err == nil {
		t.Error("空文件应报错")
	}
	if _, err := ParseUpload("empty.yaml", []byte("   \r\n\t")); err == nil {
		t.Error("只有空白的文件应报错")
	}
	if _, err := ParseUpload("bin.dat", []byte{0xff, 0xfe, 0xfd}); err == nil {
		t.Error("不是 UTF-8 / GB18030 的字节应报错")
	}
	if _, err := ParseUpload("bin.exe", []byte("MZ\x90\x00\x03\x00\x04pure ascii but binary")); err == nil {
		t.Error("全是 ASCII 的二进制内容也应报错")
	}
	if _, err := ParseUpload("big.txt", []byte(strings.Repeat("a", MaxContentBytes+1))); err == nil {
		t.Error("超过上限的文件应报错")
	}
}

func TestParseDecodesGB18030(t *testing.T) {
	// 国内的 PoC 收藏很多是 GBK 存的。
	encoded, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte("# 泛未 OA 任意文件上传\n\n可上传 webshell\n"))
	if err != nil {
		t.Fatal(err)
	}
	in := oneInput(t, upload(t, "weaver-oa.md", encoded), "markdown")
	if in.Name != "泛未 OA 任意文件上传" || in.VulnType != "upload" {
		t.Errorf("name=%q vuln_type=%q", in.Name, in.VulnType)
	}
	if !strings.HasPrefix(in.Content, "# 泛未 OA") {
		t.Errorf("content=%q", in.Content)
	}
}

func TestParseMarkdownRuleAfterFrontmatterIsStillBody(t *testing.T) {
	raw := "---\ntitle: 笔记一\n---\n正文第一段\n\n---\n\n正文第二段\n"
	in := oneInput(t, upload(t, "note.md", []byte(raw)), "markdown")
	if in.Name != "笔记一" || !strings.Contains(in.Content, "正文第二段") {
		t.Errorf("name=%q content=%q", in.Name, in.Content)
	}
}

func TestParseYAMLWithExplicitDocumentStart(t *testing.T) {
	res := upload(t, "CVE-2021-44228.yml", []byte("---\n"+nucleiTemplate))
	if res.Format != "nuclei" || len(res.Inputs) != 1 || res.Inputs[0].Key != "nuclei:cve-2021-44228" {
		t.Fatalf("format=%q inputs=%+v", res.Format, res.Inputs)
	}
	if strings.HasPrefix(res.Inputs[0].Content, "---\n") {
		t.Errorf("正文不应带文档起始符：%q", res.Inputs[0].Content)
	}
}

func TestParseInvalidYAMLFallsBackToText(t *testing.T) {
	// 扩展名是 .yaml 但内容根本不是 YAML（半截的模板、抓包保存的请求）：当文本留着，不丢素材。
	raw := "id: broken\ninfo: [unclosed\n  - }}}\nGET /x HTTP/1.1\n"
	res, err := ParseUpload("half.yaml", []byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "text" || len(res.Inputs) != 1 || res.Inputs[0].Content != raw {
		t.Errorf("format=%q inputs=%+v", res.Format, res.Inputs)
	}
}

func TestParseErrorsAreNotSentinels(t *testing.T) {
	// 解析失败是「这份素材不行」，不是 ErrInvalid（那是入库字段不合法）。
	_, err := ParseUpload("bin.dat", []byte{0xff, 0xfe, 0xfd})
	if err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("err=%v", err)
	}
}
