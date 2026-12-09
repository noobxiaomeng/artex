package poc

import (
	"strings"
	"testing"
)

// TestParseGenericYAMLListKeepsOriginalText 钉住多条目通用 YAML 的正文口径：每一条的正文
// 必须是**这一条自己的原文**（YAML 块标量原样保留），而不是「归一化过的树」重新编码成
// JSON 的结果。
//
// 旧实现里 itemNode 收到的永远是 DocumentNode（Kind=1），只判 Mapping(4)/Sequence(2)
// 都不成立，恒返回空标量，正文一律回落到 JSON 重编码：键名被归一化（cve-id→cveid）、
// 注释与排版全丢，正文身份键也跟着变。既有用例只断言「不含 name: A」，JSON 输出照样
// 通过，缺陷被测试掩盖。
func TestParseGenericYAMLListKeepsOriginalText(t *testing.T) {
	raw := `- name: A
  cve-id: CVE-2024-0001
  request: |
    GET /a HTTP/1.1
    Host: {{Hostname}}
- name: B
  cve-id: CVE-2024-0002
  request: |
    POST /b HTTP/1.1
    Host: {{Hostname}}
`
	res := upload(t, "list.yaml", []byte(raw))
	if len(res.Inputs) != 2 {
		t.Fatalf("应解析出 2 条，得到 %d: %+v", len(res.Inputs), res.Inputs)
	}
	second := res.Inputs[1].Content
	if !strings.Contains(second, "POST /b HTTP/1.1") {
		t.Fatalf("第 2 条的正文应含它自己的块标量原文:\n%s", second)
	}
	if !strings.Contains(second, "cve-id: CVE-2024-0002") {
		t.Fatalf("第 2 条的正文应保留原始键名 cve-id（而不是归一化的 cveid）:\n%s", second)
	}
	if strings.Contains(second, `"name"`) || strings.Contains(second, `"request"`) {
		t.Fatalf("第 2 条的正文不该是 JSON 重编码:\n%s", second)
	}
	if strings.Contains(second, "CVE-2024-0001") || strings.Contains(second, "GET /a") {
		t.Fatalf("第 2 条的正文只该有自己那段，混进了第 1 条:\n%s", second)
	}
}

// TestParseGenericYAMLWrapperListKeepsOriginalText 同上，但条目包在 pocs/items 这类
// wrapper 键下（itemNode 的 Mapping 分支）。
func TestParseGenericYAMLWrapperListKeepsOriginalText(t *testing.T) {
	raw := `pocs:
  - name: A
    vuln_type: xss
    request: |
      GET /a HTTP/1.1
  - name: B
    vuln_type: rce
    request: |
      POST /b HTTP/1.1
`
	res := upload(t, "wrapped.yaml", []byte(raw))
	if len(res.Inputs) != 2 {
		t.Fatalf("应解析出 2 条，得到 %d", len(res.Inputs))
	}
	second := res.Inputs[1].Content
	if !strings.Contains(second, "POST /b HTTP/1.1") {
		t.Fatalf("第 2 条的正文应含它自己的原文:\n%s", second)
	}
	if !strings.Contains(second, "vuln_type: rce") {
		t.Fatalf("第 2 条的正文应保留原始键名 vuln_type:\n%s", second)
	}
	if strings.Contains(second, `"name"`) {
		t.Fatalf("第 2 条的正文不该是 JSON 重编码:\n%s", second)
	}
}
