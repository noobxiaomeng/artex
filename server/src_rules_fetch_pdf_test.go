package server

import (
	"fmt"
	"strings"
	"testing"
)

// buildMinimalPDF 构造一份带正确 xref 的最小合法 PDF（一页，一行文本）。
// 手工拼 offset 是为了测试不依赖外部 fixture 文件。
func buildMinimalPDF(text string) []byte {
	objects := []string{
		"<</Type/Catalog/Pages 2 0 R>>",
		"<</Type/Pages/Kids[3 0 R]/Count 1>>",
		"<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>",
		fmt.Sprintf("<</Length %d>>stream\nBT /F1 12 Tf 72 720 Td (%s) Tj ET\nendstream", len(text)+30, text),
		"<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>",
	}
	var b strings.Builder
	offsets := make([]int, len(objects))
	b.WriteString("%PDF-1.4\n")
	for i, obj := range objects {
		offsets[i] = b.Len()
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", i+1, obj)
	}
	xrefStart := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(objects)+1)
	for _, off := range offsets {
		fmt.Fprintf(&b, "%010d 00000 n \n", off)
	}
	fmt.Fprintf(&b, "trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF", len(objects)+1, xrefStart)
	return []byte(b.String())
}

// PDF 规则链接：魔数检测 + 文本提取可用（AI 提取链的入口断点回归）。
func TestPDFRuleExtraction(t *testing.T) {
	pdfBytes := buildMinimalPDF("TEST SRC RULES HIGH SEVERITY")
	if !isPDFBody(pdfBytes) {
		t.Fatal("isPDFBody 未识别 %PDF- 魔数")
	}
	text, err := pdfToText(pdfBytes)
	if err != nil {
		t.Fatalf("pdfToText 失败: %v", err)
	}
	if !strings.Contains(strings.ToUpper(text), "TEST SRC RULES") {
		t.Fatalf("提取文本不含标记内容: %q", text)
	}
	// HTML 内容不应被误判为 PDF
	if isPDFBody([]byte("<html><body>rules</body></html>")) {
		t.Fatal("HTML 被误判为 PDF")
	}
	// 空内容（模拟扫描件）应报明确错误
	if _, err := pdfToText([]byte("%PDF-1.4 broken")); err == nil {
		t.Fatal("损坏 PDF 应返回错误而非静默")
	}
}
