package server

import (
	"strings"
	"testing"
)

func TestExpandSrcRulesURLs(t *testing.T) {
	// 无 URL 原样返回
	in := "只收高危；无验证码不收"
	if out := expandSrcRulesURLs(in); out != in {
		t.Fatalf("plain text should pass through, got %q", out)
	}
	if !strings.Contains(htmlToText("<html><script>var x=1;</script><body><p>规则一：只收高危</p></body></html>"), "规则一") {
		t.Fatalf("htmlToText should extract text")
	}
	if strings.Contains(htmlToText("<script>var secret=1;</script>规则"), "secret") {
		t.Fatalf("script content must be stripped")
	}
}
