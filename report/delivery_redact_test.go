package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 详细报告与证据原文是 Agent 写的原始文字：进交付内容（含附录）之前要脱敏。
func TestDeriveDeliveryFindingRedactsAgentText(t *testing.T) {
	report := "## 概述\n\n访问 https://a.test/x?token=abc\n\n```http\nGET /me HTTP/1.1\nCookie: sid=secret\n\n```\n\n## 修复建议\n1. 升级"
	got := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{ID: 3, Name: "x", Status: "confirmed", Report: report, Evidence: "curl -H 'Authorization: Bearer t' https://a.test/"}})
	if strings.Contains(got.Description.Text, "sid=secret") || strings.Contains(got.Description.Text, "token=abc") {
		t.Fatalf("详细报告里的凭据应脱敏：%q", got.Description.Text)
	}
	if !strings.Contains(got.Description.Text, "Cookie: [REDACTED]") || !strings.Contains(got.Description.Text, "token=%5BREDACTED%5D") {
		t.Fatalf("脱敏后的内容：%q", got.Description.Text)
	}
	if strings.Contains(got.Detailed, "sid=secret") {
		t.Fatalf("附录用的详细报告全文也应脱敏：%q", got.Detailed)
	}
	// 这个漏洞有「复现步骤」章节吗？没有：退到证据原文，证据里的 curl 凭据头要脱掉。
	if got.Reproduction.Source != "evidence" || strings.Contains(got.Reproduction.Text, "Bearer t") {
		t.Fatalf("证据原文里的凭据应脱敏：%+v", got.Reproduction)
	}
	// 证据是「一段说明 + 围栏里的报文」时也要脱掉：只按报文处理会认不出请求。
	fenced := "请求如下：\n\n```http\nPOST /login HTTP/1.1\nHost: a.test\nCookie: sid=secret\n\nuser=a&password=p\n```\n"
	got = DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{ID: 4, Name: "x", Status: "confirmed", Evidence: fenced}})
	if got.Reproduction.Source != "evidence" || strings.Contains(got.Reproduction.Text, "sid=secret") || strings.Contains(got.Reproduction.Text, "password=p") {
		t.Fatalf("围栏里的凭据应脱敏：%+v", got.Reproduction)
	}
}
