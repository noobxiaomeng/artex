package report

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 交付标题会拼进资产原始 URL（「<目标> 存在<漏洞名>」）。URL 里的查询串令牌与
// basic-auth 的 user:pass@ 都是凭据，不能原样进交付的 Markdown / Word——导出默认脱敏
// 是这个平台的既有约定，交付报告不该是例外。
func TestDeliveryTitleRedactsCredentials(t *testing.T) {
	for _, target := range []string{
		"GET https://a.test/login?token=abc123",
		"https://admin:p%40ss@a.test/me",
		"https://a.test/me?access_token=abc123&id=2",
	} {
		got := DeriveDeliveryFinding(DeliveryInput{
			Finding: &db.DBFinding{ID: 1, Name: "越权访问", Severity: "high", Status: db.FindingConfirmed},
			Target:  target,
		})
		for _, leak := range []string{"abc123", "p%40ss", "admin:"} {
			if strings.Contains(got.Title, leak) {
				t.Fatalf("目标 %q 的标题里不应带凭据 %q：%q", target, leak, got.Title)
			}
		}
		if !strings.Contains(got.Title, "a.test") || !strings.Contains(got.Title, "存在越权访问") {
			t.Fatalf("目标 %q 的标题应保留主机与漏洞名：%q", target, got.Title)
		}
	}
}

// 修复前生成并冻结在库里的快照，标题是原样拼进去的：渲染时再兜一次底。
// 带附录一起验：Word 的附录标题里会把漏洞标题再拼一次。
func TestDeliveryRenderRedactsFrozenTitle(t *testing.T) {
	f := DeliveryFinding{
		FindingID: 1, Number: 1, Title: "https://a.test/login?token=abc123 存在越权访问",
		Name: "越权访问", Severity: "high", SeverityLabel: "高危",
		Hazard: Section{Text: "x", Source: "report"}, Description: Section{Text: "y", Source: "report"},
		Reproduction: Section{Text: "z", Source: "report"}, Remediation: Section{Text: "w", Source: "report"},
		Ready: true, Eligible: true, Detailed: "详细报告全文",
	}
	doc := DeliveryDoc{Title: "报告", Findings: []DeliveryFinding{f}, IncludeOverview: true, IncludeDetailed: true}

	md := DeliveryMarkdown(doc)
	if strings.Contains(md, "abc123") {
		t.Fatalf("Markdown 里的标题应脱敏：\n%s", md)
	}
	if !strings.Contains(md, "a.test") || !strings.Contains(md, "存在越权访问") {
		t.Fatalf("Markdown 里的标题应保留主机与漏洞名：\n%s", md)
	}

	raw, err := DeliveryDocx(doc)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for _, zf := range zr.File {
		if zf.Name != "word/document.xml" {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(data), "abc123") {
			t.Fatal("Word 里的标题（含概览表与附录标题）应脱敏")
		}
		if !strings.Contains(string(data), "a.test") || !strings.Contains(string(data), "存在越权访问") {
			t.Fatal("Word 里的标题应保留主机与漏洞名")
		}
	}
}

// 进不了交付报告的清单也带漏洞标题：页面拿的是 problems 的 JSON，报错文字里也逐条拼了标题。
// 两处与渲染同一个兜底；报错文字自己过一遍，不指望调用方交进来的清单已经脱敏。
func TestDeliveryProblemsRedactFrozenTitle(t *testing.T) {
	const rawTitle = "https://a.test/login?token=abc123 存在越权访问"
	problems := CheckDelivery([]DeliveryFinding{
		{FindingID: 1, Title: rawTitle, Eligible: false, IneligibleReason: "误报"},
		{FindingID: 2, Title: rawTitle, Eligible: true, Ready: false, Missing: []string{"修复建议"}},
	}, false)
	if len(problems) != 2 {
		t.Fatalf("应有两条问题，得到 %d", len(problems))
	}
	problemsJSON, err := json.Marshal(problems)
	if err != nil {
		t.Fatal(err)
	}
	handBuilt := (&NotDeliverableError{Problems: []DeliveryProblem{{FindingID: 3, Title: rawTitle, Reason: "不可交付：误报"}}}).Error()
	for name, text := range map[string]string{"problems 的 JSON": string(problemsJSON), "报错文字": handBuilt} {
		if strings.Contains(text, "abc123") {
			t.Errorf("%s 里的标题应脱敏：%s", name, text)
		}
		if !strings.Contains(text, "a.test") || !strings.Contains(text, "存在越权访问") {
			t.Errorf("%s 里应保留主机与漏洞名：%s", name, text)
		}
	}
}
