package report

import (
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// 同义标题（概述 / 漏洞描述 / 描述 …）都归到 overview。空章节不能把已有内容顶掉——
// 尤其第二次是空的时候（模型常常先写概述、再挂一个空的「漏洞描述」标题）；反过来，
// 第一处为空、后面才有内容时也不能把内容丢掉。
func TestSplitSectionsDuplicateAliasDoesNotOverwriteWithEmpty(t *testing.T) {
	md := "## 概述\n第一处内容。\n\n## 漏洞描述\n\n## 修复建议\n升级。\n"
	s := SplitSections(md)
	if got := s["overview"]; got != "第一处内容。" {
		t.Fatalf("overview = %q, want 第一处内容。（空的重名章节不能覆盖）", got)
	}
	// 反过来：第一处为空、第二处有内容时不能把内容丢掉。
	md = "## 概述\n\n## 漏洞描述\n第二处内容。\n"
	if got := SplitSections(md)["overview"]; got != "第二处内容。" {
		t.Fatalf("overview = %q, want 第二处内容。（第一处为空时用后面非空的那一处）", got)
	}
}

// 两处都非空时按出现顺序追加：报告常见写法是「## 概述」一行提要，再「## 漏洞描述」
// 写详细内容；严格只留第一处会让交付报告的描述段退化成那一行提要，丢细节。
func TestSplitSectionsDuplicateAliasAppends(t *testing.T) {
	md := "## 概述\n一行提要。\n\n## 漏洞描述\n详细的漏洞描述正文。\n"
	got := SplitSections(md)["overview"]
	for _, want := range []string{"一行提要。", "详细的漏洞描述正文。"} {
		if !strings.Contains(got, want) {
			t.Fatalf("overview = %q, want it to keep %q", got, want)
		}
	}
	if strings.Index(got, "一行提要。") > strings.Index(got, "详细的漏洞描述正文。") {
		t.Fatalf("overview = %q, want the sections in document order", got)
	}
	// 三处同名也不会重复叠加同一段内容。
	md = "## 概述\nA\n\n## 描述\nB\n\n## 简介\nC\n"
	got = SplitSections(md)["overview"]
	for _, want := range []string{"A", "B", "C"} {
		if !strings.Contains(got, want) {
			t.Fatalf("overview = %q, want it to keep %q", got, want)
		}
	}
	if strings.Count(got, "A") != 1 || strings.Count(got, "B") != 1 {
		t.Fatalf("overview = %q, want each section once", got)
	}
}

// 交付报告判缺「漏洞描述」的入口：详细报告里同义标题出现两次时，描述段不能变成空。
func TestDeriveDeliveryFindingDuplicateOverviewHeading(t *testing.T) {
	f := &db.DBFinding{
		ID: 7, Name: "越权访问", VulnClass: "越权", Severity: "high", Status: db.FindingConfirmed,
		Report: "## 概述\n接口未校验越权。\n\n## 漏洞描述\n\n## 影响与危害\n可读他人数据。\n\n## 修复建议\n加鉴权。\n",
	}
	out := DeriveDeliveryFinding(DeliveryInput{Finding: f})
	if strings.TrimSpace(out.Description.Text) == "" {
		t.Fatalf("描述段被空的重名章节顶掉了：%+v", out)
	}
	if !strings.Contains(out.Description.Text, "接口未校验越权。") {
		t.Fatalf("描述段内容 = %q", out.Description.Text)
	}
	for _, m := range out.Missing {
		if m == "漏洞描述" {
			t.Fatalf("不该判缺「漏洞描述」：%v", out.Missing)
		}
	}
}
