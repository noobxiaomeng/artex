package report

import (
	"archive/zip"
	"bytes"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func deliveryFindingForTest(id int64, sev string) DeliveryFinding {
	return DeliveryFinding{
		FindingID: id, Number: int(id), Name: "漏洞" + sev, Severity: sev, SeverityLabel: "标签",
		Eligible: true, Ready: true,
		Hazard:       Section{Text: "危害", Source: "override"},
		Description:  Section{Text: "描述", Source: "override"},
		Reproduction: Section{Text: "复现", Source: "override"},
		Remediation:  Section{Text: "修复", Source: "override"},
	}
}

// 待评估（unassessed / 空等级）排在四档之后，不能与 critical 同权。
func TestDeliverySortsUnassessedLast(t *testing.T) {
	doc, err := BuildDeliveryDoc(DeliveryDocInput{Findings: []DeliveryFinding{
		deliveryFindingForTest(1, "unassessed"),
		deliveryFindingForTest(2, ""),
		deliveryFindingForTest(3, "critical"),
		deliveryFindingForTest(4, "low"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, f := range doc.Findings {
		got = append(got, f.Severity)
	}
	if strings.Join(got, ",") != "critical,low,unassessed," {
		t.Fatalf("排序 %v，want critical,low,unassessed,空", got)
	}
}

// 统计必须自洽：四档之和加上待评估等于漏洞总数，且渲染的统计行里要出现待评估数。
func TestDeliveryStatsCountUnassessed(t *testing.T) {
	doc, err := BuildDeliveryDoc(DeliveryDocInput{Findings: []DeliveryFinding{
		deliveryFindingForTest(1, "unassessed"),
		deliveryFindingForTest(2, ""),
		deliveryFindingForTest(3, "critical"),
		deliveryFindingForTest(4, "high"),
	}, IncludeOverview: true})
	if err != nil {
		t.Fatal(err)
	}
	sum := doc.Stats["critical"] + doc.Stats["high"] + doc.Stats["medium"] + doc.Stats["low"] + doc.Stats["unassessed"]
	if sum != len(doc.Findings) {
		t.Fatalf("统计和 %d != 漏洞数 %d（%+v）", sum, len(doc.Findings), doc.Stats)
	}
	if doc.Stats["unassessed"] != 2 {
		t.Fatalf("待评估计数 %d，want 2（%+v）", doc.Stats["unassessed"], doc.Stats)
	}
	md := DeliveryMarkdown(doc)
	if !strings.Contains(md, "共 4 个") || !strings.Contains(md, "待评估 2") {
		t.Fatalf("Markdown 统计行缺待评估：%s", md)
	}
	raw, err := DeliveryDocx(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !docxContains(t, raw, "待评估 2") {
		t.Fatal("Word 概览统计缺待评估数")
	}
}

// docxContains 在 docx 的 word/document.xml 里找文本。
func docxContains(t *testing.T, raw []byte, want string) bool {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		return strings.Contains(string(data), want)
	}
	t.Fatal("docx 里没有 word/document.xml")
	return false
}

// 发现页汇总（Markdown）的等级排序也把待评估放最后。
func TestFindingsMarkdownSortsUnassessedLast(t *testing.T) {
	fs := []*db.DBFinding{
		{ID: 1, Name: "待评估甲", Severity: "unassessed", CreatedAt: time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC)},
		{ID: 2, Name: "严重乙", Severity: "critical", CreatedAt: time.Date(2026, 12, 6, 8, 0, 0, 0, time.UTC)},
	}
	md := FindingsMarkdown(fs, time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC))
	i1, i2 := strings.Index(md, "严重乙"), strings.Index(md, "待评估甲")
	if i1 < 0 || i2 < 0 || i1 > i2 {
		t.Fatalf("严重应排在待评估之前：%d %d\n%s", i1, i2, md)
	}
}

// 表外等级（历史脏数据 'info'、拼错的 'unassessed '）必须兜底排最后，
// 不能像裸 map 查询那样取 0 而与 critical 同权。
func TestSeverityRankFallsBackToLast(t *testing.T) {
	for _, dirty := range []string{"info", "unassessed ", "UNASSESSED", "Critical", " "} {
		if got := severityRank(dirty); got <= severityRank("") {
			t.Fatalf("severityRank(%q) = %d，应排在已知四档与待评估之后", dirty, got)
		}
	}
	if severityRank("critical") != 0 || severityRank("unassessed") != 4 || severityRank("") != 5 {
		t.Fatalf("已知等级序被改动：%d %d %d", severityRank("critical"), severityRank("unassessed"), severityRank(""))
	}
	// 导出排序：表外脏值不能排到 critical 前面。
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{ID: 1, Name: "脏值甲", Severity: "info", CreatedAt: now},
		{ID: 2, Name: "严重乙", Severity: "critical", CreatedAt: now},
	}
	md := FindingsMarkdown(fs, now)
	if i1, i2 := strings.Index(md, "严重乙"), strings.Index(md, "脏值甲"); i1 < 0 || i2 < 0 || i1 > i2 {
		t.Fatalf("表外等级排到了 critical 前面：%d %d\n%s", i1, i2, md)
	}
	doc, err := BuildDeliveryDoc(DeliveryDocInput{Findings: []DeliveryFinding{
		deliveryFindingForTest(1, "info"), deliveryFindingForTest(2, "critical"),
	}})
	if err != nil {
		t.Fatal(err)
	}
	if doc.Findings[0].Severity != "critical" {
		t.Fatalf("交付排序：表外等级排到了 critical 前面：%v", []string{doc.Findings[0].Severity, doc.Findings[1].Severity})
	}
}

// 汇总摘要表里空等级必须计入「待评估」，否则四档 + 待评估之和小于发现总数。
func TestFindingsSummaryCountsEmptySeverity(t *testing.T) {
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{ID: 1, Name: "空一", Severity: "", CreatedAt: now},
		{ID: 2, Name: "空二", Severity: "", CreatedAt: now},
		{ID: 3, Name: "严重", Severity: "critical", CreatedAt: now},
	}
	md := FindingsMarkdown(fs, now)
	if !strings.Contains(md, "| 严重 | 1 |") || !strings.Contains(md, "| 待评估 | 2 |") {
		t.Fatalf("摘要表没把空等级计入待评估：\n%s", md)
	}
}
