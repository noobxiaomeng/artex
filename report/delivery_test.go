package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

const deliverySampleReport = "## 概述\n概述一段。\n\n## 影响与危害\n可读取任意用户资料。\n\n## 受影响范围\n/api/me\n\n" +
	"## 复现步骤\n### 步骤 1：登录\n\n```http\nGET /x HTTP/1.1\n```\n\n## 修复建议\n1. 校验归属"

func sampleReproduction() *db.FindingReproduction {
	return &db.FindingReproduction{EntryPoint: "https://a.test/me", Prerequisites: []string{"普通账号"}, Source: "agent", Steps: []db.ReproductionStep{{
		Request: "GET /me HTTP/1.1", Response: "HTTP/1.1 200 OK", Expected: "返回 200", Proves: "越权读取",
	}}}
}

func TestDeriveDeliveryFinding(t *testing.T) {
	score := 8.7
	in := DeliveryInput{
		Finding:      &db.DBFinding{ID: 7, Name: "越权访问", VulnClass: "IDOR", Severity: "high", Status: db.FindingPending, Report: deliverySampleReport, CVSS4Score: &score, CVSS4Vector: "CVSS:4.0/AV:N", CVSS4Nomenclature: "Network"},
		Target:       "a.test",
		Reproduction: sampleReproduction(),
	}
	got := DeriveDeliveryFinding(in)
	if got.Title != "a.test 存在越权访问" {
		t.Fatalf("标题：%q", got.Title)
	}
	want := map[string]Section{
		"hazard":      {Text: "可读取任意用户资料。", Source: "report"},
		"remediation": {Text: "1. 校验归属", Source: "report"},
	}
	if got.Hazard != want["hazard"] || got.Remediation != want["remediation"] {
		t.Fatalf("危害 / 修复建议：%+v %+v", got.Hazard, got.Remediation)
	}
	if got.Description.Source != "report" || !strings.Contains(got.Description.Text, "概述一段。") || !strings.Contains(got.Description.Text, "/api/me") {
		t.Fatalf("描述应含概述与受影响范围：%+v", got.Description)
	}
	if got.Reproduction.Source != "reproduction" || !reflect.DeepEqual(got.Reproduction.Steps, in.Reproduction) {
		t.Fatalf("有结构化复现时优先用它：%+v", got.Reproduction)
	}
	if !got.Eligible || !got.Ready || len(got.Missing) != 0 || got.SeverityLabel != "高危" {
		t.Fatalf("应可交付：%+v", got)
	}

	// 没有结构化复现：退到详细报告的「复现步骤」章节。
	in.Reproduction = nil
	got = DeriveDeliveryFinding(in)
	if got.Reproduction.Source != "report" || !strings.Contains(got.Reproduction.Text, "### 步骤 1：登录") || !got.Ready {
		t.Fatalf("复现应退到报告章节：%+v", got.Reproduction)
	}

	// 人工覆盖优先。
	in.Override = &DeliveryOverride{Hazard: "人工写的危害", Remediation: "人工写的修复"}
	got = DeriveDeliveryFinding(in)
	if got.Hazard.Text != "人工写的危害" || got.Hazard.Source != "override" || got.Remediation.Text != "人工写的修复" || got.Remediation.Source != "override" {
		t.Fatalf("人工覆盖应优先：%+v %+v", got.Hazard, got.Remediation)
	}
}

func TestDeriveDeliveryFindingIncomplete(t *testing.T) {
	// 没有详细报告、没有复现：只剩证据原文可当复现的底。
	got := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{ID: 1, Name: "信息泄露", Severity: "medium", Status: db.FindingPending, Evidence: "$ cat /etc/passwd"}})
	if got.Ready || got.Eligible != true {
		t.Fatalf("内容不全不应就绪，但仍可补：%+v", got)
	}
	if !reflect.DeepEqual(got.Missing, []string{"漏洞危害", "漏洞描述", "修复建议"}) {
		t.Fatalf("缺项：%v", got.Missing)
	}
	if got.Reproduction.Source != "evidence" || !strings.Contains(got.Reproduction.Text, "/etc/passwd") {
		t.Fatalf("复现应退到证据原文：%+v", got.Reproduction)
	}
	// 标题回退：没有名字用类别；名字里已有目标就不再拼「存在」。
	if got := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{Name: "", VulnClass: "SQL 注入", Status: "confirmed"}}); got.Title != "SQL 注入" {
		t.Fatalf("标题回退：%q", got.Title)
	}
	if got := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{Name: "a.test 的备份文件泄露", Status: "confirmed"}, Target: "a.test"}); got.Title != "a.test 的备份文件泄露" {
		t.Fatalf("标题去重：%q", got.Title)
	}
}

func TestDeriveDeliveryFindingEligibility(t *testing.T) {
	for status, eligible := range map[string]bool{
		db.FindingPending: true, db.FindingInProgress: true, db.FindingConfirmed: true, db.FindingResolved: true,
		db.FindingFixed: true, db.FindingRiskAccepted: true,
		db.FindingFalsePositive: false, db.FindingIgnored: false, db.FindingDuplicate: false,
	} {
		got := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{Name: "x", Status: status}})
		if got.Eligible != eligible {
			t.Fatalf("status=%s 应为 eligible=%v：%+v", status, eligible, got)
		}
	}
	got := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{Name: "x", Status: db.FindingConfirmed, IntakeStatus: db.IntakeRejected}})
	if got.Eligible || got.IneligibleReason == "" {
		t.Fatalf("SRC 裁决拒收的不可交付：%+v", got)
	}
}

func sampleDeliveryDoc(t *testing.T) DeliveryDoc {
	t.Helper()
	score := 8.7
	ready := DeriveDeliveryFinding(DeliveryInput{
		Finding:      &db.DBFinding{ID: 7, Name: "越权访问", VulnClass: "IDOR", Severity: "high", Status: db.FindingConfirmed, Report: deliverySampleReport, CVSS4Score: &score, CVSS4Vector: "CVSS:4.0/AV:N", CVSS4Nomenclature: "Network"},
		Target:       "a.test",
		Reproduction: sampleReproduction(),
	})
	incomplete := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{ID: 9, Name: "<script> 注入", VulnClass: "XSS", Severity: "critical", Status: db.FindingPending, Evidence: "alert(1) <b>"}})
	return DeliveryDoc{
		Title: "某平台渗透测试报告", Client: "某客户", TaskDescription: "对某平台做渗透测试", GeneratedAt: time.Date(2026, 11, 30, 9, 0, 0, 0, time.FixedZone("CST", 8*3600)),
		Findings: []DeliveryFinding{ready, incomplete}, IncludeDetailed: true,
	}
}

func TestBuildDeliveryDoc(t *testing.T) {
	ready := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{ID: 1, Name: "a", Severity: "low", Status: "pending", Report: deliverySampleReport}})
	pending := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{ID: 2, Name: "b", Severity: "critical", Status: "pending"}})
	// 不就绪的默认拦下，并说清是哪一条、缺什么。
	_, err := BuildDeliveryDoc(DeliveryDocInput{Findings: []DeliveryFinding{ready, pending}})
	if err == nil || !strings.Contains(err.Error(), "#2") || !strings.Contains(err.Error(), "漏洞危害") {
		t.Fatalf("应拦下不就绪的漏洞并说明缺项：%v", err)
	}
	// 不可交付的（误报 / 已忽略 / SRC 拒收）即使允许不完整也进不来。
	dropped := DeriveDeliveryFinding(DeliveryInput{Finding: &db.DBFinding{ID: 3, Name: "c", Severity: "low", Status: db.FindingIgnored, Report: deliverySampleReport}})
	_, err = BuildDeliveryDoc(DeliveryDocInput{Findings: []DeliveryFinding{ready, dropped}, AllowIncomplete: true})
	if err == nil || !strings.Contains(err.Error(), "#3") {
		t.Fatalf("不可交付的漏洞应被拒绝：%v", err)
	}
	doc, err := BuildDeliveryDoc(DeliveryDocInput{Findings: []DeliveryFinding{ready, pending}, AllowIncomplete: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Findings) != 2 || doc.Findings[0].FindingID != 2 || doc.Findings[0].Number != 1 || doc.Findings[1].Number != 2 {
		t.Fatalf("应按等级排序并编号：%+v", doc.Findings)
	}
	if doc.Incomplete != 1 || doc.Stats["critical"] != 1 || doc.Stats["low"] != 1 {
		t.Fatalf("统计：%+v", doc.Stats)
	}
	if len(doc.Findings) == 0 || doc.Findings[0].Missing == nil || !doc.Findings[0].Incomplete {
		t.Fatalf("不完整的漏洞应带上缺项：%+v", doc.Findings[0])
	}
}

// buildSampleDeliveryDoc 用样例漏洞生成一份允许不完整的交付报告。
func buildSampleDeliveryDoc(t *testing.T, withDetailed, withOverview bool) (DeliveryDoc, error) {
	t.Helper()
	base := sampleDeliveryDoc(t)
	return BuildDeliveryDoc(DeliveryDocInput{
		Title: base.Title, Client: base.Client, TaskDescription: base.TaskDescription, GeneratedAt: base.GeneratedAt,
		Findings: base.Findings, AllowIncomplete: true, IncludeDetailed: withDetailed, IncludeOverview: withOverview,
	})
}

func TestDeliveryMarkdown(t *testing.T) {
	doc, err := buildSampleDeliveryDoc(t, false, false)
	if err != nil {
		t.Fatal(err)
	}
	md := DeliveryMarkdown(doc)
	for _, want := range []string{"# 某平台渗透测试报告", "漏洞标题：", "漏洞危害：", "高危", "漏洞描述：", "漏洞复现：", "https://a.test/me", "前置条件：", "步骤 1", "请求：", "GET /me HTTP/1.1", "修复建议：", "内容不全，待补录：漏洞危害、漏洞描述、修复建议"} {
		if !strings.Contains(md, want) {
			t.Fatalf("Markdown 缺 %q：\n%s", want, md)
		}
	}
	// 危害章：等级文字在前，报告里的危害叙述在后。
	if !strings.Contains(md, "高危（CVSS 4.0 8.7，Network）\n\n可读取任意用户资料。") {
		t.Fatalf("危害章的内容：%s", md)
	}
}

func TestDeliveryDocx(t *testing.T) {
	doc, err := buildSampleDeliveryDoc(t, true, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := DeliveryDocx(doc)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string]string{}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		parts[f.Name] = string(data)
	}
	for _, name := range []string{"[Content_Types].xml", "_rels/.rels", "word/document.xml", "word/_rels/document.xml.rels", "word/styles.xml", "docProps/core.xml"} {
		if parts[name] == "" {
			t.Fatalf("缺少 %s：%v", name, parts)
		}
		dec := xml.NewDecoder(strings.NewReader(parts[name]))
		for {
			_, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatalf("%s 不是合法 XML：%v", name, err)
			}
		}
	}
	body := parts["word/document.xml"]
	for _, want := range []string{"漏洞标题：", "a.test 存在越权访问", "高危", "可读取任意用户资料。", "https://a.test/me", "前置条件：", "GET /me HTTP/1.1", "HTTP/1.1 200 OK", "校验归属", "待补录"} {
		if !strings.Contains(body, want) {
			t.Fatalf("正文缺 %q", want)
		}
	}
	// 特殊字符必须转义；原文里的标签不能变成 XML 结构。
	if !strings.Contains(body, "&lt;script&gt; 注入") || strings.Contains(body, "<b>") || !strings.Contains(body, "alert(1) &lt;b&gt;") {
		t.Fatal("特殊字符没有正确转义")
	}
	// 两个漏洞各起新页；概览页之后、附录各一页。
	// 概览 → 漏洞 1 → 漏洞 2 → 漏洞 1 的附录（漏洞 2 没有详细报告，不出附录）。
	if n := strings.Count(body, "<w:pageBreakBefore/>"); n != 3 {
		t.Fatalf("分页数 %d", n)
	}
	// 内容类型与关系齐全。
	if !strings.Contains(parts["[Content_Types].xml"], "wordprocessingml.document.main+xml") || !strings.Contains(parts["[Content_Types].xml"], "/word/styles.xml") {
		t.Fatalf("内容类型：%s", parts["[Content_Types].xml"])
	}
	if !strings.Contains(parts["word/_rels/document.xml.rels"], "styles.xml") || !strings.Contains(parts["_rels/.rels"], "word/document.xml") {
		t.Fatal("关系文件不全")
	}
	if !strings.Contains(body, "<w:tbl>") || !strings.Contains(body, "漏洞统计") {
		t.Fatalf("概览页应有统计与表格：%d", strings.Count(body, "<w:tbl>"))
	}
	// 不带概览与附录：没有表格，也没有附录标题。
	plain, err := DeliveryDocx(DeliveryDoc{Title: "t", Findings: sampleDeliveryDoc(t).Findings[:1]})
	if err != nil {
		t.Fatal(err)
	}
	if zr, err = zip.NewReader(bytes.NewReader(plain), int64(len(plain))); err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, _ := f.Open()
		data, _ := io.ReadAll(rc)
		rc.Close()
		if strings.Contains(string(data), "<w:tbl>") || strings.Contains(string(data), "附录") {
			t.Fatal("不带概览与附录时不应有表格和附录")
		}
	}
	// 没有漏洞也能生成（空报告）。
	if _, err = DeliveryDocx(DeliveryDoc{Title: "空"}); err != nil {
		t.Fatal(err)
	}
}

func TestMarkdownToDocxParas(t *testing.T) {
	paras := markdownParas("## 标题\n\n段落 **加粗** `代码`\n\n- 一\n- 二\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n```\nx < y\n```")
	var out []string
	for _, p := range paras {
		out = append(out, p.kind()+"|"+p.text())
	}
	joined := strings.Join(out, "\n")
	for _, want := range []string{"h|标题", "p|段落 加粗 代码", "li|• 一", "li|• 二", "code|x < y"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("缺 %q：\n%s", want, joined)
		}
	}
	if !strings.Contains(joined, "table|") {
		t.Fatalf("表格块：%s", joined)
	}
}

// TestDeliveryDocxSampleDump 只在设了 ARTEX_DOCX_SAMPLE_OUT 时跑：把样例报告写成一个 .docx，
// 供运维工作区的 scripts/docx-check.py 用 python-docx 打开核对（单测只验结构，这里验能不能被真解析器读）。
func TestDeliveryDocxSampleDump(t *testing.T) {
	out := os.Getenv("ARTEX_DOCX_SAMPLE_OUT")
	if out == "" {
		t.Skip("ARTEX_DOCX_SAMPLE_OUT 未设置")
	}
	doc, err := buildSampleDeliveryDoc(t, true, true)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := DeliveryDocx(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(out, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strings.TrimSuffix(out, ".docx")+".md", []byte(DeliveryMarkdown(doc)), 0o600); err != nil {
		t.Fatal(err)
	}
}
