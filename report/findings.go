package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// 发现页「导出」用的渲染:把一批 findings 表行渲染成汇总 Markdown、单条 Markdown、
// 或 CSV。JSON 由 server 层直接用 DTO 序列化,不在此处。

// sortFindingsForExport 按严重等级降序、再按时间倒序排,与汇总报告的分组一致。
func sortFindingsForExport(fs []*db.DBFinding) {
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := severityRank(fs[i].Severity), severityRank(fs[j].Severity)
		if ri != rj {
			return ri < rj // sevRank 越小越严重
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 取漏洞可读标题:名称 → 类别 → 「未分类」。
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "未分类"))
}

// FindingsMarkdown 把一批 findings 整合成一份汇总报告(摘要 + 按严重等级分组,
// 每条含类别/状态/所属任务/证据/详细报告)。
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# 漏洞发现汇总报告\n\n")
	fmt.Fprintf(&b, "- **生成时间**：%s\n", generatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **发现总数**：%d 个\n\n", len(items))

	// 摘要:各严重等级计数。
	counts := map[string]int{}
	for _, f := range items {
		sev := f.Severity
		if sev == "" {
			sev = "unassessed"
		}
		counts[sev]++
	}
	b.WriteString("## 摘要\n\n")
	b.WriteString("| 严重等级 | 数量 |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"},
	} {
		fmt.Fprintf(&b, "| %s | %d |\n", s.label, counts[s.key])
	}
	if counts["unassessed"] > 0 {
		fmt.Fprintf(&b, "| 待评估 | %d |\n", counts["unassessed"])
	}
	b.WriteString("\n")

	if len(items) == 0 {
		b.WriteString("_无匹配的漏洞。_\n")
		return b.String()
	}

	b.WriteString("## 漏洞明细\n\n")
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
		}
		fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
		writeCVSS4Markdown(&b, f)
		if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
			fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
		}
		fmt.Fprintf(&b, "- **发现时间**：%s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "%s\n\n", s)
		}
		if rm := strings.TrimSpace(f.Remark); rm != "" {
			fmt.Fprintf(&b, "**备注：**\n\n%s\n\n", rm)
		}
		if e := strings.TrimSpace(f.Evidence); e != "" {
			fmt.Fprintf(&b, "**证据：**\n\n```\n%s\n```\n\n", e)
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			b.WriteString("**详细报告：**\n\n")
			b.WriteString(rep)
			b.WriteString("\n\n")
		}
		b.WriteString(findingTrafficMarkdown(f, false))
		b.WriteString("---\n\n")
	}
	return b.String()
}

// SingleFindingMarkdown 渲染单条漏洞为一份独立 Markdown(用于「一漏洞一文件」打包)。
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **严重等级**：%s\n", nz(f.Severity, "info"))
	writeCVSS4Markdown(&b, f)
	fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
	if in := strings.TrimSpace(f.IntakeStatus); in != "" && in != "unevaluated" {
		label := map[string]string{"eligible": "可提交", "rejected": "不收录", "needs_review": "待复核"}[in]
		if label == "" {
			label = in
		}
		if r := strings.TrimSpace(f.IntakeReason); r != "" {
			fmt.Fprintf(&b, "- **SRC 收录**：%s（%s）\n", label, r)
		} else {
			fmt.Fprintf(&b, "- **SRC 收录**：%s\n", label)
		}
	}
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
	}
	fmt.Fprintf(&b, "- **发现时间**：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## 概述\n\n%s\n\n", s)
	}
	if rm := strings.TrimSpace(f.Remark); rm != "" {
		fmt.Fprintf(&b, "## 备注\n\n%s\n\n", rm)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## 证据\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## 详细报告\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// FindingFilename 为「一漏洞一文件」生成安全的 .md 文件名,形如
// `critical_SQL注入_#123.md`。去掉路径分隔符与控制字符,避免 zip 内非法路径。
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	if f.ExportCaseID > 0 {
		name = fmt.Sprintf("case_%d_%s_%s", f.ExportCaseID, sev, title)
	}
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 防御性:再剥一层路径,杜绝 zip slip。
	name = path.Base(name)
	if len(name) > 120 {
		// Keep the ID suffix and back up to a valid UTF-8 rune boundary.
		suffix := ""
		if f.ExportCaseID == 0 {
			if i := strings.LastIndexByte(name, '_'); i > 0 {
				suffix = name[i:]
				name = name[:i]
			}
		}
		budget := max(0, 120-len(suffix))
		for len(name) > budget {
			_, n := utf8.DecodeLastRuneInString(name)
			name = name[:len(name)-n]
		}
		name += suffix
	}
	return name + ".md"
}

// csvCell prevents spreadsheet formula/DDE execution from untrusted finding text.
func csvCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	i := 0
	for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n' || s[i] == '\v' || s[i] == '\f') {
		i++
	}
	if i > 0 && i < len(s) {
		switch s[i] {
		case '=', '+', '-', '@':
			return "'" + s
		}
	}
	return s
}

// FindingsCSV 把一批 findings 渲染成 CSV(带 UTF-8 BOM,便于 Excel 正确识别中文)。
// 不含大段 report/evidence 全文,只放摘要类字段;需要全文用 Markdown/JSON 导出。
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var buf bytes.Buffer
	buf.WriteString("\xEF\xBB\xBF") // UTF-8 BOM
	w := csv.NewWriter(&buf)
	_ = w.Write([]string{"ID", "名称", "类别", "SRC严重等级", "CVSS 4.0分数", "CVSS 4.0向量", "CVSS 4.0命名组合", "状态", "所属任务", "发现时间", "概述", "备注", "流量证据数量", "流量证据ID"})
	for _, f := range items {
		id := fmt.Sprintf("%d", f.ID)
		if f.ExportCaseID > 0 {
			id = fmt.Sprintf("case:%d", f.ExportCaseID)
		}
		_ = w.Write([]string{
			csvCell(id),
			csvCell(findingTitle(f)),
			csvCell(f.VulnClass),
			csvCell(nz(f.Severity, "info")),
			csvCell(cvss4ScoreText(f)),
			csvCell(f.CVSS4Vector),
			csvCell(f.CVSS4Nomenclature),
			csvCell(nz(f.Status, "pending")),
			csvCell(f.TaskDescription),
			csvCell(f.CreatedAt.Format("2006-01-02 15:04:05")),
			csvCell(strings.TrimSpace(f.Summary)),
			csvCell(strings.TrimSpace(f.Remark)),
			csvCell(fmt.Sprint(len(f.TrafficBindings))), csvCell(findingTrafficIDs(f)),
		})
	}
	w.Flush()
	return buf.Bytes()
}

func writeCVSS4Markdown(b *strings.Builder, f *db.DBFinding) {
	if f.CVSS4Score == nil || strings.TrimSpace(f.CVSS4Vector) == "" {
		b.WriteString("- **CVSS 4.0 技术评分**：未评分\n")
		return
	}
	fmt.Fprintf(b, "- **CVSS 4.0 技术评分**：%s / 10.0", cvss4ScoreText(f))
	if f.CVSS4Nomenclature != "" {
		fmt.Fprintf(b, "（%s）", f.CVSS4Nomenclature)
	}
	b.WriteString("\n")
	fmt.Fprintf(b, "- **CVSS 4.0 向量**：`%s`\n", f.CVSS4Vector)
}

func cvss4ScoreText(f *db.DBFinding) string {
	if f.CVSS4Score == nil || strings.TrimSpace(f.CVSS4Vector) == "" {
		return "未评分"
	}
	return fmt.Sprintf("%.1f", *f.CVSS4Score)
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## 关联流量证据\n\n")
	fmt.Fprintf(&out, "证据版本：%d；绑定数量：%d。\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("证据或 CVSS 4.0 评分已变更，详细报告待更新。\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **证据 #%d · %s** — `%s %s`，状态码 %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [请求报文](evidence/%d/%d/request.http) · [响应报文](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}

// srcURLRe 提取证据/摘要里第一个 http(s) 地址作为"漏洞地址"字段。
var srcURLRe = regexp.MustCompile(`(?i)https?://[^\s"'<>|\[\]()，。；）】]+`)

// sevLabelZh 严重度中文（SRC 平台口径）。
func sevLabelZh(s string) string {
	switch s {
	case "critical":
		return "严重"
	case "high":
		return "高危"
	case "medium":
		return "中危"
	case "low":
		return "低危"
	}
	return "待评估"
}

// FindingsSrcSubmit 渲染「SRC 平台提交格式」：每漏洞一节，按教育 SRC 提交字段
// 组织（标题/类型/等级/地址/描述/复现步骤/PoC/修复建议）。与 FindingsMarkdown
// 的汇总视角不同，这是逐条可复制提交的工作稿——复选后导出即用。
func FindingsSrcSubmit(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)

	var b strings.Builder
	b.WriteString("# SRC 提交工作稿\n\n")
	fmt.Fprintf(&b, "> 生成时间 %s，共 %d 条。每节按提交字段组织，可直接复制到平台表单。\n\n---\n\n",
		generatedAt.Format("2006-01-02 15:04:05"), len(items))
	for i, f := range items {
		fmt.Fprintf(&b, "## %d. %s\n\n", i+1, findingTitle(f))
		fmt.Fprintf(&b, "- **漏洞类型**：%s\n", nz(f.VulnClass, "未分类"))
		fmt.Fprintf(&b, "- **漏洞等级**：%s（%s）\n", sevLabelZh(f.Severity), strings.ToUpper(nz(f.Severity, "info")))
		writeCVSS4Markdown(&b, f)
		if u := srcURLRe.FindString(f.Name + " " + f.Summary + " " + f.Evidence); u != "" {
			fmt.Fprintf(&b, "- **漏洞地址**：%s\n", strings.TrimRight(u, ".,;:!?"))
		}
		if d := strings.TrimSpace(f.TaskDescription); d != "" {
			fmt.Fprintf(&b, "- **来源任务**：%s\n", d)
		}
		fmt.Fprintf(&b, "- **发现时间**：%s\n\n", f.CreatedAt.Format("2006-01-02 15:04"))

		if s := strings.TrimSpace(f.Summary); s != "" {
			fmt.Fprintf(&b, "### 漏洞描述\n\n%s\n\n", s)
		}
		if rep := strings.TrimSpace(f.Report); rep != "" {
			if f.EvidenceVersion != f.ReportEvidenceVersion {
				b.WriteString("> 证据或 CVSS 4.0 评分已变更，以下详细报告待更新。\n\n")
			}
			fmt.Fprintf(&b, "### 详细报告（含复现步骤与修复建议）\n\n%s\n\n", rep)
		}
		if ev := strings.TrimSpace(f.Evidence); ev != "" {
			fmt.Fprintf(&b, "### PoC / 证据\n\n```\n%s\n```\n\n", ev)
		}
		b.WriteString("---\n\n")
	}
	return b.String()
}
