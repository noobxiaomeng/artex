package report

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/redact"
)

// 交付报告：把每个漏洞整理成固定的五段（标题 / 危害 / 描述 / 复现 / 修复建议），与 Agent 写的
// 详细报告（findings.report，Markdown）分开。内容来源有优先级：人工覆盖 > 结构化复现 > 详细报告章节 > 证据原文。
// 五段齐了才算「就绪」；生成报告前逐条校验，缺的要么补、要么明确标成「待补录」带进去。

// Section 是五段之一：内容与来源。Steps 只在「复现」一段且用的是结构化复现时有值。
type Section struct {
	Text   string                  `json:"text,omitempty"`
	Source string                  `json:"source,omitempty"` // override / report / reproduction / evidence
	Steps  *db.FindingReproduction `json:"steps,omitempty"`
}

type DeliveryFinding struct {
	FindingID             int64    `json:"finding_id"`
	Number                int      `json:"number"`
	Title                 string   `json:"title"`
	Target                string   `json:"target,omitempty"`
	Name                  string   `json:"name"`
	VulnClass             string   `json:"vulnclass,omitempty"`
	Severity              string   `json:"severity"`
	SeverityLabel         string   `json:"severity_label"`
	CVSS4Score            *float64 `json:"cvss4_score,omitempty"`
	CVSS4Vector           string   `json:"cvss4_vector,omitempty"`
	CVSS4Nomenclature     string   `json:"cvss4_nomenclature,omitempty"`
	Status                string   `json:"status"`
	Hazard                Section  `json:"hazard"`
	Description           Section  `json:"description"`
	Reproduction          Section  `json:"reproduction"`
	Remediation           Section  `json:"remediation"`
	EvidenceVersion       int64    `json:"evidence_version"`
	ReportEvidenceVersion int64    `json:"report_evidence_version"`
	// Eligible 是硬门槛：误报 / 已忽略 / 重复 / SRC 拒收的漏洞进不了交付报告。
	Eligible         bool   `json:"eligible"`
	IneligibleReason string `json:"ineligible_reason,omitempty"`
	// Ready 是四段内容齐不齐；不齐的可以带进报告，但会标 Incomplete 并列出 Missing。
	Ready      bool     `json:"ready"`
	Missing    []string `json:"missing"`
	Incomplete bool     `json:"incomplete"`
	// Detailed 是详细报告全文，只在带附录的报告快照里保留。
	Detailed string `json:"detailed,omitempty"`
}

// DeliveryOverride 是一个漏洞五段的人工覆盖；空串表示这一段不覆盖。
type DeliveryOverride struct {
	Title, Hazard, Description, Reproduction, Remediation string
}

type DeliveryInput struct {
	Finding      *db.DBFinding
	Target       string // 资产标签（主机名或地址）
	Override     *DeliveryOverride
	Reproduction *db.FindingReproduction
}

var deliverySeverityLabel = map[string]string{"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}

// DeriveDeliveryFinding 把一个漏洞整理成五段并判定就绪度。不查库，输入由调用方备齐。
func DeriveDeliveryFinding(in DeliveryInput) DeliveryFinding {
	f := in.Finding
	out := DeliveryFinding{
		FindingID: f.ID, Name: f.Name, VulnClass: f.VulnClass, Severity: f.Severity, SeverityLabel: deliverySeverityLabel[f.Severity],
		CVSS4Score: f.CVSS4Score, CVSS4Vector: f.CVSS4Vector, CVSS4Nomenclature: f.CVSS4Nomenclature, Status: f.Status,
		EvidenceVersion: f.EvidenceVersion, ReportEvidenceVersion: f.ReportEvidenceVersion,
		Eligible: true, Missing: []string{},
	}
	if out.SeverityLabel == "" {
		out.SeverityLabel = "未定级"
	}
	switch f.Status {
	case db.FindingFalsePositive:
		out.Eligible, out.IneligibleReason = false, "已标记为误报"
	case db.FindingIgnored:
		out.Eligible, out.IneligibleReason = false, "已忽略"
	case db.FindingDuplicate:
		out.Eligible, out.IneligibleReason = false, "重复漏洞"
	}
	if f.IntakeStatus == db.IntakeRejected {
		out.Eligible, out.IneligibleReason = false, "SRC 收录裁决为拒收"
	}

	// 详细报告与证据原文是 Agent 写的原始文字，里面可能带着会话 Cookie：进交付内容前先脱敏。
	// 人工覆盖与结构化复现在各自入库时已经脱过，这里不用再管。
	// 证据原文的形态不固定（裸的请求 / curl / 「说明 + 围栏」），所以走 redact.Evidence。
	reportText, _ := redact.Markdown(f.Report)
	evidence, _ := redact.Evidence(f.Evidence)
	sections := SplitSections(reportText)
	pick := func(override string, key string) Section {
		if strings.TrimSpace(override) != "" {
			return Section{Text: strings.TrimSpace(override), Source: "override"}
		}
		if text := sections[key]; text != "" {
			return Section{Text: text, Source: "report"}
		}
		return Section{}
	}
	var override DeliveryOverride
	if in.Override != nil {
		override = *in.Override
	}
	out.Title = DeliveryTitle(override.Title, in.Target, f.Name, f.VulnClass)
	if out.Title == "" {
		// 既没有名字也没有类别的漏洞极少见；标题不能是空的，退到摘要的第一行。
		line, _, _ := strings.Cut(f.Summary, "\n")
		if line = strings.TrimSpace(line); line != "" {
			out.Title = line
		} else {
			out.Title = "未命名漏洞"
		}
	}
	out.Hazard = pick(override.Hazard, "impact")
	out.Description = pick(override.Description, "overview")
	if out.Description.Source == "report" {
		if scope := sections["scope"]; scope != "" {
			out.Description.Text += "\n\n**受影响范围**\n\n" + scope
		}
	}
	switch {
	case strings.TrimSpace(override.Reproduction) != "":
		out.Reproduction = Section{Text: strings.TrimSpace(override.Reproduction), Source: "override"}
	case in.Reproduction != nil && len(in.Reproduction.Steps) > 0:
		out.Reproduction = Section{Source: "reproduction", Steps: in.Reproduction}
	case sections["repro"] != "":
		out.Reproduction = Section{Text: sections["repro"], Source: "report"}
	case strings.TrimSpace(evidence) != "":
		out.Reproduction = Section{Text: strings.TrimSpace(evidence), Source: "evidence"}
	}
	out.Remediation = pick(override.Remediation, "remediation")
	out.Detailed = strings.TrimSpace(reportText)

	for _, check := range []struct {
		label string
		ok    bool
	}{
		{"漏洞危害", out.Hazard.Text != ""},
		{"漏洞描述", out.Description.Text != ""},
		{"漏洞复现", out.Reproduction.Source != ""},
		{"修复建议", out.Remediation.Text != ""},
	} {
		if !check.ok {
			out.Missing = append(out.Missing, check.label)
		}
	}
	out.Ready = len(out.Missing) == 0
	return out
}

// DeliveryTitle 是「<目标> 存在<漏洞名>」；名字里已有目标、或没有目标时直接用名字。
// 目标是资产原始 URL，可能带着查询串令牌或 basic-auth 的 user:pass@：拼进标题之前先脱敏，
// 与「导出默认脱敏」同一个口径。
func DeliveryTitle(override, target, name, vulnClass string) string {
	if strings.TrimSpace(override) != "" {
		return strings.TrimSpace(override)
	}
	target, _ = redact.URLTokens(strings.TrimSpace(target))
	name = strings.TrimSpace(name)
	if name == "" {
		name = strings.TrimSpace(vulnClass)
	}
	if target == "" || name == "" || strings.Contains(name, target) {
		return name
	}
	return target + " 存在" + name
}

// SafeTitle 是渲染时的兜底：修复前生成并冻结在库里的快照，标题里的地址是原样拼进去的，
// 渲染再脱一次；没有可脱的内容时原样返回。
func SafeTitle(title string) string {
	out, _ := redact.URLTokens(title)
	return out
}

// HazardLine 是「漏洞危害」那一段的第一行：等级文字加上 CVSS 4.0 技术评分。
func (f DeliveryFinding) HazardLine() string {
	line := f.SeverityLabel
	if f.CVSS4Score != nil && strings.TrimSpace(f.CVSS4Vector) != "" {
		line += fmt.Sprintf("（CVSS 4.0 %.1f", *f.CVSS4Score)
		if f.CVSS4Nomenclature != "" {
			line += "，" + f.CVSS4Nomenclature
		}
		line += "）"
	}
	return line
}

type DeliveryDocInput struct {
	Title, Client         string
	TaskDescription, Goal string
	Findings              []DeliveryFinding
	AllowIncomplete       bool // 允许把不就绪的漏洞带上（标「待补录」）；不可交付的仍然拒绝
	IncludeDetailed       bool // 附录带详细报告全文
	IncludeOverview       bool // 首页带概览与统计表
	GeneratedAt           time.Time
}

// DeliveryDoc 是一份交付报告的冻结内容：入库的就是它，预览、Markdown、Word 都从它渲染。
type DeliveryDoc struct {
	Title           string            `json:"title"`
	Client          string            `json:"client,omitempty"`
	TaskDescription string            `json:"task_description,omitempty"` // 概览的「任务描述」；共用 json:"-" 时整条链路是死的
	Goal            string            `json:"goal,omitempty"`
	GeneratedAt     time.Time         `json:"generated_at"`
	IncludeDetailed bool              `json:"include_detailed"`
	IncludeOverview bool              `json:"include_overview"`
	Findings        []DeliveryFinding `json:"findings"`
	Stats           map[string]int    `json:"stats"`
	Incomplete      int               `json:"incomplete"`
}

// 等级序与导出共用 severityRank（report.go）：待评估(unassessed)与空等级排在四档之后，
// 表外取值兜底排最后，不能因为 map 未命中取 0 而与 critical 同权。

// ErrNotDeliverable 有漏洞进不了交付报告：不可交付，或不就绪且没允许带不完整的。
var ErrNotDeliverable = errors.New("有漏洞还不能进交付报告")

// DeliveryProblem 是一个进不了交付报告的漏洞及原因。
type DeliveryProblem struct {
	FindingID int64    `json:"finding_id"`
	Title     string   `json:"title"`
	Reason    string   `json:"reason"` // 「不可交付：…」或「还缺：…」
	Missing   []string `json:"missing,omitempty"`
	Eligible  bool     `json:"eligible"`
	Ready     bool     `json:"ready"`
}

// NotDeliverableError 把逐条的问题带出去，接口层可以原样回给页面。
type NotDeliverableError struct{ Problems []DeliveryProblem }

func (e *NotDeliverableError) Error() string {
	lines := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		// 与渲染同一个兜底：清单可能是调用方自己拼的，标题里带着原样地址。
		lines[i] = fmt.Sprintf("#%d（%s）%s", p.FindingID, SafeTitle(p.Title), p.Reason)
	}
	return ErrNotDeliverable.Error() + "\n" + strings.Join(lines, "\n")
}

func (e *NotDeliverableError) Unwrap() error { return ErrNotDeliverable }

// sortDeliveryFindings 按等级从高到低、同等级按漏洞编号排。
func sortDeliveryFindings(findings []DeliveryFinding) {
	sort.SliceStable(findings, func(i, j int) bool {
		ri, rj := severityRank(findings[i].Severity), severityRank(findings[j].Severity)
		if ri != rj {
			return ri < rj
		}
		return findings[i].FindingID < findings[j].FindingID
	})
}

// CheckDelivery 逐条判断能不能进交付报告。不可交付的（误报 / 已忽略 / 重复 / SRC 拒收）一律是问题；
// 不就绪的只有在不允许带不完整时才是问题。
func CheckDelivery(findings []DeliveryFinding, allowIncomplete bool) []DeliveryProblem {
	var problems []DeliveryProblem
	for _, f := range findings {
		switch {
		case !f.Eligible:
			problems = append(problems, DeliveryProblem{FindingID: f.FindingID, Title: SafeTitle(f.Title), Reason: "不可交付：" + f.IneligibleReason, Missing: f.Missing, Eligible: false, Ready: f.Ready})
		case !f.Ready && !allowIncomplete:
			problems = append(problems, DeliveryProblem{FindingID: f.FindingID, Title: SafeTitle(f.Title), Reason: "还缺：" + strings.Join(f.Missing, "、"), Missing: f.Missing, Eligible: true, Ready: false})
		}
	}
	return problems
}

// BuildDeliveryDoc 校验、排序、编号、统计。有问题时返回 *NotDeliverableError，逐条说明是哪一条、缺什么。
func BuildDeliveryDoc(in DeliveryDocInput) (DeliveryDoc, error) {
	generatedAt := in.GeneratedAt
	if generatedAt.IsZero() {
		generatedAt = time.Now()
	}
	doc := DeliveryDoc{
		Title: in.Title, Client: in.Client, TaskDescription: in.TaskDescription, Goal: in.Goal, GeneratedAt: generatedAt,
		IncludeDetailed: in.IncludeDetailed, IncludeOverview: in.IncludeOverview,
		Stats: map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "unassessed": 0},
	}
	if problems := CheckDelivery(in.Findings, in.AllowIncomplete); len(problems) > 0 {
		return DeliveryDoc{}, &NotDeliverableError{Problems: problems}
	}
	findings := append([]DeliveryFinding(nil), in.Findings...)
	sortDeliveryFindings(findings)
	for _, f := range findings {
		if !f.Ready {
			f.Incomplete = true
			doc.Incomplete++
		}
		if !in.IncludeDetailed {
			f.Detailed = ""
		}
		f.Number = len(doc.Findings) + 1
		// 统计键归一:空等级归到 unassessed,四档 + 待评估之和才等于漏洞总数。
		sev := f.Severity
		if sev == "" {
			sev = "unassessed"
		}
		doc.Stats[sev]++
		doc.Findings = append(doc.Findings, f)
	}
	return doc, nil
}

// DeliveryMarkdown 渲染交付报告的 Markdown 形态，章节与 Word 一致。
func DeliveryMarkdown(doc DeliveryDoc) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", doc.Title)
	if doc.Client != "" {
		fmt.Fprintf(&b, "**委托方**：%s\n\n", doc.Client)
	}
	fmt.Fprintf(&b, "**生成时间**：%s\n\n", doc.GeneratedAt.Format("2006-01-02 15:04"))
	if n := len(doc.Findings); n > 0 {
		fmt.Fprintf(&b, "**漏洞统计**：共 %d 个，严重 %d、高危 %d、中危 %d、低危 %d", n, doc.Stats["critical"], doc.Stats["high"], doc.Stats["medium"], doc.Stats["low"])
		if doc.Stats["unassessed"] > 0 {
			fmt.Fprintf(&b, "、待评估 %d", doc.Stats["unassessed"])
		}
		if doc.Incomplete > 0 {
			fmt.Fprintf(&b, "；其中 %d 个内容不全，已标「待补录」", doc.Incomplete)
		}
		b.WriteString("\n\n")
	}
	for _, f := range doc.Findings {
		title := SafeTitle(f.Title)
		fmt.Fprintf(&b, "## %d. %s\n\n", f.Number, title)
		if f.Incomplete {
			fmt.Fprintf(&b, "> 内容不全，待补录：%s\n\n", strings.Join(f.Missing, "、"))
		}
		fmt.Fprintf(&b, "**漏洞标题：** %s\n\n", title)
		fmt.Fprintf(&b, "**漏洞危害：** %s\n\n%s\n\n", f.HazardLine(), sectionText(f.Hazard))
		fmt.Fprintf(&b, "**漏洞描述：**\n\n%s\n\n", sectionText(f.Description))
		b.WriteString("**漏洞复现：**\n\n")
		b.WriteString(reproductionMarkdown(f.Reproduction))
		fmt.Fprintf(&b, "**修复建议：**\n\n%s\n\n", sectionText(f.Remediation))
		if doc.IncludeDetailed && strings.TrimSpace(f.Detailed) != "" {
			fmt.Fprintf(&b, "---\n\n### 附录：详细报告\n\n%s\n\n", strings.TrimSpace(f.Detailed))
		}
	}
	return b.String()
}

func sectionText(s Section) string {
	if strings.TrimSpace(s.Text) == "" {
		return "（待补录）"
	}
	return strings.TrimSpace(s.Text) + "\n"
}

func reproductionMarkdown(s Section) string {
	if s.Source == "" {
		return "（待补录）\n\n"
	}
	if s.Steps == nil {
		return strings.TrimSpace(s.Text) + "\n\n"
	}
	var b strings.Builder
	if s.Steps.EntryPoint != "" {
		if strings.HasPrefix(strings.ToLower(s.Steps.EntryPoint), "http") {
			fmt.Fprintf(&b, "访问 %s\n\n", s.Steps.EntryPoint)
		} else {
			fmt.Fprintf(&b, "入口点：%s\n\n", s.Steps.EntryPoint)
		}
	}
	if len(s.Steps.Prerequisites) > 0 {
		fmt.Fprintf(&b, "前置条件：%s\n\n", strings.Join(s.Steps.Prerequisites, "；"))
	}
	for i, step := range s.Steps.Steps {
		fmt.Fprintf(&b, "**步骤 %d", i+1)
		if step.Expected != "" {
			b.WriteString("：" + step.Expected)
		}
		b.WriteString("**\n\n")
		if step.Proves != "" {
			fmt.Fprintf(&b, "证明：%s\n\n", step.Proves)
		}
		if ref := stepRefNote(step); ref != "" {
			fmt.Fprintf(&b, "（%s）\n\n", ref)
		}
		if strings.TrimSpace(step.Request) != "" {
			fmt.Fprintf(&b, "请求：\n\n```http\n%s\n```\n\n", strings.TrimSpace(step.Request))
		}
		if strings.TrimSpace(step.Response) != "" {
			fmt.Fprintf(&b, "响应：\n\n```http\n%s\n```\n\n", strings.TrimSpace(step.Response))
		}
	}
	return b.String()
}

// stepRefNote 说明这一步挂的真实证据在哪：已绑定的流量、请求重发留档。
func stepRefNote(step db.ReproductionStep) string {
	var notes []string
	if step.TrafficID != "" {
		notes = append(notes, "已绑定流量 "+step.TrafficID)
	}
	if step.ReplayID > 0 {
		notes = append(notes, fmt.Sprintf("请求重发留档 #%d", step.ReplayID))
	}
	return strings.Join(notes, "，")
}
