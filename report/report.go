// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
}

type findingView struct {
	VulnClass         string
	Name              string
	Severity          string
	CVSS4Vector       string
	CVSS4Score        *float64
	CVSS4Nomenclature string
	Summary           string
	PoC               string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass         string   `json:"vulnclass"`
		Name              string   `json:"name"`
		Severity          string   `json:"severity"`
		CVSS4Vector       string   `json:"cvss4_vector"`
		CVSS4Score        *float64 `json:"cvss4_score"`
		CVSS4Nomenclature string   `json:"cvss4_nomenclature"`
		Summary           string   `json:"summary"`
		Evidence          struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{
		VulnClass: p.VulnClass, Name: p.Name, Severity: p.Severity,
		CVSS4Vector: p.CVSS4Vector, CVSS4Score: p.CVSS4Score, CVSS4Nomenclature: p.CVSS4Nomenclature,
		Summary: p.Summary, PoC: p.Evidence.PoC,
	}
}

// sevRank 是等级序:越小越严重。待评估(unassessed)与空等级必须排在四档之后,
// 否则 map 未命中取 0,与 critical 同权、被排到全部高危之前。
var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "unassessed": 4, "": 5}

// severityRank 查等级序:表外取值（历史脏数据 'info'、拼错的 'unassessed '）一律排最后,
// 绝不能像裸 map 查询那样取 0 而与 critical 同权。交付报告与导出共用这一份。
func severityRank(sev string) int {
	if r, ok := sevRank[sev]; ok {
		return r
	}
	return 6
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# 渗透测试报告 — %s\n\n", nz(in.Title, "未命名任务"))
	fmt.Fprintf(&b, "- **任务目标**：%s\n", nz(in.Goal, "（未指定）"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## 摘要\n\n")
	fmt.Fprintf(&b, "- 确认发现：**%d** 个\n", len(in.Findings))
	fmt.Fprintf(&b, "- 资产：")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString("、")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## 发现\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_本次未确认漏洞。_\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) < severityRank(fs[j].Severity) })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "未分类")))
			if f.CVSS4Score != nil && f.CVSS4Vector != "" {
				fmt.Fprintf(&b, "- **CVSS 4.0 技术评分**：%.1f / 10.0", *f.CVSS4Score)
				if f.CVSS4Nomenclature != "" {
					fmt.Fprintf(&b, "（%s）", f.CVSS4Nomenclature)
				}
				fmt.Fprintf(&b, "\n- **CVSS 4.0 向量**：`%s`\n\n", f.CVSS4Vector)
			} else {
				b.WriteString("- **CVSS 4.0 技术评分**：未评分\n\n")
			}
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if f.PoC != "" {
				fmt.Fprintf(&b, "**PoC / 证据：**\n\n```\n%s\n```\n\n", f.PoC)
			}
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}
