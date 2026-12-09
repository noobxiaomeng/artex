package report

import (
	"fmt"
	"strconv"
	"strings"
)

// 零依赖的 Word（OOXML WordprocessingML）生成器，只用标准库打包。
//
// 版式参照单位交付模板（与 zym200422 的 report-docx 同一套）：A4；上下页边距 1 英寸、左右 1.25 英寸；
// 标签宋体 10.5pt，正文微软雅黑 10.5pt、首行缩进两字，代码 Consolas 9pt；每个漏洞另起一页，五个字段顺序固定。
// 可选首页概览（统计表）与每漏洞的「详细报告」附录。格式全部写在正文里（直接格式化），不依赖样式表。

const (
	docxPageWidth  = 11906 // A4 宽（缇）
	docxPageHeight = 16838
	docxMarginSide = 1800 // 1.25in
	docxMarginTop  = 1440 // 1in
	docxTextWidth  = docxPageWidth - 2*docxMarginSide
)

const (
	fontSerif = `<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="宋体" w:cs="Times New Roman"/>`
	fontSans  = `<w:rFonts w:ascii="Arial" w:hAnsi="Arial" w:eastAsia="微软雅黑" w:cs="Arial"/>`
	fontMono  = `<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="宋体" w:cs="Consolas"/>`
	// 单位：半磅。
	docxSizeLabel, docxSizeBody, docxSizeCode, docxSizeInlineCode = 21, 21, 18, 17
)

// docxElement 是正文里的一个块：段落或表格。
type docxElement interface {
	kind() string
	text() string
}

type docxPara struct {
	style     string // title / h / label / p / li / plain / code / caption / cell
	level     int    // h：1–6
	runs      []Run
	pageBreak bool
}

func (p *docxPara) kind() string { return p.style }
func (p *docxPara) text() string {
	var b strings.Builder
	for _, run := range p.runs {
		b.WriteString(run.Text)
	}
	return b.String()
}

type docxTable struct {
	rows   [][]string // 第一行是表头
	widths []int      // 每列宽（缇）
}

func (t *docxTable) kind() string { return "table" }
func (t *docxTable) text() string {
	var lines []string
	for _, row := range t.rows {
		lines = append(lines, strings.Join(row, "\t"))
	}
	return strings.Join(lines, "\n")
}

type docxBuilder struct{ els []docxElement }

func (d *docxBuilder) add(e docxElement) { d.els = append(d.els, e) }

func (d *docxBuilder) heading(text string, level int, pageBreak bool) {
	d.add(&docxPara{style: "h", level: level, pageBreak: pageBreak, runs: []Run{{Text: text, Bold: true}}})
}

func (d *docxBuilder) label(text string) {
	d.add(&docxPara{style: "label", runs: []Run{{Text: text}}})
}

func (d *docxBuilder) body(text string) {
	d.add(&docxPara{style: "p", runs: InlineRuns(text)})
}

func (d *docxBuilder) plain(text string) {
	d.add(&docxPara{style: "plain", runs: InlineRuns(text)})
}

func (d *docxBuilder) caption(text string) {
	d.add(&docxPara{style: "caption", runs: []Run{{Text: text}}})
}

func (d *docxBuilder) blank() {
	d.add(&docxPara{style: "plain", runs: []Run{{Text: " "}}})
}

func (d *docxBuilder) code(text string) {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			line = " "
		}
		d.add(&docxPara{style: "code", runs: []Run{{Text: line, Code: true}}})
	}
}

// markdown 把一段 Markdown 原文按块渲染（用于从详细报告章节取来的内容与附录）。
func (d *docxBuilder) markdown(md string) {
	for _, e := range markdownParas(md) {
		d.add(e)
	}
}

func markdownParas(md string) []docxElement {
	var out []docxElement
	for _, b := range ParseBlocks(md) {
		switch b.Kind {
		case "h":
			out = append(out, &docxPara{style: "h", level: b.Level + 1, runs: []Run{{Text: b.Text, Bold: true}}})
		case "p":
			out = append(out, &docxPara{style: "p", runs: InlineRuns(b.Text)})
		case "ul":
			for _, item := range b.Items {
				out = append(out, &docxPara{style: "li", runs: append([]Run{{Text: "• "}}, InlineRuns(item)...)})
			}
		case "ol":
			for i, item := range b.Items {
				out = append(out, &docxPara{style: "li", runs: append([]Run{{Text: strconv.Itoa(i+1) + ". "}}, InlineRuns(item)...)})
			}
		case "quote":
			out = append(out, &docxPara{style: "caption", runs: InlineRuns(b.Text)})
		case "code":
			for _, line := range strings.Split(b.Text, "\n") {
				if strings.TrimSpace(line) == "" {
					line = " "
				}
				out = append(out, &docxPara{style: "code", runs: []Run{{Text: line, Code: true}}})
			}
		case "table":
			if len(b.Rows) > 0 {
				out = append(out, &docxTable{rows: b.Rows, widths: docxColumnWidths(len(b.Rows[0]))})
			}
		}
	}
	return out
}

// docxColumnWidths 把正文宽度平均分给 n 列，最后一列吃掉余数。
func docxColumnWidths(n int) []int {
	if n <= 0 {
		return nil
	}
	each := docxTextWidth / n
	widths := make([]int, n)
	for i := range widths {
		widths[i] = each
	}
	widths[n-1] += docxTextWidth - each*n
	return widths
}

func (d *docxBuilder) overview(doc DeliveryDoc) {
	d.add(&docxPara{style: "title", runs: []Run{{Text: doc.Title, Bold: true}}})
	if doc.Client != "" {
		d.plain("委托方：" + doc.Client)
	}
	if doc.TaskDescription != "" {
		d.plain(doc.TaskDescription)
	}
	d.plain(doc.GeneratedAt.Format("2006 年 01 月 02 日"))
	d.blank()
	d.heading("漏洞统计", 1, false)
	n := len(doc.Findings)
	statsLine := fmt.Sprintf("共 %d 个漏洞：严重 %d、高危 %d、中危 %d、低危 %d", n, doc.Stats["critical"], doc.Stats["high"], doc.Stats["medium"], doc.Stats["low"])
	if doc.Stats["unassessed"] > 0 {
		statsLine += fmt.Sprintf("、待评估 %d", doc.Stats["unassessed"])
	}
	d.plain(statsLine + "。")
	if doc.Incomplete > 0 {
		d.caption(fmt.Sprintf("其中 %d 个内容不全，正文中已标「待补录」。", doc.Incomplete))
	}
	if n > 0 {
		rows := [][]string{{"序号", "漏洞名称", "等级", "CVSS 4.0"}}
		for _, f := range doc.Findings {
			score := "未评分"
			if f.CVSS4Score != nil && strings.TrimSpace(f.CVSS4Vector) != "" {
				score = strconv.FormatFloat(*f.CVSS4Score, 'f', 1, 64)
			}
			rows = append(rows, []string{strconv.Itoa(f.Number), SafeTitle(f.Title), f.SeverityLabel, score})
		}
		d.blank()
		d.add(&docxTable{rows: rows, widths: []int{800, docxTextWidth - 800 - 1300 - 1300, 1300, 1300}})
		d.blank()
	}
}

func (d *docxBuilder) finding(f DeliveryFinding, pageBreak, withDetailed bool) {
	title := SafeTitle(f.Title)
	d.heading(fmt.Sprintf("%d. %s", f.Number, title), 1, pageBreak)
	if f.Incomplete {
		d.caption("内容不全，待补录：" + strings.Join(f.Missing, "、"))
	}
	d.label("漏洞标题：")
	d.body(title)

	d.label("漏洞危害：")
	d.plain(f.HazardLine())
	if strings.TrimSpace(f.CVSS4Vector) != "" {
		d.caption("CVSS 4.0 向量：" + f.CVSS4Vector)
	}
	if text := strings.TrimSpace(f.Hazard.Text); text != "" {
		d.markdown(text)
	}

	d.label("漏洞描述：")
	if text := strings.TrimSpace(f.Description.Text); text != "" {
		d.markdown(text)
	} else {
		d.plain("（待补录）")
	}

	d.label("漏洞复现：")
	switch {
	case f.Reproduction.Steps != nil:
		d.steps(*f.Reproduction.Steps)
	case strings.TrimSpace(f.Reproduction.Text) != "":
		d.markdown(f.Reproduction.Text)
	default:
		d.plain("（待补录）")
	}

	d.label("修复建议：")
	if text := strings.TrimSpace(f.Remediation.Text); text != "" {
		d.markdown(text)
	} else {
		d.plain("（待补录）")
	}

	if withDetailed && strings.TrimSpace(f.Detailed) != "" {
		d.heading(fmt.Sprintf("附录：%d. %s 的详细报告", f.Number, title), 1, true)
		d.markdown(f.Detailed)
	}
}
