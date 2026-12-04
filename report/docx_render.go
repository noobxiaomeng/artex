package report

import (
	"archive/zip"
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

// DeliveryDocx 生成 Word 文件：可选概览页，然后每个漏洞一页，可选附录。
func DeliveryDocx(doc DeliveryDoc) ([]byte, error) {
	d := &docxBuilder{}
	if doc.IncludeOverview {
		d.overview(doc)
	}
	for i, f := range doc.Findings {
		d.finding(f, i > 0 || doc.IncludeOverview, doc.IncludeDetailed)
	}
	if len(doc.Findings) == 0 && !doc.IncludeOverview {
		d.plain("（无漏洞）")
	}
	return d.packageDocx(doc)
}

// steps 渲染结构化复现：入口、前置条件、逐步「做什么 / 证明什么 / 请求 / 响应」。
func (d *docxBuilder) steps(repro db.FindingReproduction) {
	if entry := strings.TrimSpace(repro.EntryPoint); entry != "" {
		if len(entry) >= 4 && strings.EqualFold(entry[:4], "http") {
			d.plain("访问")
			d.plain(entry)
		} else {
			d.plain("入口点：" + entry)
		}
	}
	if len(repro.Prerequisites) > 0 {
		d.plain("前置条件：" + strings.Join(repro.Prerequisites, "；"))
	}
	for i, step := range repro.Steps {
		d.blank()
		line := fmt.Sprintf("步骤 %d", i+1)
		if step.Expected != "" {
			line += "：" + step.Expected
		}
		d.plain(line)
		if step.Proves != "" {
			d.caption("证明：" + step.Proves)
		}
		if ref := stepRefNote(step); ref != "" {
			d.caption("（" + ref + "）")
		}
		if request := strings.TrimSpace(step.Request); request != "" {
			d.plain("请求：")
			d.code(request)
		}
		if response := strings.TrimSpace(step.Response); response != "" {
			d.plain("响应：")
			d.code(response)
		}
	}
}

// --- OOXML 渲染 ---

const (
	xmlHeader = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + "\n"

	contentTypes = xmlHeader + `<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
		`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
		`<Default Extension="xml" ContentType="application/xml"/>` +
		`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>` +
		`<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>` +
		`<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>` +
		`<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>` +
		`</Types>`

	rootRels = xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>` +
		`<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>` +
		`<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>` +
		`</Relationships>`

	documentRels = xmlHeader + `<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
		`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>` +
		`</Relationships>`

	appProps = xmlHeader + `<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties" xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"><Application>ARTEX</Application></Properties>`

	stylesXML = xmlHeader + `<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
		`<w:docDefaults><w:rPrDefault><w:rPr>` + fontSerif + `<w:sz w:val="21"/><w:szCs w:val="21"/><w:lang w:val="en-US" w:eastAsia="zh-CN" w:bidi="ar-SA"/></w:rPr></w:rPrDefault>` +
		`<w:pPrDefault><w:pPr><w:spacing w:after="0"/></w:pPr></w:pPrDefault></w:docDefaults>` +
		`<w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style>` +
		`<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/></w:style>` +
		`<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/></w:style>` +
		`<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/></w:style>` +
		`<w:style w:type="table" w:default="1" w:styleId="TableNormal"><w:name w:val="Normal Table"/><w:uiPriority w:val="99"/><w:semiHidden/><w:unhideWhenUsed/><w:tblPr><w:tblInd w:w="0" w:type="dxa"/><w:tblCellMar><w:top w:w="0" w:type="dxa"/><w:left w:w="108" w:type="dxa"/><w:bottom w:w="0" w:type="dxa"/><w:right w:w="108" w:type="dxa"/></w:tblCellMar></w:tblPr></w:style>` +
		`<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/><w:basedOn w:val="TableNormal"/><w:uiPriority w:val="59"/><w:pPr><w:spacing w:after="0" w:line="240" w:lineRule="auto"/></w:pPr><w:tblPr><w:tblBorders>` +
		`<w:top w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:left w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:bottom w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:right w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:insideH w:val="single" w:sz="4" w:space="0" w:color="auto"/><w:insideV w:val="single" w:sz="4" w:space="0" w:color="auto"/>` +
		`</w:tblBorders></w:tblPr></w:style>` +
		`<w:style w:type="character" w:default="1" w:styleId="DefaultParagraphFont"><w:name w:val="Default Paragraph Font"/><w:uiPriority w:val="1"/><w:semiHidden/><w:unhideWhenUsed/></w:style>` +
		`</w:styles>`

	documentPrefix = xmlHeader + `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><w:body>`
	documentSuffix = `</w:body></w:document>`
)

// A4；上下 1in、左右 1.25in。
var sectionProperties = fmt.Sprintf(`<w:sectPr><w:pgSz w:w="%d" w:h="%d"/>`+
	`<w:pgMar w:top="%d" w:right="%d" w:bottom="%d" w:left="%d" w:header="851" w:footer="992" w:gutter="0"/>`+
	`<w:cols w:space="425"/><w:docGrid w:type="lines" w:linePitch="312"/></w:sectPr>`,
	docxPageWidth, docxPageHeight, docxMarginTop, docxMarginSide, docxMarginTop, docxMarginSide)

// packageDocx 把正文渲染成 document.xml，和其余固定部件一起打成 zip。
func (d *docxBuilder) packageDocx(doc DeliveryDoc) ([]byte, error) {
	var body strings.Builder
	for _, e := range d.els {
		switch v := e.(type) {
		case *docxPara:
			body.WriteString(paraXML(*v))
		case *docxTable:
			body.WriteString(tableXML(*v))
		}
	}
	// 正文不能以表格结尾，也不能是空的：需要时补一个空段落。
	if n := len(d.els); n == 0 {
		body.WriteString("<w:p/>")
	} else if _, ok := d.els[n-1].(*docxTable); ok {
		body.WriteString("<w:p/>")
	}
	body.WriteString(sectionProperties)

	parts := []struct{ name, data string }{
		{"[Content_Types].xml", contentTypes},
		{"_rels/.rels", rootRels},
		{"docProps/core.xml", coreProps(doc)},
		{"docProps/app.xml", appProps},
		{"word/document.xml", documentPrefix + body.String() + documentSuffix},
		{"word/_rels/document.xml.rels", documentRels},
		{"word/styles.xml", stylesXML},
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, part := range parts {
		w, err := zw.Create(part.name)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write([]byte(part.data)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func coreProps(doc DeliveryDoc) string {
	stamp := doc.GeneratedAt.UTC()
	if doc.GeneratedAt.IsZero() {
		stamp = time.Now().UTC()
	}
	return xmlHeader + `<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:dcmitype="http://purl.org/dc/dcmitype/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">` +
		`<dc:title>` + xmlEscape(doc.Title) + `</dc:title><dc:creator>ARTEX</dc:creator><cp:lastModifiedBy>ARTEX</cp:lastModifiedBy>` +
		`<dcterms:created xsi:type="dcterms:W3CDTF">` + stamp.Format(time.RFC3339) + `</dcterms:created>` +
		`<dcterms:modified xsi:type="dcterms:W3CDTF">` + stamp.Format(time.RFC3339) + `</dcterms:modified></cp:coreProperties>`
}

// paraXML 渲染一个段落。pPr 里子元素的顺序按 schema 排：pStyle → keepNext → keepLines → pageBreakBefore → shd → spacing → ind → jc → outlineLvl。
func paraXML(p docxPara) string {
	var b strings.Builder
	b.WriteString("<w:p><w:pPr>")
	switch p.style {
	case "title":
		b.WriteString(`<w:spacing w:before="3600" w:after="360"/><w:jc w:val="center"/>`)
	case "h":
		level := min(p.level, 3)
		b.WriteString(`<w:pStyle w:val="Heading` + strconv.Itoa(level) + `"/><w:keepNext/>`)
		if p.pageBreak {
			b.WriteString("<w:pageBreakBefore/>")
		}
		b.WriteString(`<w:spacing w:before="280" w:after="140"/><w:outlineLvl w:val="` + strconv.Itoa(level-1) + `"/>`)
	case "label":
		b.WriteString(`<w:keepNext/><w:spacing w:before="200" w:after="60"/>`)
	case "p":
		b.WriteString(`<w:spacing w:after="80" w:line="360" w:lineRule="auto"/><w:ind w:firstLine="420"/>`)
	case "li":
		b.WriteString(`<w:spacing w:after="40" w:line="360" w:lineRule="auto"/><w:ind w:left="420" w:hanging="210"/>`)
	case "plain":
		b.WriteString(`<w:spacing w:after="80" w:line="360" w:lineRule="auto"/>`)
	case "caption":
		b.WriteString(`<w:spacing w:after="60"/>`)
	case "code":
		b.WriteString(`<w:keepLines/><w:shd w:val="clear" w:color="auto" w:fill="F5F5F5"/><w:spacing w:before="0" w:after="0" w:line="276" w:lineRule="auto"/><w:ind w:left="420"/>`)
	case "cell", "cellhead":
		if p.style == "cellhead" {
			b.WriteString("<w:keepNext/>")
		}
		b.WriteString(`<w:spacing w:before="0" w:after="0" w:line="276" w:lineRule="auto"/>`)
	}
	b.WriteString("</w:pPr>")
	for _, run := range p.runs {
		b.WriteString(runXML(run, p.style))
	}
	b.WriteString("</w:p>")
	return b.String()
}

// runXML 渲染一段文字。字号与字体跟着段落样式走：标签宋体、正文雅黑、代码 Consolas。
func runXML(r Run, style string) string {
	var b strings.Builder
	b.WriteString("<w:r><w:rPr>")
	switch {
	case r.Code:
		b.WriteString(fontMono)
	case style == "label":
		b.WriteString(fontSerif)
	default:
		b.WriteString(fontSans)
	}
	if r.Bold {
		b.WriteString("<w:b/><w:bCs/>")
	}
	if style == "caption" {
		b.WriteString(`<w:color w:val="666666"/>`)
	}
	size := docxSizeBody
	switch {
	case r.Code && style != "p" && style != "li" && style != "plain":
		size = docxSizeCode
	case r.Code:
		size = docxSizeInlineCode
	case style == "label":
		size = docxSizeLabel
	case style == "title":
		size = 32
	case style == "h":
		size = 26
	case style == "caption":
		size = 18
	case style == "cell" || style == "cellhead":
		size = 20
	}
	fmt.Fprintf(&b, `<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, size, size)
	b.WriteString("</w:rPr><w:t xml:space=\"preserve\">")
	if text := xmlEscape(r.Text); text != "" {
		b.WriteString(text)
	} else {
		b.WriteString(" ")
	}
	b.WriteString("</w:t></w:r>")
	return b.String()
}

func tableXML(t docxTable) string {
	var b strings.Builder
	b.WriteString("<w:tbl><w:tblPr><w:tblStyle w:val=\"TableGrid\"/><w:tblW w:w=\"" + strconv.Itoa(docxTextWidth) + "\" w:type=\"dxa\"/>" +
		`<w:tblLook w:val="04A0" w:firstRow="1" w:lastRow="0" w:firstColumn="0" w:lastColumn="0" w:noHBand="0" w:noVBand="1"/></w:tblPr><w:tblGrid>`)
	for _, width := range t.widths {
		fmt.Fprintf(&b, `<w:gridCol w:w="%d"/>`, width)
	}
	b.WriteString("</w:tblGrid>")
	for ri, row := range t.rows {
		b.WriteString("<w:tr>")
		if ri == 0 {
			b.WriteString("<w:trPr><w:cantSplit/><w:tblHeader/></w:trPr>")
		}
		for ci, cell := range row {
			width := 0
			if ci < len(t.widths) {
				width = t.widths[ci]
			}
			fmt.Fprintf(&b, `<w:tc><w:tcPr><w:tcW w:w="%d" w:type="dxa"/></w:tcPr>`, width)
			runs := InlineRuns(cell)
			style := "cell"
			if ri == 0 {
				style = "cellhead"
				for i := range runs {
					runs[i].Bold = true
				}
			}
			b.WriteString(paraXML(docxPara{style: style, runs: runs}))
			b.WriteString("</w:tc>")
		}
		b.WriteString("</w:tr>")
	}
	b.WriteString("</w:tbl>")
	return b.String()
}

// xmlEscape 转义 XML 特殊字符；XML 1.0 不允许的控制字符换成问号，免得整份文件打不开。
func xmlEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '&':
			b.WriteString("&amp;")
		case '<':
			b.WriteString("&lt;")
		case '>':
			b.WriteString("&gt;")
		case '"':
			b.WriteString("&quot;")
		case '\'':
			b.WriteString("&apos;")
		default:
			if r < 0x20 && r != '\t' && r != '\n' && r != '\r' {
				b.WriteByte('?')
			} else {
				b.WriteRune(r)
			}
		}
	}
	return b.String()
}
