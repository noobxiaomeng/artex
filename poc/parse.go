package poc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// PoC 导入的解析：把上传或目录里的素材翻成 Input。
//
// 按内容识别格式（扩展名只作提示，.yaml 里装着 JSON 的照样按 JSON 导）：
//  1. nuclei / afrog / xray 模板（YAML）——抽元数据，正文存模板原文（Agent 要照着改请求）；
//  2. 通用 YAML / JSON：单个对象、对象数组、或 {pocs: [...]} 包一层——按常见字段名映射；
//  3. Markdown（可带 YAML frontmatter）——标题、正文、CVE；
//  4. 其它文本 / 脚本——文件名当标题、全文当正文，抽 CVE、按关键词猜漏洞类型。
//
// 身份（Input.Key）按素材里最稳定的东西来定，重复导入才不会越导越多：
//   - 模板带 id 的：<来源>:<id>，上游改了模板再导入会更新同一条；
//   - 目录导入的文件（单条目、没有模板 id）：<根目录>/<相对路径> 的指纹，改过的笔记更新而不是新增；
//   - 上传的文件、条目数组里的每一项：内容或「名称 + 正文」的指纹。
//
// 一份素材解析失败只报这一份的错，由调用方跳过，不中断整批。

// ParseResult 是一份素材解析出来的条目。
type ParseResult struct {
	Format string // nuclei / afrog / xray / yaml / json / markdown / text
	Inputs []Input
}

// ParseUpload 解析浏览器上传的一份文件，filename 只用它的文件名。没有模板 id 的素材按内容指纹当身份：
// 改了内容再传就是另一条。
func ParseUpload(filename string, raw []byte) (ParseResult, error) {
	return parse(filepath.Base(filename), raw, "")
}

// ParseDirFile 解析目录导入里的一份文件，rel 是相对导入根目录 root 的路径。没有模板 id 的单条目素材
// 按路径当身份：同一路径再次导入更新同一条，改过的笔记不会变成两条。
func ParseDirFile(root, rel string, raw []byte) (ParseResult, error) {
	return parse(rel, raw, root)
}

func parse(name string, raw []byte, root string) (ParseResult, error) {
	if len(raw) == 0 {
		return ParseResult{}, errors.New("空文件")
	}
	if len(raw) > MaxContentBytes {
		return ParseResult{}, fmt.Errorf("文件超过 %d 字节", MaxContentBytes)
	}
	text, err := decodeText(raw)
	if err != nil {
		return ParseResult{}, err
	}
	trimmed := strings.TrimLeft(text, " \t\r\n")
	if trimmed == "" {
		return ParseResult{}, errors.New("空文件")
	}
	res, err := parseContent(strings.ToLower(filepath.Ext(name)), trimmed, text, titleFromFilename(name))
	if err != nil {
		return res, err
	}
	if root != "" && len(res.Inputs) == 1 && derivedKey(res.Inputs[0].Key) {
		res.Inputs[0].Key = pathKey(root, name)
	}
	return res, nil
}

func parseContent(ext, trimmed, text, fallback string) (ParseResult, error) {
	// JSON 优先：扩展名是 .json，或者内容一看就是 JSON。
	if ext == ".json" || (trimmed[0] == '{' || trimmed[0] == '[') && !strings.HasPrefix(trimmed, "id:") && json.Valid([]byte(trimmed)) {
		return parseJSON([]byte(trimmed), fallback)
	}
	isYAMLName := ext == ".yaml" || ext == ".yml"
	// 以 --- 开头的多半是带 frontmatter 的笔记；只有扩展名说明它是 YAML 时才按 YAML 读。
	if ext == ".md" || ext == ".markdown" || strings.HasPrefix(trimmed, "# ") || !isYAMLName && hasFrontmatter(trimmed) {
		return ParseResult{Format: "markdown", Inputs: []Input{markdownInput(text, fallback)}}, nil
	}
	if isYAMLName || strings.HasPrefix(trimmed, "id:") || strings.HasPrefix(trimmed, "info:") || strings.HasPrefix(trimmed, "name:") || strings.HasPrefix(trimmed, "---") {
		res, err := parseYAML(text, fallback)
		// YAML 解析失败（半截模板、存成 .yaml 的抓包）不丢素材，当文本留着。
		if err == nil {
			return res, nil
		}
	}
	return ParseResult{Format: "text", Inputs: []Input{textInput(text, fallback)}}, nil
}

// ---- 身份 ----

// derivedKey：Key 是不是按内容 / 名称推导出来的指纹（而不是模板 id 这类上游给的身份）。
func derivedKey(key string) bool {
	_, sum, ok := strings.Cut(key, ":")
	if !ok || len(sum) != len(hashOf("")) {
		return false
	}
	for _, c := range sum {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func fileKey(text string) string { return "file:" + hashOf(text) }

// pathKey 是目录导入里没有模板 id 的单条目素材的身份：根目录加相对路径的指纹。
// Windows 的路径不分大小写，同一个文件换个大小写写出来（请求里的路径是手输的）必须是同一条。
func pathKey(root, rel string) string {
	full := filepath.ToSlash(filepath.Clean(root)) + "/" + path.Clean(filepath.ToSlash(rel))
	if runtime.GOOS == "windows" {
		full = strings.ToLower(full)
	}
	return "path:" + hashOf(full)
}

// categoryForImport：severity 是 info 的算信息收集，其余一律算验证——导入时分不出利用类，
// 那只能由人标注。
func categoryForImport(severity string) string {
	if severity == "info" {
		return CategoryRecon
	}
	return CategoryVerify
}

// ---- YAML：模板与通用结构 ----

var templateProtocols = []string{"http", "requests", "rules", "network", "dns", "tcp", "headless", "file", "javascript", "code", "ssl", "websocket"}

// yamlDoc 是 YAML 流里的一份文档。一个文件可以装多份（用 --- 隔开，xray 的收藏里有这种写法）。
type yamlDoc struct {
	node *yaml.Node // 文档的根节点（映射 / 序列 / 标量）
	line int        // 根节点在原文里的行号（从 1 数）
	text string     // 这份文档在原文里对应的那一段
}

// wrapperKeys：通用结构里常见的「外面包一层」的键名。
var wrapperKeys = []string{"pocs", "items", "data", "results"}

func parseYAML(text, fallback string) (ParseResult, error) {
	docs, err := yamlDocs(text)
	if err != nil {
		return ParseResult{}, err
	}
	var inputs []Input
	sources := map[string]bool{}
	structured := false
	for _, doc := range docs {
		var v any
		if err := doc.node.Decode(&v); err != nil {
			return ParseResult{}, err
		}
		v = normalizeTree(v)
		if m := asMap(v); m != nil && isTemplate(m) {
			in := templateInput(doc.text, m, fallback)
			sources[in.Source] = true
			inputs = append(inputs, in)
			structured = true
			continue
		}
		entries, err := genericEntries(v, fallback, doc.text, func(i int) string { return encodeNode(itemNode(doc.node, i)) })
		if err != nil {
			continue // 标量文档、空文档：跳过
		}
		inputs = append(inputs, entries...)
		structured = true
	}
	if !structured {
		return ParseResult{}, errors.New("YAML 里没有结构化条目")
	}
	format := "yaml"
	if len(sources) == 1 {
		for source := range sources {
			format = source
		}
	}
	return ParseResult{Format: format, Inputs: inputs}, nil
}

// yamlDocs 解出流里的每一份文档，并按根节点的行号把原文切开——正文要的是这一份自己的原文。
func yamlDocs(text string) ([]yamlDoc, error) {
	dec := yaml.NewDecoder(strings.NewReader(text))
	var docs []yamlDoc
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if node.Kind != 0 {
			docs = append(docs, yamlDoc{node: &node, line: node.Line})
		}
	}
	lines := strings.Split(text, "\n")
	for i := range docs {
		// 第一份文档从文件开头算起；根节点落在文档起始符（---）上时，起始符不算正文。
		from := 1
		if i > 0 {
			from = docs[i].line
		}
		if from-1 < len(lines) && strings.TrimRight(lines[from-1], " \t\r") == "---" {
			from++
		}
		end := len(lines) + 1
		if i+1 < len(docs) {
			end = docs[i+1].line
		}
		docs[i].text = sliceLines(lines, from, end)
	}
	return docs, nil
}

// sliceLines 取原文第 from 行到第 to 行之前（行号从 1 数）的那一段。
func sliceLines(lines []string, from, to int) string {
	if from < 1 {
		from = 1
	}
	if to > len(lines)+1 {
		to = len(lines) + 1
	}
	if to <= from {
		return ""
	}
	text := strings.Join(lines[from-1:to-1], "\n")
	// 下一份文档的起始符落在这一份的尾巴上，去掉。
	if trimmed := strings.TrimRight(text, " \t\r"); strings.HasSuffix(trimmed, "\n---") {
		text = strings.TrimRight(strings.TrimSuffix(trimmed, "---"), "\r\n") + "\n"
	}
	if text != "" && !strings.HasSuffix(text, "\n") {
		text += "\n"
	}
	return text
}

func encodeNode(n *yaml.Node) string {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	_ = enc.Encode(n)
	_ = enc.Close()
	return buf.String()
}

// itemNode 给出条目序列里第 i 个元素的节点：文档根节点是序列就在里面取，是映射就在它包了一层的
// 那个数组里取。都找不到回空串，正文改由 JSON 序列化兜底。
func itemNode(root *yaml.Node, i int) *yaml.Node {
	seq := root
	// Decoder 返回 DocumentNode；先解到真正的映射 / 序列，不能在这里恒回空标量。
	if root != nil && root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		seq = root.Content[0]
	}
	if seq != nil && seq.Kind == yaml.MappingNode {
		mapping := seq.Content
		seq = nil
		for k := 0; k+1 < len(mapping); k += 2 {
			if slices.Contains(wrapperKeys, normalizeKey(mapping[k].Value)) && mapping[k+1].Kind == yaml.SequenceNode {
				seq = mapping[k+1]
				break
			}
		}
	}
	if seq == nil || seq.Kind != yaml.SequenceNode || i >= len(seq.Content) {
		return &yaml.Node{Kind: yaml.ScalarNode, Value: ""}
	}
	return seq.Content[i]
}

// isTemplate：像一份能跑的 PoC 模板——nuclei（id + info + 协议段）、afrog（id + info + rules）、
// xray（name + detail + rules）。
func isTemplate(m map[string]any) bool {
	if strings.TrimSpace(stringify(m["id"])) == "" && strings.TrimSpace(stringify(m["name"])) == "" {
		return false
	}
	_, hasInfo := m["info"]
	_, hasDetail := m["detail"]
	if !hasInfo && !hasDetail {
		return false
	}
	for _, k := range templateProtocols {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

// templateInput 把整份模板原文当正文，元数据从各家格式的包装里取：
//
//	nuclei：info.name / severity / tags / reference + classification.cve-id
//	afrog： info.name / severity / tags / reference
//	xray：  name + detail.vulnerability.level + detail.links
func templateInput(raw string, m map[string]any, fallback string) Input {
	info, detail := asMap(m["info"]), asMap(m["detail"])
	vulnMeta, class := asMap(detail["vulnerability"]), asMap(info["classification"])
	id := strings.TrimSpace(stringify(m["id"]))
	name := pickString(info, "name", "title")
	if name == "" {
		name = pickString(m, "name", "title")
	}
	if name == "" {
		name = id
	}
	if name == "" {
		name = fallback
	}
	severity := pickString(info, "severity")
	if severity == "" {
		severity = pickString(vulnMeta, "level", "severity", "risk")
	}
	if severity == "" {
		severity = pickString(detail, "level", "severity", "risk")
	}
	tags := pickStrings(info, "tags", "tag")
	desc := pickString(info, "description", "details")
	if desc == "" {
		desc = pickString(detail, "description", "summary")
	}
	if desc == "" {
		desc = pickString(vulnMeta, "description", "summary")
	}
	refs := pickStrings(info, "reference", "references", "refs")
	if len(refs) == 0 {
		refs = pickStrings(detail, "links", "reference", "references", "urls")
	}
	if len(refs) == 0 {
		refs = pickStrings(vulnMeta, "links", "reference", "references", "urls")
	}
	cves := pickStrings(info, "cve-id", "cveid", "cve", "cves")
	if len(cves) == 0 {
		cves = pickStrings(class, "cve-id", "cveid", "cve", "cves")
	}
	if len(cves) == 0 {
		cves = ExtractCVEs(name, strings.Join(tags, " "), id, raw)
	}
	if len(refs) == 0 {
		for _, c := range cves {
			refs = append(refs, "https://nvd.nist.gov/vuln/detail/"+strings.ToUpper(c))
		}
	}
	cwes := pickStrings(class, "cwe-id", "cweid", "cwe", "cwes")
	// 类型按可靠程度逐层定：名字（连模板 id）→ tags → CWE 编号 → 描述与正文。
	vuln := inferVulnTypeTiers(name+" "+id, tags, cwes, desc+"\n"+raw)

	source := "nuclei"
	switch {
	case detail != nil:
		source = "xray"
	case m["rules"] != nil:
		source = "afrog"
	}
	key := source + ":" + hashOf(raw)
	if id != "" {
		key = source + ":" + strings.ToLower(id)
	}
	return Input{
		Key:         key,
		Name:        name,
		CVE:         cves,
		Product:     productOf(pickString(class, "cpe", "product", "vendor")),
		VulnType:    vuln,
		Severity:    severity,
		Tags:        tags,
		Description: desc,
		Content:     raw,
		Refs:        refs,
		Source:      source,
		Category:    categoryForImport(severity),
	}
}

// productOf：分类里给的常是完整的 cpe:2.3:<类>:<厂商>:<产品>:<版本>:…，取「产品」那一段——第 5 段，不是厂商。
// 产品段是通配符的当作没写；不是 cpe 的写法、或者残缺得连产品段都没有的，原样留着。
func productOf(cpe string) string {
	if strings.HasPrefix(cpe, "cpe:") {
		if parts := strings.Split(cpe, ":"); len(parts) >= 5 {
			if parts[4] == "*" {
				return ""
			}
			return parts[4]
		}
	}
	return cpe
}

// ---- 通用结构：单个对象 / 对象数组 / {pocs|items|data|results: [...]} ----

// genericEntries 把通用结构翻成条目。whole 是这份文档的原文（单个对象没写 content 时当正文）；
// elementText 给出数组里第 i 个元素自己的原文（YAML 用节点重新编码），给不出就按 JSON 重新序列化。
func genericEntries(v any, fallback, whole string, elementText func(i int) string) ([]Input, error) {
	// 只有包了一层的对象在这里展开；单个对象仍保留整份文档原文。
	_, isWrapper := v.(map[string]any)
	if isWrapper && elementText == nil {
		elementText = func(int) string { return "" }
	}
	var items []any
	switch t := v.(type) {
	case map[string]any:
		for _, k := range wrapperKeys {
			if arr, ok := t[k].([]any); ok && len(arr) > 0 {
				items = arr
				break
			}
		}
		if items == nil {
			return []Input{genericInput(t, fallback, whole)}, nil
		}
	case []any:
		items = t
	default:
		return nil, errors.New("顶层既不是对象也不是数组")
	}
	out := []Input{}
	for i, e := range items {
		m := asMap(e)
		if m == nil {
			continue
		}
		raw := ""
		if elementText != nil {
			raw = elementText(i)
		}
		if strings.TrimSpace(raw) == "" {
			raw = marshalElement(items, i)
		}
		out = append(out, genericInput(m, fallback, raw))
	}
	if len(out) == 0 {
		return nil, errors.New("数组里没有对象条目")
	}
	return out, nil
}

// marshalElement 把数组里第 i 个元素按 JSON 重新序列化出来当正文。
func marshalElement(items []any, i int) string {
	if i >= len(items) {
		return ""
	}
	b, err := json.MarshalIndent(items[i], "", "  ")
	if err != nil {
		return ""
	}
	return string(b)
}

// genericInput 按常见字段名映射一个松散的对象。正文只认 content / poc 两个字段；没写就拿 raw——整份文档
// 或数组里这一项的原文——不挑单个字段当正文，免得对象里别的字段被悄悄丢掉。
func genericInput(m map[string]any, fallback, raw string) Input {
	// 很多 PoC 集合把元数据包在一层里：nuclei / afrog 在 info.*，xray 在 detail.* / detail.vulnerability.*。
	info, detail := asMap(m["info"]), asMap(m["detail"])
	vulnMeta, class := asMap(detail["vulnerability"]), asMap(info["classification"])
	name := pickString(m, "name", "title")
	if name == "" {
		name = pickString(info, "name", "title")
	}
	if name == "" {
		name = pickString(m, "id")
	}
	if name == "" {
		name = fallback
	}
	content := pickRaw(m, "content", "poc")
	if content == "" {
		content = raw
	}
	desc := pickString(m, "description", "summary", "details", "overview")
	if desc == "" {
		desc = pickString(info, "description", "details", "summary")
	}
	if desc == "" {
		desc = pickString(detail, "description", "summary")
	}
	if desc == "" {
		desc = pickString(vulnMeta, "description", "summary")
	}
	tags := pickStrings(m, "tags", "tag", "keywords")
	if len(tags) == 0 {
		tags = pickStrings(info, "tags", "tag")
	}
	vuln := pickString(m, "vuln_type", "vulntype", "vulnerability_type", "type", "category", "vulnclass", "class")
	if vuln == "" {
		vuln = inferVulnType(name, desc, strings.Join(tags, " "), content)
	}
	cves := pickStrings(m, "cve", "cves", "cve_id", "cveid", "cve-id", "cvelist")
	if len(cves) == 0 {
		cves = pickStrings(info, "cve-id", "cveid", "cve")
	}
	if len(cves) == 0 {
		cves = pickStrings(class, "cve-id", "cveid", "cve")
	}
	if len(cves) == 0 {
		cves = ExtractCVEs(name, desc, content)
	}
	product := pickString(m, "product", "app", "affected", "vendor")
	if product == "" {
		product = pickString(class, "cpe", "product", "vendor")
	}
	severity := pickString(m, "severity", "risk", "level")
	if severity == "" {
		severity = pickString(info, "severity", "risk", "level")
	}
	if severity == "" {
		severity = pickString(vulnMeta, "level", "severity", "risk")
	}
	if severity == "" {
		severity = pickString(detail, "level", "severity", "risk")
	}
	refs := pickStrings(m, "refs", "references", "reference", "urls", "links", "url")
	if len(refs) == 0 {
		refs = pickStrings(info, "reference", "references", "refs", "links")
	}
	if len(refs) == 0 {
		refs = pickStrings(detail, "links", "reference", "references", "urls")
	}
	if len(refs) == 0 {
		refs = pickStrings(vulnMeta, "links", "reference", "references", "urls")
	}
	return Input{
		Key:         ManualKey(name, content),
		Name:        name,
		CVE:         cves,
		Product:     productOf(product),
		VulnType:    vuln,
		Severity:    severity,
		Tags:        tags,
		Description: desc,
		Content:     content,
		Refs:        refs,
		Source:      pickString(m, "source", "origin"),
		Category:    categoryForImport(severity),
	}
}

// ---- JSON ----

func parseJSON(raw []byte, fallback string) (ParseResult, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return ParseResult{}, err
	}
	entries, err := genericEntries(normalizeTree(v), fallback, string(raw), nil)
	if err != nil {
		return ParseResult{}, err
	}
	return ParseResult{Format: "json", Inputs: entries}, nil
}

// ---- Markdown ----

func markdownInput(text, fallback string) Input {
	meta := map[string]any{}
	body := text
	if front, rest, ok := splitFrontmatter(text); ok {
		var decoded any
		if err := yaml.Unmarshal([]byte(front), &decoded); err == nil {
			meta = asMap(normalizeTree(decoded))
		}
		body = rest
	}
	name := pickString(meta, "name", "title")
	if name == "" {
		for _, line := range strings.Split(body, "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, "# ") {
				name = strings.TrimSpace(strings.TrimPrefix(line, "# "))
				break
			}
		}
	}
	if name == "" {
		name = fallback
	}
	cves := pickStrings(meta, "cve", "cves", "cve_id", "cveid")
	if len(cves) == 0 {
		cves = ExtractCVEs(name, body)
	}
	tags := pickStrings(meta, "tags", "tag")
	vuln := pickString(meta, "vuln_type", "vulnerability_type", "type")
	if vuln == "" {
		vuln = inferVulnType(name, strings.Join(tags, " "), body)
	}
	severity := pickString(meta, "severity", "risk")
	if strings.TrimSpace(body) == "" {
		body = text
	}
	return Input{
		Key:         fileKey(text),
		Name:        name,
		CVE:         cves,
		Product:     pickString(meta, "product", "app", "affected"),
		VulnType:    vuln,
		Severity:    severity,
		Tags:        tags,
		Description: pickString(meta, "description", "summary"),
		Content:     body,
		Refs:        pickStrings(meta, "refs", "references", "reference"),
		Source:      "markdown",
		Category:    categoryForImport(severity),
	}
}

// splitFrontmatter 把开头的 YAML frontmatter（--- … ---）和正文分开；第一行不是 --- 就没有。
func splitFrontmatter(text string) (front, rest string, ok bool) {
	lines := strings.Split(text, "\n")
	if strings.TrimRight(lines[0], " \t\r") != "---" {
		return "", text, false
	}
	for i := 1; i < len(lines); i++ {
		switch strings.TrimRight(lines[i], " \t\r") {
		case "---", "...":
			return strings.Join(lines[1:i], "\n"), strings.TrimLeft(strings.Join(lines[i+1:], "\n"), "\r\n"), true
		}
	}
	return "", text, false
}

func hasFrontmatter(trimmed string) bool {
	_, _, ok := splitFrontmatter(trimmed)
	return ok
}

// ---- 文本 / 脚本 ----

func textInput(text, fallback string) Input {
	return Input{
		Key:      fileKey(text),
		Name:     fallback,
		CVE:      ExtractCVEs(fallback, text),
		VulnType: inferVulnType(fallback, text),
		Content:  text,
		Source:   "text",
		Category: categoryForImport(""),
	}
}
