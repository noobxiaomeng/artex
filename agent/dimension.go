package agent

import (
	"strings"
	"unicode"
)

// 探索维度：asset × dimension 覆盖率矩阵的列，也是终态反思给意图归的类。
// 我方的意图只有一段 summary、没有显式的维度字段，所以按摘要里的关键词推断。
const (
	DimAuthz      = "authz"
	DimInjection  = "injection"
	DimRCE        = "rce"
	DimUpload     = "upload"
	DimSSRF       = "ssrf"
	DimDataExport = "data-export"
	DimPayment    = "payment"
	DimCredReuse  = "cred-reuse"
	DimPrivesc    = "privesc"
	DimLateral    = "lateral"
	DimRecon      = "recon"
	// DimOther 是「推不出维度」的那一列：照常计数，但不进缺口排名——
	// 没法给「不知道是什么」的方向派活。
	DimOther = "other"
)

type dimension struct {
	id     string
	label  string
	weight float64 // 缺口排名里的维度权重：越接近业务核心的维度，未测的格子越该先补
}

// dimensionOrder 是展示顺序（越权在前、侦察在后），与推断优先级无关。
var dimensionOrder = []dimension{
	{id: DimAuthz, label: "越权", weight: 3},
	{id: DimInjection, label: "注入", weight: 3},
	{id: DimRCE, label: "命令执行", weight: 3},
	{id: DimUpload, label: "文件上传", weight: 2},
	{id: DimSSRF, label: "SSRF", weight: 2},
	{id: DimDataExport, label: "数据导出", weight: 2},
	{id: DimPayment, label: "支付", weight: 2},
	{id: DimCredReuse, label: "凭据复用", weight: 2},
	{id: DimPrivesc, label: "提权", weight: 1},
	{id: DimLateral, label: "横向", weight: 1},
	{id: DimRecon, label: "侦察", weight: 1},
	{id: DimOther, label: "未分类", weight: 0},
}

// inferRule 是一条推断规则。规则之间按优先级从高到低排，第一条命中的说了算：
// 一句话同时像「取数」和「越权」时算更具体的那一类（「导出接口未授权读」是数据导出）。
// 中文关键词按子串匹配；英文关键词是整词匹配（见 asciiTokens），免得 source 里的 rce、
// mysql 里的 sql 被当成关键词。
type inferRule struct {
	dim   string
	zh    []string
	ascii []string
}

var inferRules = []inferRule{
	{dim: DimPayment, zh: []string{"支付", "改价", "结算", "资金", "退款", "订单状态", "下单"}, ascii: []string{"payment", "checkout"}},
	{
		dim:   DimCredReuse,
		zh:    []string{"凭据", "口令", "密码复用", "撞库"},
		ascii: []string{"cred-reuse", "credential", "credentials", "ak/sk", "accesskey"},
	},
	{dim: DimPrivesc, zh: []string{"提权", "权限提升"}, ascii: []string{"privesc", "sudo", "suid"}},
	{dim: DimLateral, zh: []string{"横向", "跳板"}, ascii: []string{"lateral", "pivot"}},
	{dim: DimUpload, zh: []string{"上传", "文件包含", "解析漏洞"}, ascii: []string{"upload"}},
	{
		dim:   DimRCE,
		zh:    []string{"命令执行", "代码执行", "远程执行", "反序列化", "模板注入", "表达式注入", "getshell", "webshell"},
		ascii: []string{"rce", "ssti", "jndi"},
	},
	{dim: DimSSRF, zh: []string{"服务端请求伪造", "回连", "元数据"}, ascii: []string{"ssrf"}},
	{dim: DimInjection, zh: []string{"注入", "跨站"}, ascii: []string{"sql", "sqli", "sqlmap", "xss", "injection"}},
	{dim: DimDataExport, zh: []string{"取数", "导出", "批量数据", "信息泄露", "敏感信息"}, ascii: []string{"export", "dump"}},
	{dim: DimAuthz, zh: []string{"越权", "权限绕过", "未授权", "鉴权"}, ascii: []string{"idor", "bola", "authz"}},
	{
		dim:   DimRecon,
		zh:    []string{"侦察", "枚举", "扫描", "指纹", "目录", "子域", "端口", "信息收集", "资产测绘"},
		ascii: []string{"recon", "reconnaissance", "nmap", "ffuf", "dirsearch", "subfinder"},
	},
}

// dimensionAliases 是显式维度值的同义写法。
var dimensionAliases = map[string]string{
	"recon": DimRecon, "reconnaissance": DimRecon, "侦察": DimRecon, "信息收集": DimRecon,
	"authz": DimAuthz, "authorization": DimAuthz, "idor": DimAuthz, "越权": DimAuthz, "权限": DimAuthz,
	"injection": DimInjection, "sqli": DimInjection, "xss": DimInjection, "注入": DimInjection,
	"upload": DimUpload, "上传": DimUpload, "文件上传": DimUpload,
	"ssrf": DimSSRF,
	"rce":  DimRCE, "command": DimRCE, "exec": DimRCE, "命令执行": DimRCE, "代码执行": DimRCE,
	"cred-reuse": DimCredReuse, "cred": DimCredReuse, "credential": DimCredReuse, "凭据": DimCredReuse, "口令": DimCredReuse,
	"data-export": DimDataExport, "data": DimDataExport, "export": DimDataExport, "取数": DimDataExport, "数据导出": DimDataExport,
	"payment": DimPayment, "pay": DimPayment, "支付": DimPayment, "资金": DimPayment,
	"privesc": DimPrivesc, "privilege": DimPrivesc, "提权": DimPrivesc,
	"lateral": DimLateral, "横向": DimLateral,
	"other": DimOther, "": "",
}

// asciiTokens 把文本切成小写的英文词（字母、数字、- 与 / 连成的串），用于整词匹配关键词。
func asciiTokens(text string) map[string]bool {
	tokens := map[string]bool{}
	start := -1
	flush := func(end int) {
		if start >= 0 {
			tokens[text[start:end]] = true
			start = -1
		}
	}
	for i, r := range text {
		isWordChar := r < unicode.MaxASCII && (r == '-' || r == '/' || unicode.IsLetter(r) || unicode.IsDigit(r))
		if isWordChar {
			if start < 0 {
				start = i
			}
			continue
		}
		flush(i)
	}
	flush(len(text))
	return tokens
}

func inferDimension(text string) string {
	low := strings.ToLower(text)
	var tokens map[string]bool
	for _, rule := range inferRules {
		matched := false
		for _, kw := range rule.zh {
			if strings.Contains(low, kw) {
				matched = true
				break
			}
		}
		if !matched {
			if tokens == nil {
				tokens = asciiTokens(low)
			}
			for _, kw := range rule.ascii {
				if tokens[kw] {
					matched = true
					break
				}
			}
		}
		if matched {
			return rule.dim
		}
	}
	return ""
}

// normalizeDimension 把显式给的维度值归到固定维度：先认别名，再认「authz/登录后越权」
// 这类复合写法里的第一个可识别部分，最后按关键词推断；都不行回空串。
func normalizeDimension(explicit string) string {
	s := strings.ToLower(strings.TrimSpace(explicit))
	isSeparator := func(r rune) bool { return r == '/' || r == ',' || r == '|' || r == ' ' }
	for _, part := range strings.FieldsFunc(s, isSeparator) {
		if d := dimensionAliases[part]; d != "" {
			return d
		}
	}
	return inferDimension(s)
}

// IntentDimension returns an intent's dimension: an explicit value wins, otherwise
// the summary is classified by keyword; "" means it could not be told.
func IntentDimension(explicit, summary string) string {
	if d := normalizeDimension(explicit); d != "" {
		return d
	}
	return inferDimension(summary)
}

// DimensionLabel is the Chinese label of a dimension ("" for an unknown id).
func DimensionLabel(id string) string {
	for _, d := range dimensionOrder {
		if d.id == id {
			return d.label
		}
	}
	return ""
}

// DimensionWeight is the dimension's weight in the coverage gap ranking.
func DimensionWeight(id string) float64 {
	for _, d := range dimensionOrder {
		if d.id == id {
			return d.weight
		}
	}
	return 0
}

// DimensionOrder lists the dimension ids in display order (未分类 last).
func DimensionOrder() []string {
	out := make([]string, 0, len(dimensionOrder))
	for _, d := range dimensionOrder {
		out = append(out, d.id)
	}
	return out
}

// DimensionIndex is the dimension's position in DimensionOrder.
func DimensionIndex(id string) (int, bool) {
	for i, d := range dimensionOrder {
		if d.id == id {
			return i, true
		}
	}
	return 0, false
}

// DimensionInfo is one entry of the dimension catalog shown in the UI.
type DimensionInfo struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Active bool   `json:"active"` // 可派活的维度（未分类不算）
}

// DimensionCatalog lists the dimensions with their labels, in display order.
func DimensionCatalog() []DimensionInfo {
	out := make([]DimensionInfo, 0, len(dimensionOrder))
	for _, d := range dimensionOrder {
		out = append(out, DimensionInfo{ID: d.id, Label: d.label, Active: d.weight > 0})
	}
	return out
}

// IsCoverageDimension reports whether a dimension is one an intent can be
// dispatched for (the fixed eleven; "" and 未分类 are not).
func IsCoverageDimension(id string) bool {
	i, ok := DimensionIndex(id)
	return ok && dimensionOrder[i].weight > 0
}
