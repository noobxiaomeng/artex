// Package vulnintel 是漏洞情报的领域层：NVD / CISA KEV / EPSS 的解析与归一、版本比较、产品键、时间窗。
//
// 纯函数，不碰库、不碰 HTTP。喂进来的响应体是不可信数据：字段逐个限长（nvd.go），链接只收 http / https，
// 编号不合法的条目整个丢掉。
package vulnintel

import (
	"regexp"
	"strconv"
	"strings"
)

// Tri 是版本判定的三态：命中 / 不命中 / 判不出（约束的写法认不出，或版本本身比不了）。
type Tri string

const (
	TriYes     Tri = "yes"
	TriNo      Tri = "no"
	TriUnknown Tri = "unknown"
)

// Rule 是一条版本约束。Op：
//
//	any     不限版本
//	exact   Version
//	range   Start（含 / 不含）到 End（含 / 不含），哪头没写就是不设界
//	unknown 写法判不出，原文留在 Raw
//
// Affected=false 是「明确不受影响」的版本：EvalRules 里它优先于受影响的约束。
type Rule struct {
	Affected  bool   `json:"affected,omitempty"`
	Op        string `json:"op"`
	Version   string `json:"version,omitempty"`
	Start     string `json:"start,omitempty"`
	End       string `json:"end,omitempty"`
	StartIncl bool   `json:"start_incl,omitempty"`
	EndIncl   bool   `json:"end_incl,omitempty"`
	Raw       string `json:"raw,omitempty"`
}

var versionSegRE = regexp.MustCompile(`^(\d+)([A-Za-z0-9.\-]*)$`)

type versionSeg struct {
	num    int
	suffix string
}

// parseVersion 把 "8.0.0-beta1" 拆成数段：每段一个数字加可选的字母后缀。开头不是数字的（abc、v1.0、空串）、
// 或有一段拆不出的（8.x），整份都算比不了。
func parseVersion(s string) ([]versionSeg, bool) {
	if s == "" || s[0] < '0' || s[0] > '9' {
		return nil, false
	}
	parts := strings.Split(s, ".")
	segs := make([]versionSeg, 0, len(parts))
	for _, p := range parts {
		m := versionSegRE.FindStringSubmatch(p)
		if m == nil {
			return nil, false
		}
		n, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, false
		}
		segs = append(segs, versionSeg{num: n, suffix: m[2]})
	}
	return segs, true
}

func compareSegs(a, b versionSeg) int {
	if a.num != b.num {
		if a.num < b.num {
			return -1
		}
		return 1
	}
	switch {
	case a.suffix == b.suffix:
		return 0
	case a.suffix == "": // 正式版大于预发布 / 补丁版
		return 1
	case b.suffix == "":
		return -1
	}
	return strings.Compare(a.suffix, b.suffix)
}

// CompareVersions 按数字段比较两个版本：段数不同补零（8.3 = 8.3.0）；带字母后缀的段先比数字再比后缀，
// 预发布小于正式版（8.0.0-beta1 < 8.0.0）。开头不是数字的（abc、v1.0、空串）比不了，返回 ok=false；
// 两边都空算相同。
func CompareVersions(a, b string) (int, bool) {
	sa, oka := parseVersion(a)
	sb, okb := parseVersion(b)
	if !oka || !okb {
		return 0, a == "" && b == ""
	}
	for i := range max(len(sa), len(sb)) {
		var x, y versionSeg
		if i < len(sa) {
			x = sa[i]
		}
		if i < len(sb) {
			y = sb[i]
		}
		if cmp := compareSegs(x, y); cmp != 0 {
			return cmp, true
		}
	}
	return 0, true
}

var versionOfRE = regexp.MustCompile(`(^|[^0-9.])(v?)(\d+\.\d+(?:\.\d+)*[A-Za-z0-9]*(?:-[A-Za-z0-9.]+)?)`)

// VersionOf 从指纹文字里取版本号："Tomcat 8.5.38"、"nginx/1.25.3"、"Apache-HTTPD/2.4.49 (Ubuntu)"、
// "Grafana 8.0.0-beta1"、"OpenSSL/1.1.1k"。至少要有一段点号分开的数字，光一个数字（Windows Server 2019）
// 不算；取第一个。
func VersionOf(s string) string {
	m := versionOfRE.FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return strings.TrimRight(m[3], ".-")
}

var affectedClauseRE = regexp.MustCompile(`^(>=|<=|>|<|=|==|≥|≤)\s*(.+)$`)

// parseClause 拆一个子句的比较符与版本号；不带比较符的光秃秃的版本号算精确（=）。版本号比不了的子句不算。
func parseClause(clause string) (op, version string, ok bool) {
	clause = strings.TrimSpace(clause)
	if clause == "" {
		return "", "", false
	}
	if m := affectedClauseRE.FindStringSubmatch(clause); m != nil {
		if _, comparable := parseVersion(strings.TrimSpace(m[2])); comparable {
			return m[1], strings.TrimSpace(m[2]), true
		}
		return "", "", false
	}
	if _, comparable := parseVersion(clause); comparable {
		return "=", clause, true
	}
	return "", "", false
}

// ParseAffectedVersion 把 CNA affected 里的版本串归一成约束：
//
//	">= 8.0.0, < 8.0.7"  → 一条区间（8.0.0 含、8.0.7 不含）
//	"= 8.3.0"、"8.0.0-beta1" → 精确
//	"*"、"all versions before 4.2.1" 这类 → 一条 unknown（原文留在 Raw）
//
// 空串没有约束（nil）。
func ParseAffectedVersion(s string) []Rule {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	unknown := []Rule{{Affected: true, Op: "unknown", Raw: s}}
	clauses := strings.Split(s, ",")
	var start, end, exact string
	var startIncl, endIncl bool
	for _, c := range clauses {
		op, version, ok := parseClause(c)
		if !ok {
			return unknown
		}
		switch op {
		case "=", "==":
			if len(clauses) != 1 {
				return unknown // 精确版本后面还跟着别的子句，拼不成一条约束
			}
			exact = version
		case ">=", "≥":
			start, startIncl = version, true
		case ">":
			start, startIncl = version, false
		case "<=", "≤":
			end, endIncl = version, true
		case "<":
			end, endIncl = version, false
		}
	}
	if exact != "" {
		return []Rule{{Affected: true, Op: "exact", Version: exact, Raw: s}}
	}
	if start == "" && end == "" {
		return unknown
	}
	return []Rule{{Affected: true, Op: "range", Start: start, StartIncl: startIncl, End: end, EndIncl: endIncl, Raw: s}}
}

// EvalRules 判一个版本落不落在这组约束的受影响范围里：受影响的约束里有一条命中就算命中；都不命中、
// 但有判不出的（写法认不出、版本比不了）就是判不出；能判的都不命中才是不命中。明确不受影响的约束优先：
// 落在不受影响的版本上就是不命中。没有版本、或没有约束，判不出。
func EvalRules(version string, rules []Rule) Tri {
	if version == "" || len(rules) == 0 {
		return TriUnknown
	}
	outcome, unaffectedHit := TriNo, false
	for _, r := range rules {
		v := evalRule(version, r)
		if !r.Affected {
			unaffectedHit = unaffectedHit || v == TriYes
			continue
		}
		switch {
		case v == TriYes:
			outcome = TriYes
		case v == TriUnknown && outcome == TriNo:
			outcome = TriUnknown
		}
	}
	if unaffectedHit {
		return TriNo
	}
	return outcome
}

func evalRule(version string, r Rule) Tri {
	switch r.Op {
	case "any":
		return TriYes
	case "exact":
		cmp, ok := CompareVersions(version, r.Version)
		if !ok {
			return TriUnknown
		}
		if cmp == 0 {
			return TriYes
		}
		return TriNo
	case "range":
		return evalRange(version, r)
	}
	return TriUnknown
}

// evalRange：两头各比一次，比不了的（版本本身不是数字开头的）判不出；有一头越界就是不命中。
func evalRange(version string, r Rule) Tri {
	if r.Start != "" {
		cmp, ok := CompareVersions(version, r.Start)
		if !ok {
			return TriUnknown
		}
		if cmp < 0 || (cmp == 0 && !r.StartIncl) {
			return TriNo
		}
	}
	if r.End != "" {
		cmp, ok := CompareVersions(version, r.End)
		if !ok {
			return TriUnknown
		}
		if cmp > 0 || (cmp == 0 && !r.EndIncl) {
			return TriNo
		}
	}
	return TriYes
}

// EvalConstraints 判一个产品版本落不落在这条 CVE 的受影响范围里：只看产品对得上的约束（ProductMatches，按产品键
// 的词元子集判），每条按 EvalRules 判。口径与 EvalRules 一致，取最肯定的那个——有命中的就命中；对得上的约束里
// 都没有命中、但有判不出的，判不出；能判的都不命中才是不命中。一条约束都对不上、没有约束、没给版本，都判不出。
func EvalConstraints(productKey, version string, constraints []Constraint) Tri {
	verdict := Tri("")
	for _, c := range constraints {
		if !ProductMatches(ProductTokens(productKey), ProductTokens(c.ProductKey)) {
			continue
		}
		switch v := EvalRules(version, c.Rules); v {
		case TriYes:
			return TriYes
		case TriUnknown:
			verdict = TriUnknown
		case TriNo:
			if verdict == "" {
				verdict = TriNo
			}
		}
	}
	if verdict == "" {
		return TriUnknown
	}
	return verdict
}

// DescribeRules 把一组版本约束写成人能读的一行："9.0.0 ≤ x < 9.0.31"、"= 8.3.0"、"*"；写法认不出的给原文，
// 连原文都没有的写「判不出」。明确不受影响的约束前面带「不受影响: 」。多条之间用分号隔开；没有规则是空串。
func DescribeRules(rules []Rule) string {
	parts := make([]string, 0, len(rules))
	for _, r := range rules {
		s := describeRule(r)
		if !r.Affected {
			s = "不受影响: " + s
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, "；")
}

// describeRule 写一条约束；区间的两头按含不含写成 ≤ / <，哪头没写就是不设界。
func describeRule(r Rule) string {
	switch r.Op {
	case "any":
		return "*"
	case "exact":
		return "= " + r.Version
	case "range":
		s := ""
		if r.Start != "" {
			s += r.Start
			if r.StartIncl {
				s += " ≤"
			} else {
				s += " <"
			}
		}
		if s != "" {
			s += " "
		}
		s += "x"
		if r.End != "" {
			if r.EndIncl {
				s += " ≤ "
			} else {
				s += " < "
			}
			s += r.End
		}
		return s
	}
	if r.Raw != "" {
		return r.Raw
	}
	return "判不出"
}
