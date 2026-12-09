package vulnintel

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// 外部数据的字段上限：响应体是不可信的，每个字段逐个限长。
const (
	MaxSummaryRunes = 4000 // 描述
	MaxProductRunes = 100  // 厂商名 / 产品名（归一后的键）
	MaxRefs         = 20   // 参考链接
)

const (
	maxRefTags      = 5
	maxRefTagRunes  = 40
	maxURLRunes     = 2048
	maxCPERunes     = 500
	maxCWEs         = 16
	maxStatusRunes  = 32
	maxVectorRunes  = 128
	maxSeverityRuns = 16
	maxDateRunes    = 32
	maxKEVNameRunes = 300
	maxKEVActRunes  = 500
)

// Ref 是一条参考链接（只收 http / https）；Tags 是 NVD 给的标签（Vendor Advisory、Exploit…）。
type Ref struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags,omitempty"`
}

// Constraint 是「某个产品在这条 CVE 上的版本约束」。Source 是 nvd（configurations 里的 CPE 匹配，NVD 分析后
// 才有）或 cna（affected，CNA / ADP 给的，新披露的 CVE 通常只有这一份）；厂商与产品是归一后的键，CPEURI 是
// CPE 到产品为止的前五段（cna 的没有）。
type Constraint struct {
	Source     string `json:"source"`
	VendorKey  string `json:"vendor_key"`
	ProductKey string `json:"product_key"`
	CPEURI     string `json:"cpe_uri,omitempty"`
	Rules      []Rule `json:"rules"`
}

// Record 是归一后的一条 CVE（来自 NVD 的一页响应）。
type Record struct {
	ID                string
	Published         time.Time
	LastModified      time.Time
	Status            string
	Summary           string
	CVSS31Score       float64
	CVSS31Severity    string
	CVSS31Vector      string
	CVSS2Score        float64
	CVSS4Score        float64
	CWE               []string
	SSVCExploitation  string
	HasExploitRef     bool
	KEVAdded          string
	KEVDue            string
	KEVName           string
	KEVRequiredAction string
	Refs              []Ref
	Constraints       []Constraint
}

// Page 是 NVD 一页响应归一后的结果：Total 是检索条件下的总数（不是本页的条数），Count 是本页的原始条数
// （丢掉编号不合法的之前的数——翻页游标按它走），Records 是归一后留下的条目。
type Page struct {
	Total   int
	Count   int
	Records []Record
}

type nvdLang struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdCVSS struct {
	Type     string `json:"type"`
	CVSSData struct {
		Version      string  `json:"version"`
		VectorString string  `json:"vectorString"`
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
}

type nvdSSVC struct {
	SSVCData struct {
		Options []map[string]string `json:"options"`
	} `json:"ssvcData"`
}

type nvdMetrics struct {
	CVSSMetricV2  []nvdCVSS `json:"cvssMetricV2"`
	CVSSMetricV30 []nvdCVSS `json:"cvssMetricV30"`
	CVSSMetricV31 []nvdCVSS `json:"cvssMetricV31"`
	CVSSMetricV40 []nvdCVSS `json:"cvssMetricV40"`
	SSVCV2        []nvdSSVC `json:"ssvcV2"`
	SSVCV203      []nvdSSVC `json:"ssvcV203"`
}

// nvdVersion 是 affected 里的一条版本项：Version 可能是光秃秃的版本号（8.3.0、8.0.0-beta1）、带比较符的写法
// （">= 8.0.0, < 8.0.7"）、通配符，或者配合 LessThan / LessThanOrEqual 用——那时 "0" 表示不设下沿。
type nvdVersion struct {
	Version         string `json:"version"`
	Status          string `json:"status"`
	LessThan        string `json:"lessThan"`
	LessThanOrEqual string `json:"lessThanOrEqual"`
}

// nvdAffectedData 是 affected 的一条：传统软件有 vendor / product；包生态的只有 packageName 与 collectionURL。
type nvdAffectedData struct {
	Vendor        string       `json:"vendor"`
	Product       string       `json:"product"`
	PackageName   string       `json:"packageName"`
	CollectionURL string       `json:"collectionURL"`
	DefaultStatus string       `json:"defaultStatus"`
	Versions      []nvdVersion `json:"versions"`
}

type nvdAffected struct {
	AffectedData []nvdAffectedData `json:"affectedData"`
}

type nvdCPEMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

type nvdReference struct {
	URL  string   `json:"url"`
	Tags []string `json:"tags"`
}

type nvdCVE struct {
	ID           string     `json:"id"`
	Published    string     `json:"published"`
	LastModified string     `json:"lastModified"`
	VulnStatus   string     `json:"vulnStatus"`
	Descriptions []nvdLang  `json:"descriptions"`
	Metrics      nvdMetrics `json:"metrics"`
	Weaknesses   []struct {
		Description []nvdLang `json:"description"`
	} `json:"weaknesses"`
	Configurations []struct {
		Nodes []struct {
			CPEMatch []nvdCPEMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
	References            []nvdReference `json:"references"`
	Affected              []nvdAffected  `json:"affected"`
	CISAExploitAdd        string         `json:"cisaExploitAdd"`
	CISAActionDue         string         `json:"cisaActionDue"`
	CISAVulnerabilityName string         `json:"cisaVulnerabilityName"`
	CISARequiredAction    string         `json:"cisaRequiredAction"`
}

type nvdPage struct {
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE nvdCVE `json:"cve"`
	} `json:"vulnerabilities"`
}

var nvdTimeLayouts = []string{
	"2006-01-02T15:04:05.000",
	"2006-01-02T15:04:05.999",
	time.RFC3339Nano,
}

// parseNVDTime 解 NVD 的时间："2021-12-07T19:15:07.633"（不带时区，就是 UTC）。解不出给零值。
func parseNVDTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range nvdTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// NormalizeNVD 解析 NVD API 2.0 的一页响应：描述取英文并截断，CVSS 取 v3.1 里最高的（没有就退到 v3.0），
// 另记 v2 / v4；configurations 与 affected 各自归一成约束；链接只收 http / https、去重、限量；编号不合法的
// 条目整个丢掉，被驳回的 CVE 不带产品约束。
func NormalizeNVD(raw []byte) (Page, error) {
	var page nvdPage
	if err := json.Unmarshal(raw, &page); err != nil {
		return Page{}, fmt.Errorf("nvd 响应不是合法的 JSON：%w", err)
	}
	out := Page{Total: page.TotalResults, Count: len(page.Vulnerabilities), Records: []Record{}}
	for _, v := range page.Vulnerabilities {
		if rec, ok := normalizeCVE(v.CVE); ok {
			out.Records = append(out.Records, rec)
		}
	}
	return out, nil
}

func normalizeCVE(c nvdCVE) (Record, bool) {
	id := normalizeCVEID(c.ID)
	if id == "" {
		return Record{}, false
	}
	rec := Record{
		ID:                id,
		Published:         parseNVDTime(c.Published),
		LastModified:      parseNVDTime(c.LastModified),
		Status:            truncateRunes(cleanText(c.VulnStatus), maxStatusRunes),
		Summary:           truncateRunes(cleanText(englishDescription(c.Descriptions)), MaxSummaryRunes),
		CWE:               cweIDs(c.Weaknesses),
		SSVCExploitation:  ssvcExploitation(c.Metrics),
		Refs:              normalizeRefs(c.References),
		KEVAdded:          truncateRunes(c.CISAExploitAdd, maxDateRunes),
		KEVDue:            truncateRunes(c.CISAActionDue, maxDateRunes),
		KEVName:           truncateRunes(cleanText(c.CISAVulnerabilityName), maxKEVNameRunes),
		KEVRequiredAction: truncateRunes(cleanText(c.CISARequiredAction), maxKEVActRunes),
	}
	rec.HasExploitRef = slices.ContainsFunc(rec.Refs, hasExploitTag)
	rec.CVSS31Score, rec.CVSS31Severity, rec.CVSS31Vector = bestCVSS(c.Metrics.CVSSMetricV31, c.Metrics.CVSSMetricV30)
	rec.CVSS2Score = clampScore(bestScore(c.Metrics.CVSSMetricV2))
	rec.CVSS4Score = clampScore(bestScore(c.Metrics.CVSSMetricV40))
	if rec.Status != "Rejected" {
		rec.Constraints = append(cpeConstraints(c.Configurations), affectedConstraints(c.Affected)...)
	}
	return rec, true
}

func hasExploitTag(r Ref) bool {
	return slices.ContainsFunc(r.Tags, func(tag string) bool { return strings.EqualFold(tag, "Exploit") })
}

// englishDescription 取英文描述；没有英文的取第一条。
func englishDescription(descs []nvdLang) string {
	for _, d := range descs {
		if d.Lang == "en" {
			return d.Value
		}
	}
	if len(descs) > 0 {
		return descs[0].Value
	}
	return ""
}

func cweIDs(weaknesses []struct {
	Description []nvdLang `json:"description"`
}) []string {
	out := []string{}
	for _, w := range weaknesses {
		for _, d := range w.Description {
			id := strings.ToUpper(cleanText(d.Value))
			if !strings.HasPrefix(id, "CWE-") || slices.Contains(out, id) || len(out) >= maxCWEs {
				continue
			}
			out = append(out, truncateRunes(id, 16))
		}
	}
	return out
}

// ssvcExploitation 取 SSVC 的 exploitation 判定：active 优先，其次 poc，最后 none。
func ssvcExploitation(m nvdMetrics) string {
	rank := map[string]int{"active": 3, "poc": 2, "none": 1}
	best, bestRank := "", 0
	for _, groups := range [][]nvdSSVC{m.SSVCV203, m.SSVCV2} {
		for _, g := range groups {
			for _, opt := range g.SSVCData.Options {
				if v, ok := opt["exploitation"]; ok && rank[v] > bestRank {
					best, bestRank = v, rank[v]
				}
			}
		}
	}
	return best
}

// bestCVSS 取 v3.1 里分值最高的（同分优先 Primary）；一条 v3.1 都没有就退到 v3.0。
func bestCVSS(v31, v30 []nvdCVSS) (score float64, severity, vector string) {
	for _, list := range [][]nvdCVSS{v31, v30} {
		if best, ok := bestOf(list); ok {
			return clampScore(best.CVSSData.BaseScore),
				strings.ToUpper(truncateRunes(cleanText(best.CVSSData.BaseSeverity), maxSeverityRuns)),
				truncateRunes(cleanText(best.CVSSData.VectorString), maxVectorRunes)
		}
	}
	return 0, "", ""
}

func bestScore(list []nvdCVSS) float64 {
	if best, ok := bestOf(list); ok {
		return best.CVSSData.BaseScore
	}
	return 0
}

func bestOf(list []nvdCVSS) (nvdCVSS, bool) {
	best, found := nvdCVSS{}, false
	for _, c := range list {
		if !found || c.CVSSData.BaseScore > best.CVSSData.BaseScore ||
			(c.CVSSData.BaseScore == best.CVSSData.BaseScore && c.Type == "Primary" && best.Type != "Primary") {
			best, found = c, true
		}
	}
	return best, found
}

func clampScore(score float64) float64 {
	switch {
	case score < 0:
		return 0
	case score > 10:
		return 10
	}
	return score
}

func normalizeRefs(refs []nvdReference) []Ref {
	out := []Ref{}
	seen := map[string]bool{}
	for _, r := range refs {
		u := truncateRunes(cleanText(r.URL), maxURLRunes)
		if !httpURL(u) || seen[u] || len(out) >= MaxRefs {
			continue
		}
		seen[u] = true
		ref := Ref{URL: u}
		for _, tag := range r.Tags {
			if tag = truncateRunes(cleanText(tag), maxRefTagRunes); tag != "" && !slices.Contains(ref.Tags, tag) && len(ref.Tags) < maxRefTags {
				ref.Tags = append(ref.Tags, tag)
			}
		}
		out = append(out, ref)
	}
	return out
}

func httpURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

// cpeConstraints 把 configurations 里的 CPE 匹配归一：只收 vulnerable 的、应用与系统类的条目；同一个产品
// （厂商键 + 产品键 + CPE 前缀）的规则合成一组。
func cpeConstraints(configurations []struct {
	Nodes []struct {
		CPEMatch []nvdCPEMatch `json:"cpeMatch"`
	} `json:"nodes"`
}) []Constraint {
	var out []Constraint
	for _, cfg := range configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable {
					continue
				}
				parts := strings.Split(m.Criteria, ":")
				if len(parts) < 5 || parts[0] != "cpe" || parts[1] != "2.3" || parts[2] == "h" {
					continue
				}
				c := Constraint{
					Source:     "nvd",
					VendorKey:  truncateRunes(ProductKey(unescapeCPE(parts[3])), MaxProductRunes),
					ProductKey: truncateRunes(ProductKey(unescapeCPE(parts[4])), MaxProductRunes),
					CPEURI:     truncateRunes(cleanText(strings.Join(parts[:5], ":")), maxCPERunes),
				}
				if c.ProductKey == "" {
					continue
				}
				rule, ok := cpeRule(m, parts)
				if !ok {
					continue
				}
				out = appendRule(out, c, rule)
			}
		}
	}
	return out
}

// cpeRule 把一条 CPE 匹配变成约束：带了 versionStart / versionEnd 的是区间；没带的看 URI 里的版本段——
// * 是不限版本，具体版本是精确（版本段与 update 段都不是 * 时拼成 8.0.0-beta1）。
func cpeRule(m nvdCPEMatch, parts []string) (Rule, bool) {
	bound := func(incl, excl string) (string, bool) {
		switch {
		case incl != "":
			return incl, true
		case excl != "":
			return excl, false
		}
		return "", false
	}
	start, startIncl := bound(m.VersionStartIncluding, m.VersionStartExcluding)
	end, endIncl := bound(m.VersionEndIncluding, m.VersionEndExcluding)
	if start != "" || end != "" {
		return Rule{Affected: true, Op: "range", Start: start, StartIncl: startIncl, End: end, EndIncl: endIncl}, true
	}
	version := "*"
	if len(parts) > 5 {
		version = parts[5]
	}
	if version == "*" {
		return Rule{Affected: true, Op: "any"}, true
	}
	if len(parts) > 6 && parts[6] != "*" && parts[6] != "-" {
		version += "-" + parts[6]
	}
	rules := ParseAffectedVersion(version)
	if len(rules) != 1 {
		return Rule{}, false
	}
	rules[0].Raw = ""
	return rules[0], true
}

func unescapeCPE(s string) string {
	return strings.NewReplacer(`\:`, ":", `\\`, `\`).Replace(s)
}

// affectedConstraints 把 affected 归一：有 vendor / product 的按它们记键；包生态的条目产品键取 packageName、
// 厂商键取 collectionURL 的主机。defaultStatus=affected 时没列出的版本都算受影响（加一条 any）；
// 同一个产品的几条合成一组，重复的规则不重复加。一条约束都产不出的条目不记。
func affectedConstraints(affected []nvdAffected) []Constraint {
	var out []Constraint
	for _, a := range affected {
		for _, ad := range a.AffectedData {
			c := Constraint{Source: "cna"}
			switch {
			case strings.TrimSpace(ad.Product) != "":
				c.VendorKey = truncateRunes(ProductKey(ad.Vendor), MaxProductRunes)
				c.ProductKey = truncateRunes(ProductKey(ad.Product), MaxProductRunes)
			case strings.TrimSpace(ad.PackageName) != "":
				c.ProductKey = truncateRunes(ProductKey(ad.PackageName), MaxProductRunes)
				if u, err := url.Parse(strings.TrimSpace(ad.CollectionURL)); err == nil {
					c.VendorKey = truncateRunes(ProductKey(u.Hostname()), MaxProductRunes)
				}
			default:
				continue
			}
			if c.ProductKey == "" {
				continue
			}
			if strings.EqualFold(ad.DefaultStatus, "affected") {
				out = appendRule(out, c, Rule{Affected: true, Op: "any"})
			}
			for _, v := range ad.Versions {
				for _, rule := range affectedVersionRules(v) {
					out = appendRule(out, c, rule)
				}
			}
		}
	}
	return out
}

func affectedVersionRules(v nvdVersion) []Rule {
	affected := v.Status != "unaffected"
	if v.Status != "" && v.Status != "affected" && v.Status != "unaffected" {
		return []Rule{{Affected: true, Op: "unknown", Raw: truncateRunes(cleanText(v.Version), 100)}} // status 说不清：判不出
	}
	if v.LessThan != "" || v.LessThanOrEqual != "" {
		return lessThanRules(v, affected)
	}
	rules := ParseAffectedVersion(v.Version)
	if len(rules) == 0 {
		return nil
	}
	for i := range rules {
		rules[i].Affected = affected
	}
	return rules
}

// lessThanRules 处理带 lessThan / lessThanOrEqual 的版本项："0 < 1.2.1.0" 是不设下沿的区间，其余以 Version 为
// 下沿（含）。版本号比不了的整条判不出。
func lessThanRules(v nvdVersion, affected bool) []Rule {
	end, endIncl := v.LessThan, false
	if v.LessThanOrEqual != "" {
		end, endIncl = v.LessThanOrEqual, true
	}
	if _, ok := parseVersion(end); !ok {
		return []Rule{{Affected: affected, Op: "unknown", Raw: truncateRunes(v.Version+" < "+end, 100)}}
	}
	start, startIncl := "", false
	if v.Version != "0" {
		if _, ok := parseVersion(v.Version); !ok {
			return []Rule{{Affected: affected, Op: "unknown", Raw: truncateRunes(v.Version+" < "+end, 100)}}
		}
		start, startIncl = v.Version, true
	}
	op := "<"
	if endIncl {
		op = "<="
	}
	return []Rule{{
		Affected: affected, Op: "range", Start: start, StartIncl: startIncl, End: end, EndIncl: endIncl,
		Raw: truncateRunes(v.Version+" "+op+" "+end, 100),
	}}
}

// cleanRule removes control characters before a version rule reaches the JSONB
// product index. appendRule is the single entry point for every rule shape.
func cleanRule(r Rule) Rule {
	r.Op = cleanText(r.Op)
	r.Version = cleanText(r.Version)
	r.Start = cleanText(r.Start)
	r.End = cleanText(r.End)
	r.Raw = cleanText(r.Raw)
	return r
}

// appendRule 把一条规则并进它所属的约束组（厂商键 + 产品键 + CPE 前缀都相同的那一组），已有的不重复加。
func appendRule(out []Constraint, c Constraint, rule Rule) []Constraint {
	rule = cleanRule(rule)
	for i := range out {
		if out[i].Source == c.Source && out[i].VendorKey == c.VendorKey && out[i].ProductKey == c.ProductKey && out[i].CPEURI == c.CPEURI {
			if !slices.Contains(out[i].Rules, rule) {
				out[i].Rules = append(out[i].Rules, rule)
			}
			return out
		}
	}
	return append(out, Constraint{
		Source: c.Source, VendorKey: c.VendorKey, ProductKey: c.ProductKey, CPEURI: c.CPEURI, Rules: []Rule{rule},
	})
}
