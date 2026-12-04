package vulnintel

import (
	"cmp"
	"slices"
	"strings"
	"time"
)

// CVE 是检索结果里的一条（库里的行）。分值：CVSS31Score 记的是 v3.1，没有 v3.1 的记 v3.0（向量串能看出来）。
// Products、Refs、Constraints 与 KEV 的处置细节只有按编号取详情时才带，列表不带。
type CVE struct {
	ID                string       `json:"id"`
	Published         time.Time    `json:"published_at"`
	LastModified      time.Time    `json:"last_modified_at"`
	Status            string       `json:"status,omitempty"`
	Summary           string       `json:"summary,omitempty"`
	CVSS31Score       float64      `json:"cvss_score"`
	CVSS31Severity    string       `json:"cvss_severity,omitempty"`
	CVSS31Vector      string       `json:"cvss_vector,omitempty"`
	CVSS2Score        float64      `json:"cvss2_score,omitempty"`
	CVSS4Score        float64      `json:"cvss4_score,omitempty"`
	CWE               []string     `json:"cwe,omitempty"`
	KEV               bool         `json:"kev"`
	KEVAdded          string       `json:"kev_added,omitempty"`
	KEVDue            string       `json:"kev_due,omitempty"`
	KEVName           string       `json:"kev_name,omitempty"`
	KEVRequiredAction string       `json:"kev_required_action,omitempty"`
	KEVRansomware     string       `json:"kev_ransomware,omitempty"`
	EPSS              float64      `json:"epss,omitempty"`
	EPSSPercentile    float64      `json:"epss_percentile,omitempty"`
	SSVCExploitation  string       `json:"ssvc_exploitation,omitempty"`
	HasExploitRef     bool         `json:"has_exploit_ref,omitempty"`
	FirstSeenAt       time.Time    `json:"first_seen_at"`
	Products          []string     `json:"products,omitempty"`
	Refs              []Ref        `json:"refs,omitempty"`
	Constraints       []Constraint `json:"constraints,omitempty"`
}

// OrderCVEs 把检索结果排成「先看哪个」：在野利用（KEV）优先，其次 CVSS 高的，再其次 EPSS 高的；
// 都一样按编号，保证顺序稳定。原地排。
func OrderCVEs(cves []CVE) {
	slices.SortStableFunc(cves, func(a, b CVE) int {
		if cmpkev := boolRank(b.KEV) - boolRank(a.KEV); cmpkev != 0 {
			return cmpkev
		}
		if cmpScore := cmp.Compare(b.CVSS31Score, a.CVSS31Score); cmpScore != 0 {
			return cmpScore
		}
		if cmpEPSS := cmp.Compare(b.EPSS, a.EPSS); cmpEPSS != 0 {
			return cmpEPSS
		}
		return strings.Compare(a.ID, b.ID)
	})
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// SeverityLabel 是界面上严重度的中文叫法；没有分值、或不认识的，都叫「未评分」。
func SeverityLabel(severity string) string {
	switch strings.ToUpper(strings.TrimSpace(severity)) {
	case "CRITICAL":
		return "严重"
	case "HIGH":
		return "高危"
	case "MEDIUM":
		return "中危"
	case "LOW":
		return "低危"
	}
	return "未评分"
}
