package vulnintel

import (
	"testing"
)

func TestOrderCVEsRanksKEVThenCVSSThenEPSS(t *testing.T) {
	cves := []CVE{
		{ID: "CVE-2020-0005", CVSS31Score: 9.8},
		{ID: "CVE-2020-0002", KEV: true, CVSS31Score: 7.5},
		{ID: "CVE-2020-0004", KEV: true, CVSS31Score: 10, EPSS: 0.5},
		{ID: "CVE-2020-0001", KEV: true, CVSS31Score: 10, EPSS: 0.9},
		{ID: "CVE-2020-0003", CVSS31Score: 9.8, EPSS: 0.3},
	}
	OrderCVEs(cves)
	want := []string{"CVE-2020-0001", "CVE-2020-0004", "CVE-2020-0002", "CVE-2020-0003", "CVE-2020-0005"}
	for i, id := range want {
		if cves[i].ID != id {
			t.Fatalf("第 %d 位是 %s, want %s（整个顺序：%v）", i, cves[i].ID, id, ids(cves))
		}
	}
}

func TestCVESeverityLabel(t *testing.T) {
	tests := map[string]string{
		"CRITICAL": "严重", "HIGH": "高危", "MEDIUM": "中危", "LOW": "低危", "": "未评分", "bogus": "未评分",
	}
	for in, want := range tests {
		if got := SeverityLabel(in); got != want {
			t.Errorf("SeverityLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func ids(cves []CVE) []string {
	out := make([]string, 0, len(cves))
	for _, c := range cves {
		out = append(out, c.ID)
	}
	return out
}
