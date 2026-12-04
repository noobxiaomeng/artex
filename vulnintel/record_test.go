package vulnintel

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

// nvdSample 是两页 NVD 响应里挑出来的一小页：一条老 CVE（NVD 已分析，带 CPE 配置）与一条被驳回的。
const nvdSample = `{
  "totalResults": 2, "resultsPerPage": 2, "startIndex": 0,
  "vulnerabilities": [
    {"cve": {
      "id": "CVE-2021-43798",
      "published": "2021-12-07T19:15:07.633", "lastModified": "2026-06-17T04:11:27.540", "vulnStatus": "Analyzed",
      "descriptions": [{"lang": "es", "value": "es"}, {"lang": "en", "value": "Grafana is an open-source platform."}],
      "affected": [{"source": "x", "affectedData": [{"vendor": "grafana", "product": "grafana", "versions": [
        {"version": ">= 8.0.0, < 8.0.7", "status": "affected"}, {"version": "= 8.3.0", "status": "affected"}]}]}],
      "metrics": {
        "cvssMetricV31": [{"source": "s", "type": "Secondary", "cvssData": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "baseScore": 7.5, "baseSeverity": "HIGH"}}],
        "cvssMetricV2": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"version": "2.0", "vectorString": "AV:N/AC:L/Au:N/C:P/I:N/A:N", "baseScore": 5.0, "baseSeverity": "MEDIUM"}}],
        "ssvcV203": [{"source": "adp", "ssvcData": {"options": [{"exploitation": "active"}, {"automatable": "yes"}]}}]
      },
      "cisaExploitAdd": "2025-10-09", "cisaActionDue": "2025-10-30", "cisaVulnerabilityName": "Grafana Path Traversal Vulnerability",
      "cisaRequiredAction": "Apply mitigations per vendor instructions.",
      "weaknesses": [{"source": "x", "type": "Secondary", "description": [{"lang": "en", "value": "CWE-22"}]}],
      "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
        {"vulnerable": true, "criteria": "cpe:2.3:a:grafana:grafana:*:*:*:*:*:*:*:*", "versionStartIncluding": "8.0.1", "versionEndExcluding": "8.0.7"},
        {"vulnerable": true, "criteria": "cpe:2.3:a:grafana:grafana:8.3.0:*:*:*:*:*:*:*"},
        {"vulnerable": true, "criteria": "cpe:2.3:a:grafana:grafana:8.0.0:beta1:*:*:*:*:*:*"},
        {"vulnerable": false, "criteria": "cpe:2.3:a:grafana:grafana:8.0.7:*:*:*:*:*:*:*"}]}]}],
      "references": [
        {"url": "javascript:alert(1)", "source": "a"},
        {"url": "https://grafana.com/blog/2021/12/08/an-update/", "source": "a", "tags": ["Vendor Advisory"]},
        {"url": "http://packetstormsecurity.com/files/165198/x.html", "source": "b", "tags": ["Exploit"]},
        {"url": "https://grafana.com/blog/2021/12/08/an-update/", "source": "c"}
      ]}},
    {"cve": {
      "id": "CVE-2099-0001", "published": "2099-01-02T00:00:00.000", "lastModified": "2099-01-03T00:00:00.000", "vulnStatus": "Rejected",
      "descriptions": [{"lang": "en", "value": "Rejected reason"}],
      "references": [{"url": "https://example.com/withdrawn", "source": "a"}]
    }}
  ]
}`

func TestNormalizeNVDReadsOneRecord(t *testing.T) {
	page, err := NormalizeNVD([]byte(nvdSample))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	if page.Total != 2 {
		t.Fatalf("Total = %d, want 2", page.Total)
	}
	if len(page.Records) != 2 {
		t.Fatalf("Records = %d 条, want 2", len(page.Records))
	}
	got := page.Records[0]
	want := Record{
		ID:                "CVE-2021-43798",
		Published:         time.Date(2021, 12, 7, 19, 15, 7, 633000000, time.UTC),
		LastModified:      time.Date(2026, 6, 17, 4, 11, 27, 540000000, time.UTC),
		Status:            "Analyzed",
		Summary:           "Grafana is an open-source platform.",
		CVSS31Score:       7.5,
		CVSS31Severity:    "HIGH",
		CVSS31Vector:      "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
		CVSS2Score:        5.0,
		CWE:               []string{"CWE-22"},
		SSVCExploitation:  "active",
		HasExploitRef:     true,
		KEVAdded:          "2025-10-09",
		KEVDue:            "2025-10-30",
		KEVName:           "Grafana Path Traversal Vulnerability",
		KEVRequiredAction: "Apply mitigations per vendor instructions.",
		Refs: []Ref{
			{URL: "https://grafana.com/blog/2021/12/08/an-update/", Tags: []string{"Vendor Advisory"}},
			{URL: "http://packetstormsecurity.com/files/165198/x.html", Tags: []string{"Exploit"}},
		},
		Constraints: []Constraint{
			{
				Source: "nvd", VendorKey: "grafana", ProductKey: "grafana", CPEURI: "cpe:2.3:a:grafana:grafana",
				Rules: []Rule{
					{Affected: true, Op: "range", Start: "8.0.1", StartIncl: true, End: "8.0.7"},
					{Affected: true, Op: "exact", Version: "8.3.0"},
					{Affected: true, Op: "exact", Version: "8.0.0-beta1"},
				},
			},
			{
				Source: "cna", VendorKey: "grafana", ProductKey: "grafana",
				Rules: []Rule{
					{Affected: true, Op: "range", Start: "8.0.0", StartIncl: true, End: "8.0.7", Raw: ">= 8.0.0, < 8.0.7"},
					{Affected: true, Op: "exact", Version: "8.3.0", Raw: "= 8.3.0"},
				},
			},
		},
	}
	if diff := diffRecord(want, got); diff != "" {
		t.Fatalf("Records[0] 与期望不符：\n%s", diff)
	}
}

// diffRecord 逐字段比，报出第一处不一致（一条 CVE 的字段多，Fatal 的信息要直接指到字段）。
func diffRecord(want, got Record) string {
	if got.ID != want.ID {
		return "ID " + got.ID
	}
	if !got.Published.Equal(want.Published) {
		return "Published " + got.Published.Format(time.RFC3339Nano)
	}
	if !got.LastModified.Equal(want.LastModified) {
		return "LastModified " + got.LastModified.Format(time.RFC3339Nano)
	}
	if got.Status != want.Status {
		return "Status " + got.Status
	}
	if got.Summary != want.Summary {
		return "Summary " + got.Summary
	}
	if got.CVSS31Score != want.CVSS31Score || got.CVSS31Severity != want.CVSS31Severity || got.CVSS31Vector != want.CVSS31Vector {
		return "CVSS31"
	}
	if got.CVSS2Score != want.CVSS2Score || got.CVSS4Score != want.CVSS4Score {
		return "CVSS2/4"
	}
	if strings.Join(got.CWE, ",") != strings.Join(want.CWE, ",") {
		return "CWE " + strings.Join(got.CWE, ",")
	}
	if got.SSVCExploitation != want.SSVCExploitation || got.HasExploitRef != want.HasExploitRef {
		return "SSVC / HasExploitRef"
	}
	if got.KEVAdded != want.KEVAdded || got.KEVDue != want.KEVDue || got.KEVName != want.KEVName || got.KEVRequiredAction != want.KEVRequiredAction {
		return "KEV 字段"
	}
	if len(got.Refs) != len(want.Refs) {
		return "Refs 条数"
	}
	for i := range want.Refs {
		if got.Refs[i].URL != want.Refs[i].URL || strings.Join(got.Refs[i].Tags, ",") != strings.Join(want.Refs[i].Tags, ",") {
			return "Refs[" + strconv.Itoa(i) + "]"
		}
	}
	if len(got.Constraints) != len(want.Constraints) {
		return "Constraints 条数"
	}
	for i := range want.Constraints {
		w, g := want.Constraints[i], got.Constraints[i]
		if w.Source != g.Source || w.VendorKey != g.VendorKey || w.ProductKey != g.ProductKey || w.CPEURI != g.CPEURI {
			return "Constraints[" + strconv.Itoa(i) + "] 的来源 / 厂商 / 产品 / CPE"
		}
		if len(w.Rules) != len(g.Rules) {
			return "Constraints[" + strconv.Itoa(i) + "] 的规则条数"
		}
		for j := range w.Rules {
			if w.Rules[j] != g.Rules[j] {
				return "Constraints[" + strconv.Itoa(i) + "].Rules[" + strconv.Itoa(j) + "]"
			}
		}
	}
	return ""
}

func TestNormalizeNVDSkipsProductsOfRejectedRecord(t *testing.T) {
	page, err := NormalizeNVD([]byte(nvdSample))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	rejected := page.Records[1]
	if rejected.ID != "CVE-2099-0001" || rejected.Status != "Rejected" || rejected.Summary != "Rejected reason" {
		t.Fatalf("被驳回的那条读错了：%+v", rejected)
	}
	if len(rejected.Constraints) != 0 {
		t.Fatalf("被驳回的 CVE 不该有产品约束，得到 %+v", rejected.Constraints)
	}
}

func TestNormalizeNVDCapsUntrustedFields(t *testing.T) {
	raw := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2020-0001","vulnStatus":"Analyzed",
	  "descriptions":[{"lang":"en","value":"` + strings.Repeat("长", MaxSummaryRunes+50) + `"}],
	  "affected":[{"affectedData":[{"vendor":"v","product":"` + strings.Repeat("p", MaxProductRunes+10) + `","versions":[{"version":"*","status":"affected"}]}]}],
	  "references":[` + refList(MaxRefs+5) + `]}}]}`
	page, err := NormalizeNVD([]byte(raw))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	got := page.Records[0]
	if n := len([]rune(got.Summary)); n != MaxSummaryRunes {
		t.Fatalf("描述长度 = %d, want %d", n, MaxSummaryRunes)
	}
	if n := len([]rune(got.Constraints[0].ProductKey)); n > MaxProductRunes {
		t.Fatalf("产品名长度 = %d, 超过上限 %d", n, MaxProductRunes)
	}
	if len(got.Refs) != MaxRefs {
		t.Fatalf("参考链接条数 = %d, want %d", len(got.Refs), MaxRefs)
	}
	if got.Constraints[0].Rules[0].Op != "unknown" {
		t.Fatalf("通配符版本应当是判不出的约束，得到 %+v", got.Constraints[0].Rules[0])
	}

	// 链接 2048、CPE 500、KEV 的名字 300 / 处置 500：逐个限长，用例名说「逐个」就得逐个核。
	raw = `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2020-0002","vulnStatus":"Analyzed",
	  "descriptions":[{"lang":"en","value":"x"}],
	  "cisaVulnerabilityName":"` + strings.Repeat("名", maxKEVNameRunes+20) + `","cisaRequiredAction":"` + strings.Repeat("修", maxKEVActRunes+20) + `",
	  "references":[{"url":"https://example.com/` + strings.Repeat("a", maxURLRunes+300) + `","tags":["` + strings.Repeat("t", maxRefTagRunes+10) + `"]}],
	  "configurations":[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:vendor:` +
		strings.Repeat("p", maxCPERunes+300) + `:*:*:*:*:*:*:*","matchCriteriaId":"11111111-1111-1111-1111-111111111111"}]}]}]
	}}]}`
	page, err = NormalizeNVD([]byte(raw))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	got = page.Records[0]
	if n := len([]rune(got.Refs[0].URL)); n != maxURLRunes {
		t.Fatalf("参考链接长度 = %d, want %d", n, maxURLRunes)
	}
	if n := len([]rune(got.Refs[0].Tags[0])); n != maxRefTagRunes {
		t.Fatalf("参考链接标签长度 = %d, want %d", n, maxRefTagRunes)
	}
	if n := len([]rune(got.KEVName)); n != maxKEVNameRunes {
		t.Fatalf("KEV 名字长度 = %d, want %d", n, maxKEVNameRunes)
	}
	if n := len([]rune(got.KEVRequiredAction)); n != maxKEVActRunes {
		t.Fatalf("KEV 处置长度 = %d, want %d", n, maxKEVActRunes)
	}
	if len(got.Constraints) != 1 || len([]rune(got.Constraints[0].CPEURI)) != maxCPERunes {
		t.Fatalf("CPE 应截到 %d：%+v", maxCPERunes, got.Constraints)
	}
}

func refList(n int) string {
	parts := make([]string, 0, n)
	for i := 0; i < n; i++ {
		parts = append(parts, `{"url":"https://example.com/r`+strconv.Itoa(i)+`","source":"s"}`)
	}
	return strings.Join(parts, ",")
}

func TestNormalizeNVDRejectsBadInput(t *testing.T) {
	if _, err := NormalizeNVD([]byte(`{not json`)); err == nil {
		t.Fatal("坏 JSON 应当报错")
	}
	page, err := NormalizeNVD([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	if err != nil || len(page.Records) != 0 || page.Records == nil {
		t.Fatalf("空页应当是空的切片、不报错，得到 %+v, %v", page, err)
	}
}

func TestNormalizeNVDTakesHighestCVSS(t *testing.T) {
	raw := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2020-0002","vulnStatus":"Analyzed",
	  "descriptions":[{"lang":"en","value":"x"}],
	  "metrics":{"cvssMetricV31":[
	    {"type":"Secondary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N","baseScore":5.3,"baseSeverity":"MEDIUM"}},
	    {"type":"Primary","cvssData":{"version":"3.1","vectorString":"CVSS:3.1/AV:N/AC:L","baseScore":9.8,"baseSeverity":"CRITICAL"}}],
	  "cvssMetricV40":[{"type":"Secondary","cvssData":{"version":"4.0","vectorString":"CVSS:4.0/AV:N","baseScore":8.5}}]}}}]}`
	page, err := NormalizeNVD([]byte(raw))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	got := page.Records[0]
	if got.CVSS31Score != 9.8 || got.CVSS31Severity != "CRITICAL" || got.CVSS31Vector != "CVSS:3.1/AV:N/AC:L" {
		t.Fatalf("v3.1 应当取最高的那一个，得到 %+v", got)
	}
	if got.CVSS4Score != 8.5 {
		t.Fatalf("v4.0 分值 = %v, want 8.5", got.CVSS4Score)
	}
}

// 真实响应里（2026-11 的样本，samples/i38-probe/nvd-page-proxy.json）affectedData 还有几种写法：包生态的条目
// 没有 vendor / product、只有 packageName 与 collectionURL；版本项带 lessThan / lessThanOrEqual，"0" 表示不设
// 下沿；defaultStatus 说明没列出的版本算不算。同一个产品的几条合成一组约束，重复的规则不重复加。
func TestNormalizeNVDHandlesPackageStyleAndLessThan(t *testing.T) {
	raw := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-115946","vulnStatus":"Analyzed",
	  "descriptions":[{"lang":"en","value":"x"}],
	  "affected":[{"source":"adp","affectedData":[
	    {"defaultStatus":"unaffected","collectionURL":"https://cpan.org/modules","packageName":"XS-libbrotli",
	     "versions":[{"version":"0","lessThan":"1.2.1.0","versionType":"custom","status":"affected"}]},
	    {"vendor":"acme","product":"Widget","defaultStatus":"affected",
	     "versions":[{"version":"2.0.0","lessThanOrEqual":"2.5.0","status":"affected"},{"version":"3.0.0","status":"unaffected"}]},
	    {"vendor":"acme","product":"widget","packageName":"ignored-when-vendor-present",
	     "versions":[{"version":"2.0.0","lessThanOrEqual":"2.5.0","status":"affected"}]}
	  ]}]}}]}`
	page, err := NormalizeNVD([]byte(raw))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	got := page.Records[0].Constraints
	want := []Constraint{
		{Source: "cna", VendorKey: "cpan org", ProductKey: "xs libbrotli",
			Rules: []Rule{{Affected: true, Op: "range", End: "1.2.1.0", Raw: "0 < 1.2.1.0"}}},
		{Source: "cna", VendorKey: "acme", ProductKey: "widget",
			Rules: []Rule{
				{Affected: true, Op: "any"},
				{Affected: true, Op: "range", Start: "2.0.0", StartIncl: true, End: "2.5.0", EndIncl: true, Raw: "2.0.0 <= 2.5.0"},
				{Affected: false, Op: "exact", Version: "3.0.0", Raw: "3.0.0"},
			}},
	}
	if len(got) != len(want) {
		t.Fatalf("约束组数 = %d, want %d：%+v", len(got), len(want), got)
	}
	for i := range want {
		if diff := diffConstraint(want[i], got[i]); diff != "" {
			t.Fatalf("Constraints[%d] 与期望不符：%s", i, diff)
		}
	}
}

func diffConstraint(want, got Constraint) string {
	if want.Source != got.Source || want.VendorKey != got.VendorKey || want.ProductKey != got.ProductKey || want.CPEURI != got.CPEURI {
		return "来源 / 厂商 / 产品 / CPE 不一致"
	}
	if len(want.Rules) != len(got.Rules) {
		return "规则条数不一致"
	}
	for j := range want.Rules {
		if want.Rules[j] != got.Rules[j] {
			return "Rules[" + strconv.Itoa(j) + "] 不一致：" + fmt.Sprintf("%+v", got.Rules[j])
		}
	}
	return ""
}

func TestNormalizeNVDFallsBackToCVSS30(t *testing.T) {
	raw := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2020-0003","vulnStatus":"Analyzed",
	  "descriptions":[{"lang":"en","value":"x"}],
	  "metrics":{"cvssMetricV30":[{"type":"Primary","cvssData":{"version":"3.0","vectorString":"CVSS:3.0/AV:N","baseScore":6.1,"baseSeverity":"MEDIUM"}}]}}}]}`
	page, err := NormalizeNVD([]byte(raw))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	got := page.Records[0]
	if got.CVSS31Score != 6.1 || got.CVSS31Severity != "MEDIUM" || got.CVSS31Vector != "CVSS:3.0/AV:N" {
		t.Fatalf("没有 v3.1 时应当退到 v3.0，得到 %+v", got)
	}
}

func TestNormalizeNVDSkipsMalformedIDs(t *testing.T) {
	raw := `{"totalResults":2,"vulnerabilities":[
	  {"cve":{"id":"not a cve","descriptions":[{"lang":"en","value":"x"}]}},
	  {"cve":{"id":"cve-2020-0009","descriptions":[{"lang":"en","value":"y"}]}}]}`
	page, err := NormalizeNVD([]byte(raw))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	if len(page.Records) != 1 || page.Records[0].ID != "CVE-2020-0009" {
		t.Fatalf("编号不合法的条目应当丢掉、合法的统一大写，得到 %+v", page.Records)
	}
}

// TestNormalizeNVDReportsRawCount：Count 是这一页的原始条数（丢掉编号不合法的之前的数）。翻页游标要按它
// 往前走——按归一后留下的条数走，丢一条就会把后面的重叠着再取一遍；整页都被丢时还会误判成取完了。
func TestNormalizeNVDReportsRawCount(t *testing.T) {
	page, err := NormalizeNVD([]byte(`{"totalResults":3,"vulnerabilities":[
	  {"cve":{"id":"CVE-2024-0001","vulnStatus":"Analyzed"}},
	  {"cve":{"id":"CVE-2024-00X","vulnStatus":"Analyzed"}},
	  {"cve":{"id":"CVE-2024-0002","vulnStatus":"Analyzed"}}]}`))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	if page.Count != 3 || page.Total != 3 || len(page.Records) != 2 {
		t.Fatalf("Count 应当是原始条数 3、Records 是 2：Count=%d Total=%d Records=%d", page.Count, page.Total, len(page.Records))
	}
	page, err = NormalizeNVD([]byte(`{"totalResults":1,"vulnerabilities":[{"cve":{"id":"nope"}}]}`))
	if err != nil || page.Count != 1 || len(page.Records) != 0 {
		t.Fatalf("整页都不合法时 Count 仍是 1（还没取完）：%+v %v", page, err)
	}
	page, err = NormalizeNVD([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	if err != nil || page.Count != 0 || page.Records == nil {
		t.Fatalf("空页：Count=0、Records 是空切片：%+v %v", page, err)
	}
}
