package vulnintel

import (
	"strings"
	"testing"
	"unicode"
)

// nvdHostile 是一页带控制字符（NUL 与其它 C0 控制符）的 NVD 响应：这些字符 PostgreSQL 的
// text 列存不了，一条带着它们的记录会让整页 upsert 被拒。归一阶段就得清掉。
const nvdHostile = `{"totalResults": 1, "resultsPerPage": 1, "startIndex": 0, "vulnerabilities": [{"cve": {
  "id": "CVE-2024-7777",
  "published": "2024-05-01T00:00:00.000", "lastModified": "2024-05-02T00:00:00.000",
  "vulnStatus": "Analyzed\u0000\u0007",
  "descriptions": [{"lang": "en", "value": "summary\u0001with control"}],
  "metrics": {"cvssMetricV31": [{"source": "s", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL\u0000", "vectorString": "CVSS:3.1/AV:N\u0000/AC:L"}}]},
  "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79\u0000"}]}],
  "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:vendor\u0000x:product\u0000y:*:*:*:*:*:*:*:*"}]}]}],
  "references": [{"url": "https://example.com/a", "tags": ["Vendor\u0000Advisory"]}]
}}]}`

// TestNormalizeNVDStripsControlCharacters：归一后的每条记录都不能带 PostgreSQL text 存不了
// 的控制字符——否则整页 upsert 会被确定性拒收（NVD 同步卡在同一个 startIndex 上永远完不成）。
func TestNormalizeNVDStripsControlCharacters(t *testing.T) {
	page, err := NormalizeNVD([]byte(nvdHostile))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	if len(page.Records) != 1 {
		t.Fatalf("Records = %d, want 1", len(page.Records))
	}
	rec := page.Records[0]
	fields := map[string]string{
		"status":        rec.Status,
		"summary":       rec.Summary,
		"severity":      rec.CVSS31Severity,
		"vector":        rec.CVSS31Vector,
		"cwe[0]":        firstOr(rec.CWE),
		"ref tag[0]":    firstTag(rec.Refs),
		"constraint.v":  firstConstraint(rec.Constraints).VendorKey,
		"constraint.p":  firstConstraint(rec.Constraints).ProductKey,
		"constraint.cp": firstConstraint(rec.Constraints).CPEURI,
	}
	for name, v := range fields {
		if hasControl(v) {
			t.Errorf("%s 里还留着控制字符：%q", name, v)
		}
	}
	// 清掉控制字符不等于清空：真正的内容要留着。
	if rec.Status != "Analyzed" || !strings.Contains(rec.Summary, "summary") || !strings.Contains(rec.CVSS31Vector, "AV:N") {
		t.Errorf("内容被清过头了：status=%q summary=%q vector=%q", rec.Status, rec.Summary, rec.CVSS31Vector)
	}
	if rec.CVSS31Severity != "CRITICAL" || len(rec.CWE) != 1 || rec.CWE[0] != "CWE-79" {
		t.Errorf("severity=%q cwe=%v", rec.CVSS31Severity, rec.CWE)
	}
	if len(rec.Refs) != 1 || len(rec.Refs[0].Tags) != 1 || rec.Refs[0].Tags[0] != "VendorAdvisory" {
		t.Errorf("refs=%+v", rec.Refs)
	}
}

// hasControl 与 cleanText 的判法一致：制表 / 换行 / 回车以外，任何控制字符都算「存不进去」。
func hasControl(s string) bool {
	for _, r := range s {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			continue
		case r < 0x20 || r == 0x7f || unicode.IsControl(r):
			return true
		}
	}
	return false
}

// nvdHostileVersions 是一页版本约束里带控制字符的 NVD 响应：configurations 的区间上下沿、
// affected 的 lessThan 与版本串都掺了 NUL。版本约束写进的是 jsonb 列（cve_products.ranges），
// json.Marshal 把 NUL 编成 \u0000 转义，jsonb 明确拒收（SQLSTATE 22P05）——这类记录如果
// 不过清洗，整页的产品索引批量 INSERT 会被拒，整页回滚、同步层每轮从同一 startIndex 重试。
const nvdHostileVersions = `{"totalResults": 1, "resultsPerPage": 1, "startIndex": 0, "vulnerabilities": [{"cve": {
  "id": "CVE-2024-8888",
  "published": "2024-05-01T00:00:00.000", "lastModified": "2024-05-02T00:00:00.000",
  "vulnStatus": "Analyzed",
  "descriptions": [{"lang": "en", "value": "version constraints carry control chars"}],
  "configurations": [{"nodes": [{"cpeMatch": [{"vulnerable": true,
    "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*",
    "versionStartIncluding": "1.2\u00003", "versionEndExcluding": "4.5\u0001"}]}]}],
  "affected": [{"affectedData": [{"vendor": "acme", "product": "gadget", "versions": [
    {"version": "0", "status": "affected", "lessThan": "9.9\u0000z"},
    {"version": "2.0\u0000a", "status": "affected"}
  ]}]}]
}}]}`

// TestNormalizeNVDStripsControlCharactersFromVersionConstraints：版本约束里的 Start / End /
// Version / Raw 也必须过 cleanText。它们落在 jsonb 列里，NUL 转义会被 jsonb 拒收——那会让
// 循环外那次产品索引批量 INSERT 失败、整页回滚，「逐条保存点」挡不住（go-db-7-k1 的另一半）。
func TestNormalizeNVDStripsControlCharactersFromVersionConstraints(t *testing.T) {
	page, err := NormalizeNVD([]byte(nvdHostileVersions))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	if len(page.Records) != 1 {
		t.Fatalf("Records = %d, want 1", len(page.Records))
	}
	rec := page.Records[0]
	if len(rec.Constraints) == 0 {
		t.Fatal("应当有产品约束")
	}
	checked := 0
	for _, c := range rec.Constraints {
		for _, r := range c.Rules {
			for name, v := range map[string]string{
				"op": r.Op, "version": r.Version, "start": r.Start, "end": r.End, "raw": r.Raw,
			} {
				if hasControl(v) {
					t.Errorf("%s/%s.%s 里还留着控制字符：%q", c.ProductKey, r.Op, name, v)
				}
				if v != "" {
					checked++
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("夹具没有产出任何约束字段，用例空转")
	}
	// 清洗不等于清空：区间上下沿、lessThan 的原文都要留着。
	var sawRange, sawRaw bool
	for _, c := range rec.Constraints {
		for _, r := range c.Rules {
			if r.Op == "range" && strings.Contains(r.Start, "1.2") && strings.Contains(r.End, "4.5") {
				sawRange = true
			}
			if r.Op == "unknown" && strings.Contains(r.Raw, "9.9") {
				sawRaw = true
			}
		}
	}
	if !sawRange || !sawRaw {
		t.Fatalf("内容被清过头了：constraints=%+v", rec.Constraints)
	}
}

func firstOr(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return items[0]
}

func firstTag(refs []Ref) string {
	if len(refs) == 0 || len(refs[0].Tags) == 0 {
		return ""
	}
	return refs[0].Tags[0]
}

func firstConstraint(cs []Constraint) Constraint {
	if len(cs) == 0 {
		return Constraint{}
	}
	return cs[0]
}
