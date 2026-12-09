package vulnintel

import "testing"

// CPE 2.3 的 update 段是 '-'（NA）时表示「没有 update」——与 '*'（ANY）一样不该被当成版本后缀。
// 以前 '-' 被拼成 "2.6.12--"，归一成一条永不命中的 exact 规则，于是该 CPE 明示受影响的正式版
// 被判成 version_in_range=no（漏报）。
func TestCPEUpdateNAIsNotAVersionSuffix(t *testing.T) {
	raw := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2005-0001","vulnStatus":"Analyzed",
	  "descriptions":[{"lang":"en","value":"kernel"}],
	  "configurations":[{"nodes":[{"operator":"OR","cpeMatch":[
	    {"vulnerable":true,"criteria":"cpe:2.3:o:linux:linux_kernel:2.6.12:-:*:*:*:*:*:*"}]}]}]}}]}`
	page, err := NormalizeNVD([]byte(raw))
	if err != nil {
		t.Fatalf("NormalizeNVD: %v", err)
	}
	if len(page.Records) != 1 || len(page.Records[0].Constraints) != 1 {
		t.Fatalf("应当产出一条约束：%+v", page.Records)
	}
	rules := page.Records[0].Constraints[0].Rules
	if len(rules) != 1 || rules[0].Op != "exact" || rules[0].Version != "2.6.12" {
		t.Fatalf("update 段 '-' 不该拼进版本，期望 exact 2.6.12，实际 %+v", rules)
	}
	cs := page.Records[0].Constraints
	if got := EvalConstraints(cs[0].ProductKey, "2.6.12", cs); got != TriYes {
		t.Fatalf("2.6.12 应当判为受影响，实际 %q（产品键 %q）", got, cs[0].ProductKey)
	}
}
