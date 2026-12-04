package server

import (
	"net/http"
	"net/url"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/vulnintel"
)

// 检索接口（列表与详情）的用例：筛选、分页、本地 PoC 条数、详情、坏参数、参数解析。

// viCVESeed 写三条样本（一条 KEV、一个启用和一个停用的本地 PoC）。
func viCVESeed(t *testing.T, m *Manager) {
	t.Helper()
	day := func(d int) time.Time { return time.Date(2024, 4, d, 0, 0, 0, 0, time.UTC) }
	tomcat := []vulnintel.Constraint{{Source: "nvd", ProductKey: "apache tomcat", CPEURI: "cpe:2.3:a:apache:tomcat",
		Rules: []vulnintel.Rule{{Affected: true, Op: "range", Start: "9.0.0", StartIncl: true, End: "9.0.31"}}}}
	recs := []vulnintel.Record{
		{
			ID: "CVE-2024-9001", Published: day(9), LastModified: day(10), Status: "Analyzed", Summary: "Apache Tomcat RCE",
			CVSS31Score: 9.8, CVSS31Severity: "CRITICAL", CWE: []string{"CWE-94"}, KEVAdded: "2024-05-01", KEVName: "TomcatRCE",
			Refs:        []vulnintel.Ref{{URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-9001"}, {URL: "javascript:alert(1)"}},
			Constraints: tomcat,
		},
		{
			ID: "CVE-2024-9002", Published: day(10), LastModified: day(10), Status: "Analyzed", Summary: "Tomcat information disclosure",
			CVSS31Score: 5.3, CVSS31Severity: "MEDIUM", Constraints: tomcat,
		},
		{
			ID: "CVE-2024-9003", Published: day(11), LastModified: day(11), Status: "Analyzed", Summary: "NGINX request smuggling",
			CVSS31Score: 8.1, CVSS31Severity: "HIGH",
		},
	}
	if _, err := m.pg.UpsertCVEs(t.Context(), recs); err != nil {
		t.Fatal(err)
	}
	key := "manual:vi-cve-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	verified, off := true, false
	for p, in := range map[string]poc.Input{
		key:          {Key: key, Name: "Tomcat RCE note", CVE: []string{"CVE-2024-9001"}, Content: "GET /rce HTTP/1.1", Verified: &verified},
		key + "-off": {Key: key + "-off", Name: "Disabled note", CVE: []string{"CVE-2024-9001"}, Content: "GET /old HTTP/1.1", Enabled: &off},
	} {
		if _, err := m.pg.CreatePoc(t.Context(), in); err != nil {
			t.Fatalf("建本地 PoC %s：%v", p, err)
		}
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM pocs WHERE key = ANY($1::text[])`, []string{key, key + "-off"}) })
}

// viItems 取列表返回里的条目。
func viItems(body map[string]any) []map[string]any {
	raw, _ := body["items"].([]any)
	items := make([]map[string]any, 0, len(raw))
	for _, it := range raw {
		m, _ := it.(map[string]any)
		items = append(items, m)
	}
	return items
}

func TestVulnIntelCVEList(t *testing.T) {
	m := viSyncTestDB(t)
	viCVESeed(t, m)
	s := &Server{m: m}

	code, body := viCall(t, s.listVulnIntelCVEs, "GET", "/api/vulnintel/cves", "")
	items := viItems(body)
	if code != 200 || body["total"] != float64(3) || len(items) != 3 {
		t.Fatalf("不带条件应返回 3 条：%d %v", code, body)
	}
	first := items[0]
	products, _ := first["products"].([]any)
	if first["id"] != "CVE-2024-9001" || first["kev"] != true || first["kev_added"] != "2024-05-01" || first["cvss_score"] != float64(9.8) ||
		first["local_pocs"] != float64(1) || len(products) != 1 || products[0] != "apache tomcat" || first["published_at"] == "" {
		t.Fatalf("KEV 的应排第一、带收录日期、产品与本地 PoC 条数（停用的不算）：%v", first)
	}
	if items[1]["id"] != "CVE-2024-9003" || items[1]["local_pocs"] != float64(0) || items[2]["id"] != "CVE-2024-9002" {
		t.Fatalf("其余按 CVSS 降序：%v", items)
	}
	// 列表条目不带参考链接、版本约束与 KEV 的处置细节（详情才带）：一页几十条各带几十条链接，回包白胖。
	for _, item := range items {
		for _, field := range []string{"refs", "constraints", "kev_due", "kev_name", "kev_required_action", "kev_ransomware"} {
			if _, has := item[field]; has {
				t.Errorf("列表条目不该带 %q：%v", field, item)
			}
		}
	}

	for _, tt := range []struct {
		query string
		total float64
		count int
		first string
	}{
		{query: "product=tomcat", total: 2, count: 2, first: "CVE-2024-9001"},
		{query: "q=nginx", total: 1, count: 1, first: "CVE-2024-9003"},
		{query: "cve=CVE-2024-9002", total: 1, count: 1, first: "CVE-2024-9002"},
		{query: "kev=1", total: 1, count: 1, first: "CVE-2024-9001"},
		{query: "min_cvss=8", total: 2, count: 2, first: "CVE-2024-9001"},
		{query: "sort=newest", total: 3, count: 3, first: "CVE-2024-9003"},
		{query: "days=30", total: 0, count: 0},
		{query: "limit=1", total: 3, count: 1, first: "CVE-2024-9001"},
		{query: "limit=1&offset=3", total: 3, count: 0},
	} {
		code, body = viCall(t, s.listVulnIntelCVEs, "GET", "/api/vulnintel/cves?"+tt.query, "")
		items = viItems(body)
		if code != 200 || body["total"] != tt.total || len(items) != tt.count || (tt.first != "" && items[0]["id"] != tt.first) {
			t.Errorf("%s：code=%d total=%v items=%d，期望 %v / %d / %s", tt.query, code, body["total"], len(items), tt.total, tt.count, tt.first)
		}
	}

	// 坏参数：400、带原因（库层判的越界也走这里）。NaN / Inf 不是合法的 CVSS 下限（比较恒为假，等于悄悄不筛）；
	// 翻页翻到天上去也一样拒掉，不让它扫完整张表再丢。
	for _, query := range []string{"limit=x", "kev=maybe", "min_cvss=abc", "min_cvss=11", "min_cvss=NaN", "min_cvss=Inf", "days=-1",
		"sort=bogus", "offset=-2", "offset=100001"} {
		code, body = viCall(t, s.listVulnIntelCVEs, "GET", "/api/vulnintel/cves?"+query, "")
		if code != http.StatusBadRequest || body["error"] == nil {
			t.Errorf("%s：应 400 带原因，得到 %d %v", query, code, body)
		}
	}
}

func TestVulnIntelCVEDetail(t *testing.T) {
	m := viSyncTestDB(t)
	viCVESeed(t, m)
	s := &Server{m: m}
	// 路径参数要经路由才有：拿一个小 mux 包一层。
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/vulnintel/cves/{id}", s.getVulnIntelCVE)
	call := func(id string) (int, map[string]any) {
		t.Helper()
		return viCall(t, mux.ServeHTTP, "GET", "/api/vulnintel/cves/"+id, "")
	}

	code, body := call("cve-2024-9001")
	constraints, _ := body["constraints"].([]any)
	refs, _ := body["refs"].([]any)
	pocs, _ := body["local_pocs"].([]any)
	if code != 200 || body["id"] != "CVE-2024-9001" || len(constraints) != 1 || len(refs) != 2 || len(pocs) != 1 ||
		body["kev"] != true || body["kev_added"] != "2024-05-01" {
		t.Fatalf("详情不对：%d %v", code, body)
	}
	poc0, _ := pocs[0].(map[string]any)
	if poc0["name"] != "Tomcat RCE note" || poc0["verified"] != true || poc0["id"] == nil {
		t.Fatalf("本地 PoC 的引用不对（只要启用中的）：%v", pocs[0])
	}

	// 没有本地 PoC 的：local_pocs 是空数组，不是 null。
	code, body = call("CVE-2024-9003")
	pocs, _ = body["local_pocs"].([]any)
	if code != 200 || pocs == nil || len(pocs) != 0 {
		t.Fatalf("没有本地 PoC 应是空数组：%d %v", code, body["local_pocs"])
	}
	// 没有这一条：404；编号写不全：400。
	if code, body = call("CVE-2999-0001"); code != http.StatusNotFound {
		t.Fatalf("没有这一条应 404：%d %v", code, body)
	}
	if code, body = call("CVE-2024-90"); code != http.StatusBadRequest {
		t.Fatalf("编号写不全应 400：%d %v", code, body)
	}
}

// 列表的参数解析单独钉一遍：各参数落到 db.CVEFilter 的哪一项。
func TestVulnIntelCVEFilterParams(t *testing.T) {
	f, err := vulnintelCVEFilter(url.Values{"q": {" tomcat rce "}, "product": {"Tomcat"}, "cve": {"CVE-2024-34"}, "kev": {"true"},
		"min_cvss": {"7.5"}, "days": {"30"}, "sort": {"Newest"}, "limit": {"5"}, "offset": {"20"}})
	want := db.CVEFilter{Query: "tomcat rce", ID: "CVE-2024-34", Product: "Tomcat", KEVOnly: true, MinCVSS: 7.5, Days: 30, Sort: "newest", Limit: 5, Offset: 20}
	if err != nil || !reflect.DeepEqual(f, want) {
		t.Fatalf("解析结果 = %+v %v，期望 %+v", f, err, want)
	}
	f, err = vulnintelCVEFilter(url.Values{"kev": {"0"}})
	if err != nil || !reflect.DeepEqual(f, db.CVEFilter{Limit: db.CVEDefaultListLimit}) {
		t.Fatalf("kev=0 等于不限，其余用默认值 = %+v %v", f, err)
	}
}
