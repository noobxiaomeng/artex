package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/vulnintel"
)

// 本文件的用例钉住漏洞情报的检索层：检索列的三元组索引（尽力装、装不上退化成全表扫）与 SearchCVEs 的筛选、
// 排序、分页，以及工具层要的几个批量读取。走真实库（隔离库 artex_test）。

// ---- 检索列的三元组索引 ----

// requireVulnIntelIndex 没有三元组索引时跳过：有的库不许应用账号装扩展（设计上允许，检索退化成全表扫）。
func requireVulnIntelIndex(t *testing.T, q rowQuerier) {
	t.Helper()
	var indexed bool
	if err := q.QueryRowContext(t.Context(), vulnintelIndexExistsSQL, vulnintelSearchIndexName).Scan(&indexed); err != nil {
		t.Fatal(err)
	}
	if !indexed {
		t.Skipf("当前库没有 %s（装不了 pg_trgm？），跳过索引命中检查", vulnintelSearchIndexName)
	}
}

// TestEnsureVulnIntelSearchIndex：先装扩展、再建索引；哪一步失败都把错报出来（Open 拿到错只记日志）。
func TestEnsureVulnIntelSearchIndex(t *testing.T) {
	var statements []string
	err := ensureVulnIntelSearchIndex(t.Context(), schemaExecFunc(func(_ context.Context, query string, _ ...any) (sql.Result, error) {
		statements = append(statements, query)
		return nil, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(statements) != 2 || !strings.Contains(statements[0], "CREATE EXTENSION IF NOT EXISTS pg_trgm") {
		t.Fatalf("应先装扩展、再建索引：%q", statements)
	}
	want := "CREATE INDEX IF NOT EXISTS " + vulnintelSearchIndexName + " ON vulnintel.cves USING gin (search_text gin_trgm_ops)"
	if statements[1] != want {
		t.Fatalf("索引语句不对：\n got %s\nwant %s", statements[1], want)
	}

	// 扩展装不上就停：不去建索引。
	denied := errors.New("permission denied to create extension")
	attempts := 0
	err = ensureVulnIntelSearchIndex(t.Context(), schemaExecFunc(func(context.Context, string, ...any) (sql.Result, error) {
		attempts++
		return nil, denied
	}))
	if !errors.Is(err, denied) || attempts != 1 {
		t.Fatalf("扩展装不上：attempts=%d err=%v", attempts, err)
	}

	// 扩展装上了、索引建不成，也照样报出来。
	broken := errors.New("index build failed")
	err = ensureVulnIntelSearchIndex(t.Context(), schemaExecFunc(func(_ context.Context, query string, _ ...any) (sql.Result, error) {
		if strings.Contains(query, "CREATE EXTENSION") {
			return nil, nil
		}
		return nil, broken
	}))
	if !errors.Is(err, broken) {
		t.Fatalf("索引建不成应报错，got %v", err)
	}
}

// TestOpenInstallsVulnIntelSearchIndex：openReproDB 走的就是应用的 Open。索引是上次运行留下的时，不装它也
// 能过——所以先把它删掉再开一次，开完必须又在了。
func TestOpenInstallsVulnIntelSearchIndex(t *testing.T) {
	d := openReproDB(t)
	if !canInstallTrigram(t, d) {
		t.Skip("当前库的应用账号装不了 pg_trgm（设计上允许），跳过")
	}
	if _, err := d.Exec(`DROP INDEX IF EXISTS vulnintel.` + vulnintelSearchIndexName); err != nil {
		t.Fatal(err)
	}
	reopened := openReproDB(t)
	var indexdef string
	err := reopened.QueryRow(`SELECT indexdef FROM pg_indexes WHERE schemaname = 'vulnintel' AND indexname = $1`, vulnintelSearchIndexName).Scan(&indexdef)
	if err != nil {
		t.Fatalf("Open 之后应有 %s：%v", vulnintelSearchIndexName, err)
	}
	if !strings.Contains(indexdef, "USING gin (search_text gin_trgm_ops)") {
		t.Fatalf("索引定义不对：%s", indexdef)
	}
}

// TestCVECountsReportsSearchIndex：状态里如实报检索列上有没有三元组索引——有是 trigram，没有是 scan。
func TestCVECountsReportsSearchIndex(t *testing.T) {
	d := vulnintelTestDB(t)
	if !canInstallTrigram(t, d) {
		t.Skip("当前库的应用账号装不了 pg_trgm（设计上允许），跳过")
	}
	requireVulnIntelIndex(t, d)
	counts, err := d.CVECounts(t.Context())
	if err != nil || counts.SearchIndex != "trigram" {
		t.Fatalf("有索引应报 trigram：%+v %v", counts, err)
	}

	// 索引不在时报 scan：在会回滚的事务里把它删掉再看。
	tx, err := d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DROP INDEX vulnintel.` + vulnintelSearchIndexName); err != nil {
		t.Fatal(err)
	}
	got, err := cveSearchIndex(t.Context(), tx)
	if err != nil || got != "scan" {
		t.Fatalf("没索引应报 scan：got=%q err=%v", got, err)
	}
}

// ---- 检索 ----

// viSearchFixture 是检索用例的样本，用例里按编号引用：
//
//	CVE-2024-1001  Apache Tomcat RCE via JSP upload      apache tomcat       9.8   EPSS 0.95   2024-05-01
//	CVE-2024-1002  Tomcat information disclosure         apache tomcat       5.3   EPSS 0.02   2024-05-02
//	CVE-2024-1003  NGINX request smuggling RCE           nginx               8.1   KEV         2024-05-03
//	CVE-2024-1004  Spring Framework RCE                  spring framework   10.0              2024-05-04
//	CVE-2023-1005  Confluence OGNL injection             confluence          9.0   KEV         2023-05-05
//	CVE-2023-1006  Generic issue                         （没有产品）          0               2023-05-06
//	CVE-2024-1007  Apache HTTP Server path traversal     apache http server  7.5   EPSS 0.3    2024-05-07
//	CVE-2024-1008  Tomcat 100% completion rate_ test     apache tomcat       6.0               2024-05-08
//	CVE-2026-1009  Fresh issue                           （没有产品）         6.0   EPSS 0.1    一小时前（与上一条同分，靠 EPSS 分先后）
func viSearchFixture() []vulnintel.Record {
	recs := []vulnintel.Record{
		viRecord("CVE-2024-1001", "Apache Tomcat RCE via JSP upload", "apache tomcat"),
		viRecord("CVE-2024-1002", "Tomcat information disclosure", "apache tomcat"),
		viRecord("CVE-2024-1003", "NGINX request smuggling RCE", "nginx"),
		viRecord("CVE-2024-1004", "Spring Framework RCE", "spring framework"),
		viRecord("CVE-2023-1005", "Confluence OGNL injection", "confluence"),
		viRecord("CVE-2023-1006", "Generic issue"),
		viRecord("CVE-2024-1007", "Apache HTTP Server path traversal", "apache http server"),
		viRecord("CVE-2024-1008", "Tomcat 100% completion rate_ test", "apache tomcat"),
		viRecord("CVE-2026-1009", "Fresh issue"),
	}
	recs[1].CVSS31Score, recs[1].CVSS31Severity = 5.3, "MEDIUM"
	recs[2].CVSS31Score, recs[2].CVSS31Severity = 8.1, "HIGH"
	recs[2].KEVAdded, recs[2].KEVName = "2024-06-03", "NginxSmug"
	recs[3].CVSS31Score = 10.0
	recs[4].KEVAdded, recs[4].KEVName = "2023-06-05", "ConfluenceUnauth"
	recs[5].CVSS31Score, recs[5].CVSS31Severity = 0, ""
	recs[6].CVSS31Score, recs[6].CVSS31Severity = 7.5, "HIGH"
	recs[7].CVSS31Score, recs[7].CVSS31Severity = 6.0, "MEDIUM"
	recs[8].CVSS31Score, recs[8].CVSS31Severity = 6.0, "MEDIUM"
	for i := range 8 {
		recs[i].Published = time.Date(2024, 5, 1+i, 0, 0, 0, 0, time.UTC)
	}
	recs[4].Published = time.Date(2023, 5, 5, 0, 0, 0, 0, time.UTC)
	recs[5].Published = time.Date(2023, 5, 6, 0, 0, 0, 0, time.UTC)
	recs[8].Published = time.Now().UTC().Add(-time.Hour)
	return recs
}

// viSeedSearch 写入检索样本与它们的 EPSS 分数。
func viSeedSearch(t *testing.T, d *DB) {
	t.Helper()
	if _, err := d.UpsertCVEs(t.Context(), viSearchFixture()); err != nil {
		t.Fatal(err)
	}
	rows := []vulnintel.EPSSRow{
		{CVE: "CVE-2024-1001", Score: 0.95, Percentile: 0.99},
		{CVE: "CVE-2024-1002", Score: 0.02, Percentile: 0.3},
		{CVE: "CVE-2024-1003", Score: 0.5, Percentile: 0.9},
		{CVE: "CVE-2023-1005", Score: 0.9, Percentile: 0.96},
		{CVE: "CVE-2024-1007", Score: 0.3, Percentile: 0.8},
		{CVE: "CVE-2026-1009", Score: 0.1, Percentile: 0.6},
	}
	if err := d.ApplyEPSS(t.Context(), rows, time.Now()); err != nil {
		t.Fatal(err)
	}
}

// viIDs 取结果里的编号（保持结果顺序）。
func viIDs(list []*vulnintel.CVE) []string {
	ids := make([]string, 0, len(list))
	for _, c := range list {
		ids = append(ids, c.ID)
	}
	return ids
}

// viSearch 断言一次检索的编号顺序与总数。
func viSearch(t *testing.T, d *DB, f CVEFilter, want []string) {
	t.Helper()
	got, total, err := d.SearchCVEs(t.Context(), f)
	if err != nil {
		t.Fatalf("SearchCVEs%+v: %v", f, err)
	}
	if !slices.Equal(viIDs(got), want) || total != len(want) {
		t.Fatalf("SearchCVEs%+v = %v total=%d, want %v", f, viIDs(got), total, want)
	}
}

// TestSearchCVEsByKeyword：按空白切词、每个词都要出现、不分大小写；LIKE 的通配符当普通字符；KEV 里的叫法
// （log4shell 这类）也在检索列里。列表条目带上受影响产品的键。
func TestSearchCVEsByKeyword(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)

	viSearch(t, d, CVEFilter{Query: "Tomcat RCE"}, []string{"CVE-2024-1001"})
	viSearch(t, d, CVEFilter{Query: "tomcat"}, []string{"CVE-2024-1001", "CVE-2024-1008", "CVE-2024-1002"})
	viSearch(t, d, CVEFilter{Query: "confluenceunauth"}, []string{"CVE-2023-1005"})
	viSearch(t, d, CVEFilter{Query: "100% rate_"}, []string{"CVE-2024-1008"})
	// 每个词都要出现：有一个词不在就是没有。
	viSearch(t, d, CVEFilter{Query: "tomcat nginx"}, nil)

	got, _, err := d.SearchCVEs(t.Context(), CVEFilter{Query: "http server"})
	if err != nil || len(got) != 1 || !slices.Equal(got[0].Products, []string{"apache http server"}) {
		t.Fatalf("列表条目应带上受影响产品的键：%+v %v", got, err)
	}
}

// TestSearchCVEsByID：形态完整的编号是相等（不分大小写）；只给一段的是包含；和别的条件是「且」。
func TestSearchCVEsByID(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)

	viSearch(t, d, CVEFilter{ID: "cve-2024-1001"}, []string{"CVE-2024-1001"})
	viSearch(t, d, CVEFilter{ID: " CVE-2024-100 "}, []string{"CVE-2024-1003", "CVE-2024-1004", "CVE-2024-1001", "CVE-2024-1007", "CVE-2024-1008", "CVE-2024-1002"})
	viSearch(t, d, CVEFilter{ID: "CVE-2024-1001", Query: "nomatch"}, nil)
	// 形态完整的是相等，不是包含：编号更长、把它整个含在里面的那条不算。
	if _, err := d.UpsertCVEs(t.Context(), []vulnintel.Record{viRecord("CVE-2024-10011", "longer id")}); err != nil {
		t.Fatal(err)
	}
	viSearch(t, d, CVEFilter{ID: "CVE-2024-1001"}, []string{"CVE-2024-1001"})
}

// TestSearchCVEsByProduct：按产品键的词元子集判——tomcat 找得出 apache tomcat，apache tomcat 也找得出
// 只写了 tomcat 的（CVE-2024-1020 的产品键就是光秃秃的 tomcat）；带别名（httpd → apache http server）；
// 和关键词是「且」。
func TestSearchCVEsByProduct(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)
	if _, err := d.UpsertCVEs(t.Context(), []vulnintel.Record{viRecord("CVE-2024-1020", "bare tomcat", "tomcat")}); err != nil {
		t.Fatal(err)
	}

	tomcat := []string{"CVE-2024-1001", "CVE-2024-1020", "CVE-2024-1008", "CVE-2024-1002"}
	viSearch(t, d, CVEFilter{Product: "Tomcat"}, tomcat)
	viSearch(t, d, CVEFilter{Product: "Apache Tomcat"}, tomcat)
	viSearch(t, d, CVEFilter{Product: "httpd"}, []string{"CVE-2024-1007"})
	viSearch(t, d, CVEFilter{Product: "spring"}, []string{"CVE-2024-1004"})
	viSearch(t, d, CVEFilter{Product: "tomcat", Query: "rce"}, []string{"CVE-2024-1001"})
	viSearch(t, d, CVEFilter{Product: "wordpress"}, nil)
}

// TestSearchCVEsFilters：只看 KEV、CVSS 下限、最近 N 天，可以叠加。
func TestSearchCVEsFilters(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)

	viSearch(t, d, CVEFilter{KEVOnly: true}, []string{"CVE-2023-1005", "CVE-2024-1003"})
	viSearch(t, d, CVEFilter{KEVOnly: true, MinCVSS: 8.5}, []string{"CVE-2023-1005"})
	viSearch(t, d, CVEFilter{MinCVSS: 8}, []string{"CVE-2023-1005", "CVE-2024-1003", "CVE-2024-1004", "CVE-2024-1001"})
	// 下限本身算在内。
	viSearch(t, d, CVEFilter{MinCVSS: 9.8}, []string{"CVE-2023-1005", "CVE-2024-1004", "CVE-2024-1001"})
	viSearch(t, d, CVEFilter{Days: 1}, []string{"CVE-2026-1009"})
	// 1000 天前是 2024-03：2023 年的那条 9.0 分被「最近 N 天」挡在外面。
	viSearch(t, d, CVEFilter{Days: 1000, MinCVSS: 9}, []string{"CVE-2024-1004", "CVE-2024-1001"})
	viSearch(t, d, CVEFilter{KEVOnly: true, Days: 1}, nil)
}

// TestSearchCVEsDefaultOrderIsPriority：不给条件时是「先看哪个」的顺序——KEV 的在前，其次 CVSS 高的，
// 再其次 EPSS 高的，都一样按编号。列表不带版本约束。
func TestSearchCVEsDefaultOrderIsPriority(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)

	want := []string{"CVE-2023-1005", "CVE-2024-1003", "CVE-2024-1004", "CVE-2024-1001", "CVE-2024-1007",
		"CVE-2026-1009", "CVE-2024-1008", "CVE-2024-1002", "CVE-2023-1006"}
	got, total, err := d.SearchCVEs(t.Context(), CVEFilter{})
	if err != nil || !slices.Equal(viIDs(got), want) || total != len(want) {
		t.Fatalf("缺省顺序不对：%v total=%d err=%v", viIDs(got), total, err)
	}
	first, third := got[0], got[2]
	if !first.KEV || first.KEVName != "ConfluenceUnauth" || first.KEVAdded != "2023-06-05" || first.EPSS != 0.9 ||
		third.KEV || !slices.Equal(third.Products, []string{"spring framework"}) || len(third.Constraints) != 0 ||
		len(third.Refs) != 1 || third.CVSS31Score != 10.0 {
		t.Fatalf("列表条目的字段不对：%+v / %+v", first, third)
	}
}

// TestSearchCVEsSortNewest：按新披露的在前。
func TestSearchCVEsSortNewest(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)

	viSearch(t, d, CVEFilter{Sort: CVESortNewest}, []string{"CVE-2026-1009", "CVE-2024-1008", "CVE-2024-1007",
		"CVE-2024-1004", "CVE-2024-1003", "CVE-2024-1002", "CVE-2024-1001", "CVE-2023-1006", "CVE-2023-1005"})
	viSearch(t, d, CVEFilter{Sort: CVESortNewest, Query: "tomcat"}, []string{"CVE-2024-1008", "CVE-2024-1002", "CVE-2024-1001"})
	viSearch(t, d, CVEFilter{Sort: CVESortPriority, Query: "tomcat"}, []string{"CVE-2024-1001", "CVE-2024-1008", "CVE-2024-1002"})
}

// TestSearchCVEsPaging：limit 不给用默认值、超过上限截到上限；offset 为负当 0；总数是分页前的。
func TestSearchCVEsPaging(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)

	got, total, err := d.SearchCVEs(t.Context(), CVEFilter{})
	if err != nil || total != 9 || len(got) != 9 {
		t.Fatalf("不给 limit 应取回全部：%d total=%d err=%v", len(got), total, err)
	}
	// 分页只动这一页，总数仍是分页前的 9。
	for _, page := range []struct {
		offset int
		want   []string
	}{
		{0, []string{"CVE-2023-1005", "CVE-2024-1003", "CVE-2024-1004"}},
		{3, []string{"CVE-2024-1001", "CVE-2024-1007", "CVE-2026-1009"}},
	} {
		got, total, err = d.SearchCVEs(t.Context(), CVEFilter{Limit: 3, Offset: page.offset})
		if err != nil || !slices.Equal(viIDs(got), page.want) || total != 9 {
			t.Fatalf("第 %d 条起的一页不对：%v total=%d err=%v", page.offset, viIDs(got), total, err)
		}
	}
	got, total, err = d.SearchCVEs(t.Context(), CVEFilter{Offset: 100})
	if err != nil || total != 9 || len(got) != 0 || got == nil {
		t.Fatalf("翻过末尾应是空切片、总数不变：%v total=%d err=%v", got, total, err)
	}
	got, _, err = d.SearchCVEs(t.Context(), CVEFilter{Limit: 1000})
	if err != nil || len(got) != 9 {
		t.Fatalf("limit 超过上限：len=%d err=%v", len(got), err)
	}
	if limit, offset := cveListPage(1000, -5); limit != CVEMaxListLimit || offset != 0 {
		t.Fatalf("cveListPage(1000, -5) = (%d, %d)", limit, offset)
	}
	if limit, offset := cveListPage(0, 7); limit != CVEDefaultListLimit || offset != 7 {
		t.Fatalf("cveListPage(0, 7) = (%d, %d)", limit, offset)
	}
}

// TestSearchCVEsRejectsBadFilters：不合法的检索条件报 vulnintel.ErrInvalid（不悄悄回空集）；边界上的放行是对照。
func TestSearchCVEsRejectsBadFilters(t *testing.T) {
	d := vulnintelTestDB(t)
	bad := []struct {
		name string
		f    CVEFilter
	}{
		{"检索词太长", CVEFilter{Query: strings.Repeat("a", 501)}},
		{"CVE 编号里有别的字符", CVEFilter{ID: "CVE-2024-1001'; DROP TABLE cves; --"}},
		{"产品名里没有字母数字", CVEFilter{Product: "!!!"}},
		{"CVSS 下限超过 10", CVEFilter{MinCVSS: 10.1}},
		{"CVSS 下限是负数", CVEFilter{MinCVSS: -1}},
		// NaN 与任何数比较都是假：不单独判就会越过上下限、变成「不筛」。
		{"CVSS 下限是 NaN", CVEFilter{MinCVSS: math.NaN()}},
		{"CVSS 下限是 +Inf", CVEFilter{MinCVSS: math.Inf(1)}},
		{"CVSS 下限是 -Inf", CVEFilter{MinCVSS: math.Inf(-1)}},
		{"天数是负数", CVEFilter{Days: -1}},
		{"天数太大", CVEFilter{Days: 3651}},
		{"排序不认识", CVEFilter{Sort: "bogus"}},
		// 翻页翻到天上去：扫完整张表再丢掉。
		{"offset 太大", CVEFilter{Offset: cveMaxOffset + 1}},
	}
	for _, tt := range bad {
		t.Run(tt.name, func(t *testing.T) {
			_, _, err := d.SearchCVEs(t.Context(), tt.f)
			if !errors.Is(err, vulnintel.ErrInvalid) {
				t.Fatalf("应报 ErrInvalid，got %v", err)
			}
		})
	}
	if _, _, err := d.SearchCVEs(t.Context(), CVEFilter{Query: strings.Repeat("a", 500), MinCVSS: 10, Days: 3650, Sort: CVESortNewest, Offset: cveMaxOffset}); err != nil {
		t.Fatalf("边界上的条件应放行：%v", err)
	}
}

// viPlanNodes 解 EXPLAIN (FORMAT JSON) 的计划，把全部节点摊平。
func viPlanNodes(t *testing.T, plan []byte) []map[string]any {
	t.Helper()
	var doc []struct {
		Plan map[string]any `json:"Plan"`
	}
	if err := json.Unmarshal(plan, &doc); err != nil || len(doc) != 1 {
		t.Fatalf("计划不是一份 JSON：%.300s %v", plan, err)
	}
	nodes := []map[string]any{}
	var walk func(n map[string]any)
	walk = func(n map[string]any) {
		nodes = append(nodes, n)
		if children, ok := n["Plans"].([]any); ok {
			for _, child := range children {
				walk(child.(map[string]any))
			}
		}
	}
	walk(doc[0].Plan)
	return nodes
}

// viNoSeqScan 断言计划里对某张表没有全表扫：关掉全表扫之后仍然出现的，就是索引帮不上的写法。
func viNoSeqScan(t *testing.T, plan []byte, relation string) {
	t.Helper()
	for _, node := range viPlanNodes(t, plan) {
		if node["Node Type"] == "Seq Scan" && node["Relation Name"] == relation {
			t.Fatalf("对 %s 用了全表扫：%.600s", relation, plan)
		}
	}
}

// viUsesIndex 断言计划里有节点走了这个索引。
func viUsesIndex(t *testing.T, plan []byte, index string) {
	t.Helper()
	for _, node := range viPlanNodes(t, plan) {
		if node["Index Name"] == index {
			return
		}
	}
	t.Fatalf("计划里没有走 %s：%.600s", index, plan)
}

// TestSearchCVEsUsesIndexes：EXPLAIN 的是检索真正用的那一段 WHERE——条件写法一改（比如套一层函数），
// 索引就用不上了。表小的时候规划器默认选全表扫，关掉全表扫再看。
func TestSearchCVEsUsesIndexes(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)
	tx, err := d.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`SET LOCAL enable_seqscan = off`); err != nil {
		t.Fatal(err)
	}
	explain := func(f CVEFilter) []byte {
		where, args, err := cveWhere(f)
		if err != nil {
			t.Fatal(err)
		}
		var plan []byte
		err = tx.QueryRow(`EXPLAIN (FORMAT JSON, COSTS OFF) SELECT c.id FROM vulnintel.cves c
LEFT JOIN vulnintel.epss e ON e.cve_id = c.id WHERE `+where, args...).Scan(&plan)
		if err != nil {
			t.Fatalf("EXPLAIN %+v: %v", f, err)
		}
		return plan
	}

	plan := explain(CVEFilter{Query: "tomcat"})
	viNoSeqScan(t, plan, "cves")
	viUsesIndex(t, plan, vulnintelSearchIndexName)
	plan = explain(CVEFilter{Product: "tomcat"})
	viNoSeqScan(t, plan, "cve_products")
	viNoSeqScan(t, plan, "cves")
	plan = explain(CVEFilter{Days: 30})
	viNoSeqScan(t, plan, "cves")
	plan = explain(CVEFilter{KEVOnly: true})
	viNoSeqScan(t, plan, "cves")
}

// ---- 工具层要的批量读取 ----

// TestCVEConstraintsForMany：一次读一批 CVE 的产品约束，按编号分组、组内按产品键排序；没有索引行的编号不在
// 结果里；空批给空 map。
func TestCVEConstraintsForMany(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)
	if _, err := d.UpsertCVEs(t.Context(), []vulnintel.Record{viRecord("CVE-2024-1010", "multi", "zookeeper", "activiti")}); err != nil {
		t.Fatal(err)
	}

	got, err := d.CVEConstraints(t.Context(), []string{"CVE-2024-1010", "CVE-2023-1006", "CVE-2024-1001"})
	if err != nil || len(got) != 2 {
		t.Fatalf("只应有两条有索引行（没有产品的、没问的都不在）：%v %v", got, err)
	}
	cs := got["CVE-2024-1010"]
	if len(cs) != 2 || cs[0].ProductKey != "activiti" || cs[1].ProductKey != "zookeeper" ||
		cs[0].Source != "nvd" || cs[0].CPEURI != "cpe:2.3:a:vendor:activiti" || len(cs[0].Rules) != 1 ||
		cs[0].Rules[0].Start != "1.0" || !cs[0].Rules[0].StartIncl || cs[0].Rules[0].End != "2.0" || cs[0].Rules[0].EndIncl {
		t.Fatalf("约束不对：%+v", cs)
	}
	if got, err = d.CVEConstraints(t.Context(), nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("空批应给空 map：%v %v", got, err)
	}
}

// TestKEVAddedDates：只回在 KEV 里的那几条与它们的收录日期；编号不分大小写；空批给空 map。
func TestKEVAddedDates(t *testing.T) {
	d := vulnintelTestDB(t)
	viSeedSearch(t, d)

	got, err := d.KEVAddedDates(t.Context(), []string{"CVE-2024-1003", "cve-2023-1005", "CVE-2024-1001", "CVE-2999-0000"})
	want := map[string]string{"CVE-2024-1003": "2024-06-03", "CVE-2023-1005": "2023-06-05"}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("KEVAddedDates = %v, want %v (%v)", got, want, err)
	}
	if got, err = d.KEVAddedDates(t.Context(), nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("空批应给空 map：%v %v", got, err)
	}
}

// TestPocsForCVEs：按 CVE 找本地 PoC——只要启用中的；给了类别白名单就只留白名单里的（未分类的要调用方自己带
// 空串进来，与 search_poc 同一个口径）；每个 CVE 里已验证的在前、再按编号；每个 CVE 最多 limit 条。
func TestPocsForCVEs(t *testing.T) {
	d := vulnintelTestDB(t)
	wipePocs(t, d)
	seedPocs(t, d, []poc.Input{
		{Key: "nuclei:tomcat-rce", Name: "Tomcat RCE", CVE: []string{"CVE-2024-1001"}, Severity: "critical",
			Content: "GET /rce", Verified: &pocFlagOn},
		{Key: "manual:shared", Name: "Shared note", CVE: []string{"cve-2024-1001", "CVE-2023-1006"}, Content: "note"},
		{Key: "nuclei:disabled", Name: "Disabled one", CVE: []string{"CVE-2024-1001"}, Content: "GET /old", Enabled: &pocFlagOff},
		{Key: "manual:exploit", Name: "Exploit", CVE: []string{"CVE-2024-1001"}, Content: "POST /pwn", Category: poc.CategoryExploit},
	})

	keys := func(list []CVEPoc) []string {
		out := make([]string, 0, len(list))
		for _, p := range list {
			out = append(out, p.Key)
		}
		return out
	}
	got, err := d.PocsForCVEs(t.Context(), []string{"CVE-2024-1001", "CVE-2023-1006", "CVE-2999-0000"}, nil, 0)
	if err != nil || len(got) != 2 {
		t.Fatalf("应有两个 CVE 有 PoC：%v %v", got, err)
	}
	if !slices.Equal(keys(got["CVE-2024-1001"]), []string{"nuclei:tomcat-rce", "manual:shared", "manual:exploit"}) ||
		!slices.Equal(keys(got["CVE-2023-1006"]), []string{"manual:shared"}) {
		t.Fatalf("PoC 的分组或顺序不对：%v", got)
	}
	if p := got["CVE-2024-1001"][0]; p.CVE != "CVE-2024-1001" || p.ID == 0 || p.Name != "Tomcat RCE" || p.Severity != "critical" || !p.Verified {
		t.Fatalf("PoC 引用的字段不对：%+v", p)
	}
	got, err = d.PocsForCVEs(t.Context(), []string{"CVE-2024-1001"}, []string{"", poc.CategoryVerify}, 0)
	if err != nil || !slices.Equal(keys(got["CVE-2024-1001"]), []string{"nuclei:tomcat-rce", "manual:shared"}) {
		t.Fatalf("类别白名单应挡掉利用类：%v %v", got, err)
	}
	got, err = d.PocsForCVEs(t.Context(), []string{"CVE-2024-1001"}, nil, 1)
	if err != nil || !slices.Equal(keys(got["CVE-2024-1001"]), []string{"nuclei:tomcat-rce"}) {
		t.Fatalf("每个 CVE 最多 limit 条：%v %v", got, err)
	}
	if got, err = d.PocsForCVEs(t.Context(), nil, nil, 0); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("空批应给空 map：%v %v", got, err)
	}
}

// TestCVEProductKeysAreDeduped：同一个产品键在一行里出现两次（NVD 与 CNA 各一条约束）时，列表的受影响产品
// 与 GetCVE 的 Products 都只列一次。
func TestCVEProductKeysAreDeduped(t *testing.T) {
	d := vulnintelTestDB(t)
	rec := viRecord("CVE-2024-1030", "same product twice", "tomcat")
	rec.Constraints = append(rec.Constraints, vulnintel.Constraint{Source: "cna", ProductKey: "tomcat",
		Rules: []vulnintel.Rule{{Affected: true, Op: "unknown", Raw: "*"}}})
	if _, err := d.UpsertCVEs(t.Context(), []vulnintel.Record{rec}); err != nil {
		t.Fatal(err)
	}
	got, total, err := d.SearchCVEs(t.Context(), CVEFilter{ID: "CVE-2024-1030"})
	if err != nil || total != 1 || !slices.Equal(got[0].Products, []string{"tomcat"}) {
		t.Fatalf("列表的受影响产品应只列一次：%v total=%d err=%v", got, total, err)
	}
	full, err := d.GetCVE(t.Context(), "CVE-2024-1030")
	if err != nil || full == nil || len(full.Constraints) != 2 || !slices.Equal(full.Products, []string{"tomcat"}) {
		t.Fatalf("GetCVE 的约束应两条、产品只列一次：%+v %v", full, err)
	}
}
