package server

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/poc"
)

// 本文件的用例钉住「retester 复测时先查库」：get_finding_retest_context 的返回里带着按本漏洞的
// CVE / 产品 / 漏洞类从本地 PoC 库预查出的条目（poc_candidates），并告诉 retester 有命中就先
// search_poc(id=…) 取全文。retester 拿得到 search_poc 这件事在 poc_tool_test.go 里钉。

// termPocReader 是按检索词回条目的假库：CVE、产品、检索词各一张表，并记下收到的检索条件。
type termPocReader struct {
	byCVE     map[string][]*poc.Entry
	byProduct map[string][]*poc.Entry
	byQuery   map[string][]*poc.Entry
	filters   []db.PocFilter
	err       error
}

func (r *termPocReader) SearchPocs(_ context.Context, f db.PocFilter) ([]*poc.Entry, int, error) {
	r.filters = append(r.filters, f)
	if r.err != nil {
		return nil, 0, r.err
	}
	var out []*poc.Entry
	switch {
	case f.CVE != "":
		out = r.byCVE[f.CVE]
	case f.Product != "":
		out = r.byProduct[f.Product]
	case f.Query != "":
		out = r.byQuery[f.Query]
	}
	return out, len(out), nil
}

func (r *termPocReader) GetPoc(_ context.Context, _ int64) (*poc.Entry, error) { return nil, nil }

// 这些用例不走 search_poc 的 KEV 标记，查 KEV 一律回空。
func (r *termPocReader) KEVAddedDates(context.Context, []string) (map[string]string, error) {
	return nil, nil
}

func candidateIDs(items []pocCandidate) []int64 {
	out := make([]int64, 0, len(items))
	for _, c := range items {
		out = append(out, c.ID)
	}
	return out
}

func TestLeadingCVEs(t *testing.T) {
	cases := []struct {
		name string
		max  int
		text string
		want []string
	}{
		{name: "标题里的 CVE", max: 5, text: "Spring Boot Actuator 未授权（CVE-2021-21234）", want: []string{"CVE-2021-21234"}},
		{name: "小写归一成大写、重复的只留一个", max: 5, text: "see cve-2020-11023 and CVE-2020-11023", want: []string{"CVE-2020-11023"}},
		{name: "按出现的先后", max: 5, text: "CVE-2021-0002 CVE-2021-0001", want: []string{"CVE-2021-0002", "CVE-2021-0001"}},
		{name: "年份或编号位数不够的不算", max: 5, text: "CVE-2021-123 CVE-21-1234"},
		// 抽取用的是入库解析那一份（poc.ExtractCVEs）：编号位数不设上限，七位以上的也算。
		{name: "编号超过七位的也算", max: 5, text: "CVE-2021-12345678", want: []string{"CVE-2021-12345678"}},
		{name: "没有 CVE", max: 5, text: "SQL 注入 / RCE"},
		{
			name: "复测预查：最多取 5 个",
			max:  5,
			text: "CVE-2021-0001 CVE-2021-0002 CVE-2021-0003 CVE-2021-0004 CVE-2021-0005 CVE-2021-0006",
			want: []string{"CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003", "CVE-2021-0004", "CVE-2021-0005"},
		},
		{
			name: "沉淀条目：最多取 10 个",
			max:  10,
			text: "CVE-2021-0001 CVE-2021-0002 CVE-2021-0003 CVE-2021-0004 CVE-2021-0005 CVE-2021-0006 CVE-2021-0007 CVE-2021-0008 CVE-2021-0009 CVE-2021-0010 CVE-2021-0011 CVE-2021-0012",
			want: []string{"CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003", "CVE-2021-0004", "CVE-2021-0005", "CVE-2021-0006", "CVE-2021-0007", "CVE-2021-0008", "CVE-2021-0009", "CVE-2021-0010"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := leadingCVEs(c.max, c.text)
			if len(c.want) == 0 {
				if len(got) != 0 {
					t.Fatalf("leadingCVEs(%d, %q) = %v，期望没有结果", c.max, c.text, got)
				}
				return
			}
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("leadingCVEs(%d, %q) = %v，期望 %v", c.max, c.text, got, c.want)
			}
		})
	}
	// 多段文本：前一段的排在前，截断跨段生效。
	got := leadingCVEs(3, "CVE-2021-0001 CVE-2021-0002", "CVE-2021-0002 CVE-2021-0003 CVE-2021-0004")
	if want := []string{"CVE-2021-0001", "CVE-2021-0002", "CVE-2021-0003"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("多段文本 = %v，期望 %v", got, want)
	}
}

func TestFindRetestPocCandidates(t *testing.T) {
	// 预查出来的条目要带着 product，按产品查时还要过词元规则（见 poc_product_test.go）。
	entry := func(id int64, product string) *poc.Entry {
		e := pocTestEntry(id, "正文")
		e.Product = product
		return e
	}

	t.Run("CVE 命中排最前，其次是产品，最后是漏洞类；同一条被多个词命中只留一次、记最具体的那个", func(t *testing.T) {
		reader := &termPocReader{
			byCVE: map[string][]*poc.Entry{"CVE-2021-21234": {entry(1, ""), entry(4, "spring_boot")}},
			byProduct: map[string][]*poc.Entry{
				"spring": {entry(4, "spring_boot"), entry(2, "Spring Boot")},
			},
			byQuery: map[string][]*poc.Entry{"未授权访问": {entry(3, "")}},
		}
		f := &db.DBFinding{Name: "Actuator 未授权 CVE-2021-21234", VulnClass: "未授权访问"}
		got, lookup := findRetestPocCandidates(t.Context(), reader, f, []string{"Spring Boot"})
		if ids := candidateIDs(got); !reflect.DeepEqual(ids, []int64{1, 4, 2, 3}) {
			t.Fatalf("顺序 = %v，期望 [1 4 2 3]", ids)
		}
		if got[1].MatchedBy != "cve:CVE-2021-21234" {
			t.Fatalf("同时被 CVE 和产品命中的那条应记 CVE：matched_by = %q", got[1].MatchedBy)
		}
		if got[2].MatchedBy != "product:spring boot" {
			t.Fatalf("按产品命中的那条应记归一后的产品名：matched_by = %q", got[2].MatchedBy)
		}
		if got[0].Name == "" || got[0].ID != 1 {
			t.Fatalf("条目应带着库里的元数据：%+v", got[0])
		}
		if !reflect.DeepEqual(lookup.CVEs, []string{"CVE-2021-21234"}) || !reflect.DeepEqual(lookup.Products, []string{"spring boot"}) || lookup.VulnClass != "未授权访问" {
			t.Fatalf("查了哪些词不对：%+v", lookup)
		}
		if !reflect.DeepEqual(lookup.Counts, []pocLookupCount{
			{Term: "cve:CVE-2021-21234", Hits: 2}, {Term: "product:spring", Hits: 2}, {Term: "product:boot", Hits: 0}, {Term: "vuln_class:未授权访问", Hits: 1},
		}) {
			t.Fatalf("每个词命中几条不对：%+v", lookup.Counts)
		}
	})

	t.Run("带版本号的指纹只拿产品名去查；只取启用的、档位可见的类别", func(t *testing.T) {
		reader := &termPocReader{
			byCVE:     map[string][]*poc.Entry{"CVE-2021-21234": {entry(1, "")}, "CVE-2021-21235": {}},
			byProduct: map[string][]*poc.Entry{"tomcat": {}, "nginx": {}},
		}
		ctx := pocProfileCtx(t, "src")
		f := &db.DBFinding{Name: "CVE-2021-21234 CVE-2021-21235"}
		_, _ = findRetestPocCandidates(ctx, reader, f, []string{" Tomcat 8.5.38 ", "nginx/1.25.3"})
		if len(reader.filters) != 4 {
			t.Fatalf("应查 4 次（2 个 CVE + 2 个产品词元），实际 %d 次", len(reader.filters))
		}
		for _, fl := range reader.filters {
			if fl.Enabled == nil || !*fl.Enabled {
				t.Errorf("应只取启用的条目：Enabled=%v", fl.Enabled)
			}
			if !reflect.DeepEqual(fl.Categories, []string{"", "recon", "verify"}) {
				t.Errorf("SRC 档应只看得到 未分类 / recon / verify：Categories=%v", fl.Categories)
			}
			if fl.WithContent {
				t.Errorf("预查不带正文：WithContent=%v", fl.WithContent)
			}
		}
		for i := range 2 {
			if reader.filters[i].Limit != retestPocPerTerm {
				t.Errorf("CVE 每项最多取 %d 条：Limit=%d", retestPocPerTerm, reader.filters[i].Limit)
			}
		}
		// 取回来的还要按词元规则再筛一遍，所以一次多取一些。
		if fl := reader.filters[2]; fl.Product != "tomcat" || fl.Limit != productFetchLimit {
			t.Errorf("带版本号的指纹应只拿产品名去查、每次取回 %d 条：Product=%q Limit=%d", productFetchLimit, fl.Product, fl.Limit)
		}
	})

	t.Run("CVE 最多查 5 个、产品最多查 8 个、返回最多 8 条", func(t *testing.T) {
		cves := make([]string, 0, 7)
		products := make([]string, 0, 10)
		reader := &termPocReader{byCVE: map[string][]*poc.Entry{}, byProduct: map[string][]*poc.Entry{}}
		for i := 1; i <= 7; i++ {
			cve := "CVE-2021-000" + string(rune('0'+i))
			cves = append(cves, cve)
			reader.byCVE[cve] = []*poc.Entry{entry(int64(i), "")}
		}
		for i := 1; i <= 10; i++ {
			product := "product" + string(rune('a'+i-1))
			products = append(products, strings.ToUpper(product[:1])+product[1:])
			reader.byProduct[product] = []*poc.Entry{entry(int64(100+i), product)}
		}
		f := &db.DBFinding{Name: strings.Join(cves, " ")}
		got, lookup := findRetestPocCandidates(t.Context(), reader, f, products)
		if len(reader.filters) != 13 {
			t.Fatalf("应查 13 次（5 个 CVE + 8 个产品词元），实际 %d 次", len(reader.filters))
		}
		if len(got) != 8 {
			t.Fatalf("返回应最多 8 条，实际 %d 条", len(got))
		}
		if len(lookup.CVEs) != 5 || len(lookup.Products) != 8 {
			t.Fatalf("查了哪些词不对：CVE %d 个、产品 %d 个", len(lookup.CVEs), len(lookup.Products))
		}
	})

	t.Run("没有任何可查的词：不查库", func(t *testing.T) {
		reader := &termPocReader{}
		got, lookup := findRetestPocCandidates(t.Context(), reader, &db.DBFinding{Name: "配置不当"}, nil)
		if got == nil || len(got) != 0 || len(reader.filters) != 0 {
			t.Fatalf("不该查库也不该有结果：got=%v filters=%d", got, len(reader.filters))
		}
		if len(lookup.CVEs) != 0 || len(lookup.Products) != 0 || lookup.VulnClass != "" || lookup.Error != "" {
			t.Fatalf("没有词就不该记任何东西：%+v", lookup)
		}
	})

	t.Run("查库出错：poc_lookup 里只留一句固定的话，原始错误不回给模型", func(t *testing.T) {
		// 三条查询路径各走到一次：按 CVE、按产品、按漏洞类。
		boom := errors.New(`boom pq: relation "pocs" does not exist`)
		cases := []struct {
			name         string
			f            *db.DBFinding
			technologies []string
		}{
			{"按 CVE", &db.DBFinding{Name: "Actuator 未授权 CVE-2021-21234"}, nil},
			{"按产品", &db.DBFinding{Name: "配置不当"}, []string{"Spring Boot"}},
			{"按漏洞类", &db.DBFinding{Name: "配置不当", VulnClass: "未授权访问"}, nil},
		}
		for _, c := range cases {
			reader := &termPocReader{err: boom}
			got, lookup := findRetestPocCandidates(t.Context(), reader, c.f, c.technologies)
			if len(got) != 0 {
				t.Errorf("%s：出错时不该有结果：%v", c.name, got)
			}
			if lookup.Error == "" {
				t.Errorf("%s：应记下查库失败这件事：%+v", c.name, lookup)
			}
			// 库的原始错误里有表名、SQL、驱动报错：只进日志，不随上下文给 retester。
			if strings.Contains(lookup.Error, "boom") || strings.Contains(lookup.Error, "pocs") {
				t.Errorf("%s：poc_lookup.error 不该带库的原始错误：%q", c.name, lookup.Error)
			}
		}
	})

	t.Run("读不到档位、读不到关联资产：同样只回一句固定的话", func(t *testing.T) {
		m := newTestManager(t, t.TempDir())
		s := &Server{m: m}
		if got, lookup := s.retestPocLookup(t.Context(), &db.DBFinding{Name: "CVE-2021-21234"}, errors.New("profile rows: 3 closed")); len(got) != 0 ||
			lookup.Error == "" || strings.Contains(lookup.Error, "profile rows") {
			t.Fatalf("读不到档位：got=%v lookup=%+v", got, lookup)
		}
		// 关掉库：读漏洞关联的资产这一步必然失败。
		if err := m.pg.Close(); err != nil {
			t.Fatal(err)
		}
		if got, lookup := s.retestPocLookup(t.Context(), &db.DBFinding{Name: "CVE-2021-21234", AssetIDs: []int64{1}}, nil); len(got) != 0 ||
			lookup.Error == "" || strings.Contains(lookup.Error, "sql:") {
			t.Fatalf("读不到关联资产：got=%v lookup=%+v", got, lookup)
		}
	})
}

// retestContext 调一次 get_finding_retest_context 并把返回解出来。
func retestContext(t *testing.T, s *Server, fid int64) (map[string]json.RawMessage, string) {
	t.Helper()
	r, conv, _, err := s.m.pg.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	res, err := s.findingRetestTools()[0].Call(intercept.WithConvID(t.Context(), conv.ID), json.RawMessage(`{}`), nil)
	if err != nil || res.IsError || len(res.Content) != 1 {
		t.Fatalf("get_finding_retest_context 失败：res=%+v err=%v", res, err)
	}
	var out map[string]json.RawMessage
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("返回不是合法 JSON：%v\n%.300s", err, res.Content[0].Text)
	}
	return out, res.Content[0].Text
}

func TestRetestContextCarriesPocCandidates(t *testing.T) {
	s, fid := newRetestServer(t)
	if _, err := s.m.pg.Exec(`UPDATE findings SET name = name || ' (CVE-2021-21234)' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	const key = "retest-poc-candidates-test"
	pocID, inserted, err := s.m.pg.UpsertPoc(t.Context(), poc.Input{
		Key: key, Name: "Spring Boot Actuator 未授权访问", CVE: []string{"CVE-2021-21234"},
		Category: poc.CategoryVerify, Source: poc.SourceManual,
	})
	if err != nil || !inserted {
		t.Fatalf("写入测试用的 PoC：id=%d inserted=%v err=%v", pocID, inserted, err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM pocs WHERE key=$1`, key) })

	out, text := retestContext(t, s, fid)
	var candidates []pocCandidate
	if err := json.Unmarshal(out["poc_candidates"], &candidates); err != nil {
		t.Fatalf("poc_candidates 不是数组：%v\n%.400s", err, text)
	}
	if len(candidates) != 1 || candidates[0].ID != pocID || candidates[0].MatchedBy != "cve:CVE-2021-21234" {
		t.Fatalf("poc_candidates = %+v（PoC 编号 %d）", candidates, pocID)
	}
	if candidates[0].Name == "" || candidates[0].Category != poc.CategoryVerify {
		t.Fatalf("条目应带着库里的元数据：%+v", candidates[0])
	}
	var lookup pocLookup
	if err := json.Unmarshal(out["poc_lookup"], &lookup); err != nil {
		t.Fatalf("poc_lookup 解不出：%v", err)
	}
	if !reflect.DeepEqual(lookup.CVEs, []string{"CVE-2021-21234"}) || lookup.Error != "" {
		t.Fatalf("poc_lookup = %+v", lookup)
	}
	var nextStep string
	_ = json.Unmarshal(out["next_step"], &nextStep)
	if !strings.Contains(nextStep, "search_poc(id=") {
		t.Fatalf("有命中时应提示先按编号取全文，next_step = %q", nextStep)
	}
}

func TestRetestContextWithoutPocHits(t *testing.T) {
	s, fid := newRetestServer(t)
	if _, err := s.m.pg.Exec(`UPDATE findings SET name = 'CVE-2021-21234 未授权' WHERE id=$1`, fid); err != nil {
		t.Fatal(err)
	}
	out, text := retestContext(t, s, fid)
	// 没命中也要是空数组，不能是 null（模型看 JSON）。
	if string(out["poc_candidates"]) == "null" || out["poc_candidates"] == nil {
		t.Fatalf("没命中时 poc_candidates 应是空数组：%s", text)
	}
	var nextStep string
	_ = json.Unmarshal(out["next_step"], &nextStep)
	if !strings.Contains(nextStep, "按原证据") {
		t.Fatalf("没命中时应提示按原证据复测，next_step = %q", nextStep)
	}
}
