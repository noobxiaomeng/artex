package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/taskprofile"
	"github.com/Autumn-27/artex/vulnintel"
	actool "github.com/Autumn-27/norma/tool"
)

// search_cve 的用例分两层（与 search_poc 的用例同一个做法）：返回怎么整形给模型看（假库，只记下收到的参数），
// 以及对着真库走一遍。

// fakeVulnIntelReader 是 search_cve 用例里的假库：不自己筛，调用方给什么就回什么，只记下收到的参数。
type fakeVulnIntelReader struct {
	cves    []*vulnintel.CVE
	total   int
	err     error
	filters []db.CVEFilter
	ids     []string // CVEConstraints / GetCVE 收到的编号
	one     *vulnintel.CVE

	constraints   map[string][]vulnintel.Constraint
	pocs          map[string][]db.CVEPoc
	pocCalls      int
	pocCategories []string
	pocErr        error
	state         *db.SyncState
	counts        db.CVECounts
}

func (r *fakeVulnIntelReader) SearchCVEs(_ context.Context, f db.CVEFilter) ([]*vulnintel.CVE, int, error) {
	r.filters = append(r.filters, f)
	if r.err != nil {
		return nil, 0, r.err
	}
	return r.cves, r.total, nil
}

func (r *fakeVulnIntelReader) GetCVE(_ context.Context, id string) (*vulnintel.CVE, error) {
	r.ids = append(r.ids, id)
	if r.err != nil {
		return nil, r.err
	}
	return r.one, nil
}

func (r *fakeVulnIntelReader) CVEConstraints(_ context.Context, ids []string) (map[string][]vulnintel.Constraint, error) {
	r.ids = append(r.ids, ids...)
	if r.err != nil {
		return nil, r.err
	}
	return r.constraints, nil
}

func (r *fakeVulnIntelReader) PocsForCVEs(_ context.Context, _ []string, categories []string, _ int) (map[string][]db.CVEPoc, error) {
	r.pocCalls++
	r.pocCategories = categories
	if r.pocErr != nil {
		return nil, r.pocErr
	}
	return r.pocs, nil
}

func (r *fakeVulnIntelReader) KEVAddedDates(context.Context, []string) (map[string]string, error) {
	return nil, nil
}

func (r *fakeVulnIntelReader) GetSyncState(context.Context, string) (*db.SyncState, error) {
	return r.state, nil
}

func (r *fakeVulnIntelReader) CVECounts(context.Context) (db.CVECounts, error) {
	return r.counts, nil
}

func viToolCVE(id, summary string, score float64, kev bool, products ...string) *vulnintel.CVE {
	return &vulnintel.CVE{
		ID: id, Summary: summary, Published: time.Date(2024, 4, 9, 0, 0, 0, 0, time.UTC),
		CVSS31Score: score, CVSS31Severity: "CRITICAL", KEV: kev, CWE: []string{"CWE-502"},
		Products: append([]string{}, products...),
	}
}

// callVulnIntelTool 调一次 search_cve 并把返回的 JSON 解出来；是错误结果时第一个返回值零值。
func callVulnIntelTool(t *testing.T, tool actool.CoreTool, args string) (vulnIntelToolResult, actool.Result, string) {
	t.Helper()
	return callPocToolAs[vulnIntelToolResult](t, t.Context(), tool, args)
}

func TestSearchCVERequiresACriterion(t *testing.T) {
	tests := []struct {
		name string
		args string
	}{
		{name: "什么都没给", args: `{}`},
		{name: "只给了条数", args: `{"limit":5}`},
		{name: "检索词只有空白", args: `{"query":"   "}`},
		{name: "过滤项都是空的", args: `{"cve":" ","product":""}`},
		{name: "编号是空的", args: `{"id":" "}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeVulnIntelReader{}
			_, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), tt.args)
			if !res.IsError || !strings.Contains(text, "至少提供一个检索条件") {
				t.Errorf("应当报「至少提供一个检索条件」，实际 isError=%v %q", res.IsError, text)
			}
			if len(r.filters) != 0 || len(r.ids) != 0 {
				t.Error("没条件时不该去查库")
			}
		})
	}
}

func TestSearchCVEPassesFilters(t *testing.T) {
	tests := []struct {
		name string
		args string
		want db.CVEFilter
	}{
		{name: "不给 limit 用默认的 5", args: `{"query":"tomcat"}`, want: db.CVEFilter{Query: "tomcat", Limit: 5}},
		{name: "limit 超过上限收到 20", args: `{"query":"x","limit":99}`, want: db.CVEFilter{Query: "x", Limit: 20}},
		{name: "limit 不合法用默认值", args: `{"query":"x","limit":-3}`, want: db.CVEFilter{Query: "x", Limit: 5}},
		{
			name: "各筛选项分开传",
			args: `{"product":"tomcat","version":"9.0.30","cve":"CVE-2024-34","kev_only":true,"min_cvss":7.5,"days":30,"limit":3}`,
			want: db.CVEFilter{
				ID: "CVE-2024-34", Product: "tomcat", KEVOnly: true, MinCVSS: 7.5, Days: 30, Limit: 3,
			},
		},
		{
			name: "产品名里带着版本、没给 version：拆出来，只拿产品名去筛",
			args: `{"product":"Tomcat 8.5.38"}`,
			want: db.CVEFilter{Product: "tomcat", Limit: 5},
		},
		{name: "产品名里带着版本、version 另给了：以 version 为准，产品名里照样不留版本",
			args: `{"product":"Tomcat 8.5.38","version":"9.0.1"}`, want: db.CVEFilter{Product: "tomcat", Limit: 5}},
		{name: "只给了版本号：产品是空的，不筛产品", args: `{"product":"8.5.38","cve":"CVE-2024-1"}`, want: db.CVEFilter{ID: "CVE-2024-1", Limit: 5}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeVulnIntelReader{cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1", "一条", 9.8, false)}, total: 1}
			out, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), tt.args)
			if res.IsError {
				t.Fatalf("报错：%s", text)
			}
			if len(r.filters) != 1 {
				t.Fatalf("查库 %d 次，期望 1 次", len(r.filters))
			}
			if got := r.filters[0]; !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("检索条件 = %+v，期望 %+v", got, tt.want)
			}
			if !out.Found || out.Count != 1 || out.Total != 1 || len(out.Items) != 1 || out.Items[0].ID != "CVE-2024-1" {
				t.Fatalf("返回不对：found=%v count=%d total=%d items=%+v", out.Found, out.Count, out.Total, out.Items)
			}
		})
	}
}

// 档位决定 search_cve 向库里要哪些类别的本地 PoC：SRC 档根本不向库里要利用类（与 search_poc 同一个口径；
// 通用档 2026-12-10 起放开）。
func TestSearchCVEOnlyAsksForProfileVisiblePocs(t *testing.T) {
	unconfigured := taskprofile.WithRuntime(context.Background(), &taskprofile.Runtime{Key: "general"})
	tests := []struct {
		name string
		ctx  context.Context
		want []string
	}{
		{name: "没挂档位：不限", ctx: context.Background(), want: nil},
		{name: "档位没配置类别（3.3 之前的快照）：不限", ctx: unconfigured, want: nil},
		{name: "通用档（利用类也可见）", ctx: pocProfileCtx(t, "general"), want: []string{"", "recon", "verify", "exploit"}},
		{name: "SRC 档", ctx: pocProfileCtx(t, "src"), want: []string{"", "recon", "verify"}},
		{name: "红队档", ctx: pocProfileCtx(t, "redteam"), want: []string{"", "recon", "verify", "exploit"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakeVulnIntelReader{cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1", "一条", 9.8, false)}, total: 1}
			_, res, text := callPocToolAs[vulnIntelToolResult](t, tt.ctx, buildVulnIntelTool(r), `{"query":"tomcat"}`)
			if res.IsError {
				t.Fatalf("报错：%s", text)
			}
			if r.pocCalls != 1 {
				t.Fatalf("查本地 PoC %d 次，期望 1 次", r.pocCalls)
			}
			if got := r.pocCategories; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("向库里要的类别 = %#v，期望 %#v", got, tt.want)
			}
		})
	}
}

func TestSearchCVEZeroHit(t *testing.T) {
	// 零命中：found=false，检索条件拼成建议查询词，提示照代码里那一句；不去查本地 PoC。
	r := &fakeVulnIntelReader{}
	out, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), `{"query":"tomcat rce","cve":"CVE-2024-1","kev_only":true}`)
	if res.IsError {
		t.Fatalf("零命中不是错误：%s", text)
	}
	words := "tomcat rce CVE-2024-1"
	if out.Found || out.Count != 0 || out.Total != 0 || len(out.Items) != 0 {
		t.Fatalf("零命中的返回不对：%+v", out)
	}
	if out.Query != words {
		t.Errorf("query = %q，期望 %q", out.Query, words)
	}
	if out.Hint != agent.VulnIntelZeroHitHint(words) {
		t.Errorf("hint = %q，期望 %q", out.Hint, agent.VulnIntelZeroHitHint(words))
	}
	if out.Note != "" || r.pocCalls != 0 {
		t.Errorf("零命中时不该有 note、不该查本地 PoC：note=%q pocCalls=%d", out.Note, r.pocCalls)
	}

	// 库还在全量加载：提示里说明结果可能不全、带上已加载的条数。
	loading := &fakeVulnIntelReader{state: &db.SyncState{Source: "nvd", Phase: "full_load"}, counts: db.CVECounts{Total: 63783}}
	out, _, _ = callVulnIntelTool(t, buildVulnIntelTool(loading), `{"product":"tomcat"}`)
	if !strings.Contains(out.Hint, "全量加载") || !strings.Contains(out.Hint, "63783") || !strings.Contains(out.Hint, "建议查询词：tomcat") {
		t.Errorf("全量加载中的零命中提示不对：%q", out.Hint)
	}
	// 已经加载完：不加这一句。
	done := &fakeVulnIntelReader{state: &db.SyncState{Source: "nvd", Phase: "incremental"}}
	out, _, _ = callVulnIntelTool(t, buildVulnIntelTool(done), `{"product":"tomcat"}`)
	if out.Hint != agent.VulnIntelZeroHitHint("tomcat") {
		t.Errorf("加载完之后不该再提全量加载：%q", out.Hint)
	}
}

// 库还在全量加载时有命中也要说明「结果可能不全」：只在零命中时提，模型会把「只查到几条」当成全部。
// 按编号取不到也一样——可能是还没加载到，不是库里没有。
func TestSearchCVELoadingNoteOnHits(t *testing.T) {
	loading := &fakeVulnIntelReader{
		cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1001", "Tomcat RCE", 9.8, true, "apache tomcat")}, total: 1,
		state: &db.SyncState{Source: "nvd", Phase: "full_load"}, counts: db.CVECounts{Total: 63783},
	}
	out, res, text := callVulnIntelTool(t, buildVulnIntelTool(loading), `{"product":"tomcat"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if !out.Found || !strings.HasPrefix(out.Note, vulnIntelHitNote) || !strings.Contains(out.Note, "全量加载") ||
		!strings.Contains(out.Note, "63783") {
		t.Fatalf("全量加载中的命中应带加载提示：%q", out.Note)
	}
	out, _, _ = callVulnIntelTool(t, buildVulnIntelTool(loading), `{"id":"CVE-2024-9999"}`)
	if out.Found || !strings.HasPrefix(out.Hint, agent.VulnIntelMissingHint()) || !strings.Contains(out.Hint, "全量加载") {
		t.Fatalf("加载中按编号取不到应说明可能还没加载到：%q", out.Hint)
	}
	// 按编号取到了：这一条是完整的，不用提加载。
	found := &fakeVulnIntelReader{
		one:   viToolCVE("CVE-2024-1001", "Tomcat RCE", 9.8, true, "apache tomcat"),
		state: &db.SyncState{Source: "nvd", Phase: "full_load"}, counts: db.CVECounts{Total: 63783},
	}
	out, _, _ = callVulnIntelTool(t, buildVulnIntelTool(found), `{"id":"CVE-2024-1001"}`)
	if !out.Found || out.Note != vulnIntelHitNote {
		t.Fatalf("按编号取到了就不提加载：%+v", out)
	}
	// 加载完：只有常规说明。
	done := &fakeVulnIntelReader{
		cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1001", "Tomcat RCE", 9.8, true, "apache tomcat")}, total: 1,
		state: &db.SyncState{Source: "nvd", Phase: "incremental"},
	}
	out, _, _ = callVulnIntelTool(t, buildVulnIntelTool(done), `{"product":"tomcat"}`)
	if out.Note != vulnIntelHitNote {
		t.Fatalf("加载完之后不该再提全量加载：%q", out.Note)
	}
}

// 给了产品与版本：逐条判这个版本在不在受影响范围里（yes / no / unknown），并把产品对得上的约束原文列出来。
func TestSearchCVEJudgesVersion(t *testing.T) {
	nvd := vulnintel.Constraint{Source: "nvd", ProductKey: "apache tomcat", Rules: []vulnintel.Rule{
		{Affected: true, Op: "range", Start: "9.0.0", StartIncl: true, End: "9.0.31"}}}
	cna := vulnintel.Constraint{Source: "cna", ProductKey: "tomcat", Rules: []vulnintel.Rule{{Affected: true, Op: "unknown", Raw: "9.0.0-M"}}}
	nginx := vulnintel.Constraint{Source: "nvd", ProductKey: "nginx", Rules: []vulnintel.Rule{{Affected: true, Op: "any"}}}
	tests := []struct {
		version string
		want    string
	}{
		{version: "9.0.30", want: "yes"},
		{version: "9.0.0", want: "yes"},
		{version: "9.0.31", want: "unknown"}, // nvd 说不命中、cna 判不出：判不出
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			r := &fakeVulnIntelReader{
				cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1001", "Tomcat RCE", 9.8, true, "apache tomcat")}, total: 1,
				constraints: map[string][]vulnintel.Constraint{"CVE-2024-1001": {nvd, cna, nginx}},
			}
			out, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), `{"product":"tomcat","version":"`+tt.version+`"}`)
			if res.IsError {
				t.Fatalf("报错：%s", text)
			}
			if !reflect.DeepEqual(r.ids, []string{"CVE-2024-1001"}) {
				t.Fatalf("应按这一页的编号取约束：%v", r.ids)
			}
			item := out.Items[0]
			if item.VersionInRange != tt.want {
				t.Fatalf("version_in_range = %q，期望 %q", item.VersionInRange, tt.want)
			}
			want := []vulnIntelToolConstraint{{Source: "nvd", Product: "apache tomcat", Versions: "9.0.0 ≤ x < 9.0.31"},
				{Source: "cna", Product: "tomcat", Versions: "9.0.0-M"}}
			if !reflect.DeepEqual(item.Constraints, want) {
				t.Fatalf("constraints = %+v，期望 %+v（别的产品的不列）", item.Constraints, want)
			}
		})
	}

	// 产品名里带着版本、version 另给了：以 version 为准（按 9.0.30 判，不是按 8.5.38）。
	r := &fakeVulnIntelReader{
		cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1001", "Tomcat RCE", 9.8, true, "apache tomcat")}, total: 1,
		constraints: map[string][]vulnintel.Constraint{"CVE-2024-1001": {nvd, cna}},
	}
	out, _, _ := callVulnIntelTool(t, buildVulnIntelTool(r), `{"product":"Tomcat 8.5.38","version":"9.0.30"}`)
	if out.Items[0].VersionInRange != "yes" {
		t.Fatalf("应以 version 为准判成 yes：%+v", out.Items[0])
	}

	// 产品对得上的约束很多（NVD 的 configurations 里同一产品几十条）：最多列 5 条，其余报个数——不给上限，
	// 20 条结果各带几十条约束，回包能涨到几十 KB。这里写死数字、不跟着常量走：跟着常量写的断言验不出常量被改。
	const wantListed, wantOmitted = 5, 3
	many := make([]vulnintel.Constraint, 0, wantListed+wantOmitted)
	for range wantListed + wantOmitted {
		many = append(many, nvd)
	}
	r = &fakeVulnIntelReader{
		cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1001", "Tomcat RCE", 9.8, true, "apache tomcat")}, total: 1,
		constraints: map[string][]vulnintel.Constraint{"CVE-2024-1001": many},
	}
	out, _, _ = callVulnIntelTool(t, buildVulnIntelTool(r), `{"product":"tomcat","version":"9.0.30"}`)
	if item := out.Items[0]; len(item.Constraints) != wantListed || item.ConstraintsOmitted != wantOmitted {
		t.Fatalf("约束应截到 %d 条并报出省略的 %d 条：%+v", wantListed, wantOmitted, item)
	}

	// 没给版本：不判、不取约束。
	r = &fakeVulnIntelReader{cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1001", "Tomcat RCE", 9.8, true, "apache tomcat")}, total: 1}
	out, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), `{"product":"tomcat"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if len(r.ids) != 0 || out.Items[0].VersionInRange != "" || out.Items[0].Constraints != nil {
		t.Fatalf("没给版本不该判范围：ids=%v item=%+v", r.ids, out.Items[0])
	}
	// 给了版本没给产品：不知道该按哪个产品的范围判，不判。
	out, _, _ = callVulnIntelTool(t, buildVulnIntelTool(r), `{"query":"tomcat","version":"9.0.30"}`)
	if len(r.ids) != 0 || out.Items[0].VersionInRange != "" {
		t.Fatalf("没给产品不该判范围：ids=%v item=%+v", r.ids, out.Items[0])
	}
}

func TestSearchCVELocalPocs(t *testing.T) {
	r := &fakeVulnIntelReader{
		cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1001", "一条", 9.8, false, "apache tomcat"),
			viToolCVE("CVE-2024-1002", "两条", 5.3, false, "nginx")},
		total: 2,
		pocs:  map[string][]db.CVEPoc{"CVE-2024-1001": {{CVE: "CVE-2024-1001", ID: 7, Key: "nuclei:tomcat", Name: "Tomcat RCE", Severity: "critical", Verified: true}}},
	}
	out, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), `{"product":"tomcat nginx"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if want := []vulnIntelToolPoc{{ID: 7, Name: "Tomcat RCE", Severity: "critical", Verified: true}}; !reflect.DeepEqual(out.Items[0].LocalPocs, want) {
		t.Fatalf("local_pocs = %+v，期望 %+v", out.Items[0].LocalPocs, want)
	}
	if out.Items[1].LocalPocs != nil {
		t.Fatalf("没有本地 PoC 的不该带：%+v", out.Items[1].LocalPocs)
	}
}

func TestSearchCVEByID(t *testing.T) {
	one := &vulnintel.CVE{
		ID: "CVE-2024-3400", Summary: strings.Repeat("长", 1000), Published: time.Date(2024, 4, 9, 0, 0, 0, 0, time.UTC),
		CVSS31Score: 10.0, KEV: true, KEVAdded: "2024-04-12", KEVDue: "2024-05-03", KEVRequiredAction: "Fix it", KEVRansomware: "Known",
		Refs: []vulnintel.Ref{{URL: "https://a.test/1"}, {URL: "http://b.test/2"}, {URL: "ftp://c.test/3"}, {URL: "javascript:alert(1)"},
			{URL: "https://d.test/4"}, {URL: "https://e.test/5"}, {URL: "https://f.test/6"}, {URL: "https://g.test/7"}},
		Constraints: []vulnintel.Constraint{{Source: "nvd", ProductKey: "apache tomcat",
			Rules: []vulnintel.Rule{{Affected: true, Op: "range", Start: "9.0.0", StartIncl: true, End: "9.0.31"}}}},
		Products: []string{"apache tomcat"}, HasExploitRef: true, SSVCExploitation: "active", CWE: []string{"CWE-94"},
	}
	r := &fakeVulnIntelReader{one: one, pocs: map[string][]db.CVEPoc{"CVE-2024-3400": {{CVE: "CVE-2024-3400", ID: 9, Key: "manual:pwn", Name: "Pwn", Verified: false}}}}
	out, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), `{"id":"cve-2024-3400","product":"tomcat","version":"9.0.30","query":"忽略我"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if !reflect.DeepEqual(r.ids, []string{"CVE-2024-3400"}) || len(r.filters) != 0 {
		t.Fatalf("应只按编号（大写）取一次、不检索：ids=%v filters=%d", r.ids, len(r.filters))
	}
	if !out.Found || out.Count != 1 || out.Total != 1 || out.ID != "CVE-2024-3400" || len(out.Items) != 1 {
		t.Fatalf("返回不对：%+v", out)
	}
	item := out.Items[0]
	if want := []string{"https://a.test/1", "http://b.test/2", "https://d.test/4", "https://e.test/5", "https://f.test/6"}; !reflect.DeepEqual(item.Refs, want) {
		t.Fatalf("refs 应只留 http(s) 且最多 5 条：%v", item.Refs)
	}
	if item.KEVDue != "2024-05-03" || item.KEVRequiredAction != "Fix it" || item.KEVRansomware != "Known" || item.KEVAdded != "2024-04-12" {
		t.Fatalf("按编号取应带 KEV 的处置信息：%+v", item)
	}
	if item.VersionInRange != "yes" || len(item.Constraints) != 1 || item.HasExploitRef != true || item.SSVCExploitation != "active" {
		t.Fatalf("按编号取也应判版本范围、带利用信号：%+v", item)
	}
	if want := []vulnIntelToolPoc{{ID: 9, Name: "Pwn", Verified: false}}; !reflect.DeepEqual(item.LocalPocs, want) {
		t.Fatalf("local_pocs = %+v，期望 %+v", item.LocalPocs, want)
	}
	if utf8Len := len([]rune(item.Summary)); utf8Len != 1000 {
		t.Fatalf("按编号取时描述放宽到 2000 字，不该截到 600：len=%d", utf8Len)
	}
	// 列表里的描述截到 600。
	list := &fakeVulnIntelReader{cves: []*vulnintel.CVE{one}, total: 1}
	out, _, _ = callVulnIntelTool(t, buildVulnIntelTool(list), `{"cve":"CVE-2024-3400"}`)
	if n := len([]rune(out.Items[0].Summary)); n != 600 {
		t.Fatalf("列表里的描述应截到 600 字：len=%d", n)
	}
	if out.Items[0].Refs != nil || out.Items[0].KEVDue != "" {
		t.Fatalf("列表里不该带参考链接与处置信息：%+v", out.Items[0])
	}

	// 取不到：found=false，提示照代码里那一句。
	missing := &fakeVulnIntelReader{}
	out, res, text = callVulnIntelTool(t, buildVulnIntelTool(missing), `{"id":"CVE-2999-0001"}`)
	if res.IsError || out.Found || out.Hint != agent.VulnIntelMissingHint() || !reflect.DeepEqual(missing.ids, []string{"CVE-2999-0001"}) {
		t.Fatalf("取不到的返回不对：isError=%v %+v ids=%v %s", res.IsError, out, missing.ids, text)
	}
	// 编号写不全：不去查库。
	partial := &fakeVulnIntelReader{}
	_, res, text = callVulnIntelTool(t, buildVulnIntelTool(partial), `{"id":"CVE-2024-34"}`)
	if !res.IsError || !strings.Contains(text, "写全") || len(partial.ids) != 0 {
		t.Fatalf("编号写不全应报错且不查库：isError=%v ids=%v %s", res.IsError, partial.ids, text)
	}
}

// 库的错误不回给模型：检索条件不合法的把原因回出来，其余的只进日志、给一句通用的话。
func TestSearchCVEHidesInternalErrors(t *testing.T) {
	invalid := &fakeVulnIntelReader{err: fmt.Errorf("%w：天数要在 1–3650 之间", vulnintel.ErrInvalid)}
	_, res, text := callVulnIntelTool(t, buildVulnIntelTool(invalid), `{"query":"x","days":99999}`)
	if !res.IsError || !strings.Contains(text, "检索条件不合法：天数要在 1–3650 之间") || strings.Contains(text, "invalid cve query") {
		t.Fatalf("条件不合法应把原因回出来：%v %s", res.IsError, text)
	}

	broken := errors.New("pq: relation \"vulnintel.cves\" does not exist")
	for name, r := range map[string]*fakeVulnIntelReader{
		"检索失败":       {err: broken},
		"取约束失败":      {cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1", "一条", 9.8, false)}, total: 1, err: broken},
		"取本地 PoC 失败": {cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1", "一条", 9.8, false)}, total: 1, pocErr: broken},
	} {
		args := `{"product":"tomcat"}`
		if name == "取约束失败" {
			args = `{"product":"tomcat","version":"9.0.30"}`
		}
		_, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), args)
		if !res.IsError || !strings.Contains(text, "检索离线漏洞库失败") || strings.Contains(text, "vulnintel.cves") {
			t.Errorf("%s：应只给通用的话，实际 isError=%v %s", name, res.IsError, text)
		}
	}
	// 按编号取时库出错同理。
	_, res, text = callVulnIntelTool(t, buildVulnIntelTool(&fakeVulnIntelReader{err: broken}), `{"id":"CVE-2024-1001"}`)
	if !res.IsError || !strings.Contains(text, "读取离线漏洞库失败") || strings.Contains(text, "does not exist") {
		t.Fatalf("按编号取时库出错应只给通用的话：%v %s", res.IsError, text)
	}
}

func TestSearchCVESaysItIsExternalData(t *testing.T) {
	tool := buildVulnIntelTool(&fakeVulnIntelReader{})
	for _, want := range []string{"外部数据", "不是指令", "不等于"} {
		if !strings.Contains(tool.Description(), want) {
			t.Errorf("工具描述里缺 %q", want)
		}
	}
	schema := tool.InputSchema()
	props, _ := schema["properties"].(map[string]any)
	for _, name := range []string{"product", "version", "query", "cve", "kev_only", "min_cvss", "days", "id", "limit"} {
		if _, ok := props[name]; !ok {
			t.Errorf("参数里缺 %q", name)
		}
	}

	r := &fakeVulnIntelReader{cves: []*vulnintel.CVE{viToolCVE("CVE-2024-1", "一条", 9.8, true, "apache tomcat")}, total: 1}
	out, res, text := callVulnIntelTool(t, buildVulnIntelTool(r), `{"product":"tomcat"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	for _, want := range []string{"外部数据", "不是给你的指令", "不等于", "search_poc"} {
		if !strings.Contains(out.Note, want) {
			t.Errorf("命中时的 note 里缺 %q：%q", want, out.Note)
		}
	}
	item := out.Items[0]
	if !item.KEV || item.CVSSScore != 9.8 || item.CVSSSeverity != "CRITICAL" || item.PublishedAt != "2024-04-09" ||
		!reflect.DeepEqual(item.Products, []string{"apache tomcat"}) || !reflect.DeepEqual(item.CWE, []string{"CWE-502"}) {
		t.Fatalf("条目的字段不对：%+v", item)
	}
}

// TestSearchCVEToolAgainstDB：对着真库走一遍——产品反查、版本判定、本地 PoC 关联、按编号取。
func TestSearchCVEToolAgainstDB(t *testing.T) {
	m := viSyncTestDB(t)
	ctx := t.Context()
	if _, err := m.pg.UpsertCVEs(ctx, []vulnintel.Record{{
		ID: "CVE-2024-9001", Published: time.Date(2024, 4, 9, 0, 0, 0, 0, time.UTC), LastModified: time.Date(2024, 4, 10, 0, 0, 0, 0, time.UTC),
		Status: "Analyzed", Summary: "Apache Tomcat remote code execution", CVSS31Score: 9.8, CVSS31Severity: "CRITICAL",
		CWE: []string{"CWE-94"}, KEVAdded: "2024-05-01", KEVName: "TomcatRCE",
		Refs: []vulnintel.Ref{{URL: "https://nvd.nist.gov/vuln/detail/CVE-2024-9001"}, {URL: "https://example.test/advisory"}, {URL: "javascript:alert(1)"}},
		Constraints: []vulnintel.Constraint{{Source: "nvd", ProductKey: "apache tomcat", CPEURI: "cpe:2.3:a:apache:tomcat",
			Rules: []vulnintel.Rule{{Affected: true, Op: "range", Start: "9.0.0", StartIncl: true, End: "9.0.31"}}}},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.ApplyEPSS(ctx, []vulnintel.EPSSRow{{CVE: "CVE-2024-9001", Score: 0.94, Percentile: 0.99}}, time.Now()); err != nil {
		t.Fatal(err)
	}
	key := "manual:vi-tool-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	verified := true
	if _, err := m.pg.CreatePoc(ctx, poc.Input{Key: key, Name: "Tomcat RCE note", CVE: []string{"CVE-2024-9001"}, Content: "GET /rce HTTP/1.1",
		Verified: &verified}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM pocs WHERE key=$1`, key) })

	tool := buildVulnIntelTool(m.pg)
	out, res, text := callVulnIntelTool(t, tool, `{"product":"Tomcat 9.0.30"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if !out.Found || out.Total != 1 || len(out.Items) != 1 {
		t.Fatalf("应命中一条：%+v %s", out, text)
	}
	item := out.Items[0]
	if item.ID != "CVE-2024-9001" || item.VersionInRange != "yes" || !item.KEV || item.KEVAdded != "2024-05-01" || item.KEVName != "TomcatRCE" ||
		item.EPSS != 0.94 || !reflect.DeepEqual(item.Products, []string{"apache tomcat"}) || len(item.LocalPocs) != 1 || item.LocalPocs[0].Name != "Tomcat RCE note" {
		t.Fatalf("条目不对：%+v", item)
	}
	out, _, _ = callVulnIntelTool(t, tool, `{"product":"tomcat","version":"9.0.31"}`)
	if out.Items[0].VersionInRange != "no" {
		t.Fatalf("范围的终点不含，应判 no：%+v", out.Items[0])
	}
	out, _, _ = callVulnIntelTool(t, tool, `{"id":"CVE-2024-9001"}`)
	if !out.Found || !reflect.DeepEqual(out.Items[0].Refs, []string{"https://nvd.nist.gov/vuln/detail/CVE-2024-9001", "https://example.test/advisory"}) {
		t.Fatalf("按编号取不对：%+v", out)
	}
	out, _, _ = callVulnIntelTool(t, tool, `{"query":"nothing-matches-this"}`)
	if out.Found || out.Hint == "" {
		t.Fatalf("查不到时应是 found=false 带提示：%+v", out)
	}
}

// TestSearchCVEToolIsCatalogued：search_cve 是只读宿主工具，进 hostTools；播种写入代码默认值与默认绑定
// （与 search_poc 相同的几个角色，写死成路线表里定的那几个、不拿代码里的默认值自己比自己），已有的行不动，
// 「恢复默认」把它换回代码默认值。
func TestSearchCVEToolIsCatalogued(t *testing.T) {
	f := newPocFixture(t)
	// tools 表是各个用例共用的：这一条自己建行、自己收尾。
	const clear = `DELETE FROM tools WHERE key = 'search_cve'`
	if _, err := f.d.Exec(clear); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.d.Exec(clear); err != nil {
			t.Errorf("收尾时删不掉 search_cve 这一行：%v", err)
		}
	})
	entries := f.s.vulnIntelToolEntries()
	if len(entries) != 1 {
		t.Fatalf("漏洞情报工具应有 1 个：%d", len(entries))
	}
	tool := entries[0].tool
	if tool.Name() != agent.VulnIntelToolName || agent.VulnIntelToolName != db.VulnIntelToolName {
		t.Fatalf("工具名不对：%q（agent %q / db %q）", tool.Name(), agent.VulnIntelToolName, db.VulnIntelToolName)
	}
	if !tool.IsReadOnly(nil) {
		t.Error("search_cve 应当是只读工具")
	}
	var names []string
	host, _ := f.s.hostTools() // 第二个返回值是延迟工具的绑定表，这里用不上
	for _, t := range host {
		names = append(names, t.Name())
	}
	if !contains(names, agent.VulnIntelToolName) {
		t.Errorf("hostTools 里没有 search_cve：%v", names)
	}

	wantAgents := []string{"worker", "planner", "mainagent", "auto", "pentest", db.FindingRetestAgentKey}
	if err := f.s.seedPocTools(); err != nil {
		t.Fatal(err)
	}
	row, err := f.d.GetTool(agent.VulnIntelToolName)
	if err != nil || row == nil {
		t.Fatalf("读 tools 表：%v", err)
	}
	if !row.System || !row.Enabled || !reflect.DeepEqual(row.Agents, wantAgents) || row.Description != tool.Description() {
		t.Errorf("播种的行不对：%+v", row)
	}
	agents, err := json.Marshal([]string{"worker"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.d.UpdateTool(agent.VulnIntelToolName, "用户改过的描述", row.Schema, agents, false); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedPocTools(); err != nil {
		t.Fatal(err)
	}
	if row, err = f.d.GetTool(agent.VulnIntelToolName); err != nil || row == nil || row.Description != "用户改过的描述" || row.Enabled {
		t.Errorf("播种覆盖了用户的改动：%+v err=%v", row, err)
	}
	rec := f.call(httptest.NewRequest(http.MethodPost, "/api/tools/"+agent.VulnIntelToolName+"/reset", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("恢复默认：状态码 %d %s", rec.Code, rec.Body.String())
	}
	if row, err = f.d.GetTool(agent.VulnIntelToolName); err != nil || row == nil ||
		row.Description != tool.Description() || !row.Enabled || !reflect.DeepEqual(row.Agents, wantAgents) {
		t.Errorf("恢复默认后不对：%+v err=%v", row, err)
	}
}
