package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// search_poc 的用例分两层：返回怎么整形给模型看（假库，只记下收到的检索条件），
// 以及对着真库走一遍（隔离库由 artex-wf.py 指定，夹具与接口用例共用）。

// fakePocReader 是 search_poc 用例里的假库：不自己筛，调用方给什么条目就回什么。
type fakePocReader struct {
	entries []*poc.Entry
	total   int
	err     error
	filters []db.PocFilter
	ids     []int64
	// KEV 标记（3.8）：kev 是「在野利用目录里的 CVE 编号 → 收录日期」，kevErr 让查 KEV 这一步失败。
	kev      map[string]string
	kevErr   error
	kevCalls int
	kevIDs   []string
}

func (r *fakePocReader) KEVAddedDates(_ context.Context, ids []string) (map[string]string, error) {
	r.kevCalls++
	r.kevIDs = ids
	if r.kevErr != nil {
		return nil, r.kevErr
	}
	return r.kev, nil
}

func (r *fakePocReader) SearchPocs(_ context.Context, f db.PocFilter) ([]*poc.Entry, int, error) {
	r.filters = append(r.filters, f)
	if r.err != nil {
		return nil, 0, r.err
	}
	return r.entries, r.total, nil
}

func (r *fakePocReader) GetPoc(_ context.Context, id int64) (*poc.Entry, error) {
	r.ids = append(r.ids, id)
	if r.err != nil {
		return nil, r.err
	}
	for _, e := range r.entries {
		if e.ID == id {
			return e, nil
		}
	}
	return nil, nil
}

func pocTestEntry(id int64, content string) *poc.Entry {
	return &poc.Entry{
		ID: id, Name: fmt.Sprintf("条目 %d", id), Content: content,
		CVE: []string{}, Tags: []string{}, Refs: []string{},
		Severity: "high", Category: poc.CategoryVerify, Source: "nuclei", Enabled: true,
	}
}

// TestSearchPocMarksKEV：条目关联的 CVE 在在野利用目录（KEV）里就标出来：kev=true、kev_added 是其中最早的
// 收录日期；库里的编号不分大小写；一条都不是 KEV 的、没写 CVE 的 kev=false。查 KEV 失败不挡 PoC 检索，只是不标。
func TestSearchPocMarksKEV(t *testing.T) {
	r := &fakePocReader{
		entries: []*poc.Entry{pocTestEntry(1, "a"), pocTestEntry(2, "b"), pocTestEntry(3, "c"), pocTestEntry(4, "d")},
		kev:     map[string]string{"CVE-2021-44228": "2021-12-10", "CVE-2021-45046": "2021-12-10", "CVE-2022-22965": "2022-04-04"},
	}
	r.entries[0].CVE = []string{"CVE-2021-44228", "CVE-2022-22965"} // 收录日期一早一晚：取早的
	r.entries[1].CVE = []string{"cve-2021-45046"}
	r.entries[2].CVE = []string{"CVE-2021-9999"}
	out, res, text := callPocTool(t, buildPocTool(r), `{"query":"x"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if len(out.Items) != 4 {
		t.Fatalf("应返回 4 条：%+v", out)
	}
	items := out.Items
	if !items[0].KEV || items[0].KEVAdded != "2021-12-10" {
		t.Errorf("两条都是 KEV 的应标出来、取最早的收录日期：%+v", items[0])
	}
	if !items[1].KEV || items[1].KEVAdded != "2021-12-10" {
		t.Errorf("条目里写的是小写编号，也应标出来：%+v", items[1])
	}
	if items[2].KEV || items[2].KEVAdded != "" {
		t.Errorf("不是 KEV 的不该标：%+v", items[2])
	}
	if items[3].KEV || items[3].KEVAdded != "" {
		t.Errorf("没写 CVE 的不该标：%+v", items[3])
	}
	if r.kevCalls != 1 || !reflect.DeepEqual(r.kevIDs, []string{"CVE-2021-44228", "CVE-2021-45046", "CVE-2021-9999", "CVE-2022-22965"}) {
		t.Errorf("应拿这一页条目的全部编号（大写、排好序）查一次 KEV：calls=%d ids=%v", r.kevCalls, r.kevIDs)
	}

	// 按编号取也标。
	r = &fakePocReader{entries: []*poc.Entry{pocTestEntry(1, "a")}, kev: map[string]string{"CVE-2021-44228": "2021-12-10"}}
	r.entries[0].CVE = []string{"CVE-2021-44228"}
	out, _, _ = callPocTool(t, buildPocTool(r), `{"id":1}`)
	if !out.Items[0].KEV || out.Items[0].KEVAdded != "2021-12-10" {
		t.Errorf("按编号取也应标 KEV：%+v", out.Items[0])
	}

	// 查 KEV 失败：不挡检索，只是不标。
	r = &fakePocReader{entries: []*poc.Entry{pocTestEntry(1, "a")}, kevErr: errors.New("boom")}
	r.entries[0].CVE = []string{"CVE-2021-44228"}
	out, res, text = callPocTool(t, buildPocTool(r), `{"query":"x"}`)
	if res.IsError || !out.Found || out.Items[0].KEV {
		t.Errorf("查 KEV 失败不该挡检索：%v %s %+v", res.IsError, text, out.Items[0])
	}

	// 零命中不查。
	r = &fakePocReader{}
	callPocTool(t, buildPocTool(r), `{"query":"x"}`)
	if r.kevCalls != 0 {
		t.Errorf("零命中不该查 KEV：calls=%d", r.kevCalls)
	}
}

func pocString(s string) *string { return &s }
func pocBool(b bool) *bool       { return &b }

// callPocTool 调一次 search_poc 并把返回的 JSON 解出来；是错误结果时第一个返回值零值。
func callPocTool(t *testing.T, tool actool.CoreTool, args string) (pocToolResult, actool.Result, string) {
	t.Helper()
	return callPocToolAs[pocToolResult](t, t.Context(), tool, args)
}

// callPocToolCtx 是 callPocTool 的带 ctx 版本：档位挂在 ctx 上，按档位过滤的用例要从这里进。
func callPocToolCtx(
	t *testing.T,
	ctx context.Context,
	tool actool.CoreTool,
	args string,
) (pocToolResult, actool.Result, string) {
	t.Helper()
	return callPocToolAs[pocToolResult](t, ctx, tool, args)
}

// callPocToolAs 调一次 PoC 工具（search_poc / add_poc 共用），把返回的 JSON 解成 T；是错误结果时第一个返回值零值。
func callPocToolAs[T any](
	t *testing.T,
	ctx context.Context,
	tool actool.CoreTool,
	args string,
) (T, actool.Result, string) {
	t.Helper()
	res, err := tool.Call(ctx, json.RawMessage(args), nil)
	if err != nil {
		t.Fatalf("工具把错误当 error 返回了（应当装进结果里给模型看）：%v", err)
	}
	if len(res.Content) != 1 {
		t.Fatalf("返回了 %d 段内容，期望 1 段", len(res.Content))
	}
	text := res.Content[0].Text
	var out T
	if res.IsError {
		return out, res, text
	}
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("返回不是合法的 JSON：%v\n%.300s", err, text)
	}
	return out, res, text
}

// pocProfileCtx 造一个挂着内嵌档位（key）的 ctx，与任务运行时挂档位是同一种挂法。
func pocProfileCtx(t *testing.T, key string) context.Context {
	t.Helper()
	def, err := taskprofile.Load(key)
	if err != nil {
		t.Fatalf("Load(%s) 报错: %v", key, err)
	}
	return taskprofile.WithRuntime(context.Background(), taskprofile.RuntimeFromDefinition(def))
}

func TestSearchPocRequiresACriterion(t *testing.T) {
	tests := []struct {
		name string
		args string
	}{
		{name: "什么都没给", args: `{}`},
		{name: "只给了条数", args: `{"limit":5}`},
		{name: "检索词只有空白", args: `{"query":"   "}`},
		{name: "过滤项都是空的", args: `{"cve":" ","tag":""}`},
		{name: "编号是 0", args: `{"id":0}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakePocReader{}
			_, res, text := callPocTool(t, buildPocTool(r), tt.args)
			if !res.IsError || !strings.Contains(text, "至少提供") {
				t.Errorf("应当报「至少提供一个检索条件」，实际 isError=%v %q", res.IsError, text)
			}
			if len(r.filters) != 0 || len(r.ids) != 0 {
				t.Error("没条件时不该去查库")
			}
		})
	}
}

func TestSearchPocPassesFiltersAndOnlyAsksForEnabled(t *testing.T) {
	tests := []struct {
		name string
		args string
		want db.PocFilter
	}{
		{name: "不给 limit 用默认的 5", args: `{"query":"log4j"}`, want: db.PocFilter{Query: "log4j", Limit: 5}},
		{name: "limit 超过上限收到 20", args: `{"query":"x","limit":99}`, want: db.PocFilter{Query: "x", Limit: 20}},
		{name: "limit 不合法用默认值", args: `{"query":"x","limit":-3}`, want: db.PocFilter{Query: "x", Limit: 5}},
		{
			name: "各筛选项分开传",
			args: `{"cve":"CVE-2021-44228","product":"log4j","vuln_type":"rce","severity":"high","tag":"java","limit":3}`,
			want: db.PocFilter{
				CVE: "CVE-2021-44228", Product: "log4j", VulnType: pocString("rce"),
				Severity: pocString("high"), Tag: "java", Limit: 3,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := &fakePocReader{entries: []*poc.Entry{pocTestEntry(1, "正文")}}
			out, res, text := callPocTool(t, buildPocTool(r), tt.args)
			if res.IsError {
				t.Fatalf("报错：%s", text)
			}
			if len(r.filters) != 1 {
				t.Fatalf("查库 %d 次，期望 1 次", len(r.filters))
			}
			got := r.filters[0]
			// 两个开关每次都一样：只要启用的、要正文。比完再抹掉，剩下的与期望逐字段对。
			if got.Enabled == nil || !*got.Enabled {
				t.Fatal("没有限定只要启用的条目")
			}
			if !got.WithContent {
				t.Fatal("没有要正文")
			}
			got.Enabled, got.WithContent = nil, false
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("检索条件 = %+v，期望 %+v", got, tt.want)
			}
			if !out.Found || out.Count != 1 || len(out.Items) != 1 || out.Items[0].Content != "正文" {
				t.Fatalf("返回不对：found=%v count=%d items=%+v", out.Found, out.Count, out.Items)
			}
		})
	}
}

// 档位决定 search_poc 向库里要哪些类别：SRC 档根本不向库里要利用类（不是查回来再滤掉），
// 通用 / 红队档要（通用档 2026-12-10 起放开）；未分类的各档都要；没挂档位、或档位没配置类别（3.3 之前的快照）时不限。
func TestSearchPocOnlyAsksForProfileVisibleCategories(t *testing.T) {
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
			r := &fakePocReader{entries: []*poc.Entry{pocTestEntry(1, "正文")}}
			_, res, text := callPocToolCtx(t, tt.ctx, buildPocTool(r), `{"query":"log4j"}`)
			if res.IsError {
				t.Fatalf("报错：%s", text)
			}
			if len(r.filters) != 1 {
				t.Fatalf("查库 %d 次，期望 1 次", len(r.filters))
			}
			if got := r.filters[0].Categories; !reflect.DeepEqual(got, tt.want) {
				t.Errorf("向库里要的类别 = %#v，期望 %#v", got, tt.want)
			}
		})
	}
}

func TestSearchPocZeroHit(t *testing.T) {
	// 零命中：found=false，检索条件拼成建议查询词（严重度不算检索词），提示照代码里那一句。
	r := &fakePocReader{}
	out, res, text := callPocTool(t, buildPocTool(r), `{"query":"log4j","cve":"CVE-2021-44228","severity":"high"}`)
	if res.IsError {
		t.Fatalf("零命中不是错误：%s", text)
	}
	words := "log4j CVE-2021-44228"
	if out.Found || out.Count != 0 || out.Total != 0 || len(out.Items) != 0 {
		t.Fatalf("零命中的返回不对：%+v", out)
	}
	if out.Query != words {
		t.Errorf("query = %q，期望 %q", out.Query, words)
	}
	if out.Hint != agent.PocZeroHitHint(words) {
		t.Errorf("hint = %q，期望 %q", out.Hint, agent.PocZeroHitHint(words))
	}
	if !strings.Contains(out.Hint, "建议查询词："+words) {
		t.Errorf("提示里没带上建议查询词：%q", out.Hint)
	}
	if out.Note != "" {
		t.Errorf("零命中时不该有 note：%q", out.Note)
	}

	// 多余的空白收掉。
	out, _, _ = callPocTool(t, buildPocTool(&fakePocReader{}), `{"query":"  a   b ","product":" log4j "}`)
	if out.Query != "a b log4j" {
		t.Errorf("query = %q，期望 %q", out.Query, "a b log4j")
	}
}

func TestSearchPocHitsAreShapedForTheModel(t *testing.T) {
	long := pocTestEntry(2, strings.Repeat("字", 5000))
	long.Refs = []string{
		"https://a.example/x", "http://b.example/y", "javascript:alert(1)", "ftp://c.example/z", "不是链接",
	}
	long.Description = strings.Repeat("描", 3000)
	short := pocTestEntry(3, "GET / HTTP/1.1")

	t.Run("默认每条截到上限，并说明怎么取全文", func(t *testing.T) {
		r := &fakePocReader{entries: []*poc.Entry{long, short}, total: 9}
		out, res, text := callPocTool(t, buildPocTool(r), `{"query":"字"}`)
		if res.IsError {
			t.Fatalf("报错：%s", text)
		}
		if out.Source != "local_poc_db" || !out.Found || out.Count != 2 || out.Total != 9 || out.Note != pocHitNote {
			t.Fatalf("外壳不对：%+v", out)
		}
		first := out.Items[0]
		if got := utf8.RuneCountInString(first.Content); got != pocToolContentRunes {
			t.Errorf("第一条正文 %d 个字符，期望截到 %d", got, pocToolContentRunes)
		}
		if !first.ContentTruncated || !strings.Contains(first.FullHint, "search_poc(id=2)") {
			t.Errorf("截断标记不对：truncated=%v hint=%q", first.ContentTruncated, first.FullHint)
		}
		if got := utf8.RuneCountInString(first.Description); got > pocToolDescriptionRunes {
			t.Errorf("描述 %d 个字符，超过上限 %d", got, pocToolDescriptionRunes)
		}
		if want := []string{"https://a.example/x", "http://b.example/y"}; !reflect.DeepEqual(first.Refs, want) {
			t.Errorf("参考链接 = %v，期望只留 http(s) 的 %v", first.Refs, want)
		}
		second := out.Items[1]
		if second.Content != "GET / HTTP/1.1" || second.ContentTruncated || second.FullHint != "" {
			t.Errorf("没截断的条目不该带截断标记：%+v", second)
		}
		// 空列表是 []，不是 null；截在汉字中间也不能出坏字符。
		if strings.Contains(text, ":null") || !utf8.ValidString(text) || strings.Contains(text, "\uFFFD") {
			t.Errorf("返回的 JSON 形状不对：%.200s", text)
		}
		if first.ID != 2 || first.Severity != "high" || first.Category != poc.CategoryVerify || first.Source != "nuclei" {
			t.Errorf("元数据没带全：%+v", first)
		}
		if first.Verified {
			t.Errorf("假条目没有标已验证，返回里不该是已验证：%+v", first)
		}
	})
	t.Run("full=true 时每条给到总量上限", func(t *testing.T) {
		r := &fakePocReader{entries: []*poc.Entry{long, short}}
		out, res, text := callPocTool(t, buildPocTool(r), `{"query":"字","full":true}`)
		if res.IsError {
			t.Fatalf("报错：%s", text)
		}
		if out.Items[0].Content != long.Content || out.Items[0].ContentTruncated {
			t.Errorf("full=true 时 5000 字符的正文不该截断：%d 个字符", utf8.RuneCountInString(out.Items[0].Content))
		}
	})
	t.Run("参考链接只带前 10 条 http(s) 的", func(t *testing.T) {
		e := pocTestEntry(4, "正文")
		e.Refs = []string{"ftp://no.example/", "javascript:alert(1)"}
		for i := 1; i <= 12; i++ {
			e.Refs = append(e.Refs, fmt.Sprintf("https://r.example/%d", i))
		}
		out, res, text := callPocTool(t, buildPocTool(&fakePocReader{entries: []*poc.Entry{e}}), `{"query":"x"}`)
		if res.IsError {
			t.Fatalf("报错：%s", text)
		}
		got := out.Items[0].Refs
		last := fmt.Sprintf("https://r.example/%d", pocToolMaxRefs)
		if len(got) != pocToolMaxRefs || got[0] != "https://r.example/1" || got[len(got)-1] != last {
			t.Errorf("参考链接 = %d 条（%v…），期望只带前 %d 条 http(s) 的", len(got), got[:min(2, len(got))], pocToolMaxRefs)
		}
	})
	t.Run("正文总量有上限：后面的条目先截、再往后只留元数据", func(t *testing.T) {
		entries := []*poc.Entry{
			pocTestEntry(1, strings.Repeat("甲", 40000)),
			pocTestEntry(2, strings.Repeat("乙", 40000)),
			pocTestEntry(3, strings.Repeat("丙", 40000)),
		}
		out, res, text := callPocTool(t, buildPocTool(&fakePocReader{entries: entries}), `{"query":"x","full":true}`)
		if res.IsError {
			t.Fatalf("报错：%s", text)
		}
		// 预算按先来后到分：第一条拿满 40000，第二条只剩 20000，第三条没有正文但仍然列出来。
		want := []int{40000, pocToolTotalRunes - 40000, 0}
		if len(out.Items) != len(want) {
			t.Fatalf("返回 %d 条，期望 %d 条", len(out.Items), len(want))
		}
		for i, item := range out.Items {
			if got := utf8.RuneCountInString(item.Content); got != want[i] {
				t.Errorf("第 %d 条正文 %d 个字符，期望 %d", i+1, got, want[i])
			}
			if (i > 0) != item.ContentTruncated {
				t.Errorf("第 %d 条的截断标记 = %v", i+1, item.ContentTruncated)
			}
			if i > 0 && !strings.Contains(item.FullHint, fmt.Sprintf("search_poc(id=%d)", item.ID)) {
				t.Errorf("第 %d 条被截断却没说明怎么取全文：%q", i+1, item.FullHint)
			}
		}
		if out.Count != len(want) {
			t.Errorf("count = %d，期望 %d（后面的条目仍要列出来）", out.Count, len(want))
		}
	})
}

func TestSearchPocErrors(t *testing.T) {
	tests := []struct {
		name    string
		args    string
		reader  *fakePocReader
		want    string
		notWant string // 库的原始错误里有表名、约束名这些内部细节，不回给模型，只进日志
	}{
		{name: "参数不是 JSON", args: `{"query":`, reader: &fakePocReader{}, want: "参数"},
		{name: "参数类型不对", args: `{"id":"abc"}`, reader: &fakePocReader{}, want: "参数"},
		{
			name:   "检索词超长（库里报的不合法）",
			args:   `{"query":"x"}`,
			reader: &fakePocReader{err: fmt.Errorf("%w：检索词超过 500 个字符", poc.ErrInvalid)},
			want:   "检索条件不合法：检索词超过 500 个字符",
		},
		{
			name:    "库里出错：回固定文案，不带库的原始错误",
			args:    `{"query":"x"}`,
			reader:  &fakePocReader{err: errors.New(`ERROR: relation "pocs" does not exist (SQLSTATE 42P01)`)},
			want:    "检索 PoC 库失败",
			notWant: "SQLSTATE",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, res, text := callPocTool(t, buildPocTool(tt.reader), tt.args)
			if !res.IsError || !strings.Contains(text, tt.want) {
				t.Fatalf("期望错误里含 %q，实际 isError=%v %q", tt.want, res.IsError, text)
			}
			if tt.notWant != "" && strings.Contains(text, tt.notWant) {
				t.Errorf("库的原始错误不该回给模型，%q 出现在：%q", tt.notWant, text)
			}
		})
	}
}

func TestSearchPocByID(t *testing.T) {
	t.Run("按编号取全文，忽略别的检索条件", func(t *testing.T) {
		full := pocTestEntry(7, strings.Repeat("文", 9000))
		r := &fakePocReader{entries: []*poc.Entry{full}}
		out, res, text := callPocTool(t, buildPocTool(r), `{"id":7,"query":"这个不看","limit":1}`)
		if res.IsError {
			t.Fatalf("报错：%s", text)
		}
		if len(r.ids) != 1 || r.ids[0] != 7 || len(r.filters) != 0 {
			t.Fatalf("按编号取时不该走检索：ids=%v filters=%d", r.ids, len(r.filters))
		}
		if !out.Found || out.Count != 1 || out.ID != 7 || len(out.Items) != 1 {
			t.Fatalf("返回不对：%+v", out)
		}
		if out.Items[0].Content != full.Content || out.Items[0].ContentTruncated {
			t.Errorf("按编号取应当给全文：%d 个字符", utf8.RuneCountInString(out.Items[0].Content))
		}
	})
	t.Run("全文也有上限", func(t *testing.T) {
		r := &fakePocReader{entries: []*poc.Entry{pocTestEntry(8, strings.Repeat("文", 70000))}}
		out, _, _ := callPocTool(t, buildPocTool(r), `{"id":8}`)
		if got := utf8.RuneCountInString(out.Items[0].Content); got != pocToolTotalRunes || !out.Items[0].ContentTruncated {
			t.Errorf("全文 %d 个字符，期望截到 %d 并标明截断", got, pocToolTotalRunes)
		}
	})
	t.Run("停用的条目不给出正文，但把名称等当建议查询词带上", func(t *testing.T) {
		disabled := pocTestEntry(9, "不该出现的正文")
		disabled.Enabled = false
		disabled.CVE = []string{"CVE-2021-44228", "cve-2021-45046", "CVE-2021-44228"}
		disabled.Product = " Log4j "
		out, res, text := callPocTool(t, buildPocTool(&fakePocReader{entries: []*poc.Entry{disabled}}), `{"id":9}`)
		if res.IsError {
			t.Fatalf("报错：%s", text)
		}
		// 名称、CVE、产品拼成建议查询词（重复的去掉），让模型拿它去找别的条目或联网。
		words := "条目 9 CVE-2021-44228 cve-2021-45046 Log4j"
		if out.Found || out.Count != 0 || out.ID != 9 || out.Query != words || out.Hint != agent.PocDisabledHint(words) {
			t.Errorf("返回不对：%+v", out)
		}
		if strings.Contains(text, "不该出现的正文") {
			t.Error("停用的条目把正文漏给了模型")
		}
	})
	t.Run("没有这个编号：无从建议查询词，但说清 found=false 与下一步", func(t *testing.T) {
		out, _, _ := callPocTool(t, buildPocTool(&fakePocReader{}), `{"id":99}`)
		if out.Found || out.Query != "" || out.Hint != agent.PocMissingHint() {
			t.Errorf("返回不对：%+v", out)
		}
	})
	t.Run("不在本档位可见的类别里：found=false，名称等元数据一概不给", func(t *testing.T) {
		exploit := pocTestEntry(10, "利用类的正文")
		exploit.Category, exploit.Name, exploit.Product = poc.CategoryExploit, "独有的名称标记", "独有产品标记"
		tool := buildPocTool(&fakePocReader{entries: []*poc.Entry{exploit}})
		// SRC 档看不到利用类（通用档 2026-12-10 起看得到）。
		out, res, text := callPocToolCtx(t, pocProfileCtx(t, "src"), tool, `{"id":10}`)
		if res.IsError {
			t.Fatalf("报错：%s", text)
		}
		if out.Found || out.Count != 0 || len(out.Items) != 0 || out.ID != 10 || out.Query != "" ||
			out.Hint != agent.PocHiddenHint() {
			t.Errorf("返回不对：%+v", out)
		}
		for _, leak := range []string{"利用类的正文", "独有的名称标记", "独有产品标记"} {
			if strings.Contains(text, leak) {
				t.Errorf("本档位看不到的条目把 %q 漏给了模型：%s", leak, text)
			}
		}
		// 通用档与红队档看得到利用类：同一条按编号取得到全文。
		for _, key := range []string{"general", "redteam"} {
			out, _, _ = callPocToolCtx(t, pocProfileCtx(t, key), tool, `{"id":10}`)
			if !out.Found || len(out.Items) != 1 || out.Items[0].Content != "利用类的正文" {
				t.Errorf("%s 档应能按编号取到利用类，实际 %+v", key, out)
			}
		}
	})
	t.Run("既停用、又是本档位看不到的类别：按看不到处理，不拿它的名称当建议查询词", func(t *testing.T) {
		exploit := pocTestEntry(11, "正文")
		exploit.Category, exploit.Enabled = poc.CategoryExploit, false
		tool := buildPocTool(&fakePocReader{entries: []*poc.Entry{exploit}})
		out, _, _ := callPocToolCtx(t, pocProfileCtx(t, "src"), tool, `{"id":11}`)
		if out.Found || out.Query != "" || out.Hint != agent.PocHiddenHint() {
			t.Errorf("返回不对：%+v", out)
		}
	})
	t.Run("读取出错：回固定文案，不带库的原始错误", func(t *testing.T) {
		internal := `ERROR: invalid input syntax for type bigint (SQLSTATE 22P02)`
		_, res, text := callPocTool(t, buildPocTool(&fakePocReader{err: errors.New(internal)}), `{"id":1}`)
		if !res.IsError || !strings.Contains(text, "读取 PoC") {
			t.Errorf("期望报读取失败，实际 isError=%v %q", res.IsError, text)
		}
		if strings.Contains(text, "SQLSTATE") {
			t.Errorf("库的原始错误不该回给模型：%q", text)
		}
	})
}

func TestSearchPocToolAgainstDatabase(t *testing.T) {
	f := newPocFixture(t)
	ctx := t.Context()
	mk := func(name, content string, enabled bool) *poc.Entry {
		t.Helper()
		e, err := f.d.CreatePoc(ctx, poc.Input{
			Name: name, Content: content, Severity: "critical",
			Tags: []string{"log4j", "java"}, Enabled: pocBool(enabled),
		})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	first := mk("Log4j JNDI 一", "id: log4j-one\ninfo:\n  name: 一", true)
	second := mk("Log4j JNDI 二", "id: log4j-two", true)
	off := mk("Log4j 停用的", "id: log4j-off", false)
	tool := buildPocTool(f.d)

	out, res, text := callPocTool(t, tool, `{"query":"log4j"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if !out.Found || out.Count != 2 || out.Total != 2 {
		t.Fatalf("应当只命中两条启用的：found=%v count=%d total=%d", out.Found, out.Count, out.Total)
	}
	for _, item := range out.Items {
		if item.ID == off.ID {
			t.Error("停用的条目出现在检索结果里")
		}
		if item.Content == "" || len(item.Tags) != 2 || item.Severity != "critical" {
			t.Errorf("条目内容不对：%+v", item)
		}
	}
	if cve := out.Items[0].CVE; cve == nil {
		t.Error("cve 应当是空列表而不是 null")
	}

	out, _, _ = callPocTool(t, tool, fmt.Sprintf(`{"id":%d}`, off.ID))
	if out.Found || out.Query != "Log4j 停用的" || out.Hint != agent.PocDisabledHint("Log4j 停用的") {
		t.Errorf("按编号取停用的条目：应当 found=false，实际 %+v", out)
	}
	out, _, _ = callPocTool(t, tool, fmt.Sprintf(`{"id":%d}`, first.ID))
	if !out.Found || out.Items[0].Content != first.Content {
		t.Errorf("按编号取：应当给全文，实际 %+v", out)
	}
	out, _, _ = callPocTool(t, tool, `{"query":"log4j","tag":"java","limit":1}`)
	if !out.Found || out.Count != 1 || out.Total != 2 || out.Items[0].ID != second.ID {
		t.Errorf("按标签筛并限一条：期望最新的一条（%d），实际 count=%d total=%d id=%d",
			second.ID, out.Count, out.Total, out.Items[0].ID)
	}
	out, _, _ = callPocTool(t, tool, `{"query":"库里没有的词"}`)
	if out.Found || out.Hint != agent.PocZeroHitHint("库里没有的词") {
		t.Errorf("零命中：实际 %+v", out)
	}

	// 档位可见性走真库：利用类只有 SRC 档检索不到、按编号取不到（通用档 2026-12-10 起放开）；
	// 上面几条没选类别（未分类），各档都检索得到。
	exploit, err := f.d.CreatePoc(ctx, poc.Input{
		Name: "Zzz 利用类条目", Content: "zzz exploit body", Severity: "critical", Category: poc.CategoryExploit,
	})
	if err != nil {
		t.Fatal(err)
	}
	src, redteam := pocProfileCtx(t, "src"), pocProfileCtx(t, "redteam")
	out, res, text = callPocToolCtx(t, src, tool, `{"query":"zzz"}`)
	if res.IsError {
		t.Fatalf("报错：%s", text)
	}
	if out.Found || out.Total != 0 {
		t.Errorf("SRC 档不该检索到利用类：found=%v total=%d", out.Found, out.Total)
	}
	byID := fmt.Sprintf(`{"id":%d}`, exploit.ID)
	if out, _, _ = callPocToolCtx(t, src, tool, byID); out.Found || out.Hint != agent.PocHiddenHint() {
		t.Errorf("SRC 档不该按编号取到利用类，实际 %+v", out)
	}
	if out, _, _ = callPocToolCtx(t, src, tool, `{"query":"log4j"}`); !out.Found || out.Total != 2 {
		t.Errorf("SRC 档应仍能检索到两条未分类的 log4j 条目：found=%v total=%d", out.Found, out.Total)
	}
	for _, c := range []struct {
		key string
		ctx context.Context
	}{{"general", pocProfileCtx(t, "general")}, {"redteam", redteam}} {
		if out, _, _ = callPocToolCtx(t, c.ctx, tool, `{"query":"zzz"}`); !out.Found || out.Count != 1 ||
			out.Items[0].ID != exploit.ID {
			t.Errorf("%s 档应能检索到利用类，实际 %+v", c.key, out)
		}
	}
}

// mustPocToolRow 读 tools 表里 search_poc 那一行；读不到就让用例失败。
func mustPocToolRow(t *testing.T, d *db.DB) *db.Tool {
	t.Helper()
	row, err := d.GetTool(agent.PocToolName)
	if err != nil {
		t.Fatalf("读 tools 表：%v", err)
	}
	if row == nil {
		t.Fatalf("tools 表里没有 %s 这一行", agent.PocToolName)
	}
	return row
}

func TestSearchPocToolIsCatalogued(t *testing.T) {
	f := newPocFixture(t)
	// tools 表是各个用例共用的：这一条自己建行、自己收尾，不依赖也不留下别的运行留下的状态。
	const clear = `DELETE FROM tools WHERE key = 'search_poc'`
	if _, err := f.d.Exec(clear); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := f.d.Exec(clear); err != nil {
			t.Errorf("收尾时删不掉 %s 这一行：%v", agent.PocToolName, err)
		}
	})
	tool := f.s.toolSearchPoc()
	if tool.Name() != agent.PocToolName {
		t.Fatalf("工具名 = %q", tool.Name())
	}
	// 只读：不需要审批，也不会被当成写操作。
	if !tool.IsReadOnly(nil) {
		t.Error("search_poc 应当是只读工具")
	}
	var names []string
	host, _ := f.s.hostTools() // 第二个返回值是延迟工具的绑定表，这里用不上
	for _, t := range host {
		names = append(names, t.Name())
	}
	if !contains(names, agent.PocToolName) {
		t.Errorf("hostTools 里没有 search_poc：%v", names)
	}

	// 播种：新库写入代码默认值与默认绑定；已有的行（可能被改过）不动。
	// 默认绑定写死成路线表里定的五个角色，不拿代码里的默认值自己比自己。
	// 路线表里定的五个角色，外加复测 agent（3.6：retester 复测时先查库）。
	wantAgents := []string{"worker", "planner", "mainagent", "auto", "pentest", db.FindingRetestAgentKey}
	if err := f.s.seedPocTools(); err != nil {
		t.Fatal(err)
	}
	row := mustPocToolRow(t, f.d)
	if !row.System || !row.Enabled || !reflect.DeepEqual(row.Agents, wantAgents) || row.Description != tool.Description() {
		t.Errorf("播种的行不对：%+v", row)
	}
	agents, err := json.Marshal([]string{"worker"})
	if err != nil {
		t.Fatal(err)
	}
	if err := f.d.UpdateTool(agent.PocToolName, "用户改过的描述", row.Schema, agents, false); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedPocTools(); err != nil {
		t.Fatal(err)
	}
	if row = mustPocToolRow(t, f.d); row.Description != "用户改过的描述" || row.Enabled {
		t.Errorf("播种覆盖了用户的改动：%+v", row)
	}

	// 「恢复默认」把它换回代码默认值。
	rec := f.call(httptest.NewRequest(http.MethodPost, "/api/tools/"+agent.PocToolName+"/reset", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("恢复默认：状态码 %d %s", rec.Code, rec.Body.String())
	}
	row = mustPocToolRow(t, f.d)
	if row.Description != tool.Description() || !row.Enabled || !reflect.DeepEqual(row.Agents, wantAgents) {
		t.Errorf("恢复默认后不对：%+v", row)
	}
}

// TestSeedPocToolsTopsUpRetesterBindingOnce：retester 用 search_poc 是 3.6 才加的默认绑定。
// 跑过 3.2–3.5 的库里 search_poc 这一行已经有了（SeedTool 只在首插入时写默认绑定），retester 是这次
// 才加的：给它补一次；之后管理员在工具页把 retester 摘掉，重启不再补回去。
func TestSeedPocToolsTopsUpRetesterBindingOnce(t *testing.T) {
	f := newPocFixture(t)
	const flag = "poc_tools_binding_v1"
	if _, err := f.d.Exec(`DELETE FROM settings WHERE key=$1`, flag); err != nil {
		t.Fatal(err)
	}
	// 收尾把绑定补回去（用例中间摘掉过）：别的用例还要用这一行，标记留着（已经补过）。
	t.Cleanup(func() {
		if err := f.d.AddAgentToToolBinding(db.FindingRetestAgentKey, []string{agent.PocToolName}); err != nil {
			t.Errorf("收尾补回 retester 绑定失败：%v", err)
		}
	})
	// 模拟「跑过 3.2 的库」：行在、只有 worker、没有 retester、标记没写。
	if row, _ := f.d.GetTool(agent.PocToolName); row == nil {
		if err := f.d.SeedTool(agent.PocToolName, "desc", json.RawMessage(`{}`), json.RawMessage(`["worker"]`)); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.d.RemoveAgentFromTool(db.FindingRetestAgentKey, agent.PocToolName); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedPocTools(); err != nil {
		t.Fatal(err)
	}
	row := mustPocToolRow(t, f.d)
	if !contains(row.Agents, db.FindingRetestAgentKey) {
		t.Fatalf("首次应给 search_poc 补上 retester：agents=%v", row.Agents)
	}
	// 管理员摘掉 retester：标记已写，再播种不补回去。
	if err := f.d.RemoveAgentFromTool(db.FindingRetestAgentKey, agent.PocToolName); err != nil {
		t.Fatal(err)
	}
	if err := f.s.seedPocTools(); err != nil {
		t.Fatal(err)
	}
	row = mustPocToolRow(t, f.d)
	if contains(row.Agents, db.FindingRetestAgentKey) {
		t.Fatalf("标记已写，管理员摘掉的绑定不该再补回：agents=%v", row.Agents)
	}
}
