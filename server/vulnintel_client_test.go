package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/vulnintel"
)

// 本文件的用例钉住三个情报源的取数器：查询参数与翻页、只有 NVD 限流、失败退避（Retry-After 优先、有上限）、
// 哪些失败不重试、响应体上限、重定向白名单、坏响应。三个源都指到 httptest 上，等待换成记账的，不真睡。

const feedTestKey = "nvd-test-key"

// feedNVDPage 造一页 NVD 响应：total 是 totalResults，ids 是这一页的 CVE 编号。
func feedNVDPage(total int, ids ...string) string {
	items := make([]string, 0, len(ids))
	for _, id := range ids {
		items = append(items, fmt.Sprintf(`{"cve":{"id":%q,"published":"2024-01-01T00:00:00.000","lastModified":"2024-01-02T00:00:00.000",
"vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"desc of %s"}]}}`, id, id))
	}
	return fmt.Sprintf(`{"totalResults":%d,"resultsPerPage":2,"startIndex":0,"vulnerabilities":[%s]}`, total, strings.Join(items, ","))
}

// feedKEVJSON 造一份 CISA KEV 目录。
func feedKEVJSON(ids ...string) string {
	items := make([]string, 0, len(ids))
	for _, id := range ids {
		items = append(items, fmt.Sprintf(`{"cveID":%q,"vendorProject":"Acme","product":"Widget","vulnerabilityName":"Name %s",
"dateAdded":"2024-06-01","dueDate":"2024-06-22","requiredAction":"Fix it","knownRansomwareCampaignUse":"Known"}`, id, id))
	}
	return `{"title":"CISA Catalog of Known Exploited Vulnerabilities","catalogVersion":"1.0.0","count":` +
		strconv.Itoa(len(ids)) + `,"vulnerabilities":[` + strings.Join(items, ",") + `]}`
}

// feedURL 是一个 httptest 服务在取数器里的地址；s 为 nil 时给一个不存在的地址（用到就会连接被拒）。
func feedURL(s *httptest.Server) string {
	if s == nil {
		return "http://127.0.0.1:9/feed"
	}
	return s.URL + "/feed"
}

// newTestFeeds 把三个源指到给定的 httptest 服务上（nil = 不存在的地址），等待换成记账的（不真睡），返回记下的
// 等待时长。记账式的等待不真睡、时间没过，下一次 NVD 请求前就得补凑限流间隔——所以这里默认把间隔设成 0
// （限流另有专门的用例）。
func newTestFeeds(t *testing.T, nvd, kev, epss *httptest.Server) (*vulnintelFeeds, *[]time.Duration) {
	t.Helper()
	for _, s := range []*httptest.Server{nvd, kev, epss} {
		if s != nil {
			t.Cleanup(s.Close)
		}
	}
	f, err := newVulnintelFeeds(vulnintelFeedOptions{NVDURL: feedURL(nvd), KEVURL: feedURL(kev), EPSSURL: feedURL(epss)})
	if err != nil {
		t.Fatal(err)
	}
	f.nvdGap = 0
	waits := []time.Duration{}
	f.after = func(ctx context.Context, d time.Duration) error {
		waits = append(waits, d)
		return nil
	}
	return f, &waits
}

func feedQuery() nvdQuery {
	return nvdQuery{
		PubStart: time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
		PubEnd:   time.Date(2024, 1, 2, 0, 0, 0, 0, time.UTC),
	}
}

func feedIDs(t *testing.T, pages []vulnintel.Page) [][]string {
	t.Helper()
	out := [][]string{}
	for _, p := range pages {
		ids := []string{}
		for _, r := range p.Records {
			ids = append(ids, r.ID)
		}
		out = append(out, ids)
	}
	return out
}

// TestFeedsNVDQueryAndPaging：查询参数是带时区的时间窗加分页；一页 2 条、总共 5 条时要翻 3 页（2、2、1），
// 游标按实际取到的条数往前走；StartIndex 是续跑的起点；有 key 才带 apiKey 请求头。
func TestFeedsNVDQueryAndPaging(t *testing.T) {
	var queries []url.Values
	var keyHeaders []string
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("只应当发 GET，收到 %s", r.Method)
		}
		queries = append(queries, r.URL.Query())
		keyHeaders = append(keyHeaders, r.Header.Get("apiKey"))
		start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
		switch start {
		case 0:
			_, _ = w.Write([]byte(feedNVDPage(5, "CVE-2024-0001", "CVE-2024-0002")))
		case 2:
			_, _ = w.Write([]byte(feedNVDPage(5, "CVE-2024-0003", "CVE-2024-0004")))
		case 4:
			_, _ = w.Write([]byte(feedNVDPage(5, "CVE-2024-0005")))
		default:
			t.Errorf("不应该请求 startIndex=%d", start)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	f, _ := newTestFeeds(t, nvd, nil, nil)
	f.apiKey = feedTestKey

	pages := []vulnintel.Page{}
	err := f.EachNVDPage(t.Context(), feedQuery(), func(ctx context.Context, page vulnintel.Page) error {
		if page.Total != 5 {
			t.Errorf("每一页的 Total 都应当是 5，得到 %d", page.Total)
		}
		pages = append(pages, page)
		return nil
	})
	if err != nil {
		t.Fatalf("EachNVDPage: %v", err)
	}
	if got := feedIDs(t, pages); !slices.EqualFunc(got,
		[][]string{{"CVE-2024-0001", "CVE-2024-0002"}, {"CVE-2024-0003", "CVE-2024-0004"}, {"CVE-2024-0005"}},
		func(a, b []string) bool { return slices.Equal(a, b) }) {
		t.Fatalf("翻页结果不对：%v", got)
	}
	if pages[0].Records[0].Summary != "desc of CVE-2024-0001" || pages[0].Records[0].Status != "Analyzed" {
		t.Fatalf("一页里的记录应当已经归一：%+v", pages[0].Records[0])
	}
	starts := []string{}
	for _, q := range queries {
		starts = append(starts, q.Get("startIndex"))
	}
	if !slices.Equal(starts, []string{"0", "2", "4"}) {
		t.Fatalf("翻页游标应当按实际取到的条数走：%v", starts)
	}
	first := queries[0]
	wantParams := map[string]string{
		"pubStartDate":   "2024-01-01T00:00:00.000+00:00",
		"pubEndDate":     "2024-01-02T00:00:00.000+00:00",
		"resultsPerPage": "2000",
		"startIndex":     "0",
	}
	for k, v := range wantParams {
		if got := first.Get(k); got != v {
			t.Errorf("参数 %s = %q, want %q", k, got, v)
		}
	}
	for _, k := range []string{"lastModStartDate", "lastModEndDate", "keywordSearch", "cveId"} {
		if got := first.Get(k); got != "" {
			t.Errorf("不该带的参数 %s = %q", k, got)
		}
	}
	if len(first) != len(wantParams) {
		t.Errorf("参数集合不对：%v", first)
	}
	if !slices.Equal(keyHeaders, []string{feedTestKey, feedTestKey, feedTestKey}) {
		t.Fatalf("每个 NVD 请求都应当带 apiKey 请求头：%q", keyHeaders)
	}

	// 续跑：从第 3 条开始，只翻剩下的两页。
	queries, keyHeaders = nil, nil
	f.apiKey = ""
	q := feedQuery()
	q.StartIndex = 2
	pages = nil
	if err = f.EachNVDPage(t.Context(), q, func(ctx context.Context, page vulnintel.Page) error {
		pages = append(pages, page)
		return nil
	}); err != nil {
		t.Fatalf("EachNVDPage from index 2: %v", err)
	}
	if got := feedIDs(t, pages); len(got) != 2 || len(got[0]) != 2 || got[0][0] != "CVE-2024-0003" || len(got[1]) != 1 {
		t.Fatalf("从 startIndex=2 续跑的结果不对：%v", got)
	}
	if queries[0].Get("startIndex") != "2" || keyHeaders[0] != "" {
		t.Fatalf("续跑的第一个请求 startIndex=%q apiKey=%q，应当是 2 且不带 key", queries[0].Get("startIndex"), keyHeaders[0])
	}

	// 按最后修改时间取：带 lastMod 两个参数，不带 pub 的。
	queries = nil
	mod := nvdQuery{
		LastModStart: time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC),
		LastModEnd:   time.Date(2026, 12, 2, 16, 0, 0, 0, time.UTC),
	}
	if _, err = f.FetchNVDPage(t.Context(), mod); err != nil {
		t.Fatalf("FetchNVDPage by lastModified: %v", err)
	}
	if got := queries[0]; got.Get("lastModStartDate") != "2026-12-02T15:00:00.000+00:00" ||
		got.Get("lastModEndDate") != "2026-12-02T16:00:00.000+00:00" || got.Has("pubStartDate") || got.Has("pubEndDate") {
		t.Fatalf("按最后修改时间取的参数不对：%v", got)
	}
}

// TestFeedsStopsPagingWhenDone：一页都没取到就停（不再往下翻），取满 total 也停——不会对着空页一直请求。
func TestFeedsStopsPagingWhenDone(t *testing.T) {
	calls := 0
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_, _ = w.Write([]byte(feedNVDPage(40, "CVE-2024-0001", "CVE-2024-0002")))
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":40,"vulnerabilities":[]}`))
	}))
	f, _ := newTestFeeds(t, nvd, nil, nil)
	yields := 0
	err := f.EachNVDPage(t.Context(), feedQuery(), func(ctx context.Context, page vulnintel.Page) error {
		yields++
		return nil
	})
	if err != nil || yields != 2 || calls != 2 {
		t.Fatalf("空页也交给调用方一次、然后就停：err=%v yields=%d calls=%d", err, yields, calls)
	}

	// yield 说停就停：第 1 页之后不再请求。
	calls = 0
	stop := errors.New("stop here")
	err = f.EachNVDPage(t.Context(), feedQuery(), func(ctx context.Context, page vulnintel.Page) error { return stop })
	if !errors.Is(err, stop) || calls != 1 {
		t.Fatalf("yield 返回错误应当原样返回并停止翻页：err=%v calls=%d", err, calls)
	}
}

// TestFeedsGivesUpWhenPagingNeverEnds：上游行为异常——对越界的 startIndex 一直回同一页非空结果、总数又凑不够——
// 翻到页数上限就报错，不会无限翻下去。
func TestFeedsGivesUpWhenPagingNeverEnds(t *testing.T) {
	calls := 0
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(feedNVDPage(1_000_000, "CVE-2024-0001")))
	}))
	f, _ := newTestFeeds(t, nvd, nil, nil)
	f.maxPages = 20
	err := f.EachNVDPage(t.Context(), feedQuery(), func(ctx context.Context, page vulnintel.Page) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "20") || calls != 20 {
		t.Fatalf("翻到上限应当报错、不再请求：%v calls=%d", err, calls)
	}
}

// TestFeedsAdvancesByRawCount：一页里有编号不合法被丢掉的条目时，游标按这一页的原始条数走（不是按留下的条数），
// 下一页不会重叠着再取；整页都被丢时不能当成取完了。
func TestFeedsAdvancesByRawCount(t *testing.T) {
	var starts []string
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		starts = append(starts, r.URL.Query().Get("startIndex"))
		if r.URL.Query().Get("startIndex") == "0" {
			_, _ = w.Write([]byte(`{"totalResults":3,"vulnerabilities":[
{"cve":{"id":"CVE-2024-0001","vulnStatus":"Analyzed"}},{"cve":{"id":"CVE-2024-00X","vulnStatus":"Analyzed"}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":3,"vulnerabilities":[{"cve":{"id":"CVE-2024-0002","vulnStatus":"Analyzed"}},
{"cve":{"id":"CVE-2024-00Y","vulnStatus":"Analyzed"}}]}`))
	}))
	f, _ := newTestFeeds(t, nvd, nil, nil)
	pages := []vulnintel.Page{}
	err := f.EachNVDPage(t.Context(), feedQuery(), func(ctx context.Context, page vulnintel.Page) error {
		pages = append(pages, page)
		return nil
	})
	if err != nil || !slices.Equal(starts, []string{"0", "2"}) || len(pages) != 2 {
		t.Fatalf("游标应当按原始条数走到 2 就停：err=%v starts=%v", err, starts)
	}
	if len(pages[0].Records) != 1 || len(pages[1].Records) != 1 || pages[1].Records[0].ID != "CVE-2024-0002" {
		t.Fatalf("留下的记录不对：%+v", pages)
	}

	// 整页都被丢（原始 2 条、留下 0 条）而总数是 3：还没取完，要接着翻。
	allDropped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		starts = append(starts, r.URL.Query().Get("startIndex"))
		if r.URL.Query().Get("startIndex") == "0" {
			_, _ = w.Write([]byte(`{"totalResults":3,"vulnerabilities":[{"cve":{"id":"nope-1"}},{"cve":{"id":"nope-2"}}]}`))
			return
		}
		_, _ = w.Write([]byte(feedNVDPage(3, "CVE-2024-0003")))
	}))
	f.nvdURL = feedURL(allDropped)
	t.Cleanup(allDropped.Close)
	starts, pages = nil, nil
	if err := f.EachNVDPage(t.Context(), feedQuery(), func(ctx context.Context, page vulnintel.Page) error {
		pages = append(pages, page)
		return nil
	}); err != nil || !slices.Equal(starts, []string{"0", "2"}) || len(pages) != 2 || len(pages[1].Records) != 1 {
		t.Fatalf("整页都被丢时不能当成取完了：err=%v starts=%v pages=%d", err, starts, len(pages))
	}
}

// TestFeedsThrottlesOnlyNVD：NVD 的每个请求之前都要凑够间隔（第一个请求不用等），KEV 与 EPSS 不限流。
// 另跑一遍带真正 sleep 的：两个请求之间的耗时不会少于间隔。
func TestFeedsThrottlesOnlyNVD(t *testing.T) {
	newNVD := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start, _ := strconv.Atoi(r.URL.Query().Get("startIndex"))
			if start == 0 {
				_, _ = w.Write([]byte(feedNVDPage(3, "CVE-2024-0001", "CVE-2024-0002")))
				return
			}
			_, _ = w.Write([]byte(feedNVDPage(3, "CVE-2024-0003")))
		}))
	}
	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(feedKEVJSON("CVE-2024-0001"))) }))
	epss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("cve,epss,percentile\nCVE-2024-0001,0.5,0.9\n"))
	}))

	f, waits := newTestFeeds(t, newNVD(), kev, epss)
	f.nvdGap = 2 * time.Second
	pages := []vulnintel.Page{}
	if err := f.EachNVDPage(t.Context(), feedQuery(), func(ctx context.Context, page vulnintel.Page) error {
		pages = append(pages, page)
		return nil
	}); err != nil || len(pages) != 2 {
		t.Fatalf("EachNVDPage: %v, pages=%d", err, len(pages))
	}
	if len(*waits) != 1 {
		t.Fatalf("两个请求，只在第 2 个之前等一次，记下 %d 次：%v", len(*waits), *waits)
	}
	if w := (*waits)[0]; w <= 0 || w > f.nvdGap {
		t.Errorf("限流等待应当在 (0, 间隔] 里，得到 %v", w)
	}
	if _, err := f.FetchKEV(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := f.FetchEPSS(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(*waits) != 1 {
		t.Fatalf("KEV 与 EPSS 不该限流，却多等了：%v", *waits)
	}

	// 真睡那一遍：两个请求之间至少隔一个间隔。
	real, err := newVulnintelFeeds(vulnintelFeedOptions{NVDURL: feedURL(newNVD()), KEVURL: feedURL(kev), EPSSURL: feedURL(epss)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(real.client.CloseIdleConnections)
	real.nvdGap = 50 * time.Millisecond
	real.maxPages = 20 // 真睡的那一遍要给翻页设个小的上限，免得一旦停不下来就按 50 毫秒一页拖下去
	started := time.Now()
	if err := real.EachNVDPage(t.Context(), feedQuery(), func(ctx context.Context, page vulnintel.Page) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed < real.nvdGap {
		t.Fatalf("间隔没有真的等：耗时 %v", elapsed)
	}
}

// TestFeedsRetriesWithBackoff：限流与服务端错误退避后再试，Retry-After 优先；默认 30 秒起每次翻倍、封顶 15 分钟；
// 试够次数才放弃。
func TestFeedsRetriesWithBackoff(t *testing.T) {
	t.Run("retry-after then default", func(t *testing.T) {
		calls := 0
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			switch calls {
			case 1:
				w.Header().Set("Retry-After", "2")
				w.WriteHeader(http.StatusTooManyRequests)
			case 2:
				w.WriteHeader(http.StatusServiceUnavailable)
			default:
				_, _ = w.Write([]byte(feedNVDPage(1, "CVE-2024-0001")))
			}
		}))
		f, waits := newTestFeeds(t, nvd, nil, nil)
		page, err := f.FetchNVDPage(t.Context(), feedQuery())
		if err != nil || len(page.Records) != 1 || calls != 3 {
			t.Fatalf("第三次应当成功：err=%v calls=%d", err, calls)
		}
		if !slices.Equal(*waits, []time.Duration{2 * time.Second, 60 * time.Second}) {
			t.Fatalf("等待时长不对：%v", *waits)
		}
	})

	t.Run("gives up after attempts", func(t *testing.T) {
		calls := 0
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		f, waits := newTestFeeds(t, nvd, nil, nil)
		f.attempts = 7
		_, err := f.FetchNVDPage(t.Context(), feedQuery())
		if err == nil || calls != 7 {
			t.Fatalf("试够 7 次应当放弃：err=%v calls=%d", err, calls)
		}
		var fe *feedError
		if !errors.As(err, &fe) || !fe.retryable || fe.status != http.StatusServiceUnavailable || !strings.Contains(err.Error(), "503") {
			t.Fatalf("错误应当带着状态码、标成可重试：%v", err)
		}
		if !slices.Equal(*waits, []time.Duration{30 * time.Second, 60 * time.Second, 120 * time.Second, 240 * time.Second, 480 * time.Second, 900 * time.Second}) {
			t.Fatalf("退避应当 30 秒起翻倍、封顶 15 分钟：%v", *waits)
		}
	})

	t.Run("retry-after is capped", func(t *testing.T) {
		calls := 0
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.Header().Set("Retry-After", "7200")
			w.WriteHeader(http.StatusForbidden)
		}))
		f, waits := newTestFeeds(t, nvd, nil, nil)
		f.attempts = 2
		if _, err := f.FetchNVDPage(t.Context(), feedQuery()); err == nil || calls != 2 {
			t.Fatalf("err=%v calls=%d", err, calls)
		}
		if !slices.Equal(*waits, []time.Duration{15 * time.Minute}) {
			t.Fatalf("Retry-After 太长也只等 15 分钟：%v", *waits)
		}
	})

	t.Run("retry-after as http date", func(t *testing.T) {
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Retry-After", time.Now().UTC().Add(3*time.Second).Format(http.TimeFormat))
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		f, waits := newTestFeeds(t, nvd, nil, nil)
		f.attempts = 2
		if _, err := f.FetchNVDPage(t.Context(), feedQuery()); err == nil {
			t.Fatal("应当放弃")
		}
		if len(*waits) != 1 || (*waits)[0] < time.Second || (*waits)[0] > 4*time.Second {
			t.Fatalf("HTTP 日期形式的 Retry-After 应当按距现在的时间等：%v", *waits)
		}
	})

	t.Run("network error", func(t *testing.T) {
		calls := 0
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls > 1 {
				_, _ = w.Write([]byte(feedNVDPage(1, "CVE-2024-0001")))
				return
			}
			conn, _, err := w.(http.Hijacker).Hijack()
			if err != nil {
				t.Fatal(err)
			}
			_ = conn.Close() // 连接被掐断：当作网络抖动，退避后再试
		}))
		f, waits := newTestFeeds(t, nvd, nil, nil)
		page, err := f.FetchNVDPage(t.Context(), feedQuery())
		if err != nil || len(page.Records) != 1 || calls != 2 {
			t.Fatalf("网络错误重试一次后应当成功：err=%v calls=%d", err, calls)
		}
		if !slices.Equal(*waits, []time.Duration{30 * time.Second}) {
			t.Fatalf("网络错误的等待不对：%v", *waits)
		}
	})

	t.Run("caller context already canceled", func(t *testing.T) {
		calls := 0
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
		f, _ := newTestFeeds(t, nvd, nil, nil)
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := f.FetchNVDPage(ctx, feedQuery())
		if !errors.Is(err, context.Canceled) || calls != 0 {
			t.Fatalf("调用方的上下文已经结束：不该发请求、原样返回 ctx 的错：%v calls=%d", err, calls)
		}
	})

	t.Run("context dies while waiting", func(t *testing.T) {
		calls := 0
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		f, _ := newTestFeeds(t, nvd, nil, nil)
		f.after = func(ctx context.Context, d time.Duration) error { return context.Canceled } // 等待中上下文没了
		_, err := f.FetchNVDPage(t.Context(), feedQuery())
		if !errors.Is(err, context.Canceled) || calls != 1 {
			t.Fatalf("等待被取消应当立刻返回 ctx 的错、不再试：%v calls=%d", err, calls)
		}
	})
}

// TestFeedsDoesNotRetryClientErrors：400 / 404 这类重试也没用，一次就放弃；体量超限、响应不是合法 JSON 同样不重试。
func TestFeedsDoesNotRetryClientErrors(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound} {
		calls := 0
		nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			w.WriteHeader(status)
		}))
		f, waits := newTestFeeds(t, nvd, nil, nil)
		_, err := f.FetchNVDPage(t.Context(), feedQuery())
		var fe *feedError
		if err == nil || calls != 1 || len(*waits) != 0 || !errors.As(err, &fe) || fe.retryable || fe.status != status {
			t.Errorf("HTTP %d 不该重试：err=%v calls=%d waits=%v", status, err, calls, *waits)
		}
	}

	calls := 0
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			_, _ = w.Write([]byte("<html>not json</html>"))
			return
		}
		_, _ = w.Write([]byte(`{"totalResults":"x","vulnerabilities":[]}`))
	}))
	f, waits := newTestFeeds(t, nvd, nil, nil)
	for i := range 2 {
		_, err := f.FetchNVDPage(t.Context(), feedQuery())
		if err == nil || len(*waits) != 0 {
			t.Errorf("第 %d 次：坏响应不该重试：err=%v waits=%v", i+1, err, *waits)
		}
	}
	if calls != 2 {
		t.Errorf("每个坏响应只请求一次：calls=%d", calls)
	}

	// 体量超限：响应超过上限就判失败，不读完整、不重试。
	f.maxNVD = 64
	nvd2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(feedNVDPage(1, "CVE-2024-0001") + strings.Repeat(" ", 200)))
	}))
	f.nvdURL = feedURL(nvd2)
	t.Cleanup(nvd2.Close)
	before := calls
	_, err := f.FetchNVDPage(t.Context(), feedQuery())
	if err == nil || calls != before+1 || !strings.Contains(err.Error(), "64") {
		t.Fatalf("超过上限应当报错并只请求一次：err=%v calls=%d", err, calls-before)
	}
}

// TestFeedsEmptyResponses：NVD 一页 0 条、KEV 空目录都不是错误；EPSS 一行都解不出是错误（这时不能动库里的表）。
func TestFeedsEmptyResponses(t *testing.T) {
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
	}))
	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	epss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("")) }))
	f, _ := newTestFeeds(t, nvd, kev, epss)

	page, err := f.FetchNVDPage(t.Context(), feedQuery())
	if err != nil || page.Total != 0 || page.Records == nil || len(page.Records) != 0 {
		t.Fatalf("NVD 空页：%+v %v", page, err)
	}
	entries, err := f.FetchKEV(t.Context())
	if err != nil || entries == nil || len(entries) != 0 {
		t.Fatalf("KEV 空目录：%v %v", entries, err)
	}
	if rows, err := f.FetchEPSS(t.Context()); err == nil || rows != nil {
		t.Fatalf("EPSS 空响应应当报错、不给行：%v %v", rows, err)
	}
}

// TestFeedsKEVAndEPSS：KEV 目录解成条目；EPSS 的 CSV.GZ 解压后解成行。
func TestFeedsKEVAndEPSS(t *testing.T) {
	var keyOnFeeds []string
	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyOnFeeds = append(keyOnFeeds, r.Header.Get("apiKey"))
		_, _ = w.Write([]byte(feedKEVJSON("CVE-2024-0001", "CVE-2024-0002")))
	}))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte("model,vulnerability,epss,percentile\nCVE-2024-0001,0.012345,0.98765\nCVE-2024-0002,2.5e-05,0.5\n"))
	_ = gz.Close()
	epss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		keyOnFeeds = append(keyOnFeeds, r.Header.Get("apiKey"))
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(buf.Bytes())
	}))
	f, _ := newTestFeeds(t, nil, kev, epss)
	f.apiKey = feedTestKey // 配了 NVD 的 key：它只该出现在 NVD 的请求上

	entries, err := f.FetchKEV(t.Context())
	if err != nil || len(entries) != 2 || entries[1].CVE != "CVE-2024-0002" || entries[1].Name != "Name CVE-2024-0002" ||
		entries[1].DateAdded != "2024-06-01" || entries[1].KnownRansomware != "Known" {
		t.Fatalf("KEV 条目不对：%+v %v", entries, err)
	}
	rows, err := f.FetchEPSS(t.Context())
	if err != nil || len(rows) != 2 || rows[0].CVE != "CVE-2024-0001" || rows[1].Score != 0.000025 || rows[0].Percentile != 0.98765 {
		t.Fatalf("EPSS 行不对：%+v %v", rows, err)
	}
	if !slices.Equal(keyOnFeeds, []string{"", ""}) {
		t.Fatalf("KEV 与 EPSS 的请求不该带 apiKey：%q", keyOnFeeds)
	}
}

// TestFeedsRedirectPolicy：重定向只跟白名单里的主机（三个源各自的主机）；允许的跨主机重定向上不带 NVD 的 key；
// https 起步的请求不能被重定向到 http；跳数有上限。
func TestFeedsRedirectPolicy(t *testing.T) {
	var kevHeaders []http.Header
	kev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kevHeaders = append(kevHeaders, r.Header.Clone())
		_, _ = w.Write([]byte(feedNVDPage(1, "CVE-2024-0001")))
	}))
	var otherHits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits++
		_, _ = w.Write([]byte("cve,epss,percentile\nCVE-2024-0001,0.5,0.9\n"))
	}))
	epss := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/elsewhere", http.StatusFound)
	}))
	f, waits := newTestFeeds(t, nil, kev, epss)

	if rows, err := f.FetchEPSS(t.Context()); err == nil || rows != nil || otherHits != 0 || len(*waits) != 0 {
		t.Fatalf("重定向到白名单外的主机不该跟、也不该重试：err=%v rows=%v hits=%d waits=%v", err, rows, otherHits, *waits)
	}

	// NVD 被重定向到 KEV 的主机（在白名单里）：跟过去，但不带 apiKey。
	nvdMoved := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, kev.URL+"/moved", http.StatusFound)
	}))
	f.nvdURL = feedURL(nvdMoved)
	t.Cleanup(nvdMoved.Close)
	f.apiKey = feedTestKey
	page, err := f.FetchNVDPage(t.Context(), feedQuery())
	if err != nil || len(page.Records) != 1 || len(kevHeaders) != 1 {
		t.Fatalf("白名单内的重定向应当跟过去：err=%v headers=%v", err, kevHeaders)
	}
	if kevHeaders[0].Get("apiKey") != "" {
		t.Fatalf("换主机之后不该再带 apiKey：%q", kevHeaders[0].Get("apiKey"))
	}

	// 生产地址的取数器：不连网，直接考校验函数。
	prod, err := newVulnintelFeeds(vulnintelFeedOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(prod.client.CloseIdleConnections)
	newRequest := func(raw string) *http.Request {
		req, err := http.NewRequest(http.MethodGet, raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		return req
	}
	via := []*http.Request{newRequest("https://services.nvd.nist.gov/rest/json/cves/2.0?startIndex=0")}
	if err := prod.checkRedirect(newRequest("https://services.nvd.nist.gov/elsewhere"), via); err != nil {
		t.Errorf("同主机 https 重定向应当放行：%v", err)
	}
	if err := prod.checkRedirect(newRequest("https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"), via); err != nil {
		t.Errorf("白名单里的另一个主机应当放行：%v", err)
	}
	for _, bad := range []string{
		"http://services.nvd.nist.gov/downgrade",       // 降级到 http
		"https://evil.example/feeds.json",              // 白名单外
		"https://services.nvd.nist.gov.evil.example/x", // 子域拼接不算
		"https://user@services.nvd.nist.gov/x",         // 带 userinfo
	} {
		if err := prod.checkRedirect(newRequest(bad), via); err == nil {
			t.Errorf("%s 应当被拒绝", bad)
		}
	}
	many := make([]*http.Request, maxFeedRedirects)
	for i := range many {
		many[i] = via[0]
	}
	if err := prod.checkRedirect(newRequest("https://services.nvd.nist.gov/loop"), many); err == nil {
		t.Errorf("跳数超过 %d 应当被拒绝", maxFeedRedirects)
	}
}

// TestFeedsNVDQueryValidation：参数不对在发请求之前就报错：两组时间必须给一组且只给一组、不能只给一半、
// 结尾不能早于开头、跨度不能超过 120 天（NVD 的上限）。
func TestFeedsNVDQueryValidation(t *testing.T) {
	calls := 0
	nvd := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		_, _ = w.Write([]byte(feedNVDPage(1, "CVE-2024-0001")))
	}))
	f, _ := newTestFeeds(t, nvd, nil, nil)
	day := func(d time.Time, n int) time.Time { return d.Add(time.Duration(n) * 24 * time.Hour) }
	start := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	for name, q := range map[string]nvdQuery{
		"nothing":        {},
		"pub end only":   {PubEnd: start},
		"pub reversed":   {PubStart: start, PubEnd: start.Add(-time.Hour)},
		"pub too wide":   {PubStart: start, PubEnd: day(start, 121)},
		"mod end only":   {LastModEnd: start},
		"mod reversed":   {LastModStart: start, LastModEnd: start.Add(-time.Hour)},
		"mod too wide":   {LastModStart: start, LastModEnd: day(start, 121)},
		"both pairs":     {PubStart: start, PubEnd: day(start, 1), LastModStart: start, LastModEnd: day(start, 1)},
		"negative index": {PubStart: start, PubEnd: day(start, 1), StartIndex: -1},
	} {
		if _, err := f.FetchNVDPage(t.Context(), q); err == nil {
			t.Errorf("%s：应当报错", name)
		}
	}
	if calls != 0 {
		t.Fatalf("参数不对不该发请求：calls=%d", calls)
	}
	// 恰好 120 天是允许的。
	if _, err := f.FetchNVDPage(t.Context(), nvdQuery{PubStart: start, PubEnd: day(start, 120)}); err != nil {
		t.Fatalf("120 天的窗口应当可以：%v", err)
	}
}

// TestNewVulnintelFeeds：默认地址是三个官方地址，重定向白名单正好是那四台主机；没有 key 时间隔 6.5 秒、
// 有 key 0.7 秒；默认直连（不读环境变量里的代理）；给了代理就用代理；地址或代理不合法时报错，且不回显代理串。
func TestNewVulnintelFeeds(t *testing.T) {
	f, err := newVulnintelFeeds(vulnintelFeedOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.client.CloseIdleConnections)
	wantURLs := map[string]string{
		"nvd":  "https://services.nvd.nist.gov/rest/json/cves/2.0",
		"kev":  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		"epss": "https://epss.cyentia.com/epss_scores-current.csv.gz",
	}
	if f.nvdURL != wantURLs["nvd"] || f.kevURL != wantURLs["kev"] || f.epssURL != wantURLs["epss"] {
		t.Fatalf("默认地址不对：%s | %s | %s", f.nvdURL, f.kevURL, f.epssURL)
	}
	wantHosts := []string{"epss.cyentia.com", "epss.empiricalsecurity.com", "services.nvd.nist.gov", "www.cisa.gov"}
	if got := slices.Sorted(maps.Keys(f.allowedHosts)); !slices.Equal(got, wantHosts) {
		t.Fatalf("重定向白名单不对：%v", got)
	}
	if f.nvdGap != 6500*time.Millisecond || f.attempts != 6 || f.maxNVD != 64<<20 || f.maxKEV != 32<<20 || f.maxEPSS != 16<<20 {
		t.Fatalf("默认参数不对：gap=%v attempts=%d limits=%d/%d/%d", f.nvdGap, f.attempts, f.maxNVD, f.maxKEV, f.maxEPSS)
	}
	// 默认直连：不设代理函数（也就不看环境变量里的代理）。
	direct, ok := f.client.Transport.(*http.Transport)
	if !ok || direct.Proxy != nil {
		t.Fatalf("没配代理应当直连（不设 Proxy 函数）：transport=%T proxy 设了=%v", f.client.Transport, direct.Proxy != nil)
	}

	keyed, err := newVulnintelFeeds(vulnintelFeedOptions{APIKey: feedTestKey})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(keyed.client.CloseIdleConnections)
	if keyed.nvdGap != 700*time.Millisecond || keyed.apiKey != feedTestKey {
		t.Fatalf("有 key 时间隔 0.7 秒：gap=%v", keyed.nvdGap)
	}

	proxied, err := newVulnintelFeeds(vulnintelFeedOptions{Proxy: "http://127.0.0.1:7897"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(proxied.client.CloseIdleConnections)
	req, _ := http.NewRequest(http.MethodGet, "https://services.nvd.nist.gov/", nil)
	proxy, err := proxied.client.Transport.(*http.Transport).Proxy(req)
	if err != nil || proxy == nil || proxy.String() != "http://127.0.0.1:7897" {
		t.Fatalf("配了代理应当走代理：%v %v", proxy, err)
	}

	for name, opt := range map[string]vulnintelFeedOptions{
		"nvd no scheme": {NVDURL: "services.nvd.nist.gov/rest/json/cves/2.0"},
		"kev bad":       {KEVURL: "://nope"},
		"epss not http": {EPSSURL: "ftp://epss.example/x.csv.gz"},
		"proxy bad":     {Proxy: "://bad-proxy-secret"},
		"proxy scheme":  {Proxy: "javascript:alert(1)-secret"},
	} {
		_, err := newVulnintelFeeds(opt)
		if err == nil {
			t.Errorf("%s：应当报错", name)
			continue
		}
		if strings.Contains(err.Error(), "secret") {
			t.Errorf("%s：报错不该回显原串：%v", name, err)
		}
	}
}
