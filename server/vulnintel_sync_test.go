package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnintel"
)

// 本文件的用例钉住漏洞情报的同步引擎：全量加载按窗口翻页、每页落库后记断点、失败不前进断点、下一轮接着跑、
// 完成后进增量（带一小时重叠）、库是空的不理断点从头全量；三个源各自记状态；开关关掉就连在跑的一轮也取消；
// 状态 / 立即同步 / 设置三个接口。三个源都是 httptest 上的假的，时钟固定，等待不真睡。

// viNow 是用例里的「现在」。
var viNow = viUTC(2026, time.December, 2, 12)

func viUTC(y int, m time.Month, d, h int) time.Time {
	return time.Date(y, m, d, h, 0, 0, 0, time.UTC)
}

// fakeCVE 是假 NVD 里的一条。extra 原样接在 descriptions 之后（CVSS、受影响产品、CISA 的收录日期），
// 给要这些字段的用例用；平时是空的。
type fakeCVE struct {
	id                  string
	published, modified time.Time
	extra               string
}

// nvdSeenRequest 是假 NVD 收到的一次请求：按发布时间还是按最后修改时间、区间、startIndex。
type nvdSeenRequest struct {
	byMod      bool
	start, end time.Time
	index      int
}

// fakeVulnFeeds 是一套假的三个源。NVD 按区间筛、按 startIndex 分页（每页 pageSize 条）；
// failAt 说这个请求该不该回 500（取数器自己会退避重试、试够次数才放弃）；block 让每个请求先挂住（考「停用即停」）。
type fakeVulnFeeds struct {
	t        *testing.T
	mu       sync.Mutex
	cves     []fakeCVE
	pageSize int
	failAt   func(r nvdSeenRequest) bool
	block    func(r nvdSeenRequest, ctx context.Context)
	requests []nvdSeenRequest
	kevIDs   []string
	kevDown  bool
	kevHits  int
	epssHits int
}

func (f *fakeVulnFeeds) nvdHandler(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	parse := func(k string) time.Time {
		v, err := time.Parse(time.RFC3339, q.Get(k))
		if err != nil {
			f.t.Errorf("时间参数 %s=%q 不是带时区的 ISO 8601：%v", k, q.Get(k), err)
			w.WriteHeader(http.StatusBadRequest)
			return time.Time{}
		}
		// 带时区的串解出来是固定时区，查表时与 UTC 的窗口起点用 == 对不上：一律换成 UTC。
		return v.UTC()
	}
	seen := nvdSeenRequest{byMod: q.Has("lastModStartDate"), index: atoiDefault(q.Get("startIndex"), 0)}
	if seen.byMod {
		seen.start, seen.end = parse("lastModStartDate"), parse("lastModEndDate")
	} else {
		seen.start, seen.end = parse("pubStartDate"), parse("pubEndDate")
	}
	if q.Get("pubStartDate") != "" && q.Get("lastModStartDate") != "" || seen.start.IsZero() {
		f.t.Errorf("两组时间只能给一组、且必须给：%v", q)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	f.requests = append(f.requests, seen)
	fail := f.failAt != nil && f.failAt(seen)
	block := f.block
	pageSize := f.pageSize
	f.mu.Unlock()
	if block != nil {
		block(seen, r.Context())
	}
	if fail {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	var matched []fakeCVE
	for _, c := range f.cves {
		at := c.published
		if seen.byMod {
			at = c.modified
		}
		if !at.Before(seen.start) && !at.After(seen.end) {
			matched = append(matched, c)
		}
	}
	total := len(matched)
	if seen.index > total {
		seen.index = total
	}
	items := []string{}
	for _, c := range matched[min(seen.index, total):min(seen.index+pageSize, total)] {
		items = append(items, fmt.Sprintf(`{"cve":{"id":%q,"published":%q,"lastModified":%q,"vulnStatus":"Analyzed",
"descriptions":[{"lang":"en","value":"%s"}]%s}}`, c.id, c.published.Format("2006-01-02T15:04:05.000"),
			c.modified.Format("2006-01-02T15:04:05.000"), c.id, c.extra))
	}
	_, _ = fmt.Fprintf(w, `{"totalResults":%d,"resultsPerPage":%d,"startIndex":%d,"vulnerabilities":[%s]}`,
		total, pageSize, seen.index, strings.Join(items, ","))
}

func (f *fakeVulnFeeds) kevHandler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.kevHits++
	down, ids := f.kevDown, f.kevIDs
	f.mu.Unlock()
	if down {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_, _ = w.Write([]byte(feedKEVJSON(ids...)))
}

func (f *fakeVulnFeeds) epssHandler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.epssHits++
	f.mu.Unlock()
	_, _ = w.Write([]byte("cve,epss,percentile\nCVE-2001-0001,0.5,0.9\nCVE-2026-5001,0.25,0.75\n"))
}

// requests 返回到目前为止假 NVD 收到的请求。
func (f *fakeVulnFeeds) seen() []nvdSeenRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]nvdSeenRequest{}, f.requests...)
}

func (f *fakeVulnFeeds) clearFail() {
	f.mu.Lock()
	f.failAt = nil
	f.mu.Unlock()
}

func (f *fakeVulnFeeds) setBlock(block func(r nvdSeenRequest, ctx context.Context)) {
	f.mu.Lock()
	f.block = block
	f.mu.Unlock()
}

func (f *fakeVulnFeeds) hits() (kev, epss int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.kevHits, f.epssHits
}

// viSyncTestDB 起隔离库、清空 vulnintel 的表、把六个设置键清成「没设过」；用例结束时还原设置、再清一遍表。
func viSyncTestDB(t *testing.T) *Manager {
	m := newTestManager(t, t.TempDir())
	keys := []string{
		db.SettingVulnIntelEnabled, db.SettingVulnIntelInterval, db.SettingVulnIntelNVDAPIKey, db.SettingVulnIntelProxy,
		db.SettingVulnIntelHintsEnabled, db.SettingVulnIntelHintMinCVSS,
	}
	snap := captureSettings(t, m.pg, keys...)
	clearTables := func() {
		if _, err := m.pg.Exec(`TRUNCATE vulnintel.cves, vulnintel.cve_products, vulnintel.epss, vulnintel.sync_state`); err != nil {
			t.Errorf("清空 vulnintel 的表: %v", err)
		}
	}
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key = ANY($1::text[])`, keys); err != nil {
		t.Fatalf("清掉设置键: %v", err)
	}
	clearTables()
	t.Cleanup(func() { snap.restore(t); clearTables() })
	return m
}

// viTestFeeds 把假的三个源接上取数器：限流间隔设成 0、等待不真睡。
func viTestFeeds(t *testing.T, fake *fakeVulnFeeds) *vulnintelFeeds {
	t.Helper()
	nvd := httptest.NewServer(http.HandlerFunc(fake.nvdHandler))
	kev := httptest.NewServer(http.HandlerFunc(fake.kevHandler))
	epss := httptest.NewServer(http.HandlerFunc(fake.epssHandler))
	t.Cleanup(func() { nvd.Close(); kev.Close(); epss.Close() })
	f, err := newVulnintelFeeds(vulnintelFeedOptions{NVDURL: nvd.URL + "/cves", KEVURL: kev.URL + "/kev.json", EPSSURL: epss.URL + "/epss.csv"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.client.CloseIdleConnections)
	f.nvdGap = 0
	f.after = func(ctx context.Context, d time.Duration) error { return nil }
	return f
}

// viTestSyncer 起一套假的源并接上执行体，时钟固定在 now。
func viTestSyncer(t *testing.T, pg *db.DB, fake *fakeVulnFeeds, now time.Time) *vulnintelSyncer {
	t.Helper()
	return &vulnintelSyncer{pg: pg, feeds: viTestFeeds(t, fake), now: func() time.Time { return now }, logf: t.Logf}
}

func viState(t *testing.T, pg *db.DB, source string) *db.SyncState {
	t.Helper()
	st, err := pg.GetSyncState(t.Context(), source)
	if err != nil {
		t.Fatal(err)
	}
	if st == nil {
		t.Fatalf("源 %s 还没有状态行", source)
	}
	return st
}

func viProgress(t *testing.T, raw json.RawMessage) vulnintelNVDProgress {
	t.Helper()
	var p vulnintelNVDProgress
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatalf("断点不是预期的形状：%s: %v", raw, err)
	}
	return p
}

func viRun(t *testing.T, sy *vulnintelSyncer) error {
	t.Helper()
	return sy.run(t.Context())
}

// TestVulnIntelFullLoadThenIncremental：第一次是全量——1999 年起每个 120 天的窗口都取到，窗口里条数多就翻页；
// 取完进增量，水位是这一轮的时刻。下一轮按最后修改时间取「水位前一小时到现在」。KEV 目录与 EPSS 各取一次。
func TestVulnIntelFullLoadThenIncremental(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2, kevIDs: []string{"CVE-2026-5002"}}
	fake.cves = []fakeCVE{
		{id: "CVE-2001-0001", published: viUTC(2001, 3, 1, 0), modified: viUTC(2001, 3, 2, 0)},
		{id: "CVE-2001-0002", published: viUTC(2001, 3, 1, 12), modified: viUTC(2001, 3, 2, 0)},
		{id: "CVE-2001-0003", published: viUTC(2001, 3, 2, 0), modified: viUTC(2001, 3, 3, 0)},
		{id: "CVE-2026-5001", published: viUTC(2026, 11, 20, 0), modified: viUTC(2026, 11, 25, 0)},
		{id: "CVE-2026-5002", published: viUTC(2026, 11, 21, 0), modified: viUTC(2026, 11, 26, 0)},
	}
	if err := viRun(t, viTestSyncer(t, m.pg, fake, viNow)); err != nil {
		t.Fatalf("第一轮（全量）应当成功：%v", err)
	}
	windows := vulnintel.Windows(vulnintelFullStart, viNow)
	if len(windows) < 80 {
		t.Fatalf("1999 年起每 120 天一片，到 2026 年应当有八十多片，得到 %d", len(windows))
	}
	reqs := fake.seen()
	for _, r := range reqs {
		if r.byMod {
			t.Fatalf("全量应当按发布时间取：%+v", r)
		}
	}
	perWindow := map[time.Time]int{}
	for _, r := range reqs {
		perWindow[r.start]++
	}
	for _, w := range windows {
		if perWindow[w.Start] == 0 {
			t.Fatalf("窗口 %s – %s 没有取到", w.Start.Format(time.RFC3339), w.End.Format(time.RFC3339))
		}
	}
	// 2001 年那三条落在同一个窗口里：每页 2 条，翻两页（startIndex 0 与 2）。
	var march time.Time
	for _, w := range windows {
		if !w.Start.After(viUTC(2001, 3, 1, 0)) && viUTC(2001, 3, 1, 0).Before(w.End) {
			march = w.Start
		}
	}
	indexes := []int{}
	for _, r := range reqs {
		if r.start.Equal(march) {
			indexes = append(indexes, r.index)
		}
	}
	if len(indexes) != 2 || indexes[0] != 0 || indexes[1] != 2 {
		t.Fatalf("三条记录、每页两条应当翻到 startIndex=2：%v", indexes)
	}
	counts, err := m.pg.CVECounts(t.Context())
	if err != nil || counts.Total != 5 {
		t.Fatalf("五条都应当在库里：%+v %v", counts, err)
	}
	st := viState(t, m.pg, "nvd")
	if st.Phase != "incremental" || st.LastError != "" || st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(viNow) {
		t.Fatalf("全量完成后应当进增量、记成功时刻：%+v", st)
	}
	if p := viProgress(t, st.Cursor); p.Mode != "incremental" || !p.From.Equal(viNow) {
		t.Fatalf("增量水位应当是这一轮的时刻：%+v", p)
	}
	// KEV 目录里只有 5002（NVD 的记录里没带 CISA 字段，靠目录回填）；EPSS 的假数据里是 2001-0001 与 5001。
	if got, _ := m.pg.GetCVE(t.Context(), "CVE-2026-5002"); got == nil || !got.KEV || got.KEVName != "Name CVE-2026-5002" || got.EPSS != 0 {
		t.Fatalf("KEV 目录应当已经回填：%+v", got)
	}
	if got, _ := m.pg.GetCVE(t.Context(), "CVE-2026-5001"); got == nil || got.KEV || got.EPSS != 0.25 || got.EPSSPercentile != 0.75 {
		t.Fatalf("EPSS 应当已经回填：%+v", got)
	}
	for _, source := range []string{"kev", "epss"} {
		if st := viState(t, m.pg, source); st.LastError != "" || st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(viNow) {
			t.Fatalf("源 %s 应当记成功时刻：%+v", source, st)
		}
	}
	kevHits, epssHits := fake.hits()
	if kevHits != 1 || epssHits != 1 {
		t.Fatalf("KEV 与 EPSS 各取一次：%d %d", kevHits, epssHits)
	}

	// 第二轮（40 分钟后）：增量。区间是「水位前一小时 → 现在」，全量窗口不再碰；KEV、EPSS 没到点不取。
	later := viNow.Add(40 * time.Minute)
	if err := viRun(t, viTestSyncer(t, m.pg, fake, later)); err != nil {
		t.Fatalf("第二轮（增量）应当成功：%v", err)
	}
	next := fake.seen()[len(reqs):]
	if len(next) == 0 {
		t.Fatal("增量应当有请求")
	}
	for _, r := range next {
		if !r.byMod {
			t.Fatalf("增量应当按最后修改时间取：%+v", r)
		}
	}
	if first := next[0]; !first.start.Equal(viNow.Add(-time.Hour)) || !first.end.Equal(later) {
		t.Fatalf("增量区间应当是水位前一小时到现在：%s – %s", first.start, first.end)
	}
	st = viState(t, m.pg, "nvd")
	if p := viProgress(t, st.Cursor); !p.From.Equal(later) || st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(later) {
		t.Fatalf("增量完成后水位应当前移：%+v %+v", p, st.LastSuccessAt)
	}
	if kevHits, epssHits = fake.hits(); kevHits != 1 || epssHits != 1 {
		t.Fatalf("KEV（6 小时）与 EPSS（每天）没到点不该再取：%d %d", kevHits, epssHits)
	}

	// 到点再取：7 小时后 KEV 到了 6 小时的点（再取）、EPSS 不到 24 小时不取；25 小时后两个都取。
	if err := viRun(t, viTestSyncer(t, m.pg, fake, viNow.Add(7*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if kevHits, epssHits = fake.hits(); kevHits != 2 || epssHits != 1 {
		t.Fatalf("7 小时后 KEV 该再取、EPSS 还不该：%d %d", kevHits, epssHits)
	}
	if err := viRun(t, viTestSyncer(t, m.pg, fake, viNow.Add(25*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if kevHits, epssHits = fake.hits(); kevHits != 3 || epssHits != 2 {
		t.Fatalf("25 小时后两个都该再取：%d %d", kevHits, epssHits)
	}
}

// TestVulnIntelFullLoadResumesAfterFailure：全量翻到第二页时 NVD 一直 500，这一轮放弃；断点停在第一页落库之后，
// 错误记在状态里。下一轮从那一页接着取，前面的窗口不再碰。
func TestVulnIntelFullLoadResumesAfterFailure(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2}
	for i := range 5 {
		fake.cves = append(fake.cves, fakeCVE{
			id: fmt.Sprintf("CVE-2026-%04d", 6000+i), published: viUTC(2026, 11, 10+i, 0), modified: viUTC(2026, 11, 20, 0),
		})
	}
	fake.failAt = func(r nvdSeenRequest) bool { return !r.byMod && r.index == 2 }

	err := viRun(t, viTestSyncer(t, m.pg, fake, viNow))
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("第二页一直失败，这一轮应当报错：%v", err)
	}
	st := viState(t, m.pg, "nvd")
	p := viProgress(t, st.Cursor)
	if st.Phase != "full_load" || st.LastSuccessAt != nil || !strings.Contains(st.LastError, "500") {
		t.Fatalf("失败后应当还在全量阶段、记着错、没有成功时刻：%+v", st)
	}
	// 前面 84 个窗口都是空的（各一页），卡在第 85 个窗口的第二页；Pages 数的是这一轮取过的页（含空窗口）。
	if p.Mode != "full" || p.Index != 2 || p.Records != 2 || p.Inserted != 2 || p.WindowStart.IsZero() ||
		p.WindowsDone+1 != p.WindowsTotal || p.Pages != p.WindowsTotal {
		t.Fatalf("断点应当停在第一页落库之后（下一页 startIndex=2）：%+v", p)
	}
	counts, err := m.pg.CVECounts(t.Context())
	if err != nil || counts.Total != 2 {
		t.Fatalf("只落了第一页的两条：%+v %v", counts, err)
	}
	before := fake.seen()
	attempts := 0
	for _, r := range before {
		if r.index == 2 {
			attempts++
		}
	}
	if attempts != feedAttempts {
		t.Fatalf("那一页应当试满 %d 次才放弃：%d", feedAttempts, attempts)
	}

	// NVD 恢复；30 分钟后的下一轮从断点接着取。
	fake.clearFail()
	later := viNow.Add(30 * time.Minute)
	if err := viRun(t, viTestSyncer(t, m.pg, fake, later)); err != nil {
		t.Fatalf("恢复后应当接着跑完：%v", err)
	}
	after := fake.seen()[len(before):]
	if len(after) == 0 || !after[0].start.Equal(p.WindowStart) || after[0].index != 2 {
		t.Fatalf("下一轮的第一个请求应当是断点那一页（窗口起点、startIndex=2）：%+v", after)
	}
	for _, r := range after {
		if r.start.Before(p.WindowStart) && !r.byMod {
			t.Fatalf("断点之前的窗口不该再取：%+v", r)
		}
	}
	counts, err = m.pg.CVECounts(t.Context())
	if err != nil || counts.Total != 5 {
		t.Fatalf("五条都应当在库里：%+v %v", counts, err)
	}
	st = viState(t, m.pg, "nvd")
	if st.Phase != "incremental" || st.LastError != "" || st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(later) ||
		!viProgress(t, st.Cursor).From.Equal(later) {
		t.Fatalf("跑完应当进增量、清掉错：%+v", st)
	}
}

// TestVulnIntelIncrementalResumesItsRange：增量翻到一半失败，断点记的是这一轮的区间（起点、终点）与页号；
// 下一轮接着跑完同一个区间（终点不变），不另开一轮；再下一轮才取新的区间。
// TestVulnIntelIncrementalClockRolledBack：水位落在将来（系统时钟回拨）时，不能夹成空区间再记一笔「成功」——
// 回拨了多少不知道，就从现在往前回看一天重取一遍修改过的记录（一天里的修改量只有几页），水位落回现在。
func TestVulnIntelIncrementalClockRolledBack(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2}
	// 一条三小时前被修改过的记录：只回看一小时取不到它。
	fake.cves = append(fake.cves, fakeCVE{
		id: "CVE-2026-7100", published: viUTC(2025, 6, 1, 0), modified: viNow.Add(-3 * time.Hour),
	})
	if _, err := m.pg.UpsertCVEs(t.Context(), []vulnintel.Record{{
		ID: "CVE-2020-0001", Published: viUTC(2020, 1, 1, 0), LastModified: viUTC(2020, 1, 2, 0), Status: "Analyzed",
	}}); err != nil {
		t.Fatal(err)
	}
	mustSetNVDState(t, m.pg, vulnintelNVDProgress{Mode: "incremental", From: viNow.Add(2 * time.Hour)}, viNow.Add(2*time.Hour))

	if err := viRun(t, viTestSyncer(t, m.pg, fake, viNow)); err != nil {
		t.Fatalf("回拨之后这一轮应当照常跑完：%v", err)
	}
	seen := fake.seen()
	if len(seen) != 1 || !seen[0].byMod || !seen[0].start.Equal(viNow.Add(-vulnintelRollbackLookback)) || !seen[0].end.Equal(viNow) {
		t.Fatalf("应当从现在往前回看 %s 取一遍修改过的记录：%+v", vulnintelRollbackLookback, seen)
	}
	if cve, err := m.pg.GetCVE(t.Context(), "CVE-2026-7100"); err != nil || cve == nil {
		t.Fatalf("三小时前修改过的记录应被取回来：err=%v cve=%+v", err, cve)
	}
	st := viState(t, m.pg, "nvd")
	if p := viProgress(t, st.Cursor); p.Mode != "incremental" || !p.From.Equal(viNow) || !p.To.IsZero() || st.LastError != "" {
		t.Fatalf("跑完后水位应落回现在、不带没跑完的区间：%+v %+v", p, st)
	}
}

func TestVulnIntelIncrementalResumesItsRange(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2}
	for i := range 4 {
		fake.cves = append(fake.cves, fakeCVE{
			id: fmt.Sprintf("CVE-2026-%04d", 7000+i), published: viUTC(2025, 6, 1, 0), modified: viNow.Add(-2*time.Hour + time.Duration(i)*time.Minute),
		})
	}
	// 起点：全量已做完（库里有一条，不是空库——空库会被当成「从备份恢复出来的」，从头全量），水位在 3 小时前。
	if _, err := m.pg.UpsertCVEs(t.Context(), []vulnintel.Record{{
		ID: "CVE-2020-0001", Published: viUTC(2020, 1, 1, 0), LastModified: viUTC(2020, 1, 2, 0), Status: "Analyzed",
	}}); err != nil {
		t.Fatal(err)
	}
	mustSetNVDState(t, m.pg, vulnintelNVDProgress{Mode: "incremental", From: viNow.Add(-3 * time.Hour)}, viNow.Add(-3*time.Hour))
	fake.failAt = func(r nvdSeenRequest) bool { return r.index == 2 }

	err := viRun(t, viTestSyncer(t, m.pg, fake, viNow))
	if err == nil {
		t.Fatal("第二页一直失败，这一轮应当报错")
	}
	st := viState(t, m.pg, "nvd")
	p := viProgress(t, st.Cursor)
	if st.Phase != "incremental" || !strings.Contains(st.LastError, "500") || st.LastSuccessAt == nil || !st.LastSuccessAt.Equal(viNow.Add(-3*time.Hour)) {
		t.Fatalf("失败不改阶段、不抹掉上次成功时刻：%+v", st)
	}
	if p.Mode != "incremental" || !p.From.Equal(viNow.Add(-4*time.Hour)) || !p.To.Equal(viNow) || p.Index != 2 || p.Pages != 1 {
		t.Fatalf("断点应当记着这一轮的区间与页号：%+v", p)
	}
	before := fake.seen()

	// 30 分钟后接着跑：还是同一个区间（终点仍是上一轮的时刻），从 startIndex=2 起。
	fake.clearFail()
	later := viNow.Add(30 * time.Minute)
	if err := viRun(t, viTestSyncer(t, m.pg, fake, later)); err != nil {
		t.Fatalf("恢复后应当接着跑完：%v", err)
	}
	after := fake.seen()[len(before):]
	if len(after) != 1 || !after[0].byMod || !after[0].start.Equal(viNow.Add(-4*time.Hour)) || !after[0].end.Equal(viNow) || after[0].index != 2 {
		t.Fatalf("应当只补那一页（同一个区间、startIndex=2）：%+v", after)
	}
	st = viState(t, m.pg, "nvd")
	if p := viProgress(t, st.Cursor); p.Mode != "incremental" || !p.From.Equal(viNow) || !p.To.IsZero() || st.LastError != "" {
		t.Fatalf("区间跑完后水位是这一轮的终点、不再带着没跑完的区间：%+v %+v", p, st)
	}

	// 再过一会儿：新一轮，区间是「水位前一小时 → 现在」。
	much := viNow.Add(90 * time.Minute)
	if err := viRun(t, viTestSyncer(t, m.pg, fake, much)); err != nil {
		t.Fatal(err)
	}
	last := fake.seen()[len(before)+len(after):]
	if len(last) == 0 || !last[0].start.Equal(viNow.Add(-time.Hour)) || !last[0].end.Equal(much) || last[0].index != 0 {
		t.Fatalf("新一轮应当从水位前一小时取到现在：%+v", last)
	}
}

// TestVulnIntelEmptyLibraryReloads：状态写着「增量」，库却是空的（整库备份不含这三张表的数据，恢复出来就是这样）——
// 不管断点，从头全量。
func TestVulnIntelEmptyLibraryReloads(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2000, kevIDs: []string{"CVE-2001-0001"}}
	fake.cves = []fakeCVE{{id: "CVE-2001-0001", published: viUTC(2001, 3, 1, 0), modified: viUTC(2001, 3, 2, 0)}}
	mustSetNVDState(t, m.pg, vulnintelNVDProgress{Mode: "incremental", From: viNow}, viNow)

	if err := viRun(t, viTestSyncer(t, m.pg, fake, viNow.Add(time.Hour))); err != nil {
		t.Fatal(err)
	}
	reqs := fake.seen()
	if len(reqs) == 0 {
		t.Fatal("应当重新全量")
	}
	for _, r := range reqs {
		if r.byMod {
			t.Fatalf("库是空的应当按发布时间全量，不按增量取：%+v", r)
		}
	}
	counts, err := m.pg.CVECounts(t.Context())
	if err != nil || counts.Total != 1 {
		t.Fatalf("全量后那一条应当在库里：%+v %v", counts, err)
	}
}

// TestVulnIntelSourcesRecordErrorsIndependently：一个源失败只记在那一个源的状态里，别的源照常跑；
// 这一轮整体报错。
func TestVulnIntelSourcesRecordErrorsIndependently(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2000, kevDown: true}
	fake.cves = []fakeCVE{{id: "CVE-2001-0001", published: viUTC(2001, 3, 1, 0), modified: viUTC(2001, 3, 2, 0)}}

	err := viRun(t, viTestSyncer(t, m.pg, fake, viNow))
	if err == nil || !strings.Contains(err.Error(), "kev") {
		t.Fatalf("KEV 取不到，这一轮应当报错：%v", err)
	}
	for source, wantErr := range map[string]bool{"nvd": false, "kev": true, "epss": false} {
		st := viState(t, m.pg, source)
		if (st.LastError != "") != wantErr || (st.LastSuccessAt != nil) == wantErr {
			t.Fatalf("源 %s 的状态不对（出错=%v）：%+v", source, wantErr, st)
		}
	}
}

// TestVulnIntelRoundStopsWhenSwitchedOff：开关关掉，在跑的那一轮立刻取消、断点不前进；停用状态下再触发不发请求。
func TestVulnIntelRoundStopsWhenSwitchedOff(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2000}
	fake.cves = []fakeCVE{{id: "CVE-2001-0001", published: viUTC(2001, 3, 1, 0), modified: viUTC(2001, 3, 2, 0)}}
	entered := make(chan struct{}, 1)
	fake.setBlock(func(_ nvdSeenRequest, ctx context.Context) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-ctx.Done() // 挂住，直到这一轮被取消
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Server{m: m, ctx: ctx, vulnIntel: newVulnintelRuntime()}
	s.vulnIntel.switchPoll = 20 * time.Millisecond
	// Server 层的一轮自己按设置建取数器：这里把假的源递进去（不递的话它会去连真的 NVD）。
	feeds := viTestFeeds(t, fake)
	s.vulnIntel.newFeeds = func(vulnintelSettings) (*vulnintelFeeds, error) { return feeds, nil }

	done := make(chan error, 1)
	go func() { done <- s.runVulnIntelRound(ctx) }()
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("这一轮没有开始取数")
	}
	if !s.vulnIntel.isRunning() {
		t.Fatal("跑着的时候状态应当是「正在同步」")
	}
	if err := m.pg.SetBool(db.SettingVulnIntelEnabled, false); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("开关关掉，这一轮应当以取消收场：%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("开关关掉后这一轮没有停")
	}
	if s.vulnIntel.isRunning() {
		t.Fatal("停了之后不该还显示「正在同步」")
	}
	if st := viState(t, m.pg, "nvd"); st.Phase != "full_load" || viProgress(t, st.Cursor).Index != 0 ||
		viProgress(t, st.Cursor).Pages != 0 || st.LastError == "" {
		t.Fatalf("取消之后断点不该前进、错误要记下来：%+v", st)
	}
	// 取消之后后面的源不再碰：KEV / EPSS 连状态行都没有。
	for _, source := range []string{"kev", "epss"} {
		if st, err := m.pg.GetSyncState(t.Context(), source); err != nil || st != nil {
			t.Fatalf("取消之后不该再碰 %s：%+v %v", source, st, err)
		}
	}

	requests := len(fake.seen())
	if err := s.runVulnIntelRound(ctx); !errors.Is(err, errVulnIntelDisabled) {
		t.Fatalf("停用状态下应当直接返回「已停用」：%v", err)
	}
	if got := len(fake.seen()); got != requests {
		t.Fatalf("停用状态下不该发请求：%d → %d", requests, got)
	}
}

// viCall 直接调一个接口，回状态码与解出来的 JSON；接口的响应里不该出现 NVD 的 key。
func viCall(t *testing.T, h http.HandlerFunc, method, target, body string) (int, map[string]any) {
	t.Helper()
	var req *http.Request
	if body == "" {
		req = httptest.NewRequest(method, target, nil)
	} else {
		req = httptest.NewRequest(method, target, strings.NewReader(body))
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	if strings.Contains(rec.Body.String(), feedTestKey) {
		t.Fatalf("接口不该回显 NVD 的 key：%s", rec.Body.String())
	}
	out := map[string]any{}
	if rec.Body.Len() > 0 {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("%d 不是 JSON：%s", rec.Code, rec.Body.String())
		}
	}
	return rec.Code, out
}

// TestVulnIntelStatusHandler：状态接口给出开关、在不在跑、库里的条数，以及三个源各自的状态与 NVD 的进度。
func TestVulnIntelStatusHandler(t *testing.T) {
	m := viSyncTestDB(t)
	s := &Server{m: m, vulnIntel: newVulnintelRuntime()}

	code, body := viCall(t, s.vulnintelStatus, "GET", "/api/vulnintel/status", "")
	if code != 200 || body["enabled"] != true || body["running"] != false || body["sync_interval_minutes"] != float64(30) ||
		body["nvd_api_key_set"] != false {
		t.Fatalf("没同步过的状态不对：%d %v", code, body)
	}
	counts, _ := body["counts"].(map[string]any)
	if counts["total"] != float64(0) {
		t.Fatalf("库里的条数不对：%v", body["counts"])
	}
	sources, _ := body["sources"].([]any)
	if len(sources) != 3 {
		t.Fatalf("应当列出三个源：%v", body["sources"])
	}
	for i, name := range []string{"epss", "kev", "nvd"} {
		src, _ := sources[i].(map[string]any)
		if src["source"] != name || src["phase"] != "" {
			t.Fatalf("没同步过的源 %s 应当没有阶段：%v", name, src)
		}
	}

	// 同步过一轮之后：阶段、进度、成功时刻都在；设置也反映出来（key 只说设没设）。
	mustSetNVDState(t, m.pg, vulnintelNVDProgress{Mode: "full", WindowStart: viUTC(2020, 1, 1, 0), Index: 2000,
		WindowsDone: 10, WindowsTotal: 90, Pages: 31, Records: 61000, Inserted: 60000}, time.Time{})
	if err := m.pg.SetSetting(db.SettingVulnIntelNVDAPIKey, feedTestKey); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(db.SettingVulnIntelInterval, "60"); err != nil {
		t.Fatal(err)
	}
	code, body = viCall(t, s.vulnintelStatus, "GET", "/api/vulnintel/status", "")
	if code != 200 || body["sync_interval_minutes"] != float64(60) || body["nvd_api_key_set"] != true {
		t.Fatalf("设置没反映出来：%d %v", code, body)
	}
	sources, _ = body["sources"].([]any)
	nvd, _ := sources[2].(map[string]any)
	progress, _ := nvd["progress"].(map[string]any)
	if nvd["source"] != "nvd" || nvd["phase"] != "full_load" || progress["windows_done"] != float64(10) ||
		progress["windows_total"] != float64(90) || progress["records"] != float64(61000) {
		t.Fatalf("NVD 的阶段与进度不对：%v", nvd)
	}
}

// TestVulnIntelSyncHandler：空闲时触发回 202 并踢一下循环；正在跑回 409；停用回 409；只认 POST。
func TestVulnIntelSyncHandler(t *testing.T) {
	m := viSyncTestDB(t)
	s := &Server{m: m, vulnIntel: newVulnintelRuntime()}

	code, body := viCall(t, s.vulnintelSync, "POST", "/api/vulnintel/sync", "")
	if code != http.StatusAccepted || body["started"] != true {
		t.Fatalf("空闲时应当触发：%d %v", code, body)
	}
	select {
	case <-s.vulnIntel.kickCh:
	default:
		t.Fatal("应当踢一下循环")
	}

	s.vulnIntel.mu.Lock()
	s.vulnIntel.running = true
	s.vulnIntel.mu.Unlock()
	code, body = viCall(t, s.vulnintelSync, "POST", "/api/vulnintel/sync", "")
	if code != http.StatusConflict || body["started"] != nil {
		t.Fatalf("正在跑不该再触发：%d %v", code, body)
	}
	s.vulnIntel.mu.Lock()
	s.vulnIntel.running = false
	s.vulnIntel.mu.Unlock()

	if err := m.pg.SetBool(db.SettingVulnIntelEnabled, false); err != nil {
		t.Fatal(err)
	}
	code, body = viCall(t, s.vulnintelSync, "POST", "/api/vulnintel/sync", "")
	if code != http.StatusConflict {
		t.Fatalf("停用时不该触发：%d %v", code, body)
	}
	select {
	case <-s.vulnIntel.kickCh:
		t.Fatal("停用时不该踢循环")
	default:
	}

	if code, _ = viCall(t, s.vulnintelSync, "GET", "/api/vulnintel/sync", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("只认 POST：%d", code)
	}
}

// TestVulnIntelSettingsHandlers：设置接口给出开关、间隔、key 设没设（不回 key 本身）、代理；不合法的值 400 且什么都不写；
// 写入后踢一下循环。
func TestVulnIntelSettingsHandlers(t *testing.T) {
	m := viSyncTestDB(t)
	s := &Server{m: m, vulnIntel: newVulnintelRuntime()}

	code, body := viCall(t, s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", "")
	if code != 200 || body["enabled"] != true || body["sync_interval_minutes"] != float64(30) ||
		body["nvd_api_key_set"] != false || body["proxy"] != "" {
		t.Fatalf("默认设置不对：%d %v", code, body)
	}

	for _, bad := range []string{
		`{"sync_interval_minutes":5}`,
		`{"sync_interval_minutes":2000}`,
		`{"sync_interval_minutes":"x"}`,
		`{"proxy":"://nope-secret"}`,
		`{"proxy":"ftp://epss.example/x"}`,
	} {
		code, body := viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", bad)
		if code != http.StatusBadRequest || strings.Contains(fmt.Sprint(body["error"]), "secret") {
			t.Errorf("%s：应当 400、不回显原串：%d %v", bad, code, body)
		}
	}
	select {
	case <-s.vulnIntel.kickCh:
		t.Fatal("没写成功不该踢循环")
	default:
	}
	if v, ok, _ := m.pg.GetSetting(db.SettingVulnIntelInterval); ok || v != "" {
		t.Fatalf("不合法的值不该写库：%q %v", v, ok)
	}

	code, body = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings",
		`{"enabled":false,"sync_interval_minutes":60,"nvd_api_key":"`+feedTestKey+`","proxy":"http://127.0.0.1:7897"}`)
	if code != 200 {
		t.Fatalf("合法的设置应当收下：%d %v", code, body)
	}
	select {
	case <-s.vulnIntel.kickCh:
	default:
		t.Fatal("写成功应当踢一下循环")
	}
	code, body = viCall(t, s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", "")
	if code != 200 || body["enabled"] != false || body["sync_interval_minutes"] != float64(60) ||
		body["nvd_api_key_set"] != true || body["proxy"] != "http://127.0.0.1:7897" {
		t.Fatalf("写进去的设置没读出来：%d %v", code, body)
	}

	// 代理地址里带着账号口令的：库里存原样（取数要用），回包里把口令打码——界面、截图、报告里都不该出现口令。
	if code, _ = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"proxy":"http://alice:s3cret-pw@127.0.0.1:7897"}`); code != 200 {
		t.Fatalf("带账号口令的代理地址应当收下：%d", code)
	}
	<-s.vulnIntel.kickCh
	if v, ok, _ := m.pg.GetSetting(db.SettingVulnIntelProxy); !ok || v != "http://alice:s3cret-pw@127.0.0.1:7897" {
		t.Fatalf("库里应存原样：%q %v", v, ok)
	}
	code, body = viCall(t, s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", "")
	if code != 200 || body["proxy"] != "http://alice:***@127.0.0.1:7897" || strings.Contains(fmt.Sprint(body), "s3cret") {
		t.Fatalf("设置接口回包里的口令应打码：%d %v", code, body)
	}
	code, body = viCall(t, s.vulnintelStatus, "GET", "/api/vulnintel/status", "")
	if code != 200 || body["proxy"] != "http://alice:***@127.0.0.1:7897" || strings.Contains(fmt.Sprint(body), "s3cret") {
		t.Fatalf("状态接口回包里的口令应打码：%d %v", code, body)
	}
	if code, _ = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"proxy":"http://127.0.0.1:7897"}`); code != 200 {
		t.Fatalf("改回不带口令的代理：%d", code)
	}
	<-s.vulnIntel.kickCh

	// 不带 nvd_api_key 字段：key 不动；带空串：清掉。
	if code, _ = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"sync_interval_minutes":30}`); code != 200 {
		t.Fatalf("只改间隔：400？%d", code)
	}
	if v, ok, _ := m.pg.GetSetting(db.SettingVulnIntelNVDAPIKey); !ok || v != feedTestKey {
		t.Fatalf("不带 key 字段不该动 key：%q %v", v, ok)
	}
	if code, _ = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"nvd_api_key":""}`); code != 200 {
		t.Fatal("清掉 key 应当成功")
	}
	_, body = viCall(t, s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", "")
	if body["nvd_api_key_set"] != false {
		t.Fatalf("空串应当清掉 key：%v", body)
	}
}

// TestVulnIntelHintSettingsHandlers：提醒的两个设置（开关、CVSS 阈值）随设置接口读写，缺省开着、9.0；
// 阈值超出 0–10 或不是数 400 且什么都不写；不带这两个字段的请求不动它们；状态接口也带出来。
func TestVulnIntelHintSettingsHandlers(t *testing.T) {
	m := viSyncTestDB(t)
	s := &Server{m: m, vulnIntel: newVulnintelRuntime()}

	code, body := viCall(t, s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", "")
	if code != 200 || body["hints_enabled"] != true || body["hint_min_cvss"] != float64(9) {
		t.Fatalf("提醒的设置缺省应开着、9.0：%d %v", code, body)
	}
	for _, bad := range []string{`{"hint_min_cvss":11}`, `{"hint_min_cvss":-1}`, `{"hint_min_cvss":"9"}`, `{"hints_enabled":"yes"}`} {
		code, body := viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", bad)
		if code != http.StatusBadRequest {
			t.Errorf("%s：应当 400：%d %v", bad, code, body)
		}
	}
	if v, ok, _ := m.pg.GetSetting(db.SettingVulnIntelHintMinCVSS); ok || v != "" {
		t.Fatalf("不合法的值不该写库：%q %v", v, ok)
	}

	code, body = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"hints_enabled":false,"hint_min_cvss":7.5}`)
	if code != 200 || body["hints_enabled"] != false || body["hint_min_cvss"] != 7.5 {
		t.Fatalf("合法的设置应当收下、并在回包里带出来：%d %v", code, body)
	}
	// 提醒那一侧读到的就是它。
	if v := vulnIntelHintMinCVSS(m.pg); v != 7.5 {
		t.Fatalf("提醒读到的阈值应为 7.5，实际 %v", v)
	}
	if v, ok, _ := m.pg.GetSetting(db.SettingVulnIntelHintsEnabled); !ok || v != "false" {
		t.Fatalf("提醒开关应写成 false：%q %v", v, ok)
	}

	// 不带这两个字段的请求不动它们。
	if code, _ = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"sync_interval_minutes":45}`); code != 200 {
		t.Fatalf("只改间隔：400？%d", code)
	}
	_, body = viCall(t, s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", "")
	if body["hints_enabled"] != false || body["hint_min_cvss"] != 7.5 {
		t.Fatalf("不带这两个字段不该动它们：%v", body)
	}

	// 0 是合法的：没有分的不看分，全都提醒。
	code, body = viCall(t, s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"hint_min_cvss":0}`)
	if code != 200 || body["hint_min_cvss"] != float64(0) {
		t.Fatalf("阈值 0 应当收下：%d %v", code, body)
	}

	// 状态接口也带出来（漏洞情报页的状态卡用）。
	code, body = viCall(t, s.vulnintelStatus, "GET", "/api/vulnintel/status", "")
	if code != 200 || body["hints_enabled"] != false || body["hint_min_cvss"] != float64(0) {
		t.Fatalf("状态接口应带出提醒的设置：%d %v", code, body)
	}
}

// TestVulnIntelLoopWakesAndStops：循环起来后先跑一轮，之后只按间隔或唤醒跑；上下文结束就退出。
func TestVulnIntelLoopWakesAndStops(t *testing.T) {
	m := viSyncTestDB(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Server{m: m, ctx: ctx, vulnIntel: newVulnintelRuntime()}
	rounds := make(chan struct{}, 16)
	s.vulnIntel.round = func(ctx context.Context) error {
		rounds <- struct{}{}
		return nil
	}
	s.vulnIntel.startupDelay = time.Millisecond
	s.vulnIntel.interval = func() time.Duration { return time.Hour } // 间隔内只能靠唤醒跑

	done := make(chan struct{})
	go func() { defer close(done); s.runVulnIntelLoop() }()
	waitRound := func(what string) {
		t.Helper()
		select {
		case <-rounds:
		case <-time.After(5 * time.Second):
			t.Fatalf("等不到%s那一轮", what)
		}
	}
	waitRound("启动")
	s.vulnIntel.wake()
	waitRound("手动触发")
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("上下文结束后循环没有退出")
	}
	// 循环退出时「正在同步」的标记不该挂着。
	if s.vulnIntel.isRunning() {
		t.Fatal("循环退出后不该还显示「正在同步」")
	}
}

// TestVulnIntelStartWiresLoop：启动接线——把引擎挂到 Server 上并起循环，启动延迟一到就跑第一轮；出厂的延迟是 20 秒。
func TestVulnIntelStartWiresLoop(t *testing.T) {
	if rt := newVulnintelRuntime(); rt.startupDelay != vulnintelStartupDelay || rt.switchPoll != vulnintelSwitchPoll {
		t.Fatalf("出厂的启动延迟与看开关的间隔不对：%v %v", rt.startupDelay, rt.switchPoll)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Server{ctx: ctx}
	rt := newVulnintelRuntime()
	rounds := make(chan struct{}, 4)
	rt.round = func(ctx context.Context) error {
		rounds <- struct{}{}
		return nil
	}
	rt.startupDelay = time.Millisecond
	rt.interval = func() time.Duration { return time.Hour }
	s.startVulnIntelSync(rt)
	if s.vulnIntel != rt {
		t.Fatal("引擎应当挂在 Server 上")
	}
	select {
	case <-rounds:
	case <-time.After(5 * time.Second):
		t.Fatal("启动延迟一到应当跑第一轮")
	}
}

// TestVulnIntelLoopWakesDuringStartupDelay：起来后的那 20 秒里点「立即同步」也要管用——接口回的是 202「已开始」，
// 不能实际上没反应、非得等延迟到了才跑。
func TestVulnIntelLoopWakesDuringStartupDelay(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	s := &Server{ctx: ctx}
	rt := newVulnintelRuntime()
	rounds := make(chan struct{}, 4)
	rt.round = func(ctx context.Context) error {
		rounds <- struct{}{}
		return nil
	}
	rt.startupDelay = time.Hour // 卡在启动延迟里
	rt.interval = func() time.Duration { return time.Hour }
	s.startVulnIntelSync(rt)
	rt.wake()
	select {
	case <-rounds:
	case <-time.After(5 * time.Second):
		t.Fatal("启动延迟里被踢醒应当立刻跑第一轮")
	}
}

// TestVulnIntelRoutesAreBehindLogin：四个接口都挂在总路由表上，并且与其他 /api 一样要登录（没挂上会是 404）。
func TestVulnIntelRoutesAreBehindLogin(t *testing.T) {
	s := &Server{m: viSyncTestDB(t)}
	h := s.Handler()
	for _, target := range []struct{ method, path string }{
		{"GET", "/api/vulnintel/status"},
		{"POST", "/api/vulnintel/sync"},
		{"GET", "/api/vulnintel/settings"},
		{"PUT", "/api/vulnintel/settings"},
		{"GET", "/api/vulnintel/cves"},
		{"GET", "/api/vulnintel/cves/CVE-2024-0001"},
	} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(target.method, target.path, nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s 不带 token 应当 401，得到 %d", target.method, target.path, rec.Code)
		}
	}
}

// TestVulnIntelHandlersWithoutDB：库不可用时四个接口都回 503、不 panic——与其它 /api 接口走同一个入口（s.pg），
// 不各自去摸 s.m.pg。
func TestVulnIntelHandlersWithoutDB(t *testing.T) {
	s := &Server{m: &Manager{}, vulnIntel: newVulnintelRuntime()}
	for _, h := range []struct {
		name                 string
		fn                   http.HandlerFunc
		method, target, body string
	}{
		{"status", s.vulnintelStatus, "GET", "/api/vulnintel/status", ""},
		{"sync", s.vulnintelSync, "POST", "/api/vulnintel/sync", ""},
		{"settings-get", s.vulnintelGetSettings, "GET", "/api/vulnintel/settings", ""},
		{"settings-put", s.vulnintelPutSettings, "PUT", "/api/vulnintel/settings", `{"enabled":false}`},
	} {
		code, _ := viCall(t, h.fn, h.method, h.target, h.body)
		if code != http.StatusServiceUnavailable {
			t.Errorf("%s：库不可用应当 503，得到 %d", h.name, code)
		}
	}
}

// TestVulnIntelCheckpointSurvivesCancellation：每一页落库之后断点就已经写进库里了——第二页还在取的时候这一轮被取消，
// 第一页的进度不丢：断点停在 startIndex=2，下一轮从这里接着取。（进程中途崩掉也是同一条路：库里的断点就是全部。）
func TestVulnIntelCheckpointSurvivesCancellation(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2}
	for i := range 3 {
		fake.cves = append(fake.cves, fakeCVE{
			id: fmt.Sprintf("CVE-2026-%04d", 8000+i), published: viUTC(2026, 11, 10+i, 0), modified: viUTC(2026, 11, 20, 0),
		})
	}
	secondPage := make(chan struct{}, 1)
	fake.setBlock(func(r nvdSeenRequest, ctx context.Context) {
		if r.index == 2 { // 只挂住第二页（第一页照常返回），直到这一轮被取消
			select {
			case secondPage <- struct{}{}:
			default:
			}
			<-ctx.Done()
		}
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	sy := viTestSyncer(t, m.pg, fake, viNow)
	done := make(chan error, 1)
	go func() { done <- sy.run(ctx) }()
	select {
	case <-secondPage:
	case <-time.After(5 * time.Second):
		t.Fatal("没有取到第二页")
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("取消后这一轮应当以取消收场：%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("取消后这一轮没有停")
	}
	p := viProgress(t, viState(t, m.pg, "nvd").Cursor)
	// 前面 84 个窗口都是空的（各一页），加上卡住那个窗口的第一页：Pages = WindowsTotal。
	if p.Mode != "full" || p.Index != 2 || p.Pages != p.WindowsTotal || p.Records != 2 || p.WindowStart.IsZero() {
		t.Fatalf("第一页落库之后断点就应当在库里：%+v", p)
	}
	counts, err := m.pg.CVECounts(t.Context())
	if err != nil || counts.Total != 2 {
		t.Fatalf("库里应当已经有第一页的两条：%+v %v", counts, err)
	}

	// 下一轮从 startIndex=2 接着取完。
	fake.setBlock(nil)
	before := len(fake.seen())
	if err := viRun(t, viTestSyncer(t, m.pg, fake, viNow.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	resumed := fake.seen()[before:]
	if len(resumed) != 1 || resumed[0].index != 2 || !resumed[0].start.Equal(p.WindowStart) {
		t.Fatalf("下一轮应当只补第二页：%+v", resumed)
	}
	if counts, err = m.pg.CVECounts(t.Context()); err != nil || counts.Total != 3 {
		t.Fatalf("三条都应当在库里：%+v %v", counts, err)
	}
}

// TestVulnIntelFullLoadOffGridCheckpointRestartsFromFirst：全量续跑时断点的窗口起点不在这一轮的窗口网格里、
// 又早于最后一窗的终点（这里取「现在前一小时」：跨轮之间网格往后挪了，旧起点落到了网格的缝里）——
// 不能拿 slices.IndexFunc 的 -1 当窗口下标去索引 windows[-1]（越界 panic 在无 recover 的后台 goroutine 里
// 就是整进程退出，而且 panic 之前 save 已经把断点写回库、重启还会再撞），应当从第一个窗口重取。
func TestVulnIntelFullLoadOffGridCheckpointRestartsFromFirst(t *testing.T) {
	m := viSyncTestDB(t)
	fake := &fakeVulnFeeds{t: t, pageSize: 2000}
	fake.cves = []fakeCVE{{id: "CVE-2001-0001", published: viUTC(2001, 3, 1, 0), modified: viUTC(2001, 3, 2, 0)}}
	// 全量阶段、断点在网格外（现在前一小时），索引与进度也是上一轮留下的非零值。
	mustSetNVDState(t, m.pg, vulnintelNVDProgress{
		Mode: "full", WindowStart: viNow.Add(-time.Hour), Index: 7, WindowsDone: 42,
	}, time.Time{})

	if err := viRun(t, viTestSyncer(t, m.pg, fake, viNow)); err != nil {
		t.Fatalf("网格外的断点应当从头重取、而不是崩掉：%v", err)
	}
	reqs := fake.seen()
	if len(reqs) == 0 {
		t.Fatal("应当重新取全量")
	}
	if !reqs[0].start.Equal(vulnintelFullStart) || reqs[0].index != 0 {
		t.Fatalf("网格外的断点应当从第一个窗口、startIndex=0 重取：%+v", reqs[0])
	}
	if counts, err := m.pg.CVECounts(t.Context()); err != nil || counts.Total != 1 {
		t.Fatalf("全量跑完那一条应当在库里：%+v %v", counts, err)
	}
	if st := viState(t, m.pg, "nvd"); st.Phase != "incremental" {
		t.Fatalf("跑完应当进增量：%+v", st)
	}

	// 进度也要一起清零：断点落在网格外、且第一个窗口就失败时，落库的 WindowsDone 必须是这一轮重新
	// 数过的值（0），不能沿用崩溃前的大值（界面会一直显示「全量加载 42 / N」直到第一窗取完）。
	mustSetNVDState(t, m.pg, vulnintelNVDProgress{
		Mode: "full", WindowStart: viNow.Add(-time.Hour), Index: 7, WindowsDone: 42,
	}, time.Time{})
	fake2 := &fakeVulnFeeds{t: t, pageSize: 1}
	// 两条都落在第一个窗口（1999-01-01 – 1999-05-01）里：第二页一直 500，第一窗取不完。
	fake2.cves = []fakeCVE{
		{id: "CVE-1999-0001", published: viUTC(1999, 1, 10, 0), modified: viUTC(1999, 1, 11, 0)},
		{id: "CVE-1999-0002", published: viUTC(1999, 2, 10, 0), modified: viUTC(1999, 1, 11, 0)},
	}
	fake2.failAt = func(r nvdSeenRequest) bool { return r.index == 1 }
	if err := viRun(t, viTestSyncer(t, m.pg, fake2, viNow)); err == nil {
		t.Fatal("第一窗第二页一直 500，这一轮应当报错")
	}
	p := viProgress(t, viState(t, m.pg, "nvd").Cursor)
	if p.WindowsDone != 0 || p.Index != 1 {
		t.Fatalf("网格外的断点从头重取时 WindowsDone 应当清零（不能沿用 42）：%+v", p)
	}
}

// mustSetNVDState 直接写一行 NVD 的状态（用例的起点）；cursor 是断点，success 是上一次成功时刻（零值 = 没成功过）。
func mustSetNVDState(t *testing.T, pg *db.DB, cursor any, success time.Time) {
	t.Helper()
	raw, err := json.Marshal(cursor)
	if err != nil {
		t.Fatal(err)
	}
	phase := "incremental"
	if p, ok := cursor.(vulnintelNVDProgress); ok && p.Mode == "full" {
		phase = "full_load"
	}
	st := db.SyncState{Source: "nvd", Phase: phase, Cursor: raw}
	if !success.IsZero() {
		st.LastSuccessAt = &success
	}
	if err := pg.SetSyncState(t.Context(), st); err != nil {
		t.Fatal(err)
	}
}
