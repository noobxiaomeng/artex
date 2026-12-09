package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/vulnintel"
)

// 漏洞情报的同步引擎：一个 goroutine 串行跑轮次。一轮里先 NVD（没全量过就续跑全量，否则增量），再 KEV 目录
// （6 小时一次）、EPSS（每天一次）。设置每轮现读，改了不用重启；停用就连在跑的那一轮也取消。
//
// NVD 的断点（vulnintel.sync_state 的 nvd 行）记的是「下一个要取的窗口 + 那个窗口里的 startIndex」，每页落库
// 之后才写：一页失败就停在这一页、断点不动，下一轮从这里接着取。全量按发布时间、1999 年起每 120 天一个窗口；
// 增量按最后修改时间，区间是「上次水位前一小时 → 现在」，一轮没跑完时断点连区间（起点、终点）一起记，
// 下一轮先把同一个区间跑完。库是空的却写着「增量」（从不含这三张表数据的备份恢复出来就是这样）就从头全量。

const (
	vulnintelSourceNVD  = "nvd"
	vulnintelSourceKEV  = "kev"
	vulnintelSourceEPSS = "epss"

	// vulnintelNVDModeFull / vulnintelNVDModeIncremental 是断点里的 mode；阶段（phase）只有下面三种。
	vulnintelNVDModeFull        = "full"
	vulnintelNVDModeIncremental = "incremental"
	vulnintelPhaseFullLoad      = "full_load"
	vulnintelPhaseIncremental   = "incremental"
	vulnintelPhaseIdle          = "idle"

	vulnintelDefaultInterval = 30 * time.Minute
	vulnintelMinInterval     = 10 * time.Minute // 没有 key 时 NVD 每 6.5 秒一页，更勤也快不起来
	vulnintelMaxInterval     = 24 * time.Hour
	vulnintelStartupDelay    = 20 * time.Second // 起来先缓一会儿：让库、模型与其他后台任务先起来
	vulnintelDisabledPoll    = 5 * time.Minute  // 停用时只慢慢看开关（设置也可能是直接改库的）
	vulnintelSwitchPoll      = 15 * time.Second // 在跑的一轮多久看一次开关
	vulnintelKEVEvery        = 6 * time.Hour
	vulnintelEPSSEvery       = 24 * time.Hour
	vulnintelOverlap         = time.Hour // 增量回看的重叠量：抵消 NVD 入库的延迟与时钟误差
	// vulnintelRollbackLookback 是水位落到将来（系统时钟回拨）时往前回看的量：回拨了多少不知道，取一天——
	// 一天里被修改的记录只有几页。
	vulnintelRollbackLookback = 24 * time.Hour
	vulnintelErrorRunes       = 500
	vulnintelWriteTimeout     = 5 * time.Second
)

// vulnintelFullStart 是全量加载的起点（NVD 最早的 CVE 在 1999 年前后；再早只是多几个空窗口）。
var vulnintelFullStart = time.Date(1999, 1, 1, 0, 0, 0, 0, time.UTC)

var (
	errVulnIntelDisabled = errors.New("漏洞情报已停用")
	errVulnIntelBusy     = errors.New("漏洞情报正在同步")
)

// vulnintelSettings 是一轮同步用的设置（每轮现读）。Interval 已经夹在允许的范围里。
type vulnintelSettings struct {
	Enabled   bool
	Interval  time.Duration
	NVDAPIKey string
	Proxy     string
	// 提醒的两个设置（缺省开着、CVSS 不低于 9.0）。提醒那一侧自己现读；这里取阈值只为告诉这一轮的取数器
	// 哪些新进来的 CVE 该记下来。
	HintsEnabled bool
	HintMinCVSS  float64
}

func loadVulnIntelSettings(pg *db.DB) (vulnintelSettings, error) {
	s := vulnintelSettings{Enabled: true, Interval: vulnintelDefaultInterval}
	raw, _, err := pg.GetSetting(db.SettingVulnIntelInterval)
	if err != nil {
		return s, fmt.Errorf("读漏洞情报的同步间隔：%w", err)
	}
	if minutes, perr := strconv.Atoi(strings.TrimSpace(raw)); perr == nil {
		s.Interval = vulnintelClampInterval(time.Duration(minutes) * time.Minute)
	}
	for _, item := range []struct {
		key, label string
		dst        *string
	}{
		{key: db.SettingVulnIntelNVDAPIKey, label: "NVD key", dst: &s.NVDAPIKey},
		{key: db.SettingVulnIntelProxy, label: "代理", dst: &s.Proxy},
	} {
		v, _, err := pg.GetSetting(item.key)
		if err != nil {
			return s, fmt.Errorf("读漏洞情报的%s：%w", item.label, err)
		}
		*item.dst = strings.TrimSpace(v)
	}
	s.Enabled = pg.GetBool(db.SettingVulnIntelEnabled, true)
	s.HintsEnabled = pg.GetBool(db.SettingVulnIntelHintsEnabled, true)
	s.HintMinCVSS = vulnIntelHintMinCVSS(pg)
	return s, nil
}

func vulnintelClampInterval(d time.Duration) time.Duration {
	if d < vulnintelMinInterval {
		return vulnintelMinInterval
	}
	return min(d, vulnintelMaxInterval)
}

// vulnintelNVDProgress 是 NVD 的断点，同时就是界面上的进度。全量时 From / To 为零；增量一轮没跑完时
// From / To 是这一轮的区间，WindowStart / Index 是卡住的那一页。
type vulnintelNVDProgress struct {
	Mode         string    `json:"mode"`
	From         time.Time `json:"from,omitzero"`
	To           time.Time `json:"to,omitzero"`
	WindowStart  time.Time `json:"window_start,omitzero"`
	Index        int       `json:"index"`
	WindowsDone  int       `json:"windows_done"`
	WindowsTotal int       `json:"windows_total"`
	Pages        int       `json:"pages"`
	Records      int       `json:"records"`
	Inserted     int       `json:"inserted"`
}

// vulnintelSyncer 跑一轮同步。依赖都在字段上：用例注入假的源与固定的时钟。
type vulnintelSyncer struct {
	pg    *db.DB
	feeds *vulnintelFeeds
	now   func() time.Time
	logf  func(format string, args ...any)
	// onStep 每换一个源调一次（状态接口据此显示此刻在跑哪一步），可以为 nil。
	onStep func(step string)
	// hintMinCVSS 是提醒的 CVSS 阈值；notable 是这一轮新同步进来、该提醒的 CVE（见 noteNotable）。
	hintMinCVSS float64
	notable     []string
	noted       map[string]bool
}

// run 跑一轮：NVD → KEV → EPSS。一个源失败只记在那一个源的状态里，别的源照常跑；这一轮报第一个错。
// 上下文结束（停用、停机）就不再往下走。
func (sy *vulnintelSyncer) run(ctx context.Context) error {
	at := sy.now()
	steps := []struct {
		name string
		call func(ctx context.Context, at time.Time) error
	}{
		{vulnintelSourceNVD, sy.syncNVD},
		{vulnintelSourceKEV, sy.syncKEV},
		{vulnintelSourceEPSS, sy.syncEPSS},
	}
	var firstErr error
	for _, step := range steps {
		if ctx.Err() != nil {
			break
		}
		if sy.onStep != nil {
			sy.onStep(step.name)
		}
		if err := step.call(ctx, at); err != nil && firstErr == nil {
			firstErr = err
			sy.printf("[vulnintel] %s 同步失败：%v", step.name, err)
		}
	}
	return firstErr
}

// printf 记一行日志；没给日志函数就不记。
func (sy *vulnintelSyncer) printf(format string, args ...any) {
	if sy.logf == nil {
		return
	}
	sy.logf(format, args...)
}

// noteNotable 从刚落库的一页里挑出该提醒的：新插入的（在 inserted 里）、而且在野利用的或 CVSS 不低于阈值的。
// 只是更新的不算——它的内容早就在库里了，之前哪一轮已经提醒过、或者本来就不值得提醒。
func (sy *vulnintelSyncer) noteNotable(recs []vulnintel.Record, inserted []string) {
	isNew := make(map[string]bool, len(inserted))
	for _, id := range inserted {
		isNew[id] = true
	}
	for _, rec := range recs {
		if isNew[rec.ID] && (rec.KEVAdded != "" || rec.CVSS31Score >= sy.hintMinCVSS) {
			sy.note(rec.ID)
		}
	}
}

// noteNewlyKEV 收这次才进 KEV 目录的；随 NVD 新插入、自带在野利用标记的那部分已经由 noteNotable 收过。
func (sy *vulnintelSyncer) noteNewlyKEV(ids []string) {
	for _, id := range ids {
		sy.note(id)
	}
}

func (sy *vulnintelSyncer) note(id string) {
	id = vulnintel.NormalizeCVEID(id)
	if id == "" || sy.noted[id] {
		return
	}
	if sy.noted == nil {
		sy.noted = map[string]bool{}
	}
	sy.noted[id] = true
	sy.notable = append(sy.notable, id)
}

// recordError 把一个源的失败记进它的状态行（阶段、断点、成功时刻都不动）。这一轮可能正是被取消的：
// 写状态用自己的短超时，不吃已经结束的上下文。
func (sy *vulnintelSyncer) recordError(ctx context.Context, source string, err error) {
	if err == nil {
		return
	}
	writeCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), vulnintelWriteTimeout)
	defer cancel()
	st, gerr := sy.pg.GetSyncState(writeCtx, source)
	if gerr != nil {
		sy.printf("[vulnintel] 读 %s 的同步状态：%v", source, gerr)
		return
	}
	if st == nil {
		st = &db.SyncState{Source: source, Phase: vulnintelPhaseIdle}
	}
	st.LastError = vulnintelTruncate(err.Error(), vulnintelErrorRunes)
	if serr := sy.pg.SetSyncState(writeCtx, *st); serr != nil {
		sy.printf("[vulnintel] 记 %s 的同步错误：%v", source, serr)
	}
}

// syncNVD 取 NVD：状态不在「增量」就跑全量（续跑或从头），否则跑增量。
func (sy *vulnintelSyncer) syncNVD(ctx context.Context, at time.Time) error {
	st, err := sy.pg.GetSyncState(ctx, vulnintelSourceNVD)
	if err != nil {
		return fmt.Errorf("读 NVD 的同步状态：%w", err)
	}
	var prog vulnintelNVDProgress
	if st != nil && json.Unmarshal(st.Cursor, &prog) != nil {
		prog = vulnintelNVDProgress{} // 断点解不出（形状变了）：当没记过
	}
	full := st == nil || st.Phase != vulnintelPhaseIncremental
	if !full {
		counts, err := sy.pg.CVECounts(ctx)
		if err != nil {
			return fmt.Errorf("数库里的 CVE：%w", err)
		}
		full = counts.Total == 0
	}
	if full {
		err = sy.sweepNVD(ctx, st, &prog, true, at)
	} else {
		err = sy.sweepNVD(ctx, st, &prog, false, at)
	}
	sy.recordError(ctx, vulnintelSourceNVD, err)
	return err
}

// sweepNVD 按窗口逐个取 NVD。full 是全量：按发布时间、1999 年起到 at；否则是增量：按最后修改时间，
// prog 里带着没跑完的那一轮区间就接着跑它，没有就从「水位前一小时 → at」开一轮。
// 每页落库之后才把断点往前挪，一页失败就返回、断点停在上一页之后；全部窗口取完才记成功时刻。
func (sy *vulnintelSyncer) sweepNVD(ctx context.Context, st *db.SyncState, prog *vulnintelNVDProgress, full bool, at time.Time) error {
	phase, windows := vulnintelPhaseIncremental, []vulnintel.Window(nil)
	if full {
		phase = vulnintelPhaseFullLoad
		prog.Mode = vulnintelNVDModeFull
		windows = vulnintel.Windows(vulnintelFullStart, at)
	} else {
		if prog.Mode != vulnintelNVDModeIncremental || prog.From.IsZero() {
			*prog = vulnintelNVDProgress{Mode: vulnintelNVDModeIncremental, From: at}
		}
		if prog.To.IsZero() {
			// 时钟回拨、或水位在将来：回拨了多少不知道，从 at 往前回看一天重取一遍修改过的记录——不能夹成空区间，
			// 空区间什么都不取、却记一笔成功，回拨那一段里被修改过的记录就永远漏掉。
			from := prog.From.Add(-vulnintelOverlap)
			if from.After(at) {
				from = at.Add(-vulnintelRollbackLookback)
				log.Printf("[vulnintel] NVD 的水位在将来（系统时钟回拨？），从 %s 起重取一遍修改过的记录", from.UTC().Format(time.RFC3339))
			}
			*prog = vulnintelNVDProgress{Mode: vulnintelNVDModeIncremental, From: from, To: at}
		}
		windows = vulnintel.Windows(prog.From, prog.To)
	}
	prog.WindowsTotal = len(windows)
	wi := 0
	if !prog.WindowStart.IsZero() {
		if wi = slices.IndexFunc(windows, func(w vulnintel.Window) bool { return w.Start.Equal(prog.WindowStart) }); wi < 0 {
			// 断点的窗口不在这一轮的窗口表里：落在最后一个窗口的终点之后就是全取完了，否则从头。
			if len(windows) > 0 && !prog.WindowStart.Before(windows[len(windows)-1].End) {
				wi = len(windows)
			} else {
				// 从头取：wi 也要一起复位——IndexFunc 返回的是 -1，留着它下一步就是 windows[-1] 越界。
				// WindowsDone 一并清零：否则第一个窗口取完之前，界面进度会沿用崩溃前的大值。
				wi, prog.Index, prog.WindowsDone = 0, 0, 0
			}
		}
	}
	save := func(cause error) error {
		state := db.SyncState{Source: vulnintelSourceNVD, Phase: phase, Cursor: vulnintelJSON(prog)}
		if st != nil {
			state.LastSuccessAt = st.LastSuccessAt
		}
		if cause != nil {
			state.LastError = vulnintelTruncate(cause.Error(), vulnintelErrorRunes)
		}
		return sy.pg.SetSyncState(ctx, state)
	}
	// 先把这一轮的起点记下来：界面能看到「全量加载 0 / N」，取消或失败的时候也有处可查。
	if err := save(nil); err != nil {
		return err
	}
	for ; wi < len(windows); wi++ {
		w := windows[wi]
		q := nvdQuery{LastModStart: w.Start, LastModEnd: w.End}
		if full {
			q = nvdQuery{PubStart: w.Start, PubEnd: w.End}
		}
		if err := sy.pullWindow(ctx, q, w.Start, prog, save); err != nil {
			return errors.Join(err, save(err))
		}
		prog.WindowsDone = wi + 1
		// 这个窗口取完了：断点直接记成下一个窗口的起点（没有下一个就记这个窗口的终点）。
		prog.WindowStart, prog.Index = w.End, 0
		if wi+1 < len(windows) {
			prog.WindowStart = windows[wi+1].Start
		}
		if err := save(nil); err != nil {
			return err
		}
	}
	// 全部窗口取完：进增量（或者把水位挪到这一轮的终点），清掉错误。
	done := *prog
	done.Mode, done.To, done.WindowStart, done.Index = vulnintelNVDModeIncremental, time.Time{}, time.Time{}, 0
	if full {
		done.From = at
	} else {
		done.From = prog.To
	}
	return sy.pg.SetSyncState(ctx, db.SyncState{Source: vulnintelSourceNVD, Phase: vulnintelPhaseIncremental,
		Cursor: vulnintelJSON(done), LastSuccessAt: &at})
}

// pullWindow 取完一个窗口：每页落库之后才把断点往前挪。
func (sy *vulnintelSyncer) pullWindow(ctx context.Context, q nvdQuery, windowStart time.Time, prog *vulnintelNVDProgress,
	save func(cause error) error) error {
	q.StartIndex = prog.Index
	return sy.feeds.EachNVDPage(ctx, q, func(ctx context.Context, page vulnintel.Page) error {
		pageStart := prog.Index
		started := time.Now()
		inserted, err := sy.pg.UpsertCVEs(ctx, page.Records)
		if err != nil {
			return fmt.Errorf("NVD 的一页落库（startIndex=%d，%d 条）：%w", pageStart, len(page.Records), err)
		}
		sy.noteNotable(page.Records, inserted)
		// 一行进度：线上盯首次全量加载、量真实耗时，都看它。
		sy.printf("[vulnintel] nvd 窗口 %s startIndex=%d：%d 条，落库 %v，新插入 %d",
			windowStart.Format("2006-01-02"), pageStart, len(page.Records), time.Since(started), len(inserted))
		prog.Pages++
		prog.Records += len(page.Records)
		prog.Inserted += len(inserted)
		prog.Index += page.Count
		prog.WindowStart = windowStart
		return save(nil)
	})
}

// syncKEV 取 CISA KEV 目录并回填：没成功过、或上一次成功已经过了 vulnintelKEVEvery 才取。
func (sy *vulnintelSyncer) syncKEV(ctx context.Context, at time.Time) error {
	due, err := sy.sourceDue(ctx, vulnintelSourceKEV, at, vulnintelKEVEvery)
	if err != nil || !due {
		return err
	}
	started := time.Now()
	entries, err := sy.feeds.FetchKEV(ctx)
	if err != nil {
		sy.recordError(ctx, vulnintelSourceKEV, err)
		return err
	}
	fetched := time.Since(started)
	started = time.Now()
	newly, err := sy.pg.ApplyKEV(ctx, entries)
	if err != nil {
		sy.recordError(ctx, vulnintelSourceKEV, fmt.Errorf("回填 KEV 目录：%w", err))
		return err
	}
	sy.noteNewlyKEV(newly)
	sy.printf("[vulnintel] KEV 目录 %d 条（取数 %v、回填 %v），这次新进 KEV 的 %d 条",
		len(entries), fetched, time.Since(started), len(newly))
	return sy.markDone(ctx, vulnintelSourceKEV, at, map[string]any{"entries": len(entries), "newly": len(newly)})
}

// syncEPSS 取一期 EPSS 分数、整表替换：没成功过、或上一次成功已经过了 vulnintelEPSSEvery 才取。
func (sy *vulnintelSyncer) syncEPSS(ctx context.Context, at time.Time) error {
	due, err := sy.sourceDue(ctx, vulnintelSourceEPSS, at, vulnintelEPSSEvery)
	if err != nil || !due {
		return err
	}
	started := time.Now()
	rows, err := sy.feeds.FetchEPSS(ctx)
	if err != nil {
		sy.recordError(ctx, vulnintelSourceEPSS, err)
		return err
	}
	fetched := time.Since(started)
	started = time.Now()
	if err := sy.pg.ApplyEPSS(ctx, rows, at); err != nil {
		sy.recordError(ctx, vulnintelSourceEPSS, fmt.Errorf("写入 EPSS：%w", err))
		return err
	}
	sy.printf("[vulnintel] EPSS %d 行（取数 %v、写入 %v）", len(rows), fetched, time.Since(started))
	return sy.markDone(ctx, vulnintelSourceEPSS, at, map[string]any{"rows": len(rows)})
}

// sourceDue 说这个源这一轮要不要取：没成功过，或上一次成功已经过了 every。
func (sy *vulnintelSyncer) sourceDue(ctx context.Context, source string, at time.Time, every time.Duration) (bool, error) {
	st, err := sy.pg.GetSyncState(ctx, source)
	if err != nil {
		return false, fmt.Errorf("读 %s 的同步状态：%w", source, err)
	}
	return st == nil || st.LastSuccessAt == nil || at.Sub(*st.LastSuccessAt) >= every, nil
}

// markDone 记一个源这一轮成功：清掉错误、记成功时刻与几个数。
func (sy *vulnintelSyncer) markDone(ctx context.Context, source string, at time.Time, counts map[string]any) error {
	return sy.pg.SetSyncState(ctx, db.SyncState{Source: source, Phase: vulnintelPhaseIdle,
		Cursor: json.RawMessage(`{}`), Counts: vulnintelJSON(counts), LastSuccessAt: &at})
}

func vulnintelJSON(v any) json.RawMessage {
	raw, err := json.Marshal(v)
	if err != nil {
		return json.RawMessage(`{}`)
	}
	return raw
}

func vulnintelTruncate(s string, max int) string {
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	return string([]rune(s)[:max]) + "…"
}

// vulnintelRuntime 是同步引擎在内存里的那一份：循环、唤醒信号、此刻在不在跑（给状态接口看）。
// 进程重启就没了；要续跑的信息都在库里的状态行。
type vulnintelRuntime struct {
	mu        sync.Mutex
	running   bool
	step      string // 此刻在跑哪一步：nvd / kev / epss
	startedAt time.Time
	kickCh    chan struct{}
	// startupDelay 是起来到第一轮的等待；switchPoll 是在跑的一轮多久看一次开关；
	// interval 给出两轮之间的间隔（nil → 读设置）；round 是真正跑一轮的出口（nil → 真跑）；
	// newFeeds 按设置建取数器（nil → 官方地址）。后两个是给测试递桩的。
	startupDelay time.Duration
	switchPoll   time.Duration
	interval     func() time.Duration
	round        func(ctx context.Context) error
	newFeeds     func(settings vulnintelSettings) (*vulnintelFeeds, error)
}

func newVulnintelRuntime() *vulnintelRuntime {
	return &vulnintelRuntime{kickCh: make(chan struct{}, 1), startupDelay: vulnintelStartupDelay, switchPoll: vulnintelSwitchPoll}
}

func (rt *vulnintelRuntime) begin() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.running {
		return false
	}
	rt.running, rt.startedAt = true, time.Now()
	return true
}

func (rt *vulnintelRuntime) end() {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.running, rt.step = false, ""
}

func (rt *vulnintelRuntime) setStep(step string) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.step = step
}

func (rt *vulnintelRuntime) isRunning() bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.running
}

func (rt *vulnintelRuntime) snapshot() (running bool, step string, startedAt time.Time) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.running, rt.step, rt.startedAt
}

// wake 把循环踢醒（手动触发、改设置）。信号只留一个，不积压。
func (rt *vulnintelRuntime) wake() {
	select {
	case rt.kickCh <- struct{}{}:
	default:
	}
}

// startVulnIntelSync 起同步引擎的循环。只有连着库的实例才调。
func (s *Server) startVulnIntelSync(rt *vulnintelRuntime) {
	s.vulnIntel = rt
	s.startBackground(s.runVulnIntelLoopContext)
}

// runVulnIntelLoop 是同步引擎的循环：起来缓一会儿先跑一轮，之后按间隔跑，手动触发与改设置会把它踢醒；
// 启动延迟里被踢也立刻跑（接口回的是 202「已开始」，不能实际上没反应）。上下文结束就退出。停用时不空转，
// 只慢慢看开关。
func (s *Server) runVulnIntelLoop() {
	s.runVulnIntelLoopContext(s.ctx)
}

func (s *Server) runVulnIntelLoopContext(ctx context.Context) {
	rt := s.vulnIntel
	timer := time.NewTimer(rt.startupDelay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-rt.kickCh:
	case <-timer.C:
	}
	for ctx.Err() == nil {
		err := s.runVulnIntelRound(ctx)
		switch {
		case err == nil || errors.Is(err, errVulnIntelBusy) || errors.Is(err, errVulnIntelDisabled):
		case ctx.Err() != nil:
			// 停机把这一轮打断的，不算失败。
		default:
			log.Printf("[vulnintel] 这一轮同步失败，下个周期再试：%v", err)
		}
		wait := vulnintelDisabledPoll
		if !errors.Is(err, errVulnIntelDisabled) {
			if rt.interval != nil {
				wait = rt.interval()
			} else {
				wait = s.vulnintelInterval()
			}
		}
		timer.Reset(wait)
		select {
		case <-ctx.Done():
			return
		case <-rt.kickCh:
		case <-timer.C:
		}
	}
}

// vulnintelInterval 读设置里的同步间隔（读不到用默认值）。
func (s *Server) vulnintelInterval() time.Duration {
	settings, err := loadVulnIntelSettings(s.m.pg)
	if err != nil {
		return vulnintelDefaultInterval
	}
	return settings.Interval
}

// runVulnIntelRound 跑一轮：读设置 → 建取数器 → 三个源依次跑 → 把这一轮新进来、该提醒的 CVE 给相关任务排提醒
// （vulnintel_hints.go）。停用时直接返回 errVulnIntelDisabled；在跑的这一轮里开关被关掉就取消（连在跑的请求一起）。
func (s *Server) runVulnIntelRound(parent context.Context) error {
	rt := s.vulnIntel
	if rt == nil {
		return nil
	}
	if rt.round != nil {
		return rt.round(parent)
	}
	if !rt.begin() {
		return errVulnIntelBusy
	}
	defer rt.end()
	settings, err := loadVulnIntelSettings(s.m.pg)
	if err != nil {
		return err
	}
	if !settings.Enabled {
		return errVulnIntelDisabled
	}
	build := rt.newFeeds
	if build == nil {
		build = func(st vulnintelSettings) (*vulnintelFeeds, error) {
			return newVulnintelFeeds(vulnintelFeedOptions{APIKey: st.NVDAPIKey, Proxy: st.Proxy})
		}
	}
	feeds, err := build(settings)
	if err != nil {
		return err
	}
	defer feeds.client.CloseIdleConnections()
	feeds.onRetry = func(err error, wait time.Duration) {
		log.Printf("[vulnintel] 取数失败，%v 后重试：%v", wait, err)
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		watchVulnIntelSwitch(ctx, s.m.pg, rt.switchPoll, cancel)
	}()
	defer func() {
		cancel()
		<-watchDone
	}()
	sy := &vulnintelSyncer{pg: s.m.pg, feeds: feeds, now: time.Now, logf: log.Printf, onStep: rt.setStep,
		hintMinCVSS: settings.HintMinCVSS}
	err = sy.run(ctx)
	// 这一轮是被取消的（停用、停机）就不提醒：下个周期从头来，那几条不会再被提起。
	if ctx.Err() == nil {
		s.queueVulnIntelHints(parent, sy.notable)
	}
	return err
}

// watchVulnIntelSwitch 盯着开关：关掉就取消这一轮。ctx 结束就返回。
func watchVulnIntelSwitch(ctx context.Context, pg *db.DB, every time.Duration, cancel context.CancelFunc) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if !pg.GetBool(db.SettingVulnIntelEnabled, true) {
				log.Printf("[vulnintel] 已停用，在跑的这一轮取消")
				cancel()
				return
			}
		}
	}
}

// ---- 接口（登录后）----
//
//	GET  /api/vulnintel/status    开关、在不在跑、库里的条数、三个源各自的状态与 NVD 的进度
//	POST /api/vulnintel/sync      立即同步：踢醒循环；正在跑或已停用回 409
//	GET  /api/vulnintel/settings  设置（NVD 的 key 只说设没设）
//	PUT  /api/vulnintel/settings  改设置；只改带给的字段，nvd_api_key 给空串是清掉；提醒的开关与 CVSS 阈值也在这里改

func (s *Server) registerVulnIntel(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/vulnintel/status", s.vulnintelStatus)
	mux.HandleFunc("POST /api/vulnintel/sync", s.vulnintelSync)
	mux.HandleFunc("GET /api/vulnintel/settings", s.vulnintelGetSettings)
	mux.HandleFunc("PUT /api/vulnintel/settings", s.vulnintelPutSettings)
	mux.HandleFunc("GET /api/vulnintel/cves", s.listVulnIntelCVEs)
	mux.HandleFunc("GET /api/vulnintel/cves/{id}", s.getVulnIntelCVE)
}

type vulnintelStatusView struct {
	Enabled         bool                  `json:"enabled"`
	Running         bool                  `json:"running"`
	Step            string                `json:"step,omitempty"`
	RoundStartedAt  *time.Time            `json:"round_started_at,omitempty"`
	SyncIntervalMin int                   `json:"sync_interval_minutes"`
	NVDAPIKeySet    bool                  `json:"nvd_api_key_set"`
	Proxy           string                `json:"proxy,omitempty"`
	HintsEnabled    bool                  `json:"hints_enabled"`
	HintMinCVSS     float64               `json:"hint_min_cvss"`
	Counts          db.CVECounts          `json:"counts"`
	Sources         []vulnintelSourceView `json:"sources"`
}

type vulnintelSourceView struct {
	Source        string          `json:"source"`
	Phase         string          `json:"phase"`
	Progress      json.RawMessage `json:"progress,omitempty"`
	LastSuccessAt *time.Time      `json:"last_success_at,omitempty"`
	LastError     string          `json:"last_error,omitempty"`
	UpdatedAt     *time.Time      `json:"updated_at,omitempty"`
}

var vulnintelSourceOrder = []string{vulnintelSourceEPSS, vulnintelSourceKEV, vulnintelSourceNVD}

func (s *Server) vulnintelStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	settings, err := loadVulnIntelSettings(pg)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	counts, err := pg.CVECounts(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	states, err := pg.SyncStates(r.Context())
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	bySource := map[string]db.SyncState{}
	for _, st := range states {
		bySource[st.Source] = st
	}
	view := vulnintelStatusView{
		Enabled:         settings.Enabled,
		SyncIntervalMin: int(settings.Interval / time.Minute),
		NVDAPIKeySet:    settings.NVDAPIKey != "",
		Proxy:           vulnintelMaskProxy(settings.Proxy),
		HintsEnabled:    settings.HintsEnabled,
		HintMinCVSS:     settings.HintMinCVSS,
		Counts:          counts,
		Sources:         []vulnintelSourceView{},
	}
	for _, name := range vulnintelSourceOrder {
		v := vulnintelSourceView{Source: name}
		if st, ok := bySource[name]; ok {
			v.Phase, v.LastSuccessAt, v.LastError = st.Phase, st.LastSuccessAt, st.LastError
			v.UpdatedAt = &st.UpdatedAt
			if name == vulnintelSourceNVD && len(st.Cursor) > 0 {
				var prog vulnintelNVDProgress
				if json.Unmarshal(st.Cursor, &prog) == nil {
					v.Progress = vulnintelJSON(prog)
				}
			}
		}
		view.Sources = append(view.Sources, v)
	}
	if rt := s.vulnIntel; rt != nil {
		var startedAt time.Time
		view.Running, view.Step, startedAt = rt.snapshot()
		if view.Running {
			view.RoundStartedAt = &startedAt
		}
	}
	writeJSON(w, http.StatusOK, view)
}

func (s *Server) vulnintelSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeErr(w, http.StatusMethodNotAllowed, "只认 POST")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rt := s.vulnIntel
	if rt == nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	if !pg.GetBool(db.SettingVulnIntelEnabled, true) {
		writeErr(w, http.StatusConflict, "漏洞情报已停用，先在设置里打开")
		return
	}
	if rt.isRunning() {
		writeErr(w, http.StatusConflict, "正在同步，等这一轮结束再看")
		return
	}
	rt.wake()
	writeJSON(w, http.StatusAccepted, map[string]bool{"started": true})
}

type vulnintelSettingsView struct {
	Enabled         bool    `json:"enabled"`
	SyncIntervalMin int     `json:"sync_interval_minutes"`
	NVDAPIKeySet    bool    `json:"nvd_api_key_set"`
	Proxy           string  `json:"proxy"`
	HintsEnabled    bool    `json:"hints_enabled"`
	HintMinCVSS     float64 `json:"hint_min_cvss"`
}

func (s *Server) vulnintelGetSettings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	settings, err := loadVulnIntelSettings(pg)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return
	}
	writeJSON(w, http.StatusOK, vulnintelSettingsView{
		Enabled:         settings.Enabled,
		SyncIntervalMin: int(settings.Interval / time.Minute),
		NVDAPIKeySet:    settings.NVDAPIKey != "",
		Proxy:           vulnintelMaskProxy(settings.Proxy),
		HintsEnabled:    settings.HintsEnabled,
		HintMinCVSS:     settings.HintMinCVSS,
	})
}

func (s *Server) vulnintelPutSettings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled         *bool    `json:"enabled"`
		SyncIntervalMin *int     `json:"sync_interval_minutes"`
		NVDAPIKey       *string  `json:"nvd_api_key"`
		Proxy           *string  `json:"proxy"`
		HintsEnabled    *bool    `json:"hints_enabled"`
		HintMinCVSS     *float64 `json:"hint_min_cvss"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	values := map[string]string{}
	if req.Enabled != nil {
		values[db.SettingVulnIntelEnabled] = strconv.FormatBool(*req.Enabled)
	}
	if req.SyncIntervalMin != nil {
		minutes := *req.SyncIntervalMin
		if time.Duration(minutes)*time.Minute < vulnintelMinInterval || time.Duration(minutes)*time.Minute > vulnintelMaxInterval {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("同步间隔要在 %d 到 %d 分钟之间",
				int(vulnintelMinInterval/time.Minute), int(vulnintelMaxInterval/time.Minute)))
			return
		}
		values[db.SettingVulnIntelInterval] = strconv.Itoa(minutes)
	}
	if req.NVDAPIKey != nil {
		values[db.SettingVulnIntelNVDAPIKey] = strings.TrimSpace(*req.NVDAPIKey)
	}
	if req.Proxy != nil {
		proxy := strings.TrimSpace(*req.Proxy)
		// 回给界面的代理地址里口令被打码成 ***（vulnintelMaskProxy），界面把表单原样 PUT 回来时就会
		// 带着字面量 ***。它不是口令：换回已保存的原值，只让管理员改主机 / 端口 / 账号。没有可恢复的
		// 原口令时不能把 *** 落库——那会让 NVD/KEV/EPSS 取数认证失败、真实口令再也取不回。
		if vulnintelMaskedProxy(proxy) {
			saved, _, serr := pg.GetSetting(db.SettingVulnIntelProxy)
			if serr != nil {
				writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
				return
			}
			merged, ok := vulnintelRestoreMaskedProxy(proxy, saved)
			if !ok {
				writeErr(w, http.StatusBadRequest, "代理口令已隐藏，请重新输入完整地址")
				return
			}
			proxy = merged
		}
		if proxy != "" {
			if _, err := feedParseProxyURL(proxy); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		values[db.SettingVulnIntelProxy] = proxy
	}
	if req.HintsEnabled != nil {
		values[db.SettingVulnIntelHintsEnabled] = strconv.FormatBool(*req.HintsEnabled)
	}
	if req.HintMinCVSS != nil {
		if *req.HintMinCVSS < 0 || *req.HintMinCVSS > 10 {
			writeErr(w, http.StatusBadRequest, "提醒的 CVSS 阈值要在 0–10 之间")
			return
		}
		values[db.SettingVulnIntelHintMinCVSS] = strconv.FormatFloat(*req.HintMinCVSS, 'f', -1, 64)
	}
	if len(values) > 0 {
		if err := pg.SetSettingsAtomic(r.Context(), values); err != nil {
			writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
			return
		}
	}
	if rt := s.vulnIntel; rt != nil {
		rt.wake() // 间隔改短了、或者刚从停用打开：不用等到下一个周期
	}
	s.vulnintelGetSettings(w, r)
}
