package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 详细报告补写：同一个漏洞同时只入队一次；跑完、超时、被拒都如实反映在状态里；
// 触发队列跑完会通知登记方；批量回填按规则挑、按上限入队。

func TestReportJobRegistry(t *testing.T) {
	s := &Server{}
	var dones []func()
	enqueue := func(_ *reportJob, onDone func()) bool {
		dones = append(dones, onDone)
		return true
	}

	// 重复点击：第二次不再入队，也没有第二个完成回调。
	if got := s.enqueueReportJob(7, "old report", enqueue); got != "started" {
		t.Fatalf("第一次应入队：%s", got)
	}
	if got := s.enqueueReportJob(7, "old report", enqueue); got != "running" || len(dones) != 1 {
		t.Fatalf("重复点击不应再入队：%s dones=%d", got, len(dones))
	}
	if st := s.reportJobStatusFor(7, "old report"); !st.Regenerating || st.StartedAt == nil || st.LastRun != nil {
		t.Fatalf("在跑的状态：%+v", st)
	}

	// 跑完：报告没变 = 没写成；变了 = 写成了。
	dones[0]()
	st := s.reportJobStatusFor(7, "old report")
	if st.Regenerating || st.LastRun == nil || st.LastRun.ReportChanged || st.LastRun.TimedOut || st.LastRun.FinishedAt == nil {
		t.Fatalf("跑完但报告没变：%+v", st)
	}
	if st := s.reportJobStatusFor(7, "new report"); st.LastRun == nil || !st.LastRun.ReportChanged {
		t.Fatalf("报告变了应算写成：%+v", st)
	}
	if st := s.reportJobStatusFor(8, ""); st.Regenerating || st.LastRun != nil {
		t.Fatalf("没登记过的应是零值：%+v", st)
	}

	// 入队被拒（服务在停、没有 LLM）：登记撤销，下次还能发起。
	if got := s.enqueueReportJob(8, "", func(*reportJob, func()) bool { return false }); got != "rejected" {
		t.Fatalf("被拒：%s", got)
	}
	if _, left := s.reportJobs[8]; left {
		t.Fatal("被拒后登记应撤销")
	}
	if got := s.enqueueReportJob(8, "", enqueue); got != "started" {
		t.Fatalf("撤销后应能重新发起：%s", got)
	}
	done8 := dones[len(dones)-1]

	// 超时：在跑的超过时限后不再算在补写，可以重新发起；旧任务跑完只标记它自己。
	s.enqueueReportJob(9, "", enqueue)
	old, oldDone := s.reportJobs[9], dones[len(dones)-1]
	s.reportJobsMu.Lock()
	old.startedAt = time.Now().Add(-reportJobTimeout - time.Minute)
	s.reportJobsMu.Unlock()
	if st := s.reportJobStatusFor(9, ""); st.Regenerating || st.LastRun == nil || !st.LastRun.TimedOut || st.LastRun.FinishedAt != nil {
		t.Fatalf("超时未结束：%+v", st)
	}
	if got := s.enqueueReportJob(9, "", enqueue); got != "started" {
		t.Fatalf("超时后应能重新发起：%s", got)
	}
	newDone := dones[len(dones)-1]
	oldDone()
	if cur := s.reportJobs[9]; cur == old || !cur.finishedAt.IsZero() {
		t.Fatal("旧任务的回调不应结束新任务")
	}
	if st := s.reportJobStatusFor(9, ""); !st.Regenerating {
		t.Fatalf("新任务应仍在跑：%+v", st)
	}
	newDone()
	if st := s.reportJobStatusFor(9, ""); st.Regenerating || st.LastRun == nil || st.LastRun.TimedOut {
		t.Fatalf("新任务正常结束：%+v", st)
	}
	done8()

	// 已结束的只留有限条给状态接口查：留的是最近的，最早的那条被清掉。
	for id := int64(100); id < 100+reportJobHistory+20; id++ {
		s.enqueueReportJob(id, "", enqueue)
		s.finishReportJob(s.reportJobs[id])
	}
	s.reportJobsMu.Lock()
	s.trimReportJobsLocked()
	s.reportJobsMu.Unlock()
	if len(s.reportJobs) != reportJobHistory {
		t.Fatalf("历史条数：%d want %d", len(s.reportJobs), reportJobHistory)
	}
	if _, kept := s.reportJobs[7]; kept {
		t.Fatal("最早的应被清掉")
	}
	if _, kept := s.reportJobs[100+reportJobHistory+19]; !kept {
		t.Fatal("最近的应留着")
	}
}

// 触发队列跑完一个条目要通知登记方——哪怕这个条目一开始就失败了（会话不存在）。
func TestRunAndPumpNotifiesOnDone(t *testing.T) {
	f := newReplayFixture(t)
	s := f.s
	s.triggerQ = map[string][]triggeredRun{}
	s.triggerActive = map[string]int{"reporter": 1}
	s.triggerCfg = map[string]triggerBehavior{}
	done := false
	s.runAndPump("reporter", triggeredRun{conversationID: 1 << 40, agentKey: "reporter", title: "t", message: "m", onDone: func() { done = true }})
	if !done {
		t.Fatal("跑完应调用 onDone")
	}
	if s.triggerActive["reporter"] != 0 {
		t.Fatalf("并发位应释放：%d", s.triggerActive["reporter"])
	}
}

// 端到端（假 LLM）：有可用的 LLM 时补写真的入队、跑起来、跑完；期间重复发起不再入队；
// 跑完后登记表如实反映，并且可以再次发起。
func TestReportJobRunsToCompletion(t *testing.T) {
	m := profileContextTestManager(t)
	m.dir = t.TempDir()
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	s := failOpenServer(m, e)
	const title = "补写端到端"
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM conversations WHERE title=$1`, title) })
	calls := 0
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
		calls++
		return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("收到")}}, "end_turn", llm.Usage{}, nil
	}})
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	var explorationID int64
	if err := m.pg.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, taskID).Scan(&explorationID); err != nil {
		t.Fatal(err)
	}
	recorded, err := m.pg.Exploration(explorationID).RecordFinding(t.Context(), db.RecordFindingInput{TaskID: taskID, ExplorationID: explorationID, Summary: "补写端到端", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{}, 4)
	enqueue := func(_ *reportJob, onDone func()) bool {
		return s.startTriggeredRunItem(triggeredRun{agentKey: "reporter", title: title, message: "补写报告", taskID: taskID,
			onDone: func() { onDone(); done <- struct{}{} }})
	}

	if got := s.enqueueReportJob(recorded.FindingID, "", enqueue); got != "started" {
		t.Fatalf("入队：%s", got)
	}
	if got := s.enqueueReportJob(recorded.FindingID, "", enqueue); got != "running" {
		t.Fatalf("在跑的时候重复发起不应再入队：%s", got)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("补写没有跑完")
	}
	if calls == 0 {
		t.Fatal("没有发起模型调用：补写并没有真的跑")
	}
	if st := s.reportJobStatusFor(recorded.FindingID, ""); st.Regenerating || st.LastRun == nil || st.LastRun.FinishedAt == nil || st.LastRun.ReportChanged {
		t.Fatalf("跑完后的状态：%+v", st)
	}
	if got := s.enqueueReportJob(recorded.FindingID, "", enqueue); got != "started" {
		t.Fatalf("跑完后应能再次发起：%s", got)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("第二次补写没有跑完")
	}
}

type reportFixture struct {
	*replayFixture
	taskID, explorationID int64
}

func newReportFixture(t *testing.T) *reportFixture {
	t.Helper()
	f := &reportFixture{replayFixture: newReplayFixture(t)}
	f.taskID = f.task("")
	if err := f.d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, f.taskID).Scan(&f.explorationID); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *reportFixture) add(taskID, explorationID int64, summary, severity string) int64 {
	f.t.Helper()
	recorded, err := f.d.Exploration(explorationID).RecordFinding(f.t.Context(), db.RecordFindingInput{TaskID: taskID, ExplorationID: explorationID, Summary: summary, Severity: severity})
	if err != nil {
		f.t.Fatal(err)
	}
	// 登记漏洞会顺带写一条待分派的通知事件，任务删了它也不走；隔离库是共用的，自己清掉。
	f.t.Cleanup(func() { _, _ = f.d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, recorded.FindingID) })
	return recorded.FindingID
}

func (f *reportFixture) reportStatus(id int64) (int, findingReportStatusDTO) {
	f.t.Helper()
	rec := f.do("GET", "/api/exploration/findings/"+strconv.FormatInt(id, 10)+"/report-status", "")
	var out findingReportStatusDTO
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			f.t.Fatalf("响应不是 JSON：%v %s", err, rec.Body.String())
		}
	}
	return rec.Code, out
}

func TestFindingReportStatusEndpoint(t *testing.T) {
	f := newReportFixture(t)
	bare := f.add(f.taskID, f.explorationID, "bare", "high")
	stale := f.add(f.taskID, f.explorationID, "stale", "high")
	if _, err := f.d.Exec(`UPDATE findings SET report='报告', report_evidence_version=evidence_version WHERE id=$1`, stale); err != nil {
		t.Fatal(err)
	}
	if _, err := f.d.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, stale); err != nil {
		t.Fatal(err)
	}

	if code, st := f.reportStatus(bare); code != http.StatusOK || st.HasReport || st.Stale || st.Regenerating || st.FindingID != bare {
		t.Fatalf("没有报告：%d %+v", code, st)
	}
	if code, st := f.reportStatus(stale); code != http.StatusOK || !st.HasReport || st.ReportChars != 2 || !st.Stale || st.ReportEvidenceVersion >= st.EvidenceVersion {
		t.Fatalf("报告比证据旧：%d %+v", code, st)
	}
	if code, _ := f.reportStatus(1 << 40); code != http.StatusNotFound {
		t.Fatalf("不存在的漏洞：%d", code)
	}

	// 登记一个在跑的补写：状态里看得到；跑完且报告没变 → 没写成。
	var finish func()
	f.s.enqueueReportJob(stale, "报告", func(_ *reportJob, onDone func()) bool { finish = onDone; return true })
	if code, st := f.reportStatus(stale); code != http.StatusOK || !st.Regenerating || st.StartedAt == nil {
		t.Fatalf("在补写：%d %+v", code, st)
	}
	finish()
	if code, st := f.reportStatus(stale); code != http.StatusOK || st.Regenerating || st.LastRun == nil || st.LastRun.ReportChanged {
		t.Fatalf("跑完没写成：%d %+v", code, st)
	}
}

// SRC 档的低危不生成详细报告：拒绝的话按档位的叫法说（「SRC 档」、指路「换到通用档」）。
// 「模式」只留给作战模式——建任务面板的口径 2026-12-02 改过，这里不能再把档位叫成模式、
// 指一个界面上已经没有的动作（「切回标准模式」）。
func TestGenerateReportRefusesLowInSrcTaskWithTierWording(t *testing.T) {
	f := newReportFixture(t)
	src := f.task("src")
	var srcExploration int64
	if err := f.d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, src).Scan(&srcExploration); err != nil {
		t.Fatal(err)
	}
	low := f.add(src, srcExploration, "src low", "low")
	rec := f.do("POST", "/api/exploration/findings/"+strconv.FormatInt(low, 10)+"/generate-report", "")
	if rec.Code != http.StatusConflict {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	msg := rec.Body.String()
	if !strings.Contains(msg, "SRC 档") || !strings.Contains(msg, "通用档") || strings.Contains(msg, "模式") {
		t.Fatalf("拒绝的话应按档位的叫法说、不提「模式」：%s", msg)
	}
}

// 没有可用的 LLM：不建对话、不留登记（否则这个漏洞会一直显示「在补写」，直到超时）。
func TestGenerateReportWithoutLLMLeavesNoJob(t *testing.T) {
	f := newReportFixture(t)
	id := f.add(f.taskID, f.explorationID, "no llm", "high")
	rec := f.do("POST", "/api/exploration/findings/"+strconv.FormatInt(id, 10)+"/generate-report", "")
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	if _, st := f.reportStatus(id); st.Regenerating || st.LastRun != nil {
		t.Fatalf("不应留下补写登记：%+v", st)
	}
	var conversations int
	if err := f.d.QueryRow(`SELECT count(*) FROM conversations WHERE title LIKE $1`, "漏洞报告 · finding#"+strconv.FormatInt(id, 10)).Scan(&conversations); err != nil {
		t.Fatal(err)
	}
	if conversations != 0 {
		t.Fatalf("不应建对话：%d", conversations)
	}
}

func TestReportBackfillRunner(t *testing.T) {
	f := newReportFixture(t)
	standard := f.taskID
	src := f.task("")
	if err := f.d.SetTaskMode(src, "src"); err != nil {
		t.Fatal(err)
	}
	var srcExploration int64
	if err := f.d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, src).Scan(&srcExploration); err != nil {
		t.Fatal(err)
	}
	basic := f.add(standard, f.explorationID, "standard high", "high")
	lowStandard := f.add(standard, f.explorationID, "standard low", "low")
	lowSrc := f.add(src, srcExploration, "src low", "low")
	highSrc := f.add(src, srcExploration, "src high", "high")
	load := func(ids ...int64) []*db.DBFinding {
		f.t.Helper()
		out := []*db.DBFinding{}
		for _, id := range ids {
			got, err := f.d.GetFinding(id)
			if err != nil || got == nil {
				f.t.Fatalf("读漏洞 %d：%v", id, err)
			}
			out = append(out, got)
		}
		return out
	}
	var queued []int64
	enqueue := func(job *reportJob, _ func()) bool { queued = append(queued, job.findingID); return true }
	cands := load(basic, lowSrc, lowStandard, highSrc)

	// 上限 1：只入队排在最前面的一个，后面的不看。
	if got := f.s.runReportBacklog(cands, reportBackfillMissing, nil, 1, enqueue); got.Started != 1 || got.SkippedLowSrc != 0 || got.SkippedNoNode != 0 || got.AlreadyRunning != 0 || got.Rejected != 0 || len(got.FindingIDs) != 1 {
		t.Fatalf("上限 1：%+v", got)
	}
	// 再来一次：第一条已经在补写；SRC 模式的低危跳过，标准模式的低危照补。
	if got := f.s.runReportBacklog(cands, reportBackfillMissing, nil, 10, enqueue); got.Started != 2 || got.AlreadyRunning != 1 || got.SkippedLowSrc != 1 {
		t.Fatalf("第二轮：%+v", got)
	}
	if len(queued) != 3 || queued[0] != basic || queued[1] != lowStandard || queued[2] != highSrc {
		t.Fatalf("入队顺序：%v", queued)
	}
}

func TestReportBackfillEndpoint(t *testing.T) {
	f := newReportFixture(t)
	id := f.add(f.taskID, f.explorationID, "endpoint", "high")
	for _, tc := range []struct {
		body string
		code int
	}{
		{`{"mode":"everything"}`, http.StatusBadRequest},
		{`{"task_id":"abc"}`, http.StatusBadRequest},
		{`{"task_id":0}`, http.StatusBadRequest},
	} {
		if rec := f.do("POST", "/api/exploration/findings/report-backfill", tc.body); rec.Code != tc.code {
			t.Fatalf("%s：got %d %s want %d", tc.body, rec.Code, rec.Body.String(), tc.code)
		}
	}
	// 没有可用的 LLM：整批不动。
	rec := f.do("POST", "/api/exploration/findings/report-backfill", `{"task_id":"`+strconv.FormatInt(f.taskID, 10)+`","limit":5}`)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	if _, st := f.reportStatus(id); st.Regenerating {
		t.Fatalf("不应入队：%+v", st)
	}
}
