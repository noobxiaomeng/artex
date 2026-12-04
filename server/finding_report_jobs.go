package server

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
)

// 漏洞详细报告的补写任务：人工「重新生成」（generateFindingReport）与批量回填
// （findingsReportBackfill）都从这里入队。
//
// 入队是异步的：startTriggeredRunItem 把触发丢进 reporter 的队列就返回，跑完不会告诉任何人。
// 「在不在补写」由这里的登记表说了算：
//   - 同一个漏洞同时只有一个补写——点两次、批量回填撞上人工点击，都只入队一次；
//   - 入队时记下报告的指纹，状态接口拿它判断这次跑完写没写出新报告；
//   - 超过时限还没结束的按超时报，并允许重新发起（跑完的回调只标记自己那个任务，
//     不会盖掉后来重新发起的）。
//
// 一次同时跑几个由 reporter 自己的触发策略决定（串行 / 并行上限），批量回填不另设并发。
// 登记只在内存里：进程重启后队列本来就没了，重启前排在里面的补写不会自己续上。

const (
	reportJobTimeout = 15 * time.Minute
	reportJobHistory = 500 // 留多少条已结束的给状态接口查；在跑的不计

	reportBackfillDefault = 20
	reportBackfillMax     = 100
	reportBackfillScanMax = 1000 // 挑候选时最多扫这么多条，给跳过规则留余量
)

// 补写状态；没在补写、也没补写过的漏洞是零值。
type reportJobStatus struct {
	Regenerating bool           `json:"regenerating"`
	StartedAt    *time.Time     `json:"started_at,omitempty"`
	LastRun      *reportLastRun `json:"last_run,omitempty"`
}

// reportLastRun 是最近一次补写；还没跑完时 FinishedAt 为空。
type reportLastRun struct {
	StartedAt      time.Time  `json:"started_at"`
	FinishedAt     *time.Time `json:"finished_at,omitempty"`
	ConversationID int64      `json:"conversation_id"`
	ReportChanged  bool       `json:"report_changed"` // 报告和入队时不一样了
	TimedOut       bool       `json:"timed_out"`      // 超过时限才结束，或到现在还没结束
}

type reportJob struct {
	findingID      int64
	conversationID int64
	seq            uint64 // 入队的先后，同一毫秒里结束的按它排
	startedAt      time.Time
	finishedAt     time.Time // 零值：还在队列里或正在跑
	reportBefore   string    // 入队时 findings.report 的指纹，空串表示当时没有报告
}

func reportJobRunning(job *reportJob, now time.Time) bool {
	return job != nil && job.finishedAt.IsZero() && now.Sub(job.startedAt) < reportJobTimeout
}

func reportFingerprint(report string) string {
	if report == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(report))
	return hex.EncodeToString(sum[:])
}

// enqueueReportJob 为一个漏洞登记补写并交给 enqueue 入队。enqueue 拿到登记项（建好会话后
// 把会话号写进去）和完成回调，返回 false 表示没排进去，登记随之撤销。
// 这个漏洞已经在补写且没超时的不再入队。返回 started / running / rejected。
func (s *Server) enqueueReportJob(findingID int64, reportBefore string, enqueue func(job *reportJob, onDone func()) bool) string {
	now := time.Now()
	s.reportJobsMu.Lock()
	if reportJobRunning(s.reportJobs[findingID], now) {
		s.reportJobsMu.Unlock()
		return "running"
	}
	if s.reportJobs == nil {
		s.reportJobs = map[int64]*reportJob{}
	}
	s.reportJobSeq++
	job := &reportJob{findingID: findingID, seq: s.reportJobSeq, startedAt: now, reportBefore: reportFingerprint(reportBefore)}
	s.reportJobs[findingID] = job
	s.reportJobsMu.Unlock()

	if !enqueue(job, func() { s.finishReportJob(job) }) {
		s.reportJobsMu.Lock()
		if s.reportJobs[findingID] == job {
			delete(s.reportJobs, findingID)
		}
		s.reportJobsMu.Unlock()
		return "rejected"
	}
	s.reportJobsMu.Lock()
	s.trimReportJobsLocked()
	s.reportJobsMu.Unlock()
	return "started"
}

// finishReportJob 是跑完的回调：只标记传进来的这个任务，不动登记表里指向谁——
// 超时之后重新发起过的话，登记表里已经是新任务了。
func (s *Server) finishReportJob(job *reportJob) {
	s.reportJobsMu.Lock()
	defer s.reportJobsMu.Unlock()
	job.finishedAt = time.Now()
}

// trimReportJobsLocked 把已结束的旧任务清到 reportJobHistory 条以内；在跑的留着。
func (s *Server) trimReportJobsLocked() {
	done := []*reportJob{}
	for _, job := range s.reportJobs {
		if !job.finishedAt.IsZero() {
			done = append(done, job)
		}
	}
	if len(done) <= reportJobHistory {
		return
	}
	// 先结束的先清；同一时刻结束的按入队先后（Windows 的时钟精度不够，连着结束的任务时间戳一样）。
	sort.Slice(done, func(a, b int) bool {
		if !done[a].finishedAt.Equal(done[b].finishedAt) {
			return done[a].finishedAt.Before(done[b].finishedAt)
		}
		return done[a].seq < done[b].seq
	})
	for _, job := range done[:len(done)-reportJobHistory] {
		if s.reportJobs[job.findingID] == job {
			delete(s.reportJobs, job.findingID)
		}
	}
}

// reportJobStatusFor 汇总一个漏洞的补写状态。currentReport 是此刻库里的报告全文，
// 用来和入队时的指纹比。
func (s *Server) reportJobStatusFor(findingID int64, currentReport string) reportJobStatus {
	s.reportJobsMu.Lock()
	snapshot, running := reportJob{}, false
	if job := s.reportJobs[findingID]; job != nil {
		snapshot = *job
		running = job.finishedAt.IsZero() && time.Since(job.startedAt) < reportJobTimeout
	}
	s.reportJobsMu.Unlock()
	if running {
		started := snapshot.startedAt
		return reportJobStatus{Regenerating: true, StartedAt: &started}
	}

	var out reportJobStatus
	if snapshot.startedAt.IsZero() {
		return out
	}
	last := &reportLastRun{
		StartedAt:      snapshot.startedAt,
		ConversationID: snapshot.conversationID,
		ReportChanged:  reportFingerprint(currentReport) != snapshot.reportBefore,
	}
	if snapshot.finishedAt.IsZero() {
		last.TimedOut = true
	} else {
		finished := snapshot.finishedAt
		last.FinishedAt = &finished
		last.TimedOut = finished.Sub(snapshot.startedAt) >= reportJobTimeout
	}
	out.LastRun = last
	return out
}

// 批量回填挑哪些漏洞。
const (
	reportBackfillMissing = "missing" // 没有报告
	reportBackfillStale   = "stale"   // 有报告，但比当前证据旧
	reportBackfillAll     = "all"
)

type reportBacklogResult struct {
	Mode           string  `json:"mode"`
	TaskID         *int64  `json:"task_id,omitempty"`
	Started        int     `json:"started"`
	AlreadyRunning int     `json:"already_running"`
	SkippedLowSrc  int     `json:"skipped_low_src"` // SRC 模式的任务里，低危默认不写
	SkippedNoNode  int     `json:"skipped_no_node"` // 没有探索节点，reporter 无从下手
	Rejected       int     `json:"rejected"`        // 没排进去（服务在停、任务没配 LLM、漏洞刚被删）
	FindingIDs     []int64 `json:"finding_ids"`     // 这次入队的
}

// runReportBackfill 把候选漏洞逐个登记入队，入满 limit 个为止。候选的先后由
// db.ListReportBacklog 决定（严重度高的在前、新的在前）。
func (s *Server) runReportBacklog(cands []*db.DBFinding, mode string, taskID *int64, limit int, enqueue func(job *reportJob, onDone func()) bool) reportBacklogResult {
	out := reportBacklogResult{Mode: mode, TaskID: taskID, FindingIDs: []int64{}}
	srcMode := map[int64]bool{}
	for _, f := range cands {
		if out.Started >= limit {
			break
		}
		if f.NodeID == nil || *f.NodeID <= 0 {
			out.SkippedNoNode++
			continue
		}
		// 与单条补写同一条规则：SRC 模式的任务里低危默认不写（平台通常不收）。
		if f.Severity == "low" && f.TaskID != nil {
			src, seen := srcMode[*f.TaskID]
			if !seen {
				src = s.taskIsSrcMode(strconv.FormatInt(*f.TaskID, 10))
				srcMode[*f.TaskID] = src
			}
			if src {
				out.SkippedLowSrc++
				continue
			}
		}
		// 取此刻的报告全文做指纹：登记要和入队是同一刻的状态。
		full, err := s.m.pg.GetFinding(f.ID)
		if err != nil || full == nil {
			out.Rejected++
			continue
		}
		switch s.enqueueReportJob(f.ID, full.Report, enqueue) {
		case "started":
			out.Started++
			out.FindingIDs = append(out.FindingIDs, f.ID)
		case "running":
			out.AlreadyRunning++
		default:
			out.Rejected++
		}
	}
	return out
}

// flexID 兼容数字与数字字符串（前端的任务、漏洞编号是字符串）；缺省或 null 是 nil。
type flexID int64

func (id *flexID) UnmarshalJSON(raw []byte) error {
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		*id = flexID(n)
		return nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return err
	}
	v, err := strconv.ParseInt(text, 10, 64)
	if err != nil {
		return err
	}
	*id = flexID(v)
	return nil
}
