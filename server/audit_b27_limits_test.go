package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// newB27Server 是本文件用到的极简 Server：只装 handler 真正碰的那几样（m / engine / ctx），
// 不走 New（New 会对隔离库里全部任务跑启动恢复，代价大且与用例无关）。
func newB27Server(m *Manager) *Server {
	return &Server{m: m, engine: NewEngine(m), ctx: context.Background(), chatBusy: map[string]bool{}}
}

// intentsHandlerServer 造一个带 intents 的任务（可选带一个已终结的来源任务）并返回可直接调
// s.intents 的 Server。source=true 时 current 通过 SourceTaskIDs 挂上 source，用来打
// taskIntentHistoryPage 的 inherited 分支。
func intentsHandlerServer(t *testing.T, source bool) (*Server, *Task) {
	t.Helper()
	m := newTestManager(t, t.TempDir())
	var sourceID int64
	if source {
		src, err := m.CreateTaskWithOptions("b27 source", "source goal", db.TaskCreateOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(src.ID, DeleteTaskOptions{}) })
		sourceID = mustTaskID(t, src.ID)
		iid, err := src.Store.AddIntent(map[string]any{"summary": "source done work"}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := src.Store.SetIntentState(iid, "done"); err != nil {
			t.Fatal(err)
		}
	}
	cur, err := m.CreateTaskWithOptions("b27 current", "current goal", db.TaskCreateOptions{SourceTaskIDs: sourceIDs(sourceID)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(cur.ID, DeleteTaskOptions{}) })
	// 至少一条本任务的意图：limit=0 时要靠「有结果」才走得到切片那一步（limit=-1 零条也炸）。
	if _, err := cur.Store.AddIntent(map[string]any{"summary": "current open work"}, 1, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	return newB27Server(m), cur
}

func sourceIDs(ids ...int64) []int64 {
	out := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id > 0 {
			out = append(out, id)
		}
	}
	return out
}

// GET /api/exploration/intents?limit=-1 曾经在下界缺失时 panic：limit=-1 让
// `len(in) > limit` 恒真，`in[:limit]` 以负数上界切片（零条结果也 panic）；inherited
// 分支的 `out[:limit]` 同样。net/http 兜住后客户端只看到 EOF。修法是把 limit 夹进
// [1, max]，两条分支都必须返回 200 而不是炸掉。
func TestIntentsLimitLowerBoundNoPanic(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source bool
		query  string
	}{
		{"plain page", false, "?task=current&page=1&limit=-1"},
		{"plain before", false, "?task=current&before=999999&limit=-5"},
		{"inherited page", true, "?task=current&page=1&limit=-1"},
		{"zero limit", false, "?task=current&page=1&limit=0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, task := intentsHandlerServer(t, tc.source)
			query := strings.Replace(tc.query, "task=current", "task="+task.ID, 1)
			req := httptest.NewRequest(http.MethodGet, "/api/exploration/intents"+query, nil)
			rec := httptest.NewRecorder()
			// 直接调 handler：生产里 panic 由 net/http 兜住（客户端看到 EOF），测试里必须
			// 让它显形——panicking 就是这条缺陷。
			s.intents(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
			}
			var body struct {
				Items   []TaskNodeDTO `json:"items"`
				HasMore bool          `json:"has_more"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
				t.Fatalf("decode: %v body=%s", err, rec.Body.String())
			}
			if body.Items == nil {
				t.Fatalf("items 必须是空数组而不是 null：%s", rec.Body.String())
			}
		})
	}
}

// handler 层自己的下界归一必须可单独判定（不只是靠 db 层兜底）：非分页分支走
// ListByKind，而 ListByKind 对 limit<=0 的兜底是 500，不是 handler 的 300。灌 305 条
// 意图后，?limit=-1 若只靠 db 兜底会拿回 305 条，handler 归一才拿回 300 条。
func TestIntentsLegacyLimitLowerBoundUsesHandlerDefault(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	task, err := m.CreateTaskWithOptions("b27 legacy limit", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	for i := 0; i < 305; i++ {
		if _, err := task.Store.AddIntent(map[string]any{"summary": fmt.Sprintf("intent %d", i)}, 1, nil, "planner"); err != nil {
			t.Fatalf("add intent %d: %v", i, err)
		}
	}
	s := newB27Server(m)
	req := httptest.NewRequest(http.MethodGet, "/api/exploration/intents?task="+task.ID+"&limit=-1", nil)
	rec := httptest.NewRecorder()
	s.intents(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var items []TaskNodeDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &items); err != nil {
		t.Fatalf("decode: %v body=%.200s", err, rec.Body.String())
	}
	if len(items) != 300 {
		t.Fatalf("limit=-1 取回 %d 条，想要 300（handler 下界归一到默认 300；只靠 db 层兜底会是 500 上限内的 305）", len(items))
	}
}

// taskIntentHistoryPage 自己再兜一次底：它直接用 limit 切 out[:limit]，调用方（含
// 未来的直接调用者）传负数就会 panic。这里绕开 handler 直接调它，钉住这一层。
func TestIntentsHistoryPageNegativeLimit(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	src, err := m.CreateTaskWithOptions("b27 page source", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(src.ID, DeleteTaskOptions{}) })
	for i := 0; i < 3; i++ {
		iid, err := src.Store.AddIntent(map[string]any{"summary": fmt.Sprintf("done %d", i)}, 1, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := src.Store.SetIntentState(iid, "done"); err != nil {
			t.Fatal(err)
		}
	}
	srcID := mustTaskID(t, src.ID)
	for _, limit := range []int{-1, -5, 0} {
		var (
			nodes []*db.Node
			more  bool
			err   error
		)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("taskIntentHistoryPage(limit=%d) panic 了：%v", limit, r)
				}
			}()
			nodes, more, err = taskIntentHistoryPage(src.Store, 0, limit, true, srcID)
		}()
		if err != nil {
			t.Fatalf("limit=%d: %v", limit, err)
		}
		if len(nodes) > 300 || more {
			t.Fatalf("limit=%d 归一后返回 %d 条 more=%v，期望按默认上限收口", limit, len(nodes), more)
		}
	}
}

// GET /api/logs/history?limit=-1 曾把 -1 原样交给 RecentLogs / ListLogsBefore 的裸
// LIMIT，PostgreSQL 报 2201W，接口 500 并把 DB 错误文本回显。
//
// 两层各自独立可验：handler 的下界归一把 -1 变成默认 200；db 层自己再挡一次
// 非正数（绕过 handler 的调用方同样不能把负 LIMIT 发给 PostgreSQL）。这里先灌够
// 250 行日志再看 -1：行数证明两层里至少有一层归一了（不报 2201W、取回 200 行），
// has_more 才证明归一发生在 handler 这一层——db 层的兜底也是 200 行，只看行数
// 分不出是哪一层做的（见下面循环里的注释）。
func TestLogsHistoryLimitLowerBoundNoDBError(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	s := newB27Server(m)
	tag := fmt.Sprintf("b27-log-limit-%d", time.Now().UnixNano())
	for i := 0; i < 250; i++ {
		if _, err := m.pg.InsertLog("info", tag, fmt.Sprintf("line %d", i)); err != nil {
			t.Fatalf("insert log %d: %v", i, err)
		}
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM server_logs WHERE tag=$1`, tag) })

	// handler 层：负值/零值都归一到默认 200 行。
	// 行数本身已经分不出两层：db 层的兜底（clampLogLimit，B19 起）也回 200 行。能分出来的是
	// has_more——handler 用自己手里那个 limit 算 has_more（len(rows) == limit）：归一过它是 200，
	// 取回 200 行、库里还有 50 行 → true；没归一它还是 -1 / 0，取回 200 行也是 false。
	// 只看行数的话，把 handler 的归一撤掉这条用例照样绿（2026-12-07 补做变异时实测到的）。
	for _, query := range []string{"?limit=-1", "?limit=0"} {
		req := httptest.NewRequest(http.MethodGet, "/api/logs/history"+query, nil)
		rec := httptest.NewRecorder()
		s.getLogsHistory(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", query, rec.Code, rec.Body.String())
		}
		if strings.Contains(rec.Body.String(), "LIMIT must not be negative") {
			t.Fatalf("%s: DB 错误回显给调用方：%s", query, rec.Body.String())
		}
		var body struct {
			Items   []LogLine `json:"items"`
			HasMore bool      `json:"has_more"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: decode: %v", query, err)
		}
		if len(body.Items) != 200 {
			t.Fatalf("%s: 取回 %d 行，想要 200（handler 下界归一到默认值）", query, len(body.Items))
		}
		if !body.HasMore {
			t.Fatalf("%s: has_more=false，取回 200 行而库里还有 50 行——handler 没把 limit 归一就拿来算 has_more 了", query)
		}
	}

	// before 分支（ListLogsBefore）同样不能把负 LIMIT 发给 PostgreSQL。
	req := httptest.NewRequest(http.MethodGet, "/api/logs/history?limit=-1&before=999999999", nil)
	rec := httptest.NewRecorder()
	s.getLogsHistory(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("before 分支: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// db 层防御性归一：绕过 handler 的调用方也不能让负 LIMIT 变成 2201W。
	if _, err := m.pg.RecentLogs(-1); err != nil {
		t.Fatalf("RecentLogs(-1) 仍然报错：%v", err)
	}
	if _, err := m.pg.ListLogsBefore(1<<40, -1); err != nil {
		t.Fatalf("ListLogsBefore(-1) 仍然报错：%v", err)
	}
}

// PATCH /api/tasks/{id}/category 在 SetTaskCategory 成功后重新取任务且不判 nil：
// 任务恰好在两次取之间从 Manager 里消失（并发删除）时，nil *Task 会交给 taskDTO，
// 而 llmStateSnapshot 首行即 t.llmMu.RLock()（lifecycleSnapshot 的 nil 保护挡不住它），
// nil 接收者必 panic。修法与 updateTaskMetadata 对齐：取不到就 404。
func TestUpdateTaskCategoryVanishedTaskIs404NotPanic(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	task, err := m.CreateTaskWithOptions("b27 category", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(mustTaskID(t, task.ID)) })
	s := newB27Server(m)

	// 卡住 SetTaskCategory 的 taskStateMu，把「入口判到任务在、之后任务消失」这个
	// 并发窗口在用例里变成确定的顺序。bodyRead 在 handler 读完请求体时关闭——那一刻
	// 入口的 Task() 检查已经通过；handler 随后必定阻塞在 taskStateMu 上，所以「删内存
	// 副本」一定发生在第二次 Task() 之前，且 DB 行仍在（SetTaskCategory 会成功）。
	m.taskStateMu.Lock()
	bodyRead := make(chan struct{})
	var bodyOnce sync.Once
	body := &signalReader{data: []byte(`{"category_id":null}`), onRead: func() { bodyOnce.Do(func() { close(bodyRead) }) }}
	done := make(chan any, 1)
	go func() {
		defer func() { done <- recover() }()
		req := httptest.NewRequest(http.MethodPatch, "/api/tasks/"+task.ID+"/category", body)
		req.SetPathValue("id", task.ID)
		rec := httptest.NewRecorder()
		s.updateTaskCategory(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("任务在 SetTaskCategory 期间消失时应回 404，实际 status=%d body=%s", rec.Code, rec.Body.String())
		}
	}()
	select {
	case <-bodyRead:
	case <-time.After(10 * time.Second):
		m.taskStateMu.Unlock()
		t.Fatal("handler 没有读到请求体")
	}
	m.mu.Lock()
	delete(m.tasks, task.ID)
	m.mu.Unlock()
	m.taskStateMu.Unlock()

	select {
	case r := <-done:
		if r != nil {
			t.Fatalf("updateTaskCategory 对已消失的任务 panic 了：%v", r)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("updateTaskCategory 没有返回")
	}
}

// signalReader 是只喂一次数据的请求体；第一次 Read 时回调（用来观测 handler 已过入口检查）。
type signalReader struct {
	data   []byte
	onRead func()
	sent   bool
}

func (r *signalReader) Read(p []byte) (int, error) {
	if !r.sent {
		r.sent = true
		if r.onRead != nil {
			r.onRead()
		}
	}
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}
