package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestInterceptListPendingReportsTruncation 待审列表按 db.PendingInterceptListCap 封顶，
// 响应必须带上 total 与 truncated：审批页/仪表盘用 len(pending) 当总数时，超过上限就与
// 侧栏徽标（走 /pending/summary 的精确计数）长期不一致，被截掉的最老待审行也无提示。
func TestInterceptListPendingReportsTruncation(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	want := db.PendingInterceptListCap + 7
	// 隔离库与别的用例共享：只按本用例种下的行清理，不按 status 全清（会扫掉别人的待审行）。
	// 种下的行打一个 task_id 标记，别的用例（或同包并行用例）也能一眼分辨、不会互相误删。
	// 断言不用「total == 本用例条数」，而是与调用前独立数出的全量比——别人的待审行只会让
	// total 更大，不影响「total > len(pending) 且 truncated=true」这条要验的语义。
	tag := "b19-pending-" + t.Name()
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, tag)
	})
	// 上一轮失败可能留下同名标记的行（t.Name() 稳定），先清一次。
	if _, err := m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, tag); err != nil {
		t.Fatalf("pre-clean: %v", err)
	}
	for i := 0; i < want; i++ {
		if _, err := m.pg.Exec(`INSERT INTO intercept_pending(task_id, tool_name, tool_input, status) VALUES ($1,'Bash','{}','pending')`, tag); err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
	}
	var wantTotal int
	if err := m.pg.QueryRow(`SELECT count(*) FROM intercept_pending WHERE status='pending'`).Scan(&wantTotal); err != nil {
		t.Fatalf("count: %v", err)
	}
	if wantTotal <= db.PendingInterceptListCap {
		t.Fatalf("种了 %d 条待审行后全量应超过上限 %d，实际 %d", want, db.PendingInterceptListCap, wantTotal)
	}

	s := &Server{m: m}
	rec := httptest.NewRecorder()
	s.interceptListPending(rec, httptest.NewRequest(http.MethodGet, "/api/intercept/pending", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var body struct {
		Pending   []db.InterceptPending `json:"pending"`
		Total     int                   `json:"total"`
		Truncated bool                  `json:"truncated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v body=%s", err, rec.Body.String())
	}
	if len(body.Pending) != db.PendingInterceptListCap {
		t.Fatalf("列表应被截到 %d 条，得到 %d", db.PendingInterceptListCap, len(body.Pending))
	}
	// 全量闸门是一次 go test 带 ./db/ ./server/，两个包默认并发：db 包的
	// TestListPendingInterceptsIsCapped 会在自己的库里清/种 pending 行，可能正好落在本用例
	// 「count → 调 handler」的窗口里。所以只断言「total 覆盖了本用例种下的量」，精确性由 db
	// 包那条用例（n == total）钉住，避免跨包偶发红。
	if body.Total < wantTotal {
		t.Fatalf("total 应至少为本用例调用前的全量 %d，得到 %d", wantTotal, body.Total)
	}
	if !body.Truncated {
		t.Fatal("列表被截断时必须给 truncated=true")
	}
}

// TestGetLogsHistoryClampsNegativeLimit ?limit=<负数> 原样进 LIMIT 会让 PG 报
// "LIMIT must not be negative"，接口 500；limit=0 则 has_more 恒 true 让前端空转。
func TestGetLogsHistoryClampsNegativeLimit(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	// 隔离库共享：只清本用例按 tag 种下的那几行，别留污染。
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM server_logs WHERE tag='clamp-test'`) })
	for i := 0; i < 3; i++ {
		if _, err := m.pg.InsertLog("info", "clamp-test", "line"); err != nil {
			t.Fatal(err)
		}
	}
	s := &Server{m: m}

	for _, q := range []string{"limit=-5", "limit=0"} {
		rec := httptest.NewRecorder()
		s.getLogsHistory(rec, httptest.NewRequest(http.MethodGet, "/api/logs/history?"+q, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status=%d body=%s", q, rec.Code, rec.Body.String())
		}
		var body struct {
			Items   []LogLine `json:"items"`
			HasMore bool      `json:"has_more"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: decode: %v body=%s", q, err, rec.Body.String())
		}
		// 兜底成默认条数后，库里已有的这几行必须真的返回：旧实现 limit=0 时
		// LIMIT 0 返回空列表、has_more 按 len(rows)==limit 恒真，前端会一直空转
		// 加载更多；limit<0 则直接被 PG 拒成 500（上面的状态码断言）。
		if len(body.Items) == 0 {
			t.Fatalf("%s: 兜底 limit 后应返回日志行，实际空列表（has_more=%v）", q, body.HasMore)
		}
	}
}
