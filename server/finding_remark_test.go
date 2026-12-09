package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
)

// newRemarkServer 起一个最小 Server + 一条 finding，用来测 PATCH 的人工备注。
func newRemarkServer(t *testing.T) (*Server, int64) {
	t.Helper()
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	td := t.TempDir()
	ctx, cancel := context.WithCancel(context.Background())
	assertIsolatedPostgres(t, pg)
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: td, tasks: map[string]*Task{}},
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
	fid, err := pg.AddFinding(0, 0, "remark-server", "备注测试", "high", "summary", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cancel()
		_, _ = pg.DeleteFinding(fid)
		pg.Close()
	})
	return s, fid
}

// TestPatchFindingRemark 人工备注能写、能读、能清空；且不污染 exploration_nodes 的 payload。
// 2026-12-04 加：findings 表此前没有 remark 列，人无法在模型产出之外补自己的判断。
func TestPatchFindingRemark(t *testing.T) {
	s, fid := newRemarkServer(t)

	w := retestRequest(s.patchFinding, http.MethodPatch, fid, `{"remark":"  已与厂商确认误报  "}`)
	if w.Code != http.StatusOK {
		t.Fatalf("写备注应 200，得到 %d %s", w.Code, w.Body)
	}
	var got struct {
		Remark string `json:"remark"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("解析响应: %v %s", err, w.Body)
	}
	if got.Remark != "已与厂商确认误报" {
		t.Fatalf("备注应去掉首尾空白，得到 %q", got.Remark)
	}

	// 再读一次，确认落库了而不只是回显。
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if f.Remark != "已与厂商确认误报" {
		t.Fatalf("落库的备注不对: %q", f.Remark)
	}

	// 清空是合法操作（人删掉自己写的备注）。
	w = retestRequest(s.patchFinding, http.MethodPatch, fid, `{"remark":""}`)
	if w.Code != http.StatusOK {
		t.Fatalf("清空备注应 200，得到 %d %s", w.Code, w.Body)
	}
	if f, _ = s.m.pg.GetFinding(fid); f.Remark != "" {
		t.Fatalf("清空后备注应为空，得到 %q", f.Remark)
	}
}

// TestPatchFindingRemarkIsCapped 超长备注按上限截断而不是整条失败（备注是随手写的自由文本）。
func TestPatchFindingRemarkIsCapped(t *testing.T) {
	s, fid := newRemarkServer(t)

	long := strings.Repeat("文", findingRemarkMaxRunes+200)
	body, err := json.Marshal(map[string]string{"remark": long})
	if err != nil {
		t.Fatal(err)
	}
	w := retestRequest(s.patchFinding, http.MethodPatch, fid, string(body))
	if w.Code != http.StatusOK {
		t.Fatalf("超长备注应 200（截断），得到 %d %s", w.Code, w.Body)
	}
	f, err := s.m.pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if n := len([]rune(f.Remark)); n != findingRemarkMaxRunes {
		t.Fatalf("备注应被截到 %d 字，得到 %d", findingRemarkMaxRunes, n)
	}
	if f.Remark != strings.Repeat("文", findingRemarkMaxRunes) {
		t.Fatal("多字节备注被按字节截断或内容被改写")
	}
	// Exactly at the boundary remains accepted without dropping a rune.
	exact := strings.Repeat("界", findingRemarkMaxRunes)
	exactBody, err := json.Marshal(map[string]string{"remark": exact})
	if err != nil {
		t.Fatal(err)
	}
	if w := retestRequest(s.patchFinding, http.MethodPatch, fid, string(exactBody)); w.Code != http.StatusOK {
		t.Fatalf("恰好上限的备注应 200，得到 %d %s", w.Code, w.Body)
	}
	if f, err = s.m.pg.GetFinding(fid); err != nil || f.Remark != exact {
		t.Fatalf("恰好上限的多字节备注未完整保存: runes=%d err=%v", len([]rune(f.Remark)), err)
	}
}

// TestPatchFindingRemarkOnlyTouchesFindingsRow 备注不写进 exploration_nodes 的 payload：
// 它是人对这条发现的判断，不是漏洞属性，混进任务视图等于把人工意见当模型产出展示。
func TestPatchFindingRemarkOnlyTouchesFindingsRow(t *testing.T) {
	s, fid := newRemarkServer(t)

	w := retestRequest(s.patchFinding, http.MethodPatch, fid, `{"remark":"人工意见"}`)
	if w.Code != http.StatusOK {
		t.Fatalf("写备注应 200，得到 %d %s", w.Code, w.Body)
	}
	// 这条 finding 是用 AddFinding(0, 0, ...) 建的（无 node），所以直接查全表：
	// 任何 exploration_nodes 的 payload 里都不该出现这句话。
	var n int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE payload::text LIKE '%人工意见%'`).Scan(&n); err != nil {
		t.Fatalf("查 payload: %v", err)
	}
	if n != 0 {
		t.Fatalf("备注不应出现在 exploration_nodes 的 payload 里，命中 %d 行", n)
	}
}
