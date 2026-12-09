package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestTaskInterceptRuleMissingRuleIs404 盯的是「规则不存在」这一格：
// Update 命中 0 行时旧代码回 500 并把 "sql: no rows in result set" 泄给前端；
// Toggle 命中 0 行时旧代码回 200 {ok:true}，前端把不存在的规则永久显示成已切换。
// 两条都必须变成 404。
func TestTaskInterceptRuleMissingRuleIs404(t *testing.T) {
	m := newTestManager(t, t.TempDir())

	task, err := m.CreateTaskWithOptions("intercept 404 task", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	s := &Server{m: m}
	do := func(handler http.HandlerFunc, method, path string, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, bytes.NewReader([]byte(body)))
		req.SetPathValue("id", task.ID)
		req.SetPathValue("rid", fmt.Sprint(time.Now().UnixNano()))
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}

	update := do(s.taskInterceptUpdateRule, http.MethodPut, "/api/tasks/x/intercept-rules/y",
		`{"enabled":true,"action":"block","kind":"exact_domain","pattern":"missing.example"}`)
	if update.Code != http.StatusNotFound {
		t.Fatalf("update missing rule status=%d body=%s, want 404", update.Code, update.Body.String())
	}
	if strings.Contains(update.Body.String(), "no rows in result set") {
		t.Fatalf("update leaked the raw sql error: %s", update.Body.String())
	}

	toggle := do(s.taskInterceptToggleRule, http.MethodPost, "/api/tasks/x/intercept-rules/y/toggle", `{"enabled":false}`)
	if toggle.Code != http.StatusNotFound {
		t.Fatalf("toggle missing rule status=%d body=%s, want 404", toggle.Code, toggle.Body.String())
	}
	if strings.Contains(toggle.Body.String(), `"ok":true`) {
		t.Fatalf("toggle reported success for a missing rule: %s", toggle.Body.String())
	}

	// 真规则仍然照常切换（防止修成「一律 404」）。
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	created, err := m.pg.Assets().CreateTaskInterceptRule(taskID, "block", "exact_domain", "present.example", "", true)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/x/intercept-rules/y/toggle", bytes.NewReader([]byte(`{"enabled":false}`)))
	req.SetPathValue("id", task.ID)
	req.SetPathValue("rid", i64s(created.ID))
	rec := httptest.NewRecorder()
	s.taskInterceptToggleRule(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle existing rule status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true || out["enabled"] != false {
		t.Fatalf("unexpected toggle response: %s", rec.Body.String())
	}
}
