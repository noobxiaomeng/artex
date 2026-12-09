package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// The single-task endpoint and the task list return the same TaskDTO, so they
// must report the same token totals. Tokens is a value type without omitempty,
// which means a DTO built without the metric query serializes as an all-zero
// block — indistinguishable from "this task has spent nothing".
func TestGetTaskReportsTokenTotalsLikeTheList(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	s := &Server{m: m, engine: NewEngine(m)}
	task, err := m.CreateTask("get task tokens", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	// One finished model turn, the only kind of activity row that carries usage.
	if _, err := m.pg.Exec(`
INSERT INTO activity(exploration_id, kind, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, created_at)
VALUES ($1,'result',1234,567,89,10,$2)`, task.ExpID, time.Now().Add(-time.Second).Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	want := TokenTotalDTO{InputTokens: 1234, OutputTokens: 567, CacheReadTokens: 89, CacheWriteTokens: 10}

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID, nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.getTask(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("getTask status=%d body=%s", rec.Code, rec.Body.String())
	}
	var dto TaskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.Tokens != want {
		t.Fatalf("GET /api/tasks/{id} reported tokens %+v, want %+v — the detail endpoint must "+
			"report the same whole-task totals the list does", dto.Tokens, want)
	}

	// The list endpoint is the reference: the two must agree for the same task.
	listReq := httptest.NewRequest(http.MethodGet, "/api/tasks", nil)
	listRec := httptest.NewRecorder()
	s.listTasks(listRec, listReq)
	var listed struct {
		Tasks []TaskDTO `json:"tasks"`
	}
	if err := json.Unmarshal(listRec.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	for _, item := range listed.Tasks {
		if item.ID != task.ID {
			continue
		}
		if item.Tokens != dto.Tokens {
			t.Fatalf("list reports %+v for task %s but the detail endpoint reports %+v",
				item.Tokens, task.ID, dto.Tokens)
		}
		return
	}
	t.Fatalf("task %s missing from the list response", task.ID)
}

// A task that has spent nothing must still report an explicit zero block rather
// than omitting the field — the frontend type is optional but the list always
// sends it, and the two endpoints have to agree.
func TestGetTaskKeepsTheTokensFieldForAnIdleTask(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	s := &Server{m: m, engine: NewEngine(m)}
	task, err := m.CreateTask("idle task tokens", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })

	req := httptest.NewRequest(http.MethodGet, "/api/tasks/"+task.ID, nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.getTask(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("getTask status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if _, ok := payload["tokens"]; !ok {
		t.Fatalf("GET /api/tasks/{id} dropped the tokens field: %s", rec.Body.String())
	}
	var dto TaskDTO
	if err := json.Unmarshal(rec.Body.Bytes(), &dto); err != nil {
		t.Fatal(err)
	}
	if dto.Tokens != (TokenTotalDTO{}) {
		t.Fatalf("idle task reported %+v, want zeroes", dto.Tokens)
	}
}
