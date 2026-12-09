package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// POST /api/chat used to decode an unbounded body. The message is persisted to
// the transcript, and one JSONL line past the read cap makes that record
// unloadable later — the session then resumes with an empty history. The same
// 64 KiB cap the conversation endpoints use applies here.
func TestChatRejectsOversizedBody(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "general", "standard")
	s := failOpenServer(m, e)

	// A well-formed JSON body past the cap.
	body := `{"message":"` + strings.Repeat("x", maxConversationRequestBytes+1) + `"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/chat?task="+task.ID, strings.NewReader(body))
	s.chat(w, r)

	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized chat body: code=%d body=%s, want 413", w.Code, w.Body.String())
	}
}

// A body inside the cap must still be accepted (rule mode: no LLM configured).
func TestChatAcceptsBodyWithinCap(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "general", "standard")
	s := failOpenServer(m, e)

	body := `{"message":"` + strings.Repeat("x", 1024) + `"}`
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/api/chat?task="+task.ID, strings.NewReader(body))
	s.chat(w, r)

	if w.Code == http.StatusRequestEntityTooLarge {
		t.Fatalf("a 1 KiB message was rejected as too large: %s", w.Body.String())
	}
}
