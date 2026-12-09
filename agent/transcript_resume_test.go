package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/transcript"
)

// A failed transcript reload must not be swallowed: the model continues from an
// empty history, so the operator needs to see why. A session with no transcript
// store is the cheapest way to make Resume fail deterministically.
func TestResumeTranscriptSurfacesFailure(t *testing.T) {
	s := agentcore.NewSession(agentcore.Options{})
	var got []db.Activity
	resumeTranscript(s, "sess", "mainagent", func(a db.Activity) { got = append(got, a) })

	if len(got) != 1 {
		t.Fatalf("got %d activities, want exactly one visible failure notice", len(got))
	}
	if !got[0].IsError {
		t.Fatalf("the resume failure must be marked as an error: %+v", got[0])
	}
	if !strings.Contains(got[0].Summary, "历史记录读取失败") {
		t.Fatalf("the notice does not explain the failure: %q", got[0].Summary)
	}
	// The worker lane decides which session the row is shown in: the UI matches
	// mainagent/planner/intent_id and files anything else under "unknown", which
	// the sidebar never renders, and the main-agent history query filters on
	// worker='mainagent' — an untagged row is written with a NULL worker and is
	// invisible in both places.
	if got[0].Worker != "mainagent" {
		t.Fatalf("the notice has worker %q, want mainagent: without it the row lands in "+
			"neither the sidebar nor the main-agent history", got[0].Worker)
	}
}

// No activity sink is normal for the chat page; the call must still not panic and
// must not pretend the load succeeded.
func TestResumeTranscriptWithoutEmitDoesNotPanic(t *testing.T) {
	s := agentcore.NewSession(agentcore.Options{})
	resumeTranscript(s, "sess", "mainagent", nil)
}

// A first turn has no transcript file: that is not a failure and must stay quiet.
func TestResumeTranscriptFreshSessionIsSilent(t *testing.T) {
	store := transcript.NewStore(t.TempDir())
	s := agentcore.NewSession(agentcore.Options{Transcript: store})
	var got []db.Activity
	resumeTranscript(s, "fresh", "mainagent", func(a db.Activity) { got = append(got, a) })
	if len(got) != 0 {
		t.Fatalf("a missing transcript file is a fresh session, not a failure: %+v", got)
	}
}

// The worker lane at the mainagent call site decides where the notice lands, and
// nothing else pins that literal: change it and the row is stored with a worker
// no session filters on, so the operator sees the history disappear with no
// explanation. This drives the real Chat path (the resume call is inside it) and
// reads back what the sink actually received.
func TestMainAgentChatResumeFailureIsTaggedMainagent(t *testing.T) {
	defer profileNetStubAugment(t)()

	_, ts, expID, _ := profileNetStore(t)
	// A directory where the session file belongs makes Load fail deterministically
	// (reading a directory is an error), without touching permissions.
	dir := t.TempDir()
	store := transcript.NewStore(dir)
	if err := os.Mkdir(filepath.Join(dir, fmt.Sprintf("exp%d-main.jsonl", expID)), 0o755); err != nil {
		t.Fatalf("fixture: %v", err)
	}

	var got []db.Activity
	m := NewMainAgent(&profileNetRecorderProvider{}, "test-model", t.TempDir(), store, 0, 3)
	if _, err := m.Chat(context.Background(), expID, 0, nil, ts, "验证恢复失败可见", "开始",
		func(a db.Activity) { got = append(got, a) }, nil, nil, nil, nil); err != nil {
		t.Fatalf("mainagent.Chat: %v", err)
	}

	var notice *db.Activity
	for i := range got {
		if strings.Contains(got[i].Summary, "历史记录读取失败") {
			notice = &got[i]
			break
		}
	}
	if notice == nil {
		t.Fatalf("no resume-failure notice reached the sink; activities: %+v", got)
	}
	if notice.Worker != "mainagent" {
		t.Fatalf("the resume notice is tagged %q, want mainagent: the row would be filed "+
			"under a session no filter reads", notice.Worker)
	}
}
