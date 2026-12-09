package agent

import (
	"log"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/agentcore"
)

// resumeTranscript reloads a prior conversation into a fresh session and makes a
// failed load visible.
//
// Starting fresh is the right recovery — a damaged transcript must not wedge the
// session — but doing it silently is not: the model then answers as if the
// earlier turns never happened, and nothing on screen says why. So the failure
// is logged and, when an activity sink is available, surfaced to the operator.
//
// worker tags the emitted activity with the agent lane. It is set here rather
// than by the caller because this emit bypasses the captureRunSession callback
// that tags every other activity: an untagged row is stored with a NULL worker,
// which the UI files under "unknown" (never rendered) and the main-agent history
// query (worker='mainagent') never returns — the notice would be invisible, and
// the operator would just see the model continue from nothing.
func resumeTranscript(s *agentcore.Session, sessionID, worker string, emit func(db.Activity)) {
	err := s.Resume(sessionID)
	if err == nil {
		return
	}
	log.Printf("[resume] session %s transcript resume failed (starting fresh): %v", sessionID, err)
	if emit != nil {
		emit(db.Activity{
			Worker:  worker,
			Kind:    "text",
			IsError: true,
			Summary: "（历史记录读取失败，本轮从空上下文继续：" + err.Error() + "）",
		})
	}
}
