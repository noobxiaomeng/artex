package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// #6: once the server ctx is done, trigger enqueues are rejected so their
// source watermarks stay behind and the next boot re-scans the events instead
// of losing them (the in-memory queue dies with the process).
func TestStartTriggeredRunRejectedOnShutdown(t *testing.T) {
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	s := &Server{ctx: cancelled, m: &Manager{pg: &db.DB{}}}
	if s.StartTriggeredRun("worker", "t", "m", 0, false, "", "") {
		t.Fatal("shutdown must reject the enqueue (watermark must not advance)")
	}
}
