package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/internal/sandbox"
)

func TestChatRunInfoCarriesTaskFromSandboxTarget(t *testing.T) {
	tests := []struct {
		name   string
		target sandbox.Target
		want   int64
	}{
		{name: "task", target: sandbox.Target{Scope: sandbox.ScopeTask, OwnerID: "42"}, want: 42},
		{name: "session", target: sandbox.Target{Scope: sandbox.ScopeSession, OwnerID: "42"}, want: 0},
		{name: "invalid task owner", target: sandbox.Target{Scope: sandbox.ScopeTask, OwnerID: "not-a-number"}, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := sandbox.WithTarget(context.Background(), tt.target)
			got := chatRunInfo(ctx, "session-1", "work")
			if got.TaskID != tt.want || got.SessionID != "session-1" || got.WorkDir != "work" {
				t.Fatalf("RunInfo = %+v, want task %d", got, tt.want)
			}
		})
	}
}
