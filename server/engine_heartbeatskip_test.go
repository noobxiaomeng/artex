package server

import "testing"

// The heartbeat cheap-skip must be gated on task state: a paused/deleting/
// terminal task's heartbeat round owns state handling (goalless drain,
// terminal progression, lost-run takeover) that the skip's early return
// would short-circuit. See plannerLoop's runRound.
func TestHeartbeatSkipGatedOnTaskState(t *testing.T) {
	cases := []struct {
		name                          string
		paused, deleting, terminal    bool
		want                          bool
	}{
		{"healthy task skips idle round", false, false, false, true},
		{"paused task never skips", true, false, false, false},
		{"deleting task never skips", false, true, false, false},
		{"terminal task never skips", false, false, true, false},
		{"paused+terminal never skips", true, false, true, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := heartbeatSkip(c.paused, c.deleting, c.terminal); got != c.want {
				t.Fatalf("heartbeatSkip(paused=%v, deleting=%v, terminal=%v) = %v, want %v",
					c.paused, c.deleting, c.terminal, got, c.want)
			}
		})
	}
}
