package server

import (
	"testing"
	"time"
)

// #4 task fuse: three consecutive model-side blocked intents trip a cooldown;
// while cooling down the fuse keeps its existing deadline instead of extending
// unbounded, and a healthy streak never trips.
func TestFuseDecision(t *testing.T) {
	now := time.Now()
	cases := []struct {
		name   string
		streak int
		until  time.Time
		want   bool
	}{
		{"fresh task never trips", 0, time.Time{}, false},
		{"two blocked not enough", 2, time.Time{}, false},
		{"third blocked trips", 3, time.Time{}, true},
		{"during cooldown stays fused", 1, now.Add(2 * time.Minute), true},
		{"expired cooldown clears", 1, now.Add(-time.Second), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fuse, next := fuseDecision(c.streak, c.until, now)
			if fuse != c.want {
				t.Fatalf("fuseDecision(streak=%d) = %v, want %v", c.streak, fuse, c.want)
			}
			if fuse && !next.After(now) {
				t.Fatalf("fused deadline %v must be in the future", next)
			}
			if !fuse && !next.IsZero() {
				t.Fatalf("unfused decision must return zero deadline, got %v", next)
			}
		})
	}
	// During an active cooldown the existing deadline is kept, not extended.
	_, next := fuseDecision(3, now.Add(2*time.Minute), now)
	if !next.Equal(now.Add(2 * time.Minute)) {
		t.Fatalf("cooldown deadline should be preserved, got %v", next)
	}
}
