package toolguard

import (
	"math"
	"testing"
	"time"
)

func TestConfigFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name, memory, timeout, pids string
		wantMemory, wantPids        int
		wantTime, wantMax           time.Duration
	}{
		{"defaults", "", "", "", 2048, 256, 120 * time.Second, 600 * time.Second},
		{"override", "64", "700", "32", 64, 32, 700 * time.Second, 700 * time.Second},
		{"disabled", "0", "8", "off", 0, 0, 8 * time.Second, 600 * time.Second},
		{"invalid", "-5", "999999999999999999", "abc", 2048, 256, 120 * time.Second, 600 * time.Second},
		{"overflow", "999999999999999999", "0", "-5", 2048, 256, 120 * time.Second, 600 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvToolMemoryLimitMB, tc.memory)
			t.Setenv(EnvToolTimeoutS, tc.timeout)
			t.Setenv(EnvToolPidsLimit, tc.pids)
			c := FromEnv()
			if c.MemoryLimitBytes() != int64(tc.wantMemory)<<20 || c.PidsLimit != tc.wantPids ||
				c.ResolveTimeout(0) != tc.wantTime || c.ResolveTimeout(math.MaxInt) != tc.wantMax ||
				c.ResolveTimeout(125) != 125*time.Millisecond {
				t.Fatalf("unexpected settings: %+v", c)
			}
		})
	}
}

// A background task is how a process outlives one command (a listener, a long
// exploit run), so it gets a bound of its own: an hour unless the operator sets
// ARTEX_TOOL_BACKGROUND_TIMEOUT_S. It does not depend on the per-command bounds.
func TestResolveBackgroundTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, timeout, background string
		wantDefault, wantMax      time.Duration
	}{
		{"defaults", "", "", time.Hour, time.Hour},
		{"operator bound", "", "1800", 30 * time.Minute, 30 * time.Minute},
		{"independent of the command bound", "7200", "", time.Hour, time.Hour},
		{"may be below the command maximum", "", "300", 5 * time.Minute, 5 * time.Minute},
		{"invalid falls back", "", "abc", time.Hour, time.Hour},
		{"overflow falls back", "", "999999999999999999", time.Hour, time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvToolTimeoutS, tc.timeout)
			t.Setenv(EnvToolBackgroundTimeoutS, tc.background)
			c := FromEnv()
			if c.ResolveBackgroundTimeout(0) != tc.wantDefault || c.ResolveBackgroundTimeout(math.MaxInt) != tc.wantMax ||
				c.ResolveBackgroundTimeout(300000) != 5*time.Minute {
				t.Fatalf("unexpected background bound: %+v", c)
			}
		})
	}
}

// A Config built by hand (custom command tools) gets the background bound too.
func TestResolveBackgroundTimeoutOfHandBuiltConfig(t *testing.T) {
	c := Config{Timeout: 30 * time.Second}
	if c.ResolveBackgroundTimeout(0) != time.Hour || c.ResolveBackgroundTimeout(math.MaxInt) != time.Hour {
		t.Fatalf("hand-built config: background bound %v / %v", c.ResolveBackgroundTimeout(0), c.ResolveBackgroundTimeout(math.MaxInt))
	}
}
