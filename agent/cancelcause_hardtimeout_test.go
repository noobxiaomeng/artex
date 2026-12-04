package agent

import (
	"context"
	"testing"
	"time"
)

// #5: the hard-timeout backstop arms at budget+grace (firing cancels with
// AbortRunHardTimeout via WithTimeoutCause) and leaves unlimited-budget runs
// untouched — no deadline, no self-expiry.
func TestRunHardTimeoutCtx(t *testing.T) {
	ctx, cancel := runHardTimeoutCtx(context.Background(), 10*time.Millisecond)
	defer cancel()
	dl, ok := ctx.Deadline()
	if !ok {
		t.Fatal("budgeted run must carry a hard deadline")
	}
	if remaining := time.Until(dl); remaining < runHardGrace || remaining > runHardGrace+time.Second {
		t.Fatalf("hard deadline should be budget+grace (remaining %v, grace %v)", remaining, runHardGrace)
	}

	unbounded, cancel2 := runHardTimeoutCtx(context.Background(), 0)
	defer cancel2()
	if _, ok := unbounded.Deadline(); ok {
		t.Fatal("unlimited-budget ctx must not carry a deadline")
	}
	select {
	case <-unbounded.Done():
		t.Fatal("unlimited-budget ctx expired without a cancel call")
	case <-time.After(50 * time.Millisecond):
	}
}
