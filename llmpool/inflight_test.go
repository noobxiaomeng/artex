package llmpool

import (
	"context"
	"fmt"
	"iter"
	"strings"
	"sync"
	"time"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// TestNoFailoverOn429 锁定 D6：429 不进 failover——限流上抛给重试层退避，
// 而不是切链路把一次 429 放大成多次无效请求（上游 #54 实测双层放大）。
func TestNoFailoverOn429(t *testing.T) {
	head := &fakeProv{name: "head", errs: []error{fmt.Errorf("status 429: rate limited")}}
	backup := &fakeProv{name: "backup"}
	members := []*Member{
		{ID: 1, Name: "head", Model: "m", Prov: head, WindowTokens: 0},
		{ID: 2, Name: "backup", Model: "m", Prov: backup, WindowTokens: 0},
	}
	p := New(members, nil)
	var lastErr error
	for _, err := range p.Stream(context.Background(), llm.CompletionRequest{}) {
		if err != nil {
			lastErr = err
		}
	}
	if lastErr == nil || !strings.Contains(lastErr.Error(), "429") {
		t.Fatalf("429 应原样上抛，got %v", lastErr)
	}
	if backup.calls != 0 {
		t.Fatalf("429 不应触发 failover：backup 被调用 %d 次", backup.calls)
	}
}

// TestInflightCap 锁定在飞并发闸：容量 2 时第三个并发请求必须等待，
// 其中一个完成后第三 个才能进入（实测最大在飞=容量）。
func TestInflightCap(t *testing.T) {
	var inflight, maxSeen atomic.Int64
	var mu sync.Mutex
	slow := &slowProv{inflight: &inflight, maxSeen: &maxSeen, mu: &mu}
	members := []*Member{{ID: 1, Name: "only", Model: "m", Prov: slow, WindowTokens: 0}}
	p := NewWithInflight(members, nil, 2)

	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range p.Stream(context.Background(), llm.CompletionRequest{}) {
			}
		}()
	}
	wg.Wait()
	if got := maxSeen.Load(); got > 2 {
		t.Fatalf("在飞超上限：max=%d want≤2", got)
	}
}

// slowProv 记录并发在飞峰值并稍作耗时。
type slowProv struct {
	inflight *atomic.Int64
	maxSeen  *atomic.Int64
	mu       *sync.Mutex
}

func (s *slowProv) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	cur := s.inflight.Add(1)
	s.mu.Lock()
	if cur > s.maxSeen.Load() {
		s.maxSeen.Store(cur)
	}
	s.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		time.Sleep(50 * time.Millisecond)
		s.inflight.Add(-1)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (s *slowProv) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	for range s.Stream(ctx, req) {
	}
	return llm.Message{}, "", llm.Usage{}, nil
}

// TestRetryAfterExtraction 锁定 Retry-After 提取：错误串里带 retry-after=N
// 时，应解析出 N 秒；没有时返回 0。
func TestRetryAfterExtraction(t *testing.T) {
	tests := []struct {
		name string
		err  string
		want int
	}{
		{"standard", "anthropic: status 429: retry-after=30: rate limited", 30},
		{"no header", "anthropic: status 429: rate limited", 0},
		{"zero", "openai: status 429: retry-after=0: empty", 0},
		{"large", "openai: status 429: retry-after=3600: slow down", 3600},
		{"embedded", "some prefix: status 503: retry-after=5: gateway", 5},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := retryAfterOf(fmt.Errorf("%s", tt.err))
			if got != tt.want {
				t.Fatalf("retryAfterOf(%q) = %d, want %d", tt.err, got, tt.want)
			}
		})
	}
}

// TestRetryAfterOverridesBackoff 锁定 Retry-After 覆盖默认退避：
// 当 429 错误携带 retry-after 时，熔断冷却时间应使用 retry-after 值
// 而非默认的 1 分钟阶梯。
func TestRetryAfterOverridesBackoff(t *testing.T) {
	reg := NewRegistry(nil, nil)
	// 连续失败 softTripAfter 次触发熔断；最后一次带 retry-after=2
	var tripped bool
	for i := 0; i < softTripAfter; i++ {
		msg := "status 429: rate limited"
		if i == softTripAfter-1 {
			msg = "status 429: retry-after=2: slow"
		}
		tripped = reg.Trip(1, msg, false)
	}
	if !tripped {
		t.Fatal("should trip after softTripAfter failures")
	}
	st := reg.Get(1)
	if st.OpenUntil.IsZero() {
		t.Fatal("breaker should be open")
	}
	d := time.Until(st.OpenUntil)
	// 默认第一次 trip 是 1 分钟；retry-after=2 应把它压到 ~2 秒
	if d > 5*time.Second {
		t.Fatalf("cooldown should use retry-after≈2s, got %v", d)
	}
	// 对照组：无 retry-after 时仍走默认阶梯
	reg2 := NewRegistry(nil, nil)
	for i := 0; i < softTripAfter; i++ {
		reg2.Trip(2, "status 429: rate limited", false)
	}
	d2 := time.Until(reg2.Get(2).OpenUntil)
	if d2 < 30*time.Second {
		t.Fatalf("default cooldown should be ~1min, got %v", d2)
	}
}
