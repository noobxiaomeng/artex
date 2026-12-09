package server

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
)

// The MITM upstream callback (traffic.reportUpstreamFailure) and the tool-result
// emit path both fire one goroutine per failure, and the traffic handler probes
// (pool 10s + egress 2×10s) with no single-flight at all: a burst of failed
// requests used to stack one full probe chain per request. Both paths now share
// proxyProbeGate with handleProxyFailure: one flight at a time, hits inside the
// quiet window dropped.
func TestProxyTrafficFailureBurstProbesOnce(t *testing.T) {
	m := proxyTestManager(t)
	// 直接写字段：SetGlobalProxy 会去改 MITM 上游并等运行中的循环，测试里没有它们。
	m.globalProxy = "http://127.0.0.1:1"
	// 关掉代理池：handleProxyPoolFailure 自己也会探测，留着它会让计数取决于隔离库里
	// 残留的池状态，与「gate 是否生效」这件事无关。
	m.proxyPool = nil
	s := &Server{ctx: context.Background(), m: m}
	release := make(chan struct{})
	probeEntered := make(chan struct{}, 64)
	var calls atomic.Int32
	s.proxyProbe = func(context.Context, string, string, []string, time.Duration) egressProbeResult {
		calls.Add(1)
		probeEntered <- struct{}{}
		<-release
		return egressProbeResult{OK: true}
	}
	cause := errors.New("proxyconnect tcp: dial tcp: connection refused")

	first := make(chan struct{})
	go func() {
		s.handleProxyTrafficFailure(cause)
		close(first)
	}()
	select {
	case <-probeEntered:
	case <-time.After(10 * time.Second):
		t.Fatalf("首个 traffic 失败没有进入探测：calls=%d", calls.Load())
	}

	var (
		wg      sync.WaitGroup
		started sync.WaitGroup
	)
	started.Add(10)
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			started.Done()
			s.handleProxyTrafficFailure(cause)
		}()
	}
	// 不靠墙钟采样：10 个 burst 协程都进了函数体之后，只剩两种确定状态——gate 生效则它们
	// 被 tryBegin 挡下、全部立即返回（wg 清空）；gate 缺失则它们各自进探测并卡在 <-release
	// 上（又多一个 probeEntered）。原来的固定 300ms 采样在高负载下可能只让一个协程挤进来
	// 而假绿。
	started.Wait()
	returned := make(chan struct{})
	go func() {
		wg.Wait()
		close(returned)
	}()
	select {
	case <-probeEntered:
		// gate 缺失：burst 又进了一次探测。
	case <-returned:
		// gate 生效：burst 全部被挡下并返回。
	case <-time.After(10 * time.Second):
		t.Fatalf("burst 协程既没返回也没进入探测：calls=%d", calls.Load())
	}
	got := calls.Load()
	close(release)
	<-first
	wg.Wait()
	if got != 1 {
		t.Fatalf("traffic 失败 burst 期间的探测次数=%d，想要 1（single flight）", got)
	}
}

// The tool-failure path (custom HTTP tools) has the same shape and must share the
// same gate, including the 30s quiet window after a flight finishes.
func TestProxyToolFailureSharesGateQuietWindow(t *testing.T) {
	m := proxyTestManager(t)
	m.globalProxy = "http://127.0.0.1:1"
	m.proxyPool = nil // 同上：池路径自带探测，与 gate 无关
	s := &Server{ctx: context.Background(), m: m}
	var calls atomic.Int32
	s.proxyProbe = func(context.Context, string, string, []string, time.Duration) egressProbeResult {
		calls.Add(1)
		return egressProbeResult{OK: true}
	}
	cause := errors.New("proxyconnect tcp: dial tcp: connection refused")
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 1})

	s.handleProxyToolFailure(ctx, cause)
	if got := calls.Load(); got != 1 {
		t.Fatalf("首次 tool 失败探测次数=%d，想要 1", got)
	}
	// 探测刚结束（静默窗内）：traffic 与 tool 两条路径都必须被挡下，不再探测。
	s.handleProxyToolFailure(ctx, cause)
	s.handleProxyTrafficFailure(cause)
	if got := calls.Load(); got != 1 {
		t.Fatalf("静默窗内的探测次数=%d，想要 1（与 handleProxyFailure 共用同一 gate）", got)
	}
}
