package server

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// discardWriter 吃掉日志直通输出，免得测试把 stderr 刷满。
type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// 回归（审计 go-server-4-k1）：日志扇出与退订必须互斥，不能出现
// send-on-closed-channel。add 原来在锁内拷 subs、解锁后才发送，unsub 在 delete 后
// 解锁再 close(ch)，两者重叠时就会往已关闭的 channel 发送——在无 recover 的后台
// goroutine（workerLoop / plannerLoop / vulnintel 循环）上会直接崩进程。
//
// 本机没有 CGO 工具链，-race 跑不起来（实测 `go test -race` 报
// "-race requires cgo"），所以用「大量订阅者 + 后台高频退订」把窗口放大：
// add 的发送循环要遍历几百个 channel，退订方同时在 delete+close。修复前这条用例会
// 撞上 send on closed channel（panic 发生在调用 add 的测试 goroutine 上，这里用
// recover 把它变成一条正常的 FAIL），修复后稳定通过。
func TestLogSinkFanoutIsSafeAgainstConcurrentUnsubscribe(t *testing.T) {
	s := &logSinkT{cap: 64, subs: map[chan LogLine]struct{}{}, out: discardWriter{}}

	var stop atomic.Bool
	var wg sync.WaitGroup

	// 退订方：反复 subscribe → 立刻 unsub（close），让 add 拷到的列表里随时有
	// 已经关闭的 channel。
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				_, unsub := s.subscribe()
				unsub()
			}
		}()
	}
	// 常驻订阅者：让每次 add 的发送循环有几百次迭代，窗口才够宽。
	for i := 0; i < 200; i++ {
		s.subscribe()
	}

	func() {
		defer func() {
			if r := recover(); r != nil {
				stop.Store(true)
				wg.Wait()
				t.Fatalf("日志扇出撞上已关闭的订阅者 channel（send on closed channel）: %v", r)
			}
		}()
		for i := 0; i < 20000; i++ {
			s.add(parseLog("[t] line"))
		}
	}()
	stop.Store(true)
	wg.Wait()

	// 退订后不能留下悬挂的订阅者（常驻的 200 个除外）。
	s.mu.Lock()
	left := len(s.subs)
	s.mu.Unlock()
	if left != 200 {
		t.Fatalf("退订后订阅者数 = %d，期望 200（常驻）", left)
	}
}

// 回归（审计 go-server-4-k1）：退订之后不得再往那个 channel 发送。
func TestLogSinkNoSendAfterUnsubscribe(t *testing.T) {
	s := &logSinkT{cap: 100, subs: map[chan LogLine]struct{}{}, out: discardWriter{}}
	ch, unsub := s.subscribe()
	s.add(parseLog("[t] first"))
	select {
	case l := <-ch:
		if l.Text != "[t] first" {
			t.Fatalf("订阅者收到的行 = %q", l.Text)
		}
	default:
		t.Fatal("订阅者没收到日志行")
	}
	unsub()
	for i := 0; i < 100; i++ {
		s.add(parseLog("[t] after"))
	}
	if _, ok := <-ch; ok {
		t.Fatal("退订后 channel 里仍有数据")
	}
}

// 回归（审计 go-server-4-k1）：并发 subscribe/unsubscribe + 写日志不能崩进程。
func TestLogSinkConcurrentSubscribeAndAdd(t *testing.T) {
	s := &logSinkT{cap: 100, subs: map[chan LogLine]struct{}{}, out: discardWriter{}}
	var stop atomic.Bool
	var wg sync.WaitGroup

	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				s.add(parseLog("[t] line"))
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				ch, unsub := s.subscribe()
				select {
				case <-ch:
				default:
				}
				unsub()
			}
		}()
	}
	time.Sleep(300 * time.Millisecond)
	stop.Store(true)
	wg.Wait()

	s.mu.Lock()
	left := len(s.subs)
	s.mu.Unlock()
	if left != 0 {
		t.Fatalf("退订后还剩 %d 个订阅者", left)
	}
}
