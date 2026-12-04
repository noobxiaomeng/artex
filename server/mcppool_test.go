package server

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type fakeClient struct {
	closed atomic.Bool
	tools  []actool.CoreTool
	calls  atomic.Int32
}

func (f *fakeClient) Tools(context.Context) ([]actool.CoreTool, error) {
	f.calls.Add(1)
	return f.tools, nil
}
func (f *fakeClient) Close() error { f.closed.Store(true); return nil }

func newTestPool(spawns *atomic.Int32, cl *fakeClient) *mcpPool {
	return &mcpPool{
		entries: map[string]*mcpPoolEntry{},
		connect: func(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
			spawns.Add(1)
			return cl, nil
		},
	}
}

func testMCP(cmd string) *db.MCPServer {
	return &db.MCPServer{
		ID: 1, Name: "t", Transport: "stdio", Command: cmd,
		Args: json.RawMessage(`[]`), Env: json.RawMessage(`{}`),
	}
}

// 同一配置只连接一次，且 50 并发安全。
func TestMCPPoolReusesConnection(t *testing.T) {
	var spawns atomic.Int32
	p := newTestPool(&spawns, &fakeClient{})

	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cl, err := p.acquire(context.Background(), testMCP("x"))
			if err != nil {
				t.Errorf("acquire: %v", err)
				return
			}
			_ = cl.Close() // 池化后是空操作
		}()
	}
	wg.Wait()

	if got := spawns.Load(); got != 1 {
		t.Fatalf("期望只 spawn 1 次，实际 %d 次", got)
	}
	if p.Stats() != 1 {
		t.Fatalf("池内应有 1 条连接，实际 %d", p.Stats())
	}
}

// 配置变更会重建连接。
func TestMCPPoolReconnectsOnConfigChange(t *testing.T) {
	var spawns atomic.Int32
	p := newTestPool(&spawns, &fakeClient{})

	if _, err := p.acquire(context.Background(), testMCP("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.acquire(context.Background(), testMCP("y")); err != nil {
		t.Fatal(err)
	}
	if got := spawns.Load(); got != 2 {
		t.Fatalf("配置变更后应重连（期望 2 次），实际 %d 次", got)
	}
}

// CloseAll 关闭底层连接并清空池。
func TestMCPPoolCloseAll(t *testing.T) {
	var spawns atomic.Int32
	fc := &fakeClient{}
	p := newTestPool(&spawns, fc)

	if _, err := p.acquire(context.Background(), testMCP("x")); err != nil {
		t.Fatal(err)
	}
	p.CloseAll()
	if !fc.closed.Load() {
		t.Fatal("CloseAll 应关闭底层连接")
	}
	if p.Stats() != 0 {
		t.Fatalf("CloseAll 后池应为空，实际 %d", p.Stats())
	}
}

// tools/list 只发一次 RPC。
func TestMCPPoolCachesTools(t *testing.T) {
	var spawns atomic.Int32
	fc := &fakeClient{}
	p := newTestPool(&spawns, fc)

	m := testMCP("x")
	if _, err := p.acquire(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.acquireTools(context.Background(), m); err != nil {
				t.Errorf("acquireTools: %v", err)
			}
		}()
	}
	wg.Wait()

	// 2 次 = 1 次 acquire 探活（#8 新增的连接保活检查）+ 1 次 tools/list 缓存填充；
	// 30 个并发 acquireTools 不再增加调用数。
	if got := fc.calls.Load(); got != 2 {
		t.Fatalf("tools/list 应只发 2 次（1 探活 + 1 缓存），实际 %d 次", got)
	}
}

// invalidate 摘除指定 name 的条目。
func TestMCPPoolInvalidate(t *testing.T) {
	var spawns atomic.Int32
	p := newTestPool(&spawns, &fakeClient{})

	if _, err := p.acquire(context.Background(), testMCP("x")); err != nil {
		t.Fatal(err)
	}
	p.invalidate("t")
	if p.Stats() != 0 {
		t.Fatalf("invalidate 后池应为空，实际 %d", p.Stats())
	}
}

// dyingClient simulates a pooled stdio child that died: the flagged Tools call
// (the liveness probe) fails, later calls succeed (the rebuilt connection).
type dyingClient struct {
	fakeClient
	failFirst atomic.Bool
}

func (d *dyingClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	if d.failFirst.CompareAndSwap(true, false) {
		return nil, errors.New("connection closed by peer")
	}
	return d.fakeClient.Tools(ctx)
}

// #8: a cached entry whose underlying process died is detected by the probe,
// dropped, and rebuilt within the same acquire call.
func TestMCPPoolReconnectsAfterProcessDeath(t *testing.T) {
	var spawns atomic.Int32
	dead := &dyingClient{} // healthy at first; the test kills it between runs
	p := &mcpPool{
		entries: map[string]*mcpPoolEntry{},
		connect: func(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
			spawns.Add(1)
			return dead, nil
		},
	}
	// First acquire: the fresh connection passes its probe.
	if _, err := p.acquire(context.Background(), testMCP("x")); err != nil {
		t.Fatalf("first acquire: %v", err)
	}
	if spawns.Load() != 1 {
		t.Fatalf("spawns = %d, want 1", spawns.Load())
	}
	// The child dies between runs; the next acquire must detect the dead
	// handle, drop the entry, and hand out a rebuilt one.
	dead.failFirst.Store(true)
	if _, err := p.acquire(context.Background(), testMCP("x")); err != nil {
		t.Fatalf("acquire after death: %v", err)
	}
	if spawns.Load() != 2 {
		t.Fatalf("spawns = %d, want 2 (dead entry must be rebuilt)", spawns.Load())
	}
}
