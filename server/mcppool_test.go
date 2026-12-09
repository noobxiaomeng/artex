package server

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

type flakyClient struct {
	fakeClient
	skip   atomic.Int32
	failAt atomic.Int32 // 1-based；0 = 不失败
	failed atomic.Bool
}

func (f *flakyClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	n := f.calls.Add(1)
	if int(n) <= int(f.skip.Load()) {
		return f.tools, nil
	}
	if fa := int(f.failAt.Load()); fa > 0 && int(n) == fa && f.failed.CompareAndSwap(false, true) {
		return nil, errors.New("tools/list transient failure")
	}
	return f.tools, nil
}

func fakeCoreTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: name})
}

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

// newTestPool 每次 connect 都返回同一个 cl：只适合断言「建连次数 / 单条连接」
// 的用例。需要区分「哪一次建连」的用例（如按 id 失效要关掉的是重建后的那条）
// 自己拼 mcpPool、在 connect 里逐个返回独立的 fakeClient。
//
// 注意：本包多个 fixture（本文件、mcp_pool_handlers_test.go、
// assembly_profile_test.go）都临时替换包级 mcpPoolGlobal，这些用例都不能加
// t.Parallel——否则会互相踩全局池。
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

// 改名之后按名失效对不上（条目里的 name 是首次建条目时写进去的），池里的连接
// 摘不掉——按 id 失效必须能摘掉；改名本身也要触发重建（name 进指纹）。
//
// 关闭断言必须落在「invalidateID 这一次摘掉的那条连接」上：如果所有 connect 都
// 返回同一个 fakeClient，前面按名失效已经把它关掉，后面的关闭断言就是空的
// （删掉 invalidateID 里的 e.close() 也不会红）。所以这里每次 connect 返回独立的
// fakeClient，逐个记录。
func TestMCPPoolInvalidateByIDAfterRename(t *testing.T) {
	var mu sync.Mutex
	var clients []*fakeClient
	p := &mcpPool{
		entries: map[string]*mcpPoolEntry{},
		connect: func(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
			cl := &fakeClient{}
			mu.Lock()
			clients = append(clients, cl)
			mu.Unlock()
			return cl, nil
		},
	}
	clientAt := func(i int) *fakeClient {
		t.Helper()
		mu.Lock()
		defer mu.Unlock()
		if len(clients) <= i {
			t.Fatalf("期望至少 %d 条连接，实际 %d", i+1, len(clients))
		}
		return clients[i]
	}

	old := testMCP("x")
	if _, err := p.acquire(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	if p.Stats() != 1 {
		t.Fatalf("池内应有 1 条连接，实际 %d", p.Stats())
	}
	first := clientAt(0)
	// 按旧名失效：能摘（与改名前的行为一致），并关掉第一条连接。
	p.invalidate(old.Name)
	if p.Stats() != 0 {
		t.Fatalf("按名失效后池应为空，实际 %d", p.Stats())
	}
	waitClosed(t, first, "按名失效应关闭底层连接")

	// 重建后再「改名」：库里当前名与条目里的旧 name 不同，按名失效对不上。
	if _, err := p.acquire(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	second := clientAt(1)
	if second == first {
		t.Fatal("夹具：每次建连必须返回不同的 fakeClient，否则关闭断言是空的")
	}
	if second.closed.Load() {
		t.Fatal("夹具：新连接不该在按 id 失效之前就被关闭")
	}
	renamed := *old
	renamed.Name = "renamed"
	p.invalidate(renamed.Name)
	if p.Stats() != 1 {
		t.Fatalf("按新名失效对不上旧条目（预期仍是 1 条），实际 %d", p.Stats())
	}
	// 按 id 失效必须摘掉，并关掉这次摘掉的那条（第二条）连接。
	p.invalidateID(old.ID)
	if p.Stats() != 0 {
		t.Fatalf("按 id 失效后池应为空，实际 %d", p.Stats())
	}
	// invalidateID 把条目从 map 里删掉是同步的，e.close() 跑在独立 goroutine 里：
	// 这里必须带超时轮询，直接断言会是间歇性假红（与本次变异无关时也可能红）。
	waitClosed(t, second, "按 id 失效应关闭被摘掉的那条连接（子进程泄漏的回归）")
}

// waitClosed 在 2s 内轮询 fakeClient.closed，给异步的 e.close() 一个完成窗口。
// 不用固定 sleep：正常路径几乎立刻满足，异常时也只等到超时。
func waitClosed(t *testing.T, fc *fakeClient, msg string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if fc.closed.Load() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}

// 改名（只改 name，其余配置不变）也要触发重连：否则池里那条连接仍挂着旧 name。
func TestMCPPoolReconnectsOnRename(t *testing.T) {
	var spawns atomic.Int32
	p := newTestPool(&spawns, &fakeClient{})

	old := testMCP("x")
	if _, err := p.acquire(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	renamed := *old
	renamed.Name = "renamed"
	if _, err := p.acquire(context.Background(), &renamed); err != nil {
		t.Fatal(err)
	}
	if got := spawns.Load(); got != 2 {
		t.Fatalf("改名后应重连（期望 2 次），实际 %d 次", got)
	}
	p.mu.Lock()
	name := p.entries[mcpPoolKey(context.Background(), &renamed)].name
	p.mu.Unlock()
	if name != "renamed" {
		t.Fatalf("重建后的条目 name 应为新名，实际 %q", name)
	}
}

// dyingClient simulates a pooled stdio child that died: the flagged Tools call
// (the liveness probe) fails, later calls succeed (the rebuilt connection).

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

func TestMCPPoolAcquireToolsTakesEntryLock(t *testing.T) {
	m := testMCP("x")
	entry := &mcpPoolEntry{
		serverID: m.ID, name: m.Name, fingerprint: mcpConfigFingerprint(m),
		cl: &fakeClient{tools: []actool.CoreTool{fakeCoreTool("t1"), fakeCoreTool("t2")}},
	}
	p := &mcpPool{entries: map[string]*mcpPoolEntry{mcpPoolKey(context.Background(), m): entry}}

	entry.toolsMu.Lock()
	done := make(chan []actool.CoreTool, 1)
	errCh := make(chan error, 1)
	go func() {
		ts, err := p.acquireTools(context.Background(), m)
		if err != nil {
			errCh <- err
			return
		}
		done <- ts
	}()
	select {
	case <-done:
		entry.toolsMu.Unlock()
		t.Fatal("acquireTools 没有在 entry 工具缓存锁上排队：tools/toolsErr 的读写没被保护")
	case err := <-errCh:
		entry.toolsMu.Unlock()
		t.Fatalf("acquireTools: %v", err)
	case <-time.After(100 * time.Millisecond):
		// 正常：正在等锁。
	}
	entry.toolsMu.Unlock()
	select {
	case ts := <-done:
		if len(ts) != 2 {
			t.Fatalf("放开锁后应拿到 2 个工具，实际 %d", len(ts))
		}
	case err := <-errCh:
		t.Fatalf("acquireTools: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("acquireTools 在放开锁后没有返回")
	}
}

// 回归（审计 go-server-5-k3）：首次 tools/list 瞬时失败后，50 个并发调用者都要拿到
// 完整清单，不能有谁读到空/半截快照。
//
// 关键是让失败落在 acquireTools 的第一次 once 调用上（第 2 次 Tools 调用），而不是
// acquire 的探活（第 1 次）：探活失败会让 acquire 丢弃并重建条目，新条目的 toolsOnce
// 是干净的，acquireTools 的重试分支一次都进不去（第 1 轮复审指出原用例正是这样）。
// 这里断言调用次数 = 3（探活 1 + once 失败 1 + 重试 1），证明重试分支真的被走到了。

func TestMCPPoolConcurrentRetryReturnsFullToolList(t *testing.T) {
	var spawns atomic.Int32
	fc := &flakyClient{fakeClient: fakeClient{tools: []actool.CoreTool{
		fakeCoreTool("a"), fakeCoreTool("b"), fakeCoreTool("c"),
	}}}
	fc.skip.Store(1)   // acquire 的探活（第 1 次 Tools）成功
	fc.failAt.Store(2) // acquireTools 的第一次 once 调用（第 2 次）失败
	p := newTestPool(&spawns, &fc.fakeClient)
	p.connect = func(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
		spawns.Add(1)
		return fc, nil
	}
	m := testMCP("x")
	if _, err := p.acquire(context.Background(), m); err != nil {
		t.Fatalf("acquire: %v", err)
	}
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ts, err := p.acquireTools(context.Background(), m)
			if err != nil || len(ts) != 3 {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if n := bad.Load(); n != 0 {
		t.Fatalf("%d/50 个并发调用者没拿到完整工具清单", n)
	}
	// 3 = 探活 + once 失败 + 重试成功。少于 3 说明重试分支没被走到，这条用例就没在
	// 验证它自称的那段代码。
	if got := fc.calls.Load(); got != 3 {
		t.Fatalf("tools/list 调用次数 = %d，期望 3（探活 1 + once 失败 1 + 重试 1）", got)
	}
}

// dyingClient simulates a pooled stdio child that died: the flagged Tools call
// (the liveness probe) fails, later calls succeed (the rebuilt connection).
type dyingClient struct {
	fakeClient
	failFirst atomic.Bool
}
