package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/sandbox"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpPool 缓存已连接的 MCP 客户端与它们的工具清单，让同一个 MCP server 在进程内
// 只 spawn 一次、只做一次 tools/list，并被所有 agent / run 复用。
//
// 为什么需要它：connectMCP 原本在 ToolAugment 闭包里调用，而 ToolAugment 每次
// agent 装配都执行（每个 worker intent、每个 planner 轮、每条 chat 消息）。
// 配 100 个 worker 时，一个任务启动阶段会有上百次解释器拉起 + 握手 + tools/list。
//
// 生命周期：
//   - run 结束不关连接（pooledMCPClient.Close 是 no-op）—— 连接被其它 run 共用
//   - 配置变更按条目关闭（invalidate），不碰整个池
//   - 进程退出调 CloseAll（终局，之后 acquire 一律失败）
type mcpPool struct {
	mu      sync.Mutex
	entries map[string]*mcpPoolEntry // key = "id:<serverID>"
	closed  bool

	// connect 可注入，便于测试；nil 时用 connectMCP。
	connect func(context.Context, *db.MCPServer) (mcpClient, error)
}

type mcpPoolEntry struct {
	serverID int64
	name     string
	// fingerprint 覆盖所有影响连接行为的配置；不匹配即重连。
	fingerprint string

	once sync.Once
	cl   mcpClient
	err  error

	// 工具清单缓存：tools/list 的结果。多个 run 并发装配同一 server 时，
	// 只有第一个真正发 RPC，其余复用这份快照。
	// toolsMu protects both the once initialization and the retry after failure.
	toolsMu   sync.Mutex
	toolsOnce sync.Once
	tools     []actool.CoreTool
	toolsErr  error

	// closeOnce 保证同一条连接只被关闭一次（配置替换与 CloseAll 可能竞争）。
	closeOnce sync.Once
}

// mcpPoolGlobal 是进程级单例：MCP 连接是长生命周期资源，按进程管理最简单。
var mcpPoolGlobal = &mcpPool{
	entries: map[string]*mcpPoolEntry{},
}

// mcpConnectTimeout 限制单次建连（含 initialize 握手）的时长。
// 不能直接用调用方 ctx：首次 acquire 可能恰好落在短超时的 HTTP 请求 ctx
// （比如 MCP 发现流程的 45s）或即将取消的 run ctx 里。
const mcpConnectTimeout = 60 * time.Second

func mcpPoolKey(ctx context.Context, m *db.MCPServer) string {
	key := fmt.Sprintf("id:%d", m.ID)
	if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() && m.Transport == "stdio" {
		if target, ok := sandbox.TargetFrom(ctx); ok && target.Valid() {
			// A pooled stdio client belongs to one container: never share it
			// between tasks or sessions with different writable workspaces.
			key += ":" + target.Key()
		}
	}
	return key
}

// mcpConfigFingerprint 把影响连接行为的配置压成一个稳定短串。
// env 参与指纹 —— 换了 Key，旧进程还拿着旧凭据，必须重连。
func mcpConfigFingerprint(m *db.MCPServer) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%v",
		m.Name, m.Transport, m.Command, string(m.Args), string(m.Env), m.URL, m.Insecure)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// mcpProbeTimeout bounds the liveness probe handed to a pooled connection.
const mcpProbeTimeout = 3 * time.Second

// probeMCP verifies the pooled connection still answers. A stdio child can die
// between runs while its entry stays cached; one cheap tools/list round-trip
// detects that without protocol-level ping support.
func probeMCP(ctx context.Context, cl mcpClient) error {
	pctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mcpProbeTimeout)
	defer cancel()
	_, err := cl.Tools(pctx)
	return err
}

// acquire 返回一个已连接（且探活通过）的 MCP 客户端（可能被多个 run 共享）。
// #8: a cached entry whose underlying process died is detected by the probe and
// rebuilt once within this call — callers no longer inherit a dead handle.
func (p *mcpPool) acquire(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
	key := mcpPoolKey(ctx, m)
	for attempt := 0; ; attempt++ {
		entry, err := p.acquireEntry(ctx, m)
		if err != nil {
			return nil, err
		}
		if probeErr := probeMCP(ctx, entry.cl); probeErr == nil {
			return pooledMCPClient{client: entry.cl}, nil
		} else if attempt == 0 {
			log.Printf("[mcp-pool] %s 连接探活失败(%v)，丢弃重建", m.Name, probeErr)
			p.mu.Lock()
			if cur, ok := p.entries[key]; ok && cur == entry {
				delete(p.entries, key)
			}
			p.mu.Unlock()
			go entry.close()
			continue // one rebuild attempt with a fresh entry
		} else {
			return nil, fmt.Errorf("mcp %s: 连接重建后仍探活失败: %w", m.Name, probeErr)
		}
	}
}

// acquireEntry is acquire's cache-and-connect core (no liveness probe).
func (p *mcpPool) acquireEntry(ctx context.Context, m *db.MCPServer) (*mcpPoolEntry, error) {
	fp := mcpConfigFingerprint(m)
	key := mcpPoolKey(ctx, m)

	var entry *mcpPoolEntry
	for { // 重试循环：处理"放锁 → 竞争者改写 → 重新读"的窗口
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			return nil, fmt.Errorf("mcp pool closed")
		}
		cur, ok := p.entries[key]
		switch {
		case ok && cur.fingerprint == fp:
			entry = cur
			p.mu.Unlock()
		case !ok:
			// 首次：占位，由本 goroutine 建连（once 保证只建一次）
			entry = &mcpPoolEntry{serverID: m.ID, name: m.Name, fingerprint: fp}
			p.entries[key] = entry
			p.mu.Unlock()
		default:
			// 存在但配置不同：摘掉旧条目并重建。
			// 不在这里同步关旧连接 —— 可能还有别的 run 拿着旧快照在用，
			// 立即关会让它们报 "connection closed"。异步回收即可。
			delete(p.entries, key)
			old := cur
			p.mu.Unlock()
			go old.close()
			log.Printf("[mcp-pool] %s 配置变更，旧连接待回收", m.Name)
			continue // 重新进入循环，建新配置的连接
		}
		break
	}

	// 建连：用独立 ctx（不受调用方 run 取消影响），避免首个调用方刚好是
	// 短超时/已取消的 ctx 时，池里留下半死连接。
	entry.once.Do(func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), mcpConnectTimeout)
		defer cancel()
		cl, err := p.connectFn()(cctx, m)
		if err != nil {
			entry.err = err
			return
		}
		entry.cl = cl
		log.Printf("[mcp-pool] 已建立连接 %s (transport=%s)", m.Name, m.Transport)
	})

	if entry.err != nil {
		// 失败不缓存：摘掉，下次 acquire 重新尝试（可能只是暂时性故障）。
		p.mu.Lock()
		if cur, ok := p.entries[key]; ok && cur == entry {
			delete(p.entries, key)
		}
		p.mu.Unlock()
		return nil, entry.err
	}
	if entry.cl == nil {
		return nil, fmt.Errorf("mcp %s: 连接未建立", m.Name)
	}
	return entry, nil
}

// acquireTools 返回该 MCP 的工具清单（进程内只发一次 tools/list）。
// 返回副本，调用方可以自由 append。
func (p *mcpPool) acquireTools(ctx context.Context, m *db.MCPServer) ([]actool.CoreTool, error) {
	key := mcpPoolKey(ctx, m)
	fp := mcpConfigFingerprint(m)

	p.mu.Lock()
	entry := p.entries[key]
	p.mu.Unlock()
	if entry == nil || entry.fingerprint != fp {
		return nil, fmt.Errorf("mcp %s: 连接未就绪", m.Name)
	}

	entry.toolsMu.Lock()
	defer entry.toolsMu.Unlock()
	entry.toolsOnce.Do(func() {
		ts, err := entry.cl.Tools(ctx)
		if err != nil {
			entry.toolsErr = err
			return
		}
		entry.tools = ts
	})
	if entry.toolsErr != nil {
		// #8: the cached error may belong to a connection that acquire has
		// since replaced — retry once outside the once instead of serving a
		// permanent failure. Concurrent retries are harmless (idempotent list).
		ts, err := entry.cl.Tools(ctx)
		if err != nil {
			return nil, err
		}
		entry.tools, entry.toolsErr = ts, nil
	}
	return append([]actool.CoreTool(nil), entry.tools...), nil
}

func (p *mcpPool) connectFn() func(context.Context, *db.MCPServer) (mcpClient, error) {
	if p.connect != nil {
		return p.connect
	}
	return func(ctx context.Context, m *db.MCPServer) (mcpClient, error) {
		return connectMCP(ctx, m, "")
	}
}

// invalidate 按 server name 关闭并摘除池内条目（配置保存/删除时调用）。
// 不置 p.closed —— 池仍然可用。
func (p *mcpPool) invalidate(name string) {
	p.mu.Lock()
	var victims []*mcpPoolEntry
	for k, e := range p.entries {
		if e.name == name {
			victims = append(victims, e)
			delete(p.entries, k)
		}
	}
	p.mu.Unlock()
	for _, e := range victims {
		go e.close()
	}
	if len(victims) > 0 {
		log.Printf("[mcp-pool] 配置失效 %s，已摘除 %d 条连接", name, len(victims))
	}
}

// sweep 清掉不在 keepNames 里的条目（MCP 被删除或改名时）。
func (p *mcpPool) sweep(keepNames map[string]bool) {
	p.mu.Lock()
	var victims []*mcpPoolEntry
	for k, e := range p.entries {
		if !keepNames[e.name] {
			victims = append(victims, e)
			delete(p.entries, k)
		}
	}
	p.mu.Unlock()
	for _, e := range victims {
		go e.close()
	}
	if len(victims) > 0 {
		log.Printf("[mcp-pool] 已回收 %d 条失效连接", len(victims))
	}
}

// invalidateID closes all pooled connections belonging to a server ID. Unlike
// a name, the ID stays stable across renames and across per-target keys.
func (p *mcpPool) invalidateID(id int64) {
	p.mu.Lock()
	var victims []*mcpPoolEntry
	for k, e := range p.entries {
		if e.serverID == id {
			victims = append(victims, e)
			delete(p.entries, k)
		}
	}
	p.mu.Unlock()
	for _, e := range victims {
		go e.close()
	}
	if len(victims) > 0 {
		log.Printf("[mcp-pool] 配置失效 id=%d，已摘除 %d 条连接", id, len(victims))
	}
}

// CloseAll 关闭池内所有连接（进程退出时调用，终局操作）。
func (p *mcpPool) CloseAll() {
	p.mu.Lock()
	p.closed = true
	entries := make([]*mcpPoolEntry, 0, len(p.entries))
	for _, e := range p.entries {
		entries = append(entries, e)
	}
	p.entries = map[string]*mcpPoolEntry{}
	p.mu.Unlock()

	done := make(chan struct{})
	go func() {
		var wg sync.WaitGroup
		for _, e := range entries {
			wg.Add(1)
			go func(e *mcpPoolEntry) {
				defer wg.Done()
				e.close()
			}(e)
		}
		wg.Wait()
		close(done)
	}()
	// 退出路径不能被某个卡住的握手无限拖住。
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		log.Printf("[mcp-pool] 关闭超时，%d 条连接可能未干净退出", len(entries))
	}
}

// close 幂等关闭一条 entry：先等建连完成，再关连接。
func (e *mcpPoolEntry) close() {
	e.closeOnce.Do(func() {
		e.once.Do(func() {}) // 若还在建连，等它结束
		if e.cl != nil {
			_ = e.cl.Close()
		}
	})
}

// Stats 返回当前池内连接数（诊断用）。
func (p *mcpPool) Stats() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.entries)
}

// pooledMCPClient 是池内共享客户端的包装：Close 是空操作。
// 连接生命周期归池 —— 否则 100 个 worker 里任意一个先结束就会掐掉别人在用的连接。
type pooledMCPClient struct {
	client mcpClient
}

func (c pooledMCPClient) Tools(ctx context.Context) ([]actool.CoreTool, error) {
	return c.client.Tools(ctx)
}

func (c pooledMCPClient) Close() error { return nil }

// CloseMCPPool 关闭进程级 MCP 连接池（进程退出时由 main 调用）。
func CloseMCPPool() { mcpPoolGlobal.CloseAll() }

// MCPPoolStats 返回池内连接数（诊断用）。
func MCPPoolStats() int { return mcpPoolGlobal.Stats() }

// InvalidateMCPPool 按 name 使池内对应连接失效（配置变更后调用）。
//
// Deprecated: 条目里的 name 可能已改名；配置保存 / 删除使用 InvalidateMCPPoolByID。
func InvalidateMCPPool(name string) { mcpPoolGlobal.invalidate(name) }

// InvalidateMCPPoolByID 按 id 使池内对应连接失效；改名和删除共用这一入口。
func InvalidateMCPPoolByID(id int64) { mcpPoolGlobal.invalidateID(id) }
