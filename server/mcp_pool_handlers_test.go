package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpHandlerFixture 用隔离库 + 假池跑 MCP 保存/删除 handler。假池不真 spawn
// 子进程，只记条目，这样断言的是「handler 有没有按 id 把条目摘掉」。
func mcpHandlerFixture(t *testing.T) (*Server, func(method, path string, body any) *httptest.ResponseRecorder) {
	t.Helper()
	m := newTestManager(t, t.TempDir())
	var spawns atomic.Int32
	oldPool := mcpPoolGlobal
	mcpPoolGlobal = newTestPool(&spawns, &fakeClient{tools: []actool.CoreTool{profileTestTool("T-MCP-HANDLER")}})
	t.Cleanup(func() { mcpPoolGlobal = oldPool })

	s := &Server{m: m}
	do := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var data []byte
		if body != nil {
			data, _ = json.Marshal(body)
		}
		r := httptest.NewRequest(method, path, bytes.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		// 直接调 handler 时 mux 不会填 PathValue，路径变量自己设。
		if i := len("/api/mcp/"); len(path) > i {
			r.SetPathValue("id", path[i:])
		}
		w := httptest.NewRecorder()
		switch {
		case method == http.MethodPost && path == "/api/mcp":
			s.pgSaveMCP(w, r)
		case method == http.MethodDelete:
			s.pgDeleteMCP(w, r)
		default:
			t.Fatalf("fixture 不认识的请求 %s %s", method, path)
		}
		return w
	}
	return s, do
}

// 原缺陷的用户可见症状在 handler 调用点：改名之后再删除该 MCP，池里的 stdio 子进程
// 摘不掉（条目里的 name 是首次建条目时写进去的，按库里当前名失效对不上），一直持有
// 到进程退出。这里走真实 handler：建 → 改名 → 删，断言池被清空。
func TestMCPSaveAndDeleteInvalidatePoolByID(t *testing.T) {
	s, do := mcpHandlerFixture(t)
	name := fmt.Sprintf("t-mcp-h-%d", time.Now().UnixNano())

	rec := do(http.MethodPost, "/api/mcp", map[string]any{
		"name": name, "transport": "stdio", "command": "true", "enabled": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("建 MCP：%d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
		t.Fatal(err)
	}
	if created.ID <= 0 {
		t.Fatalf("建 MCP 没拿到 id：%s", rec.Body.String())
	}
	t.Cleanup(func() {
		InvalidateMCPPoolByID(created.ID)
		_, _ = s.m.pg.Exec(`DELETE FROM mcp_tools_cache WHERE server_id=$1`, created.ID)
		_ = s.m.pg.DeleteMCP(created.ID)
	})
	// 新建（enabled）会做一次工具发现 → 池里有 1 条连接，name 是首次建条目时写进去的。
	if got := MCPPoolStats(); got != 1 {
		t.Fatalf("夹具：建 MCP 后池内应有 1 条连接，实际 %d", got)
	}

	// 保存（改名）：handler 必须按 id 失效。按库里当前（新）名失效摘不到旧 name 的条目。
	renamed := name + "-renamed"
	rec = do(http.MethodPost, "/api/mcp", map[string]any{
		"id": created.ID, "name": renamed, "transport": "stdio", "command": "true", "enabled": true,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("改名 MCP：%d %s", rec.Code, rec.Body.String())
	}
	if got := MCPPoolStats(); got != 0 {
		t.Fatalf("改名保存后池应为空（按 id 失效），实际 %d 条——按名失效在改名后对不上旧条目", got)
	}

	// 删除调用点单独验：先让池里重新挂一条「旧 name」的条目，再把库里的名字改掉
	// （绕过 handler，模拟上一次改名之后库里名与条目名不一致的状态），然后 DELETE。
	if _, err := mcpPoolGlobal.acquire(t.Context(), &db.MCPServer{
		ID: created.ID, Name: name, Transport: "stdio", Command: "true",
		Args: json.RawMessage(`[]`), Env: json.RawMessage(`{}`),
	}); err != nil {
		t.Fatalf("重新装配池条目: %v", err)
	}
	if got := MCPPoolStats(); got != 1 {
		t.Fatalf("夹具：池内应有 1 条连接，实际 %d", got)
	}
	if _, err := s.m.pg.SaveMCP(&db.MCPServer{
		ID: created.ID, Name: renamed + "-v2", Transport: "stdio", Command: "true",
		Args: json.RawMessage(`[]`), Env: json.RawMessage(`{}`), Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}

	rec = do(http.MethodDelete, "/api/mcp/"+strconv.FormatInt(created.ID, 10), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("删除 MCP：%d %s", rec.Code, rec.Body.String())
	}
	if got := MCPPoolStats(); got != 0 {
		t.Fatalf("删除后池应为空（按 id 失效），实际 %d 条——按名失效对不上改名前的旧条目", got)
	}
}
