package server

import (
	"encoding/json"
	"slices"
	"testing"
)

// TestSyncBrowserMCPProxyRepairsBrowserChannel 钉住「老库里的 browser 行会被修好」。
//
// 种子只在行不存在时插入，所以已部署的库里 browser 行的 args 还是老样子
// （["@playwright/mcp","--headless"]）。ensureBrowserMCPArgs 是每次启动 / 切截图开关都会跑的
// 幂等 reconcile（syncBrowserMCPProxy 就是它的调用点），补 --browser chromium 靠它落到老行上。
// 通道来自 ARTEX_BROWSER_MCP_BROWSER（镜像里设成 chromium），所以这里显式设上。
func TestSyncBrowserMCPProxyRepairsBrowserChannel(t *testing.T) {
	// 先建 Manager 再设环境变量：NewManager 自己会跑一次 syncBrowserMCPProxy，环境变量要是
	// 提前设上，那一趟就会改隔离库里共用的 browser 行，后面 capture 到的「原值」已经是改过的。
	m := newTestManager(t, t.TempDir())
	t.Setenv(browserMCPBrowserEnv, "chromium")

	var id int64
	var oldArgs, oldEnv []byte
	var oldEnabled bool
	if err := m.pg.QueryRow(`SELECT id, args, env, enabled FROM mcp_servers WHERE name=$1`, browserMCPName).Scan(&id, &oldArgs, &oldEnv, &oldEnabled); err != nil {
		t.Fatalf("隔离库里没有 browser MCP 行：%v", err)
	}
	// syncBrowserMCPProxy 同时会写 args / env / enabled（截图开关、捕获代理 CA），还原都要带上。
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE mcp_servers SET args=$2, env=$3, enabled=$4 WHERE id=$1`, id, string(oldArgs), string(oldEnv), oldEnabled)
	})
	// 模拟升级前的老行：没有 --browser。
	if _, err := m.pg.Exec(`UPDATE mcp_servers SET args='["@playwright/mcp","--headless"]' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}

	m.syncBrowserMCPProxy()

	var args []byte
	if err := m.pg.QueryRow(`SELECT args FROM mcp_servers WHERE id=$1`, id).Scan(&args); err != nil {
		t.Fatal(err)
	}
	var decoded []string
	if err := json.Unmarshal(args, &decoded); err != nil {
		t.Fatalf("args 不是 JSON 数组：%s (%v)", args, err)
	}
	if i := slices.Index(decoded, "--browser"); i < 0 || i+1 >= len(decoded) || decoded[i+1] != "chromium" {
		t.Fatalf("reconcile 应给老行补上 --browser chromium，实际 %v", decoded)
	}
	// 再跑一次必须幂等（不会长出第二个 --browser）。
	m.syncBrowserMCPProxy()
	if err := m.pg.QueryRow(`SELECT args FROM mcp_servers WHERE id=$1`, id).Scan(&args); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(args, &decoded); err != nil {
		t.Fatalf("args 不是 JSON 数组：%s (%v)", args, err)
	}
	if n := countArg(decoded, "--browser"); n != 1 {
		t.Fatalf("reconcile 幂等性：--browser 出现 %d 次，%v", n, decoded)
	}
}

// TestSyncBrowserMCPProxyLeavesChannelAloneOnHost 钉住「宿主不设通道就不碰 browser 行」：
// 装了 Google Chrome 的宿主靠 @playwright/mcp 的默认通道是好的，reconcile 不该往里写
// --browser chromium（那会要求一份 revision 对得上的 Playwright chromium）。
func TestSyncBrowserMCPProxyLeavesChannelAloneOnHost(t *testing.T) {
	// 同上：先建 Manager（它自己会 reconcile 一次），再设环境变量。
	m := newTestManager(t, t.TempDir())
	t.Setenv(browserMCPBrowserEnv, "")

	var id int64
	var oldArgs, oldEnv []byte
	var oldEnabled bool
	if err := m.pg.QueryRow(`SELECT id, args, env, enabled FROM mcp_servers WHERE name=$1`, browserMCPName).Scan(&id, &oldArgs, &oldEnv, &oldEnabled); err != nil {
		t.Fatalf("隔离库里没有 browser MCP 行：%v", err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`UPDATE mcp_servers SET args=$2, env=$3, enabled=$4 WHERE id=$1`, id, string(oldArgs), string(oldEnv), oldEnabled)
	})
	if _, err := m.pg.Exec(`UPDATE mcp_servers SET args='["@playwright/mcp","--headless"]' WHERE id=$1`, id); err != nil {
		t.Fatal(err)
	}

	m.syncBrowserMCPProxy()

	var args []byte
	if err := m.pg.QueryRow(`SELECT args FROM mcp_servers WHERE id=$1`, id).Scan(&args); err != nil {
		t.Fatal(err)
	}
	var decoded []string
	if err := json.Unmarshal(args, &decoded); err != nil {
		t.Fatalf("args 不是 JSON 数组：%s (%v)", args, err)
	}
	if n := countArg(decoded, "--browser"); n != 0 {
		t.Fatalf("宿主没指定通道时 reconcile 不该写 --browser，实际 %v", decoded)
	}
}
