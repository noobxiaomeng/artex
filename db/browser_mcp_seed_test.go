package db

import (
	"encoding/json"
	"slices"
	"testing"
	"time"
)

// TestBrowserMCPSeedLeavesBrowserChannelToTheHost 钉住 browser MCP 的种子行不写死浏览器通道。
//
// @playwright/mcp 在没给 --browser 时把 chromium 的 channel 钉成 "chrome"（Google Chrome
// 正式版）。装了 Chrome 的宿主（本机生产实例）靠这个默认通道是好的；写死 `--browser
// chromium` 反而要求一份与已装 @playwright/mcp 对得上 revision 的 Playwright chromium，
// 对不上时第一次 browser_navigate 就报找不到可执行文件。只装了 Playwright chromium 的镜像
// 用 ARTEX_BROWSER_MCP_BROWSER=chromium 让 server.ensureBrowserMCPArgs 在 reconcile 时补
// 上这个参数（见 server/manager_browser_args_test.go），种子本身保持中立。
//
// 种子只对「行不存在」的库生效（ON CONFLICT DO NOTHING），而隔离库里早就有这一行、还可能
// 被 server 侧的 reconcile 修过——直接读现值测不到种子本身。所以这里把行（连同它的工具缓存）
// 整行摘下来、重跑一次幂等的种子，断言新插入的行不带头浏览器参数，最后按原值全列写回。
func TestBrowserMCPSeedLeavesBrowserChannelToTheHost(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { d.Close() })

	type cachedTool struct {
		name, desc, schema string
		discoveredAt       time.Time
	}
	// 还原要按原值全列写回：隔离库是共享的，丢 url / insecure / created_at 之类会给别家
	// 用例留下一个改过的行。
	var origID int64
	var origTransport, origCommand string
	var origArgs, origEnv []byte
	var origURL *string
	var origEnabled, origInsecure bool
	var origCreated, origUpdated time.Time
	var cached []cachedTool
	hadRow := true
	if err := d.QueryRow(`SELECT id, transport, COALESCE(command,''), args, env, url, enabled, insecure, created_at, updated_at
FROM mcp_servers WHERE name='browser'`).
		Scan(&origID, &origTransport, &origCommand, &origArgs, &origEnv, &origURL, &origEnabled, &origInsecure, &origCreated, &origUpdated); err != nil {
		hadRow = false
	}
	if hadRow {
		rows, err := d.Query(`SELECT tool_name, COALESCE(description,''), COALESCE(schema::text,'null'), discovered_at FROM mcp_tools_cache WHERE server_id=$1`, origID)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var ct cachedTool
			if err := rows.Scan(&ct.name, &ct.desc, &ct.schema, &ct.discoveredAt); err != nil {
				rows.Close()
				t.Fatal(err)
			}
			cached = append(cached, ct)
		}
		rows.Close()
	}
	// 还原：先删掉种子建的行（工具缓存随 ON DELETE CASCADE 一起走），再按原 id 全列写回。
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM mcp_servers WHERE name='browser'`)
		if !hadRow {
			return
		}
		if _, err := d.Exec(`INSERT INTO mcp_servers(id,name,transport,command,args,env,url,enabled,insecure,created_at,updated_at)
VALUES ($1,'browser',$2,NULLIF($3,''),$4,$5,$6,$7,$8,$9,$10)`,
			origID, origTransport, origCommand, string(origArgs), string(origEnv), origURL,
			origEnabled, origInsecure, origCreated, origUpdated); err != nil {
			t.Errorf("还原 browser MCP 行：%v", err)
			return
		}
		for _, ct := range cached {
			if _, err := d.Exec(`INSERT INTO mcp_tools_cache(server_id,tool_name,description,schema,discovered_at) VALUES ($1,$2,$3,$4::jsonb,$5)`,
				origID, ct.name, ct.desc, ct.schema, ct.discoveredAt); err != nil {
				t.Errorf("还原 browser MCP 工具缓存 %s：%v", ct.name, err)
			}
		}
	})

	if _, err := d.Exec(`DELETE FROM mcp_servers WHERE name='browser'`); err != nil {
		t.Fatal(err)
	}
	if err := d.seedBuiltins(); err != nil {
		t.Fatalf("重跑种子：%v", err)
	}

	var raw []byte
	if err := d.QueryRow(`SELECT args FROM mcp_servers WHERE name='browser'`).Scan(&raw); err != nil {
		t.Fatalf("种子没有建出 browser MCP 行：%v", err)
	}
	var args []string
	if err := json.Unmarshal(raw, &args); err != nil {
		t.Fatalf("args 不是 JSON 数组：%s (%v)", raw, err)
	}
	if slices.Contains(args, "--browser") || slices.Contains(args, "--executable-path") {
		t.Fatalf("种子不该写死浏览器通道（装了 Chrome 的宿主靠默认通道可用，镜像由 ARTEX_BROWSER_MCP_BROWSER 补），实际 %v", args)
	}
	if !slices.Contains(args, "--headless") {
		t.Fatalf("种子 args 丢了 --headless：%v", args)
	}
}
