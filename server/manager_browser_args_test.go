package server

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// @playwright/mcp 把快照和截图写进它的输出目录，默认是工作目录下的 .playwright-mcp/：
// 不指到数据目录里，任务跑多了会在程序目录下堆成千上万个文件。已经配过的参数原样保留。
func TestEnsureBrowserMCPArgsPointsOutputDirAtDataDir(t *testing.T) {
	dataDir := t.TempDir()
	outputDir := browserMCPOutputDir(dataDir)
	if want := filepath.Join(dataDir, "browser-mcp"); outputDir != want {
		t.Fatalf("browserMCPOutputDir = %q, want %q", outputDir, want)
	}
	if info, err := os.Stat(outputDir); err != nil || !info.IsDir() {
		t.Fatalf("output dir %q must exist before the MCP starts: info=%v err=%v", outputDir, info, err)
	}

	got := ensureBrowserMCPArgs([]string{"@playwright/mcp"}, false, outputDir)
	if i := slices.Index(got, "--output-dir"); i < 0 || i+1 >= len(got) || got[i+1] != outputDir {
		t.Errorf("args = %v, want --output-dir %s", got, outputDir)
	}

	for _, configured := range [][]string{
		{"@playwright/mcp", "--output-dir", "/custom"},
		{"@playwright/mcp", "--output-dir=/custom"},
	} {
		got = ensureBrowserMCPArgs(configured, false, outputDir)
		if slices.Index(got, outputDir) >= 0 {
			t.Errorf("a configured --output-dir must not get a second one: %v", got)
		}
	}

	got = ensureBrowserMCPArgs([]string{"@playwright/mcp"}, false, "")
	if slices.Index(got, "--output-dir") >= 0 {
		t.Errorf("no output dir means no --output-dir, got %v", got)
	}
}

// @playwright/mcp 在没给 --browser 时把 chromium 的 channel 钉成 "chrome"（Google
// Chrome 正式版）。只装了 Playwright 自己 chromium 的镜像（ARTEX_BROWSER_MCP_BROWSER=
// chromium）握手与 tools/list 都正常，第一次 browser_navigate 才以
// `Chromium distribution 'chrome' is not found` 失败。所以镜像里 reconcile 必须补上
// --browser chromium（= channel chrome-for-testing）。
//
// 通道由环境变量给、不写死：本机这类装了 Google Chrome 的宿主保持默认通道（写死 chromium
// 要求一份与已装 MCP 对得上 revision 的 Playwright chromium，对不上反而把能用的改坏）。
func TestEnsureBrowserMCPArgsDefaultsBrowserToChromium(t *testing.T) {
	t.Setenv(browserMCPBrowserEnv, "chromium")
	got := ensureBrowserMCPArgs([]string{"@playwright/mcp", "--headless"}, false, "")
	if i := slices.Index(got, "--browser"); i < 0 || i+1 >= len(got) || got[i+1] != "chromium" {
		t.Fatalf("缺 --browser 时必须补 --browser chromium，实际 %v", got)
	}
	// 幂等：再 reconcile 一次不会长出第二个 --browser。
	again := ensureBrowserMCPArgs(got, false, "")
	if n := countArg(again, "--browser"); n != 1 {
		t.Fatalf("--browser 应只出现一次，实际 %d 次：%v", n, again)
	}
	// 已经配了 --browser（任意取值）或 --executable-path 的不能被覆盖。
	for _, configured := range [][]string{
		{"@playwright/mcp", "--browser", "firefox"},
		{"@playwright/mcp", "--browser=msedge"},
		{"@playwright/mcp", "--executable-path", "/usr/bin/chromium"},
		{"@playwright/mcp", "--executable-path=/usr/bin/chromium"},
	} {
		out := ensureBrowserMCPArgs(configured, false, "")
		if countArg(out, "--browser") != countArg(configured, "--browser") {
			t.Fatalf("已显式配置的浏览器参数不该被改：in=%v out=%v", configured, out)
		}
		if slices.Contains(out, "chromium") && !slices.Contains(configured, "chromium") {
			t.Fatalf("已显式配置时不该再补 --browser chromium：%v", out)
		}
	}
}

// TestEnsureBrowserMCPArgsLeavesChannelAloneByDefault 钉住「不设 ARTEX_BROWSER_MCP_BROWSER
// 就不碰浏览器通道」：装了 Google Chrome 的宿主（本机生产实例）靠默认通道可用，而它装的
// Playwright chromium revision 与已装 @playwright/mcp 对不上——写死 chromium 会把本来能用的
// browser MCP 改坏（第一次导航报找不到可执行文件）。
func TestEnsureBrowserMCPArgsLeavesChannelAloneByDefault(t *testing.T) {
	t.Setenv(browserMCPBrowserEnv, "")
	got := ensureBrowserMCPArgs([]string{"@playwright/mcp", "--headless"}, false, "")
	if n := countArg(got, "--browser"); n != 0 {
		t.Fatalf("没指定通道时不该补 --browser（会改坏装了 Chrome 的宿主），实际 %v", got)
	}
	if slices.Contains(got, "chromium") {
		t.Fatalf("没指定通道时不该出现 chromium：%v", got)
	}
	// 通道名可以是任意 @playwright/mcp 认识的值，不写死 chromium。
	t.Setenv(browserMCPBrowserEnv, "firefox")
	got = ensureBrowserMCPArgs([]string{"@playwright/mcp", "--headless"}, false, "")
	if i := slices.Index(got, "--browser"); i < 0 || i+1 >= len(got) || got[i+1] != "firefox" {
		t.Fatalf("指定的通道应原样写进 args，实际 %v", got)
	}
}

// countArg 数 args 里名为 want 的开关（含 --want=val 形式）。
func countArg(args []string, want string) int {
	n := 0
	for _, arg := range args {
		if arg == want || (len(arg) > len(want) && arg[:len(want)+1] == want+"=") {
			n++
		}
	}
	return n
}
