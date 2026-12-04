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
