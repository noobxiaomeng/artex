//go:build !windows

package server

import (
	"os"
	"path/filepath"
	"testing"
)

// TestStageTaskArchiveFilesUnixIgnoresReservedNames 端到端：Linux 上含 nul/con 的任务目录
// 必须能正常 stage。此前预检无条件套 Windows 语义，任务目录里只要出现一个 nul 文件，
// 归档就标 failed（VPS 部署就是 Linux）。
//
// 平台判据本身在 task_archive_precheck_test.go 的 TestPrecheckArchiveTreeNonWindowsSkipsReservedNames
// 里用显式 goos 钉住；这里补的是「真的跑一次 stage 不报错」。
func TestStageTaskArchiveFilesUnixIgnoresReservedNames(t *testing.T) {
	dataDir := t.TempDir()
	const taskID = "43"
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"normal.txt", "nul", "con"} {
		if err := os.WriteFile(filepath.Join(taskDir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stage, err := stageTaskArchiveFiles(dataDir, 2, taskID, 0)
	if err != nil {
		t.Fatalf("非 Windows 平台上含保留名的任务目录应能归档，实际: %v", err)
	}
	if stage != nil {
		t.Cleanup(func() { _ = stage.rollback() })
	}
}
