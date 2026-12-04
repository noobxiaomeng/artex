package server

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// TestPrecheckIgnoresReadOnlyFiles 只读文件不应被误判成"被占用"。
// 背景：git 的 .git/objects 天生 ReadOnly；实测只读属性完全不影响 rename，
// 早期用 os.O_RDWR 探测会把每个 git 工作区都报一片假 locked。
func TestPrecheckIgnoresReadOnlyFiles(t *testing.T) {
	dir := t.TempDir()
	objDir := filepath.Join(dir, "pkg", ".git", "objects", "4e")
	if err := os.MkdirAll(objDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// 模拟 git 对象：只读文件
	p := filepath.Join(objDir, "c026b93a59c3b5836f405680fdc11384a3a231")
	if err := os.WriteFile(p, []byte("blob data"), 0o444); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		// Go 的 0444 在 Windows 上不一定落成 ReadOnly 属性，显式设一次
		if err := os.Chmod(p, 0o444); err != nil {
			t.Fatal(err)
		}
	}

	issues := precheckArchiveTree(dir)
	for _, it := range issues {
		if it.Kind == "locked" {
			t.Fatalf("只读文件不应被报成 locked: %v", it)
		}
	}
	if len(issues) != 0 {
		t.Fatalf("只读文件不应产生任何问题，实际: %v", issues)
	}

	// 收尾：只读文件在 t.TempDir 清理时可能失败，先恢复可写
	_ = os.Chmod(p, 0o644)
}

// TestPrecheckDetectsRealLock 真被独占持有时应报 locked。
func TestPrecheckDetectsRealLock(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "held.log")
	if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	unlock, ok := holdExclusive(t, p)
	if !ok {
		t.Skip("当前平台无法构造独占句柄")
	}
	defer unlock()

	issues := precheckArchiveTree(dir)
	found := false
	for _, it := range issues {
		if it.Kind == "locked" {
			found = true
		}
	}
	if !found {
		t.Fatalf("被独占持有的文件应报 locked，实际: %v", issues)
	}
}
