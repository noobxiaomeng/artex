//go:build !windows

package server

import (
	"os"
	"syscall"
	"testing"
)

// holdExclusive 用非阻塞排他 flock 模拟其它进程持锁。
func holdExclusive(t *testing.T, path string) (func(), bool) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return func() {}, false
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return func() {}, false
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, true
}
