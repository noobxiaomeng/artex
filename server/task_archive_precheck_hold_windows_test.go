//go:build windows

package server

import (
	"syscall"
	"testing"
)

// holdExclusive 以「独占、不共享」方式打开文件，模拟其它进程持有句柄。
// 返回的 unlock 负责关闭句柄。
func holdExclusive(t *testing.T, path string) (func(), bool) {
	t.Helper()
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return func() {}, false
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0, // 独占：不共享
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		return func() {}, false
	}
	return func() { _ = syscall.CloseHandle(h) }, true
}
