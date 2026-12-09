//go:build unix

package server

import "syscall"

// makeFIFO 在测试里造一个 FIFO（命名管道）。Windows 上没有 mkfifo，见 makefifo_windows.go。
func makeFIFO(path string) error {
	return syscall.Mkfifo(path, 0o600)
}
