//go:build windows

package server

import (
	"fmt"
	"syscall"
	"unsafe"
)

// fileIsExclusivelyHeld 判断文件是否被其它进程以「阻止他人访问」的方式持有。
//
// 实现要点：用 syscall.CreateFile 以 dwShareMode=0（不共享）打开。
//   - 成功 → 没有任何进程持有阻止性句柄，文件自由
//   - ERROR_SHARING_VIOLATION (32) → 有进程持有独占/写句柄，归档 rename 会失败
//   - ERROR_ACCESS_DENIED (5) → 权限不足（ACL/属性），不是占用
//
// 为什么不复用 os.OpenFile：Go 的 os.OpenFile 走 FILE_SHARE_READ|WRITE|DELETE，
// 永远能打开（除非 ACL 拒绝），测不出占用；而 O_RDWR 又会被只读属性文件误判。
// 只有共享模式 0 才精确对应「rename 会不会失败」。
func fileIsExclusivelyHeld(path string) (bool, string) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return false, ""
	}
	h, err := syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		0,   // dwShareMode = 0：独占，任一持有者存在即失败
		nil, // sa
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err == nil {
		_ = syscall.CloseHandle(h)
		return false, ""
	}

	// 只有「共享冲突」才算被占用；ACL 拒绝不算（那种文件 rename 仍可能成功，
	// 而且用户看到的是权限问题，不该混进"被占用"里）。
	if errno, ok := err.(syscall.Errno); ok {
		const (
			errorSharingViolation = 32
			errorLockViolation    = 33
		)
		if errno == errorSharingViolation || errno == errorLockViolation {
			return true, "有进程正持有该文件（共享冲突），归档 rename 会失败；" +
				"请关闭占用它的程序后重试"
		}
	}
	return false, ""
}

// getDiskFreeSpaceExW 是 kernel32 的 GetDiskFreeSpaceExW：标准库的 syscall 包没有它的封装，走 LazyDLL。
var getDiskFreeSpaceExW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDiskFreeSpaceExW")

// fsFreeBytes 取 path 所在盘的剩余空间（当前用户可用的那部分，认配额）。
func fsFreeBytes(path string) (uint64, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	var free, total, totalFree uint64
	ok, _, callErr := getDiskFreeSpaceExW.Call(
		uintptr(unsafe.Pointer(p)),
		uintptr(unsafe.Pointer(&free)),
		uintptr(unsafe.Pointer(&total)),
		uintptr(unsafe.Pointer(&totalFree)),
	)
	if ok == 0 {
		return 0, fmt.Errorf("GetDiskFreeSpaceExW(%q): %w", path, callErr)
	}
	return free, nil
}
