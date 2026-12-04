//go:build !windows

package server

import (
	"os"
	"syscall"
)

// fileIsExclusivelyHeld 在类 Unix 平台上的实现。
//
// 语义对齐 Windows 版：只判断「是否有进程持有阻止性句柄」。
// Unix 上 rename 不受打开文件影响（inode 语义），所以这里只检查 flock 冲突；
// 只读属性不会误判（用 O_RDONLY 打开）。
func fileIsExclusivelyHeld(path string) (bool, string) {
	f, err := os.Open(path)
	if err != nil {
		// 打不开多半是权限问题，不算占用
		return false, ""
	}
	defer f.Close()

	// 尝试非阻塞独占 flock；失败说明有进程持锁
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true, "有进程正持有该文件的排他锁，归档会失败；请关闭占用它的程序后重试"
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false, ""
}

// fsFreeBytes 取 path 所在盘的剩余空间（普通用户可用的那部分，认保留块）。字段类型各平台不一样，统一转成 uint64。
func fsFreeBytes(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
