package server

import (
	"net"
	"os"
)

// makeUnixSocket 在测试里造一个 Unix domain socket（监听后不 Accept，留在磁盘上即可）。
// 仅测试用，故放在 _test.go 里，不进生产二进制。
//
// 无构建标签：Go 的 net.Listen("unix", path) 在 Windows 10+ 也受支持（AF_UNIX，实测
// Windows 11 上 LISTEN_OK、Lstat 得到 mode=Srw-rw-rw-），所以用例能在 Windows 闸门上
// 真正验证「归档跳过 socket」这条分支，而不是一律 SKIP。若平台不支持（老系统 / 受限
// 环境），调用方据返回的 error t.Skip。
func makeUnixSocket(path string) (net.Listener, error) {
	// 极少数平台残留下会撞到已存在的文件，先清掉再 Listen。
	_ = os.Remove(path)
	return net.Listen("unix", path)
}
