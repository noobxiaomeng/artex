// Package execsandboxtest 把执行者沙箱在真机器上跑一遍。单独成一个包，是因为 agent 包的 TestMain 强制要隔离库，
// 而这项检查不该依赖数据库——装了 bubblewrap 的 Linux 上（WSL2 / VPS）设 ARTEX_TEST_BWRAP=<bwrap 路径> 再跑
// go test；用例本身带 linux 构建标签，别的平台上这个包没有测试。走的是线上同一条路：agent.InstallExecSandbox
// 装钩子，再经 SDK 的 Bash 工具 / 任务管理器 / PTY 会话发命令。
package execsandboxtest
