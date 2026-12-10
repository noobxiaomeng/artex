//go:build !windows

package toolguard

import (
	"os"
	"os/exec"
	"syscall"
)

func setProcessGroup(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Setpgid = true
}

func killProcessGroup(process *os.Process) {
	_ = syscall.Kill(-process.Pid, syscall.SIGKILL)
}

func killProcessIDs(pids []int) {
	for _, pid := range pids {
		_ = syscall.Kill(pid, syscall.SIGKILL)
	}
}

// On Unix every descendant stays in the command's process group, which is
// killed when the command ends, so there is no tree to own. The hooks exist so
// that the runner reads the same on every platform (the real ones are in
// proc_windows.go).
type treeOwner struct{}

func prepareTreeOwnership(*exec.Cmd) {}

func ownTreeOwnership(*exec.Cmd) (*treeOwner, error) { return nil, nil }

func (*treeOwner) release() int { return 0 }
