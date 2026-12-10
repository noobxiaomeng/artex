//go:build windows

package toolguard

import (
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// A one-shot command must not get a chance to start anything before it is in
// the job: it is created suspended, and the creation flags already set on it
// are kept.
func TestPrepareTreeOwnershipSuspendsTheCommand(t *testing.T) {
	var cmd exec.Cmd
	prepareTreeOwnership(&cmd)
	if cmd.SysProcAttr == nil || cmd.SysProcAttr.CreationFlags&windows.CREATE_SUSPENDED == 0 {
		t.Fatalf("a command without attributes is not created suspended: %+v", cmd.SysProcAttr)
	}
	cmd = exec.Cmd{SysProcAttr: &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}}
	prepareTreeOwnership(&cmd)
	if cmd.SysProcAttr.CreationFlags != windows.CREATE_NO_WINDOW|windows.CREATE_SUSPENDED {
		t.Fatalf("creation flags already set were not kept: 0x%x", cmd.SysProcAttr.CreationFlags)
	}
}
