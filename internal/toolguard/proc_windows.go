//go:build windows

package toolguard

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func setProcessGroup(_ *exec.Cmd) {}

func killProcessGroup(p *os.Process) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = exec.CommandContext(ctx, "taskkill", "/T", "/F", "/PID", strconv.Itoa(p.Pid)).Run()
	_ = p.Kill()
}

func killProcessIDs(_ []int) {}

// On Windows the descendants of a finished command cannot be found afterwards:
// MSYS backgrounds `x &` through a short-lived spawn helper, so the child's
// Windows parent id names a process that is already gone, and a native process
// started detached was never in the tree (task #30 left dozens of orphans this
// way, and taskkill /T reaches neither kind). What the kernel does guarantee
// is membership: everything a process starts belongs to the job the process was
// in. So a one-shot command is created suspended, put into a kill-on-close job,
// and only then resumed; closing the job handle when the command is over ends
// whatever it left behind.
//
// 11-17 recorded job objects as unusable on this host. That probe asked for
// CREATE_BREAKAWAY_FROM_JOB, which the parent's job did not allow; a plain
// child takes the job (2026-12-10, scratch program under E:\artex-build).

// treeOwner is the job a command's process tree was put into.
type treeOwner struct {
	job windows.Handle
}

var (
	ntResumeProcess                  = windows.NewLazySystemDLL("ntdll.dll").NewProc("NtResumeProcess")
	treeOwnershipEnabledReported     sync.Once
	treeOwnershipUnavailableReported sync.Once
)

// prepareTreeOwnership runs before the command starts: the process is created
// suspended so that it cannot spawn anything before it has been put into the
// job.
func prepareTreeOwnership(cmd *exec.Cmd) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.CreationFlags |= windows.CREATE_SUSPENDED
}

// newKillOnCloseJob creates an empty job whose members are ended when its last
// handle closes.
func newKillOnCloseJob() (windows.Handle, error) {
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return 0, err
	}
	info := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	_, err = windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info)))
	if err != nil {
		windows.CloseHandle(job)
		return 0, err
	}
	return job, nil
}

// ownTreeOwnership runs right after the command started, while it is still
// suspended: it puts the process into a kill-on-close job and resumes it. The
// owner is nil when the tree could not be owned — the command still runs, only
// what it leaves behind will outlive it, and the first time that happens is
// logged. The error is only for a process that could not be resumed; it has
// been ended, since suspended it would sit there until its timeout.
func ownTreeOwnership(cmd *exec.Cmd) (*treeOwner, error) {
	proc, err := windows.OpenProcess(
		windows.PROCESS_SET_QUOTA|windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_SUSPEND_RESUME|windows.PROCESS_TERMINATE,
		false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = cmd.Process.Kill()
		// Logged every time: each occurrence ends a command, and the error below
		// is what the model sees for it.
		log.Printf("toolguard: could not open the started command, it was ended: %v", err)
		return nil, fmt.Errorf("open the started command to resume it: %w", err)
	}
	defer windows.CloseHandle(proc)
	job, jobErr := newKillOnCloseJob()
	if jobErr == nil {
		jobErr = windows.AssignProcessToJobObject(job, proc)
	}
	// os/exec closed the main thread's handle, so the process is resumed as a whole.
	if r, _, _ := ntResumeProcess.Call(uintptr(proc)); r != 0 {
		if job != 0 {
			windows.CloseHandle(job)
		}
		_ = cmd.Process.Kill()
		return nil, fmt.Errorf("resume the started command (NtResumeProcess status 0x%x)", r)
	}
	if jobErr != nil {
		if job != 0 {
			windows.CloseHandle(job) // empty: the assignment did not take
		}
		treeOwnershipUnavailable(jobErr)
		return nil, nil
	}
	treeOwnershipEnabledReported.Do(func() {
		log.Printf("toolguard: process-tree ownership enabled (Windows job object); processes a one-shot command leaves behind are ended with it")
	})
	return &treeOwner{job: job}, nil
}

// treeOwnershipUnavailable logs the first time a command's tree could not be
// put into a job; the command still runs, only what it leaves behind outlives it.
func treeOwnershipUnavailable(err error) {
	treeOwnershipUnavailableReported.Do(func() {
		log.Printf("toolguard: process-tree ownership unavailable (%v); background processes a command leaves behind will keep running", err)
	})
}

// jobProcessList is JOBOBJECT_BASIC_PROCESS_ID_LIST with room for 1024 ids.
type jobProcessList struct {
	assigned uint32
	count    uint32
	pids     [1024]uintptr
}

// release ends everything still in the job and returns how many processes that
// was (-1 when the number could not be read, more processes left than the list
// has room for included; 0 when the tree was never owned).
func (o *treeOwner) release() int {
	if o == nil {
		return 0
	}
	left := -1
	var list jobProcessList
	if err := windows.QueryInformationJobObject(o.job, windows.JobObjectBasicProcessIdList,
		uintptr(unsafe.Pointer(&list)), uint32(unsafe.Sizeof(list)), nil); err == nil {
		left = int(list.count)
	}
	windows.CloseHandle(o.job)
	return left
}
